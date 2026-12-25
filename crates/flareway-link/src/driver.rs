//! Runs a link's [`Engine`] over real sockets: sends, receives, watches the time and dials again.

use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Waker;
use std::time::Duration;

use backon::{BackoffBuilder, ExponentialBackoff, ExponentialBuilder};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;
use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep, sleep_until, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::Dial;
use crate::engine::Engine;
use crate::error::{DialError, LinkError};
use crate::message::{Malformed, Message};

type Frame = tungstenite::Message;

// Why: the wire contract's rhythm. Idle connections stay open in most networks, and the relay answers without waking up.
const PING_EVERY: Duration = Duration::from_secs(20);

// Why: the wire contract's limit, two lost pings and some patience. A dead network path closes nothing by itself.
const SILENCE: Duration = Duration::from_secs(45);

// Why: the wire contract's limit.
const GIVE_UP: Duration = Duration::from_mins(10);

/// How long the other end may say nothing before it is asked for an answer.
// Why: the relay answers pings itself, also when the other end is gone. Only a `HELLO` reaches that end. Checked at this
// interval, the question leaves at most twice this long after the last message, which is in time before giving up.
const ASK_AFTER: Duration = Duration::from_mins(4);

// Why: name lookup, TCP, TLS and the upgrade are about six round trips, and a lost packet costs a second or more. A dial
// that takes longer is more likely lost than slow.
const DIAL_LIMIT: Duration = Duration::from_secs(20);

// Why: the first retry is immediate, so these only matter while the network or the relay is down. A few seconds at most
// keep the pause short once it is back; the jitter spreads links that broke together.
const FIRST_DELAY: Duration = Duration::from_millis(250);
const LONGEST_DELAY: Duration = Duration::from_secs(4);

/// How long a socket must have worked for the next loss to count as a new one.
// Why: longer than the longest delay, so that sockets that break right away, or two ends that keep replacing each other,
// slow down.
const STEADY: Duration = Duration::from_secs(10);

/// How long the task goes on delivering after its stream was dropped.
// Why: enough for one lost socket, a new dial and a round trip, and for a last 4 MiB at 4 Mbit/s. A process that
// waits for its tasks is not held up for long.
const FAREWELL: Duration = Duration::from_secs(10);

/// How long a complete end stays after it last heard the other one, which may still miss the last confirmation.
// Why: an end whose network path died without a word notices that after this silence, and then dials.
const LINGER: Duration = SILENCE.saturating_add(DIAL_LIMIT);

/// How long the last messages on a socket may take.
// Why: a few round trips. By then the result is settled, and only a dead socket needs longer.
const LAST_WORDS: Duration = Duration::from_secs(2);

/// What the stream and its background task share.
#[derive(Debug)]
pub(crate) struct Shared {
    /// Never held across an `await`.
    state: Mutex<State>,
    /// The engine may have a message to send.
    outgoing: Notify,
    /// The link's time limit may have moved closer.
    hurry: Notify,
}

#[derive(Debug)]
struct State {
    engine: Engine,
    reader: Option<Waker>,
    writer: Option<Waker>,
    /// When the other end itself was last heard; pings and new sockets do not count.
    heard_at: Instant,
    dropped_at: Option<Instant>,
    completed_at: Option<Instant>,
}

impl State {
    /// When the link's time is up, as far as is known now.
    fn time_limit(&self) -> Instant {
        if let Some(completed_at) = self.completed_at {
            // Why: the other end gives up by then itself, so nothing it still says is worth staying for.
            return (self.heard_at + LINGER).min(completed_at + GIVE_UP);
        }
        self.dropped_at.map_or(self.heard_at + GIVE_UP, |dropped_at| dropped_at + FAREWELL)
    }
}

/// The half of the application that waits.
#[derive(Clone, Copy)]
pub(crate) enum Waiting<'a> {
    Reader(&'a Waker),
    Writer(&'a Waker),
}

impl Shared {
    pub(crate) fn new() -> Self {
        let state = State {
            engine: Engine::default(),
            reader: None,
            writer: None,
            heard_at: Instant::now(),
            dropped_at: None,
            completed_at: None,
        };
        Self { state: Mutex::new(state), outgoing: Notify::new(), hurry: Notify::new() }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Why: a panic under the lock is a panic in the driver or in the application's own call. Both end the link, and
        // refusing the lock here would only turn a drop during that panic into an abort.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs one of the application's calls, and remembers whom to wake if it has to wait.
    pub(crate) fn call<T>(
        &self,
        waiting: Waiting<'_>,
        call: impl FnOnce(&mut Engine) -> std::task::Poll<T>,
    ) -> std::task::Poll<T> {
        let mut state = self.lock();
        let result = call(&mut state.engine);
        if result.is_pending() {
            match waiting {
                Waiting::Reader(waker) => state.reader = Some(waker.clone()),
                Waiting::Writer(waker) => state.writer = Some(waker.clone()),
            }
        }
        result
    }

    pub(crate) fn owes_the_peer(&self) -> bool {
        self.lock().engine.owes_the_peer()
    }

    pub(crate) fn flush(&self) -> std::io::Result<()> {
        self.lock().engine.flush()
    }

    pub(crate) fn wake_driver(&self) {
        self.outgoing.notify_one();
    }

    pub(crate) fn abandon(&self) {
        {
            let mut state = self.lock();
            state.engine.abandon();
            state.dropped_at = Some(Instant::now());
        }
        self.hurry.notify_one();
        self.wake_driver();
    }

    /// Changes the engine from the driver's side, then wakes whoever waited for that.
    fn update<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        let (result, reader, writer) = {
            let mut state = self.lock();
            let result = change(&mut state);
            let reader = if state.engine.has_news_for_reader() { state.reader.take() } else { None };
            let writer = if state.engine.has_news_for_writer() { state.writer.take() } else { None };
            (result, reader, writer)
        };
        for waker in [reader, writer].into_iter().flatten() {
            waker.wake();
        }
        result
    }

    fn receive(&self, message: Message) -> Result<(), LinkError> {
        let just_completed = self.update(|state| {
            state.engine.receive(message)?;
            state.heard_at = Instant::now();
            let just_completed = state.completed_at.is_none() && state.engine.is_complete();
            if just_completed {
                state.completed_at = Some(state.heard_at);
            }
            Ok::<_, LinkError>(just_completed)
        })?;
        if just_completed {
            self.hurry.notify_one();
        }
        self.wake_driver();
        Ok(())
    }

    /// The next message to send, or `None` once the other end needs nothing more.
    async fn next_message(&self) -> Option<Message> {
        loop {
            {
                let engine = &mut self.lock().engine;
                if let Some(message) = engine.next_message() {
                    return Some(message);
                }
                if engine.peer_is_complete() {
                    return None;
                }
            }
            self.outgoing.notified().await;
        }
    }

    fn ask_if_quiet(&self) {
        let mut state = self.lock();
        if state.heard_at.elapsed() >= ASK_AFTER {
            state.engine.greet();
        }
    }

    /// Returns when the link has run out of time.
    async fn expired(&self) -> Over {
        loop {
            let (limit, dropped) = {
                let state = self.lock();
                (state.time_limit(), state.dropped_at.is_some())
            };
            if limit <= Instant::now() {
                return if dropped { Over::Dropped } else { Over::GaveUp };
            }
            // Why: a limit that moved away is noticed when the old one is reached.
            tokio::select! {
                () = sleep_until(limit) => {}
                () = self.hurry.notified() => {}
            }
        }
    }
}

/// Why a link is over.
enum Over {
    /// Both ends have everything.
    Complete,
    Failed(LinkError),
    /// The other end was silent for too long.
    GaveUp,
    /// The stream was dropped, and the time to deliver the rest is up.
    Dropped,
}

/// Reports the link as stopped if its task ends without another result.
struct StopGuard(Arc<Shared>);

impl Drop for StopGuard {
    fn drop(&mut self) {
        self.0.update(|state| state.engine.fail(LinkError::Stopped));
    }
}

/// Starts the task that runs the link. After the stream was dropped it ends within [`FAREWELL`], or if the link is
/// complete by then, within [`LINGER`] after the other end was last heard; closing the socket adds [`LAST_WORDS`].
pub(crate) fn spawn<D: Dial>(shared: Arc<Shared>, first: Option<WebSocketStream<D::Transport>>, dial: D) {
    // Why: made here and not inside the task, so that it also speaks for a task that never ran.
    let guard = StopGuard(shared);
    let line = Line { socket: first, dial, last_dial: None, delays: None };
    tokio::spawn(run(guard, line));
}

async fn run<D: Dial>(guard: StopGuard, mut line: Line<D>) {
    let shared = &*guard.0;
    let over = tokio::select! {
        biased;
        over = line.keep_linked(shared) => over,
        over = shared.expired() => over,
    };
    let failure = match over {
        // Why: nothing that happens to a complete link is a failure any more.
        _ if shared.lock().engine.is_complete() => None,
        Over::Complete => None,
        Over::Failed(failure) => Some(failure),
        Over::GaveUp => Some(LinkError::GaveUp { last_dial: line.last_dial.take() }),
        Over::Dropped => Some(LinkError::Stopped),
    };
    let reason = failure.as_ref().and_then(LinkError::reason_for_peer);
    if let Some(failure) = failure {
        tracing::debug!(%failure, "the link ended");
        shared.update(|state| state.engine.fail(failure));
    }
    if let Some(socket) = line.socket {
        part(socket, reason).await;
    }
}

/// This end's way to the relay: the open socket, if there is one, and how to get the next.
struct Line<D: Dial> {
    socket: Option<WebSocketStream<D::Transport>>,
    dial: D,
    last_dial: Option<Arc<DialError>>,
    /// `None` until a retry after the last loss.
    delays: Option<ExponentialBackoff>,
}

impl<D: Dial> Line<D> {
    /// Dials again after every lost socket, until the link is over.
    async fn keep_linked(&mut self, shared: &Shared) -> Over {
        loop {
            if self.socket.is_none() {
                match self.open().await {
                    Ok(socket) => self.socket = Some(socket),
                    Err(refused) => return Over::Failed(refused),
                }
            }
            let socket = self.socket.as_mut().expect("invariant: opened above if there was none");
            let opened = Instant::now();
            let loss = match carry(socket, shared).await {
                Carried::Complete => return Over::Complete,
                Carried::Failed(failure) => return Over::Failed(failure),
                Carried::Lost(loss) => loss,
            };
            tracing::debug!(%loss, "the link lost its socket and dials again");
            self.socket = None;
            if opened.elapsed() >= STEADY && shared.lock().engine.is_linked() {
                self.delays = None;
            }
            self.wait().await;
        }
    }

    async fn open(&mut self) -> Result<WebSocketStream<D::Transport>, LinkError> {
        loop {
            let dialed = timeout(DIAL_LIMIT, self.dial.dial()).await;
            let failure = match dialed {
                Ok(Ok(socket)) => {
                    self.last_dial = None;
                    return Ok(socket);
                }
                Ok(Err(refused @ DialError::Refused(_))) => return Err(LinkError::Refused(Arc::new(refused))),
                Ok(Err(unreachable @ DialError::Unreachable(_))) => unreachable,
                Err(elapsed) => DialError::Unreachable(elapsed.into()),
            };
            tracing::debug!(%failure, "a dial of the link failed");
            self.last_dial = Some(Arc::new(failure));
            self.wait().await;
        }
    }

    /// Waits before the next dial: not at all the first time, then longer and longer.
    async fn wait(&mut self) {
        match &mut self.delays {
            None => self.delays = Some(delays()),
            Some(delays) => sleep(delays.next().expect("invariant: the number of delays is not limited")).await,
        }
    }
}

fn delays() -> ExponentialBackoff {
    ExponentialBuilder::new()
        .with_min_delay(FIRST_DELAY)
        .with_max_delay(LONGEST_DELAY)
        .with_jitter()
        .without_max_times()
        .build()
}

/// How the time on one socket ended.
enum Carried {
    /// Both ends have everything.
    Complete,
    /// The link cannot go on.
    Failed(LinkError),
    /// Another socket can take over.
    Lost(Loss),
}

#[derive(Debug, thiserror::Error)]
enum Loss {
    #[error("nothing was heard for {} s", SILENCE.as_secs())]
    Silent,
    #[error("the connection ended")]
    Ended,
    #[error("the relay closed it: {0:?}")]
    Closed(Option<CloseFrame>),
    #[error("{0}")]
    Broken(tungstenite::Error),
}

/// Sends and receives on one socket until it or the link ends.
async fn carry<T>(socket: &mut WebSocketStream<T>, shared: &Shared) -> Carried
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    shared.update(|state| state.engine.connected());
    let (sink, stream) = socket.split();
    let mut receiving = pin!(receive(stream, shared));
    let sent = tokio::select! {
        // Why: a close that already arrived says more than the failure to send that follows from it.
        biased;
        carried = &mut receiving => return carried,
        sent = send(sink, shared) => sent,
    };
    match sent {
        Ok(()) => Carried::Complete,
        // Why: for the same reason, what the relay said last is still read.
        Err(err) => timeout(LAST_WORDS, receiving).await.unwrap_or(Carried::Lost(Loss::Broken(err))),
    }
}

/// Passes incoming messages to the engine, which always takes them, whatever the application does.
async fn receive(mut stream: impl Stream<Item = tungstenite::Result<Frame>> + Unpin, shared: &Shared) -> Carried {
    loop {
        let bytes = match timeout(SILENCE, stream.next()).await {
            Err(_) => return Carried::Lost(Loss::Silent),
            Ok(None) => return Carried::Lost(Loss::Ended),
            Ok(Some(Err(err))) => return Carried::Lost(Loss::Broken(err)),
            Ok(Some(Ok(Frame::Binary(bytes)))) => bytes,
            Ok(Some(Ok(Frame::Text(_)))) => return Carried::Failed(Malformed::Text.into()),
            Ok(Some(Ok(Frame::Close(frame)))) => return closed(frame),
            Ok(Some(Ok(Frame::Ping(_) | Frame::Pong(_) | Frame::Frame(_)))) => continue,
        };
        let taken = Message::decode(bytes).map_err(LinkError::from).and_then(|message| shared.receive(message));
        if let Err(failure) = taken {
            return Carried::Failed(failure);
        }
    }
}

/// Code 1000 is the end of the link. After every other one this end dials again.
///
/// Why also after 4000, "replaced": the usual cause is this end itself, when a dial it had given up on reached the relay
/// late. The replacement is then dead already, and only a new dial helps. Should two ends really share an address, their
/// counts give them away, and until then the growing delays keep them from replacing each other in a tight loop.
fn closed(frame: Option<CloseFrame>) -> Carried {
    if frame.as_ref().is_some_and(|frame| frame.code == CloseCode::Normal) {
        return Carried::Failed(LinkError::Closed);
    }
    Carried::Lost(Loss::Closed(frame))
}

/// Sends what the engine has, one message at a time, until both ends are complete.
///
/// Why one at a time: a lone key press leaves at once, and while a message waits for the network, the bytes written
/// behind it gather into the next.
async fn send(
    mut sink: impl Sink<Frame, Error = tungstenite::Error> + Unpin,
    shared: &Shared,
) -> tungstenite::Result<()> {
    let mut ping = every(PING_EVERY);
    let mut ask = every(ASK_AFTER);
    loop {
        tokio::select! {
            // Why: a long upload must not hold back the pings, whose answers keep the socket.
            biased;
            _ = ping.tick() => sink.send(Frame::Ping(tungstenite::Bytes::new())).await?,
            _ = ask.tick() => shared.ask_if_quiet(),
            message = shared.next_message() => match message {
                Some(message) => sink.send(Frame::Binary(message.encode())).await?,
                None => return Ok(()),
            },
        }
    }
}

fn every(period: Duration) -> tokio::time::Interval {
    let mut interval = interval_at(Instant::now() + period, period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
}

/// Says why, if there is a reason the other end does not know, and closes the socket for good.
async fn part<T>(mut socket: WebSocketStream<T>, reason: Option<&str>)
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let goodbye = async {
        if let Some(reason) = reason {
            socket.feed(Frame::Binary(Message::Reset(reason.to_owned()).encode())).await?;
        }
        socket.close(Some(CloseFrame { code: CloseCode::Normal, reason: "".into() })).await?;
        // Why: letting go of a connection with unread bytes may destroy what was just sent, so the relay ends it.
        while let Some(message) = socket.next().await {
            message?;
        }
        Ok::<_, tungstenite::Error>(())
    };
    match timeout(LAST_WORDS, goodbye).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => tracing::debug!(%err, "the link's socket did not close cleanly"),
        Err(_) => tracing::debug!("the relay did not answer the link's close"),
    }
}
