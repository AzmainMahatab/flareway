//! A relay in memory, and an end of a link spoken by hand.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bytes::Bytes;
use flareway_link::{Dial, DialError, LinkError, LinkStream};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{DuplexStream, duplex};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message as Frame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role};
use tokio_util::sync::CancellationToken;

pub type Socket = WebSocketStream<DuplexStream>;

pub const KIB: usize = 1024;
pub const MIB: usize = 1024 * KIB;

// Why: small enough that bulk data has to wait for the network.
const PIPE: usize = 64 * KIB;

/// Fails a step that waits for something that never comes. The clock is paused, so this costs no real time.
pub async fn within<F: Future>(step: F) -> F::Output {
    timeout(Duration::from_hours(2), step).await.expect("the step finishes")
}

pub fn cause(err: &std::io::Error) -> &LinkError {
    err.get_ref().and_then(|cause| cause.downcast_ref()).expect("the error carries a link error")
}

pub fn unreachable() -> DialError {
    DialError::Unreachable("no route".into())
}

/// Every dial through a doorway brings a socket whose other end arrives at the test.
#[derive(Clone)]
pub struct Doorway(mpsc::UnboundedSender<Socket>);

impl Doorway {
    pub fn new() -> (Self, mpsc::UnboundedReceiver<Socket>) {
        let (sender, arrivals) = mpsc::unbounded_channel();
        (Self(sender), arrivals)
    }
}

impl Dial for Doorway {
    type Transport = DuplexStream;

    async fn dial(&mut self) -> Result<Socket, DialError> {
        let (near, far) = duplex(PIPE);
        let far = WebSocketStream::from_raw_socket(far, Role::Server, None).await;
        self.0.send(far).map_err(|_| unreachable())?;
        Ok(WebSocketStream::from_raw_socket(near, Role::Client, None).await)
    }
}

pub fn close(code: u16) -> Frame {
    Frame::Close(Some(CloseFrame { code: CloseCode::from(code), reason: "".into() }))
}

/// The other end of a link and the relay in one, spoken by hand in literal messages.
pub struct Peer {
    pub arrivals: mpsc::UnboundedReceiver<Socket>,
    pub socket: Socket,
}

pub fn message(kind: u8, number: u64, rest: &[u8]) -> Frame {
    Frame::Binary([&[kind][..], &number.to_be_bytes(), rest].concat().into())
}

impl Peer {
    /// A link whose first socket has arrived, with its `HELLO` still unread.
    pub async fn dialed() -> (LinkStream, Self) {
        let (doorway, mut arrivals) = Doorway::new();
        let stream = LinkStream::start(None, doorway);
        let socket = within(arrivals.recv()).await.expect("a first dial");
        (stream, Self { arrivals, socket })
    }

    /// A link in touch with a peer that has received nothing yet.
    pub async fn linked() -> (LinkStream, Self) {
        let (stream, mut peer) = Self::dialed().await;
        peer.expect(message(1, 0, b"")).await;
        peer.send(message(2, 0, b"")).await;
        (stream, peer)
    }

    pub async fn send(&mut self, frame: Frame) {
        within(self.socket.send(frame)).await.expect("sent");
    }

    /// The next frame that is not a ping, or `None` at the end of the connection.
    pub async fn next(&mut self) -> Option<Frame> {
        loop {
            match within(self.socket.next()).await {
                Some(Ok(Frame::Ping(_))) => {}
                Some(Ok(frame)) => return Some(frame),
                Some(Err(_)) | None => return None,
            }
        }
    }

    pub async fn expect(&mut self, frame: Frame) {
        assert_eq!(self.next().await, Some(frame));
    }

    pub async fn expect_reset_and_close(&mut self) {
        let reset = self.next().await;
        assert!(
            matches!(&reset, Some(Frame::Binary(bytes)) if bytes.starts_with(&[5, 0, 0, 0, 0, 0, 0, 0, 0])),
            "{reset:?}"
        );
        self.expect(close(1000)).await;
    }

    pub async fn accept_next_dial(&mut self) {
        self.socket = within(self.arrivals.recv()).await.expect("another dial");
    }
}

/// What the relay does to a link, besides passing messages on.
#[derive(Debug, Clone, Copy)]
enum Fault {
    /// The sender's socket breaks after its message.
    CutSender,
    /// The receiver's socket breaks and takes the messages on their way with it.
    CutReceiver,
    /// The object is killed: both sockets break, and nothing is remembered.
    Kill,
    /// Another socket of the sender takes over, but the sender never hears of it.
    Replace,
    /// The sender's network path dies without a word.
    Freeze,
}

const FAULTS: [Fault; 5] = [Fault::CutSender, Fault::CutReceiver, Fault::Kill, Fault::Replace, Fault::Freeze];

/// Faults at random messages, the same for the same seed.
pub struct Chaos {
    rng: fastrand::Rng,
    left: usize,
}

impl Chaos {
    pub fn new(seed: u64, faults: usize) -> Self {
        Self { rng: fastrand::Rng::with_seed(seed), left: faults }
    }

    fn strike(&mut self) -> Option<Fault> {
        // Why: often enough that faults also hit the greetings after a fault.
        if self.left == 0 || self.rng.u8(..5) != 0 {
            return None;
        }
        self.left -= 1;
        self.rng.choice(FAULTS)
    }
}

/// Passes messages between two ends as the hub does: unread, to the newest socket of the other end, or nowhere.
#[derive(Clone)]
pub struct Relay(Arc<Mutex<State>>);

struct State {
    slots: [Option<Slot>; 2],
    chaos: Option<Chaos>,
    dials: usize,
}

#[derive(Clone)]
struct Slot {
    id: usize,
    outgoing: mpsc::Sender<Frame>,
    signals: Signals,
}

#[derive(Clone, Default)]
struct Signals {
    cut: CancellationToken,
    replaced: CancellationToken,
    frozen: CancellationToken,
}

impl Relay {
    pub fn new(chaos: Option<Chaos>) -> Self {
        Self(Arc::new(Mutex::new(State { slots: [None, None], chaos, dials: 0 })))
    }

    /// Both ends of a fresh link through a new relay.
    pub fn link(chaos: Option<Chaos>) -> (LinkStream, LinkStream, Self) {
        let relay = Self::new(chaos);
        let (first, second) = (relay.doorway(0), relay.doorway(1));
        (LinkStream::start(None, first), LinkStream::start(None, second), relay)
    }

    /// Where one end of the link dials. Only the newest doorway of an end is open.
    pub fn doorway(&self, side: usize) -> Doorway {
        let (doorway, mut arrivals) = Doorway::new();
        let relay = self.clone();
        tokio::spawn(async move {
            while let Some(socket) = arrivals.recv().await {
                relay.attach(side, socket);
            }
        });
        doorway
    }

    pub fn dials(&self) -> usize {
        self.lock().dials
    }

    pub fn faults_left(&self) -> usize {
        self.lock().chaos.as_ref().map_or(0, |chaos| chaos.left)
    }

    /// Whether the relay has no socket left.
    pub fn is_empty(&self) -> bool {
        self.lock().slots.iter().all(Option::is_none)
    }

    pub fn cut(&self, side: usize) {
        if let Some(slot) = self.lock().slots[side].take() {
            slot.signals.cut.cancel();
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("no panic under the lock")
    }

    fn attach(&self, side: usize, socket: Socket) {
        // Why: a real relay holds a few messages; a full queue holds back the sender.
        let (outgoing, queue) = mpsc::channel(4);
        let signals = Signals::default();
        let mut state = self.lock();
        state.dials += 1;
        let id = state.dials;
        if let Some(old) = state.slots[side].replace(Slot { id, outgoing, signals: signals.clone() }) {
            old.signals.replaced.cancel();
        }
        tokio::spawn(self.clone().serve(side, id, socket, queue, signals));
    }

    async fn serve(self, side: usize, id: usize, socket: Socket, mut queue: mpsc::Receiver<Frame>, signals: Signals) {
        let (mut sink, mut stream) = socket.split();
        let reading = async {
            while let Some(Ok(frame)) = stream.next().await {
                match frame {
                    Frame::Binary(bytes) => self.pass_on(side, bytes).await,
                    Frame::Close(Some(CloseFrame { code: CloseCode::Normal, .. })) => return self.finish(side).await,
                    Frame::Close(_) => return,
                    _ => {}
                }
            }
        };
        let writing = async {
            loop {
                let frame = tokio::select! {
                    biased;
                    () = signals.replaced.cancelled() => close(4000),
                    Some(frame) = queue.recv() => frame,
                };
                let last = frame.is_close();
                if sink.send(frame).await.is_err() || last {
                    // Why: reading goes on, and ends when the end answers the close.
                    return std::future::pending().await;
                }
            }
        };
        tokio::select! {
            biased;
            () = signals.cut.cancelled() => {}
            () = signals.frozen.cancelled() => {
                // Why: much longer than any end waits for a silent socket.
                tokio::select! { () = signals.replaced.cancelled() => {}, () = sleep(Duration::from_hours(1)) => {} }
            }
            () = reading => {}
            () = writing => {}
        }
        let mut state = self.lock();
        if state.slots[side].as_ref().is_some_and(|slot| slot.id == id) {
            state.slots[side] = None;
        }
    }

    async fn pass_on(&self, side: usize, bytes: Bytes) {
        let receiver = {
            let mut state = self.lock();
            let fault = state.chaos.as_mut().and_then(Chaos::strike);
            if let Some(fault) = fault {
                state.break_down(fault, side);
            }
            state.slots[1 - side].clone()
        };
        if let Some(slot) = receiver {
            // Why: an error means that the receiver's socket just went away, and the message with it.
            let _ = slot.outgoing.send(Frame::Binary(bytes)).await;
        }
    }

    async fn finish(&self, side: usize) {
        let receiver = self.lock().slots[1 - side].clone();
        if let Some(slot) = receiver {
            let _ = slot.outgoing.send(close(1000)).await;
        }
    }
}

impl State {
    fn break_down(&mut self, fault: Fault, sender: usize) {
        let signals = |slot: &Option<Slot>| slot.as_ref().map_or_default(|slot| slot.signals.clone());
        let ends = [signals(&self.slots[sender]), signals(&self.slots[1 - sender])];
        match fault {
            Fault::CutSender => ends[0].cut.cancel(),
            Fault::CutReceiver => ends[1].cut.cancel(),
            Fault::Kill => ends.iter().for_each(|end| end.cut.cancel()),
            Fault::Replace => ends[0].replaced.cancel(),
            Fault::Freeze => ends[0].frozen.cancel(),
        }
        if matches!(fault, Fault::Kill) {
            self.slots = [None, None];
        }
    }
}

/// Seconds since `start` on the paused clock.
pub fn seconds_since(start: Instant) -> u64 {
    start.elapsed().as_secs()
}
