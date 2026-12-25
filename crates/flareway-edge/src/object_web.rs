//! Web requests from a relay that is a Durable Object: all of them share one WebSocket, as numbered exchanges
//! (`docs/adr/022-durable-object-relay.md`).
//!
//! Each exchange is replayed as HTTP/1.1 over an in-memory connection, so [`crate::private_http`] answers it exactly as
//! it answers a Workers VPC request.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt, stream};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body::Frame;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, StreamBody};
use hyper::body::{Body, Incoming};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep_until, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_util::sync::CancellationToken;
use tokio_util::task::JoinMap;
use tracing::{debug, warn};

use flareway_auth::CLIENT_IP_HEADER;

use crate::object_relay::{Origin, PING_PERIOD, SILENCE_LIMIT};

const NUMBER_BYTES: usize = 8;
const FRAME_HEAD: usize = 1 + NUMBER_BYTES;
// Why: matches the 64 KiB chunks the origin side reads.
const CHUNK: usize = 64 * 1024;
/// What one direction of an exchange may have under way. The hub uses the same number.
const WINDOW: usize = 1024 * 1024;
// Why: a confirmation for each chunk would cost a message each; at a quarter the sender never runs dry.
const CREDIT_AT: usize = WINDOW / 4;
// Why: the hub keeps what browsers have not read yet, and has 128 MiB for that and everything else.
const BUDGET: usize = 32 * WINDOW;
/// What each answer may have under way besides the budget, so that stalled downloads cannot stop the others.
const RESERVE: usize = CHUNK;
// Why: the hub counts an upload's bytes against a limit of its own until they are confirmed.
const QUIET_UPLOAD: Duration = Duration::from_secs(1);
// Why: a browser that stops reading holds a part of the budget that all exchanges share.
const STALL_LIMIT: Duration = Duration::from_mins(2);
// Why: the line drains this queue in order, so a long one would hold up every small answer behind a download.
const QUEUED_MESSAGES: usize = 4;
/// The Workers runtime closes a WebSocket that gets a larger message, which would end every exchange.
const MAX_MESSAGE: usize = 32 * 1024 * 1024 - FRAME_HEAD;
// Why: a WebSocket's messages have no window. This leaves room for two of the largest while the origin is busy.
const MAX_WAITING: usize = 2 * (MAX_MESSAGE + FRAME_HEAD);
// Why: what the last answers and closes need on a working connection; a broken one must not hold up the end.
const LAST_WORDS: Duration = Duration::from_secs(5);
/// A WebSocket close without a code, which RFC 6455 lets nobody send.
const NO_CLOSE_CODE: u16 = 1005;
/// The other codes that only report how a connection ended and may not be sent: a lost connection and failed TLS.
const LOST_CLOSE_CODES: [u16; 2] = [1006, 1015];
const TOO_BIG: u16 = 1009;

/// Headers that belong to one connection, or that the WebSocket on this side negotiates itself.
const CONNECTION_HEADERS: [HeaderName; 9] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    header::TRANSFER_ENCODING,
    header::TE,
    header::UPGRADE,
    header::SEC_WEBSOCKET_KEY,
    header::SEC_WEBSOCKET_ACCEPT,
    header::SEC_WEBSOCKET_EXTENSIONS,
    header::SEC_WEBSOCKET_VERSION,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    Head = 1,
    Data = 2,
    End = 3,
    Reset = 4,
    Credit = 5,
    Text = 6,
    Binary = 7,
    Close = 8,
}

impl Kind {
    const ALL: [Self; 8] =
        [Self::Head, Self::Data, Self::End, Self::Reset, Self::Credit, Self::Text, Self::Binary, Self::Close];

    fn from_byte(byte: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| *kind as u8 == byte)
    }
}

/// One message on the shared connection.
#[derive(Debug, PartialEq, Eq)]
struct Packet {
    kind: Kind,
    number: u64,
    payload: Bytes,
}

impl Packet {
    fn parse(mut message: Bytes) -> Option<Self> {
        if message.len() < FRAME_HEAD {
            return None;
        }
        let payload = message.split_off(FRAME_HEAD);
        let (kind, number) = message.split_first()?;
        Some(Self { kind: Kind::from_byte(*kind)?, number: u64::from_be_bytes(number.try_into().ok()?), payload })
    }

    fn into_message(self) -> Message {
        let mut bytes = BytesMut::with_capacity(FRAME_HEAD + self.payload.len());
        bytes.put_u8(self.kind as u8);
        bytes.put_u64(self.number);
        bytes.put(self.payload);
        Message::Binary(bytes.freeze())
    }
}

#[derive(Debug, Deserialize)]
struct Asked {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: bool,
    websocket: bool,
}

#[derive(Debug, Serialize)]
struct Answered {
    status: u16,
    headers: Vec<(String, String)>,
}

impl Answered {
    fn new<B>(response: &Response<B>) -> Self {
        let headers = response
            .headers()
            .iter()
            .filter(|(name, _)| !CONNECTION_HEADERS.contains(name))
            .map(|(name, value)| (name.to_string(), latin1(value.as_bytes())))
            .collect();
        Self { status: response.status().as_u16(), headers }
    }
}

/// Header bytes as the Workers runtime shows them to scripts: one character for each byte.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().copied().map(char::from).collect()
}

fn header_value(text: &str) -> Option<HeaderValue> {
    let bytes = text.chars().map(|char| u8::try_from(char).ok()).collect::<Option<Vec<_>>>()?;
    HeaderValue::from_bytes(&bytes).ok()
}

/// What an exchange hears from the hub.
enum Inbound {
    Data(Bytes),
    End,
    Message(Message),
}

impl Inbound {
    fn len(&self) -> usize {
        match self {
            Self::Data(bytes) => bytes.len(),
            Self::End => 0,
            Self::Message(message) => message.len(),
        }
    }
}

/// What an exchange has not read yet of what it hears.
struct Inbox {
    queue: mpsc::UnboundedReceiver<Inbound>,
    waiting: Arc<AtomicUsize>,
}

impl Inbox {
    async fn recv(&mut self) -> Option<Inbound> {
        let inbound = self.queue.recv().await?;
        self.waiting.fetch_sub(inbound.len(), Ordering::Relaxed);
        Some(inbound)
    }
}

/// The bytes that the hub has not confirmed yet, of one answer and of all together.
struct Flow {
    window: Semaphore,
    reserve: Semaphore,
    budget: Arc<Semaphore>,
    /// How many unconfirmed bytes count against the budget and not against the reserve.
    budgeted: AtomicUsize,
    confirmed: Notify,
}

impl Flow {
    fn new(budget: Arc<Semaphore>) -> Self {
        Self {
            window: Semaphore::new(WINDOW),
            reserve: Semaphore::new(RESERVE),
            budget,
            budgeted: AtomicUsize::new(0),
            confirmed: Notify::new(),
        }
    }

    /// Waits until `bytes` more may be under way.
    async fn take(&self, bytes: usize) -> io::Result<()> {
        let permits = u32::try_from(bytes).expect("invariant: a chunk is far smaller than 4 GiB");
        let both = async {
            // Why both before either counts: an exchange that is dropped in between must not lose any.
            let window = self.window.acquire_many(permits).await;
            let (room, budgeted) = tokio::select! {
                biased;
                room = self.reserve.acquire_many(permits) => (room, 0),
                room = self.budget.acquire_many(permits) => (room, bytes),
            };
            window.expect("invariant: never closed").forget();
            room.expect("invariant: never closed").forget();
            self.budgeted.fetch_add(budgeted, Ordering::Relaxed);
        };
        self.while_confirmed(both).await
    }

    /// Waits for `outcome` as long as the hub keeps confirming.
    async fn while_confirmed<T>(&self, outcome: impl Future<Output = T>) -> io::Result<T> {
        tokio::pin!(outcome);
        loop {
            tokio::select! {
                biased;
                outcome = &mut outcome => return Ok(outcome),
                confirmed = timeout(STALL_LIMIT, self.confirmed.notified()) => {
                    confirmed.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
                }
            }
        }
    }

    /// Waits until the hub holds nothing of this answer any more.
    async fn settled(&self) -> io::Result<()> {
        let all = u32::try_from(WINDOW).expect("invariant: the window is far smaller than 4 GiB");
        self.while_confirmed(self.window.acquire_many(all)).await.map(drop)
    }

    fn unconfirmed(&self) -> usize {
        WINDOW.saturating_sub(self.window.available_permits())
    }

    fn confirm(&self, bytes: usize) {
        // Why bounded: a confirmation of more than was sent must not grow the window.
        let bytes = bytes.min(self.unconfirmed());
        // Why the budget first: others wait for it, and only this answer can use its reserve.
        let budgeted = bytes.min(self.budgeted.load(Ordering::Relaxed));
        self.budgeted.fetch_sub(budgeted, Ordering::Relaxed);
        self.budget.add_permits(budgeted);
        self.reserve.add_permits(bytes - budgeted);
        self.window.add_permits(bytes);
        self.confirmed.notify_one();
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.budget.add_permits(*self.budgeted.get_mut());
    }
}

/// How the shared connection reaches an exchange in progress.
struct Exchange {
    inbound: mpsc::UnboundedSender<Inbound>,
    /// The bytes that wait in `inbound`.
    waiting: Arc<AtomicUsize>,
    flow: Arc<Flow>,
}

/// An exchange's own way out.
#[derive(Clone)]
struct Reply {
    number: u64,
    out: mpsc::Sender<Message>,
}

impl Reply {
    async fn send(&self, kind: Kind, payload: Bytes) -> io::Result<()> {
        let packet = Packet { kind, number: self.number, payload };
        self.out.send(packet.into_message()).await.map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    async fn head<B>(&self, response: &Response<B>) -> io::Result<()> {
        let head = serde_json::to_vec(&Answered::new(response)).expect("invariant: strings and a number serialize");
        self.send(Kind::Head, head.into()).await
    }

    async fn refuse(&self, status: StatusCode) -> io::Result<()> {
        let mut response = Response::new(());
        *response.status_mut() = status;
        self.head(&response).await?;
        self.send(Kind::End, Bytes::new()).await
    }
}

/// Serves the exchanges on `socket` until it ends or `shutdown` and the exchanges in progress end, and returns why.
pub(crate) async fn serve<S>(socket: WebSocketStream<S>, origin: Origin, shutdown: CancellationToken) -> String
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut sink, mut incoming) = socket.split();
    let (out, mut queue) = mpsc::channel(QUEUED_MESSAGES);
    let writing = async move {
        let mut ping = interval_at(Instant::now() + PING_PERIOD, PING_PERIOD);
        ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let message = tokio::select! {
                message = queue.recv() => match message {
                    Some(message) => message,
                    None => return sink.close().await.map_or_else(|err| err.to_string(), |()| "all is sent".into()),
                },
                _ = ping.tick() => Message::Ping(Bytes::new()),
            };
            if let Err(err) = sink.send(message).await {
                return err.to_string();
            }
        }
    };
    tokio::pin!(writing);
    let mut exchanges = Exchanges {
        origin,
        out,
        budget: Arc::new(Semaphore::new(BUDGET)),
        open: HashMap::new(),
        running: JoinMap::new(),
    };
    let mut heard = Instant::now();
    loop {
        tokio::select! {
            () = shutdown.cancelled(), if exchanges.running.is_empty() => {
                // Why: the writer ends once nobody can send any more, and has then sent what was queued.
                drop(exchanges);
                let _ = timeout(LAST_WORDS, writing).await;
                return "shutting down".into();
            }
            Some((number, ended)) = exchanges.running.join_next(), if !exchanges.running.is_empty() => {
                exchanges.open.remove(&number);
                if let Err(err) = ended && err.is_panic() {
                    warn!(%err, "a relayed web request panicked");
                    exchanges.reset(number, Bytes::new());
                }
            }
            error = &mut writing => return error,
            () = sleep_until(heard + SILENCE_LIMIT) => return "the relay stopped answering".into(),
            message = incoming.next() => {
                heard = Instant::now();
                match message {
                    Some(Ok(Message::Binary(bytes))) => exchanges.deliver(bytes),
                    Some(Ok(Message::Close(_))) | None => return "the relay closed the connection".into(),
                    Some(Ok(_)) => {}
                    Some(Err(err)) => return err.to_string(),
                }
            }
        }
    }
}

struct Exchanges {
    origin: Origin,
    out: mpsc::Sender<Message>,
    budget: Arc<Semaphore>,
    open: HashMap<u64, Exchange>,
    running: JoinMap<u64, ()>,
}

impl Exchanges {
    fn deliver(&mut self, message: Bytes) {
        let Some(Packet { kind, number, payload }) = Packet::parse(message) else {
            return warn!("the relay sent a message that is not understood");
        };
        let inbound = match kind {
            Kind::Head => return self.begin(number, &payload),
            // Why the answer: it tells the hub that nothing of the request is on its way any more.
            Kind::Reset if !payload.is_empty() => return self.reset(number, payload),
            Kind::Reset => {
                self.open.remove(&number);
                self.running.abort(&number);
                return;
            }
            Kind::Credit => {
                let bytes = payload.as_ref().try_into().map_or(0, u32::from_be_bytes);
                if let Some(exchange) = self.open.get(&number) {
                    exchange.flow.confirm(usize::try_from(bytes).unwrap_or(WINDOW));
                }
                return;
            }
            Kind::Data => Inbound::Data(payload),
            Kind::End => Inbound::End,
            Kind::Text => match payload.try_into() {
                Ok(text) => Inbound::Message(Message::Text(text)),
                Err(err) => return warn!(%err, "the relay sent text that is not UTF-8"),
            },
            Kind::Binary => Inbound::Message(Message::Binary(payload)),
            Kind::Close => Inbound::Message(Message::Close(close_frame(&payload))),
        };
        let Some(exchange) = self.open.get(&number) else { return };
        let bytes = inbound.len();
        if exchange.waiting.fetch_add(bytes, Ordering::Relaxed) + bytes > MAX_WAITING {
            warn!("a web app takes a WebSocket's messages too slowly; closing the WebSocket");
            return self.reset(number, Bytes::new());
        }
        // Why the result does not matter: an exchange that has answered no longer reads the rest of its request.
        let _ = exchange.inbound.send(inbound);
    }

    /// Ends an exchange if it is still in progress, and tells the hub.
    fn reset(&mut self, number: u64, payload: Bytes) {
        self.open.remove(&number);
        let reply = Reply { number, out: self.out.clone() };
        // Why under the same number: this stops the exchange's own task.
        self.running.spawn(number, async move {
            // Why the result does not matter: without the connection the exchange has ended anyway.
            let _ = reply.send(Kind::Reset, payload).await;
        });
    }

    fn begin(&mut self, number: u64, head: &[u8]) {
        let asked: Asked = match serde_json::from_slice(head) {
            Ok(asked) => asked,
            Err(err) => return warn!(%err, "the relay sent a request that is not understood"),
        };
        let (inbound, queue) = mpsc::unbounded_channel();
        let waiting = Arc::new(AtomicUsize::new(0));
        let received = Inbox { queue, waiting: Arc::clone(&waiting) };
        let flow = Arc::new(Flow::new(Arc::clone(&self.budget)));
        let reply = Reply { number, out: self.out.clone() };
        self.open.insert(number, Exchange { inbound, waiting, flow: Arc::clone(&flow) });
        let origin = self.origin.clone();
        self.running.spawn(number, async move {
            if let Err(err) = answer(asked, received, &flow, &reply, origin).await {
                debug!(%err, "a relayed web request was cut short");
                // Why the result does not matter: the connection that would carry it is gone, and so is the browser.
                let _ = reply.send(Kind::Reset, Bytes::new()).await;
            }
        });
    }
}

/// Why an exchange ended before its answer did.
#[derive(Debug, thiserror::Error)]
enum Cut {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Http(#[from] hyper::Error),
    #[error(transparent)]
    WebSocket(#[from] tungstenite::Error),
}

type RequestBody = UnsyncBoxBody<Bytes, io::Error>;

async fn answer(asked: Asked, inbound: Inbox, flow: &Flow, reply: &Reply, origin: Origin) -> Result<(), Cut> {
    let websocket = asked.websocket;
    let (body, messages) = if asked.body { (uploaded(inbound, reply.clone()), None) } else { (empty(), Some(inbound)) };
    let Some(request) = replayed(asked, body) else { return Ok(reply.refuse(StatusCode::BAD_REQUEST).await?) };
    let address = request.headers().get(CLIENT_IP_HEADER).cloned();
    let (near, far) = tokio::io::duplex(CHUNK);
    let serving = origin.serve(far, address);
    let asking = async {
        let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(near)).await?;
        let exchange = async {
            let mut response = client.send_request(request).await?;
            // Why: the connection ends once this response is read, which lets the service end.
            drop(client);
            reply.head(&response).await?;
            match messages {
                Some(messages) if websocket && response.status() == StatusCode::SWITCHING_PROTOCOLS => {
                    let upgraded = TokioIo::new(hyper::upgrade::on(&mut response).await?);
                    let limits = WebSocketConfig::default()
                        .max_message_size(Some(MAX_MESSAGE))
                        .max_frame_size(Some(MAX_MESSAGE));
                    let socket = WebSocketStream::from_raw_socket(upgraded, Role::Client, Some(limits)).await;
                    relay_messages(socket, messages, reply).await
                }
                _ => relay_body(response.into_body(), flow, reply).await,
            }
        };
        let connection = async {
            if let Err(err) = connection.with_upgrades().await {
                debug!(%err, "a replayed web request's connection ended");
            }
        };
        let (outcome, ()) = tokio::join!(exchange, connection);
        outcome
    };
    let ((), outcome) = tokio::join!(serving, asking);
    outcome
}

/// The request as this side's HTTP client sends it, or `None` if it is not valid HTTP.
fn replayed(asked: Asked, body: RequestBody) -> Option<Request<RequestBody>> {
    let method = Method::from_bytes(asked.method.as_bytes()).ok()?;
    let mut headers = HeaderMap::new();
    for (name, value) in &asked.headers {
        headers.append(HeaderName::from_bytes(name.as_bytes()).ok()?, header_value(value)?);
    }
    for name in CONNECTION_HEADERS {
        headers.remove(name);
    }
    if asked.websocket {
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(header::SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
        headers.insert(header::SEC_WEBSOCKET_KEY, HeaderValue::from_str(&generate_key()).ok()?);
    }
    let mut request = Request::builder().method(method).uri(asked.path).body(body).ok()?;
    *request.headers_mut() = headers;
    Some(request)
}

fn empty() -> RequestBody {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

/// The request's body, which confirms what the origin has taken.
fn uploaded(inbound: Inbox, reply: Reply) -> RequestBody {
    let chunks = stream::try_unfold((inbound, 0), move |(mut inbound, mut taken)| {
        let reply = reply.clone();
        async move {
            let early = if taken >= CREDIT_AT { None } else { timeout(QUIET_UPLOAD, inbound.recv()).await.ok() };
            let heard = if let Some(heard) = early {
                heard
            } else {
                if taken > 0 {
                    let credit = u32::try_from(taken).expect("invariant: at most a window is unconfirmed");
                    reply.send(Kind::Credit, Bytes::copy_from_slice(&credit.to_be_bytes())).await?;
                    taken = 0;
                }
                inbound.recv().await
            };
            match heard {
                Some(Inbound::Data(bytes)) => {
                    taken += bytes.len();
                    Ok(Some((Frame::data(bytes), (inbound, taken))))
                }
                Some(Inbound::End) => Ok(None),
                Some(Inbound::Message(_)) | None => {
                    Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the request's body was cut short"))
                }
            }
        }
    });
    StreamBody::new(chunks).boxed_unsync()
}

async fn relay_body(mut body: Incoming, flow: &Flow, reply: &Reply) -> Result<(), Cut> {
    while let Some(frame) = body.frame().await {
        // Why trailers are dropped: the Workers runtime has no way to pass them on.
        let Ok(mut data) = frame?.into_data() else { continue };
        while !data.is_empty() {
            let chunk = data.split_to(data.len().min(CHUNK));
            flow.take(chunk.len()).await?;
            // Why: ending with the last bytes saves a message, which counts against the free plan.
            if data.is_empty() && body.is_end_stream() {
                reply.send(Kind::End, chunk).await?;
                return Ok(flow.settled().await?);
            }
            reply.send(Kind::Data, chunk).await?;
        }
    }
    reply.send(Kind::End, Bytes::new()).await?;
    Ok(flow.settled().await?)
}

/// Passes WebSocket messages between the origin and the browser until one of them closes.
async fn relay_messages<S>(origin: WebSocketStream<S>, mut browser: Inbox, reply: &Reply) -> Result<(), Cut>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut sink, mut source) = origin.split();
    let outcome = {
        let from_origin = async {
            loop {
                let (kind, payload) = match source.next().await {
                    Some(Ok(Message::Text(text))) => (Kind::Text, text.into()),
                    Some(Ok(Message::Binary(bytes))) => (Kind::Binary, bytes),
                    Some(Ok(Message::Close(frame))) => {
                        return Ok(reply.send(Kind::Close, close_payload(frame.as_ref())).await?);
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                    Some(Err(tungstenite::Error::Capacity(err))) => {
                        warn!(%err, "a web app sent a WebSocket message that the relay cannot carry");
                        let frame = CloseFrame { code: TOO_BIG.into(), reason: "message too big".into() };
                        return Ok(reply.send(Kind::Close, close_payload(Some(&frame))).await?);
                    }
                    Some(Err(err)) => return Err(Cut::from(err)),
                    None => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                };
                reply.send(kind, payload).await?;
            }
        };
        let to_origin = async {
            loop {
                let message = match browser.recv().await {
                    Some(Inbound::Message(message)) => message,
                    Some(Inbound::Data(_) | Inbound::End) => continue,
                    None => return Ok(()),
                };
                let is_last = message.is_close();
                let sent = timeout(STALL_LIMIT, sink.send(message)).await;
                sent.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                if is_last {
                    return Ok(());
                }
            }
        };
        // Why both at once: an origin that only reads once its own message is taken would otherwise wait forever.
        tokio::select! {
            outcome = from_origin => outcome,
            outcome = to_origin => outcome,
        }
    };
    // Why the result does not matter: the origin may have left without waiting for this.
    let _ = timeout(LAST_WORDS, sink.close()).await;
    outcome
}

fn close_frame(payload: &[u8]) -> Option<CloseFrame> {
    let (code, reason) = payload.split_first_chunk()?;
    let code = u16::from_be_bytes(*code);
    if code == NO_CLOSE_CODE || LOST_CLOSE_CODES.contains(&code) {
        return None;
    }
    Some(CloseFrame { code: code.into(), reason: String::from_utf8_lossy(reason).into_owned().into() })
}

fn close_payload(frame: Option<&CloseFrame>) -> Bytes {
    let (code, reason) = frame.map_or((NO_CLOSE_CODE, ""), |frame| (frame.code.into(), frame.reason.as_str()));
    [&code.to_be_bytes(), reason.as_bytes()].concat().into()
}

#[cfg(test)]
#[path = "object_web_tests.rs"]
mod tests;
