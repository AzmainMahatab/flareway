//! HTTP/1.1 inside a private-network TCP stream, which is how a Workers VPC binding reaches a tunnel.
//!
//! The edge opens one such stream per Worker connection and speaks HTTP to the address the Worker named. This connector
//! answers every one from its own ingress, whatever that address was: nothing is dialed on the Worker's behalf.

use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use futures_util::future::{BoxFuture, FutureExt};
use futures_util::stream::FuturesUnordered;
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use http_body::{Body, Frame};
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, WriteHalf};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::{CancellationToken, DropGuard, PollSender};
use tracing::debug;

use flareway_auth::CLIENT_IP_HEADER;

use crate::carrier::end_transport;
use crate::ingress::Ingress;
use crate::service::{EdgeRequest, Exchange};
use crate::transport::{EdgeBody, EdgeResponder, EdgeWriter};
use flareway_protocol::headers;

// Why: the relay Worker names the public host here, because a binding's own URL can only carry the private address.
const FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const CONNECTING_IP: HeaderName = HeaderName::from_static("cf-connecting-ip");
// Why: matches the 64 KiB chunks the origin side reads, so one ready chunk crosses in one step.
const UPGRADE_BUFFER: usize = 64 * 1024;
// Why: 16 chunks of at most 64 KiB bound an unread response to the 1 MiB window of the other edge streams.
const ANSWER_FRAMES: usize = 16;

/// How long a client that dialed through a relay may take to send a request.
// Why: it sends one at once. Without a limit, links that only stay open would pile up.
const REQUEST_LIMIT: Duration = Duration::from_secs(30);

type Jobs = mpsc::UnboundedSender<BoxFuture<'static, ()>>;

/// Who speaks on a stream that comes from a client itself, and not from a Worker that vouches for its headers.
#[derive(Debug, Clone)]
pub(crate) struct Eyeball {
    /// The public host the client opened.
    pub(crate) host: HeaderValue,
    /// The client's address, if the relay named one.
    pub(crate) address: Option<HeaderValue>,
}

impl Eyeball {
    /// Replaces what the client says about itself in headers that only Cloudflare or a Worker may set.
    fn stamp(&self, headers: &mut HeaderMap) {
        headers.insert(FORWARDED_HOST, self.host.clone());
        for name in [CONNECTING_IP, HeaderName::from_static(CLIENT_IP_HEADER)] {
            match &self.address {
                Some(address) => headers.insert(name, address.clone()),
                None => headers.remove(name),
            };
        }
    }
}

/// Serves the requests of one stream from a Worker, like [`serve_eyeball`].
pub(crate) async fn serve<T>(io: T, ingress: Arc<Ingress>, tunnel: Arc<str>, shutdown: CancellationToken)
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_eyeball(io, None, ingress, tunnel, shutdown).await;
}

/// Serves the requests of one stream until the peer closes it, or until `shutdown` and the exchange in progress ends.
pub(crate) async fn serve_eyeball<T>(
    io: T,
    eyeball: Option<Eyeball>,
    ingress: Arc<Ingress>,
    tunnel: Arc<str>,
    shutdown: CancellationToken,
) where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (jobs, queue) = mpsc::unbounded_channel();
    let mut http = hyper::server::conn::http1::Builder::new();
    if eyeball.is_some() {
        http.timer(TokioTimer::new()).header_read_timeout(REQUEST_LIMIT);
    }
    let exchanges = Exchanges { eyeball, ingress, tunnel, jobs };
    let connection = async move {
        let service = hyper::service::service_fn(move |request| exchanges.answer(request));
        let connection = http.serve_connection(TokioIo::new(io), service).with_upgrades();
        tokio::pin!(connection);
        let ended = tokio::select! {
            ended = &mut connection => ended,
            () = shutdown.cancelled() => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }
        };
        if let Err(err) = ended {
            debug!(%err, "private-network HTTP connection ended");
        }
    };
    tokio::join!(connection, run_all(queue));
}

/// Runs the queued work of a connection until its sender is gone and everything has finished.
async fn run_all(mut queue: mpsc::UnboundedReceiver<BoxFuture<'static, ()>>) {
    let mut running = FuturesUnordered::new();
    let mut open = true;
    while open || !running.is_empty() {
        tokio::select! {
            job = queue.recv(), if open => match job {
                Some(job) => running.push(job),
                None => open = false,
            },
            Some(()) = running.next() => {}
        }
    }
}

struct Exchanges {
    eyeball: Option<Eyeball>,
    ingress: Arc<Ingress>,
    tunnel: Arc<str>,
    jobs: Jobs,
}

impl Exchanges {
    /// Queues the service for `request` and returns once it has decided the response head.
    fn answer(
        &self,
        request: Request<Incoming>,
    ) -> impl Future<Output = Result<Response<Answer>, AbandonedRequest>> + use<> {
        let (head, answered) = oneshot::channel();
        let abandoned = CancellationToken::new();
        // Why: hyper drops the pending answer when the eyeball leaves, which must also end a service that waits for
        // its origin.
        let guard = abandoned.clone().drop_guard();
        let job = self.job(request, HeadSlot(head), abandoned);
        self.jobs.send(job).expect("invariant: the queue outlives the connection that feeds it");
        async move {
            let Head { mut response, body } = answered.await.map_err(|_| AbandonedRequest)?;
            let body = Answer { body, _exchange: guard };
            strip_connection_headers(&mut response);
            Ok(response.map(|()| body))
        }
    }

    fn job(
        &self,
        mut request: Request<Incoming>,
        head: HeadSlot,
        abandoned: CancellationToken,
    ) -> BoxFuture<'static, ()> {
        let ingress = Arc::clone(&self.ingress);
        let tunnel = Arc::clone(&self.tunnel);
        let exchange = if asks_for_websocket(&request) { Exchange::WebSocket } else { Exchange::Http };
        let upgrade = hyper::upgrade::on(&mut request);
        if let Some(eyeball) = &self.eyeball {
            eyeball.stamp(request.headers_mut());
        }
        let Some(request) = as_edge_request(request) else {
            head.refuse(StatusCode::BAD_REQUEST);
            return std::future::ready(()).boxed();
        };
        match exchange {
            Exchange::Http => async move {
                let respond = EdgeResponder::Private(PrivateResponder { head, upgrade: None });
                let request = EdgeRequest { exchange, request: request.map(EdgeBody::Private), respond, tunnel };
                tokio::select! {
                    () = dispatch(&ingress, request) => {}
                    () = abandoned.cancelled() => {}
                }
            }
            .boxed(),
            Exchange::WebSocket => async move {
                let (near, far) = tokio::io::duplex(UPGRADE_BUFFER);
                let (from_eyeball, to_eyeball) = tokio::io::split(near);
                let respond = EdgeResponder::Private(PrivateResponder { head, upgrade: Some(to_eyeball) });
                let request = request.map(|_| EdgeBody::upgraded(from_eyeball));
                let request = EdgeRequest { exchange, request, respond, tunnel };
                pump_until_served(dispatch(&ingress, request), upgrade, far).await;
            }
            .boxed(),
        }
    }
}

async fn dispatch(ingress: &Ingress, request: EdgeRequest) {
    ingress.resolve(request.request.uri().path()).serve(request).await;
}

/// Carries the upgraded stream to and from `pipe` while `service` runs, then delivers what the service still wrote.
async fn pump_until_served(service: impl Future<Output = ()>, upgrade: OnUpgrade, pipe: DuplexStream) {
    let pump = async {
        let upgraded = match upgrade.await {
            Ok(upgraded) => upgraded,
            // Why: a service that refuses the WebSocket answers normally, and hyper then drops the upgrade.
            Err(err) => return debug!(%err, "the stream was not upgraded"),
        };
        let (mut from_eyeball, mut to_eyeball) = tokio::io::split(TokioIo::new(upgraded));
        let (mut from_service, mut to_service) = tokio::io::split(pipe);
        let inward = async {
            if let Err(err) = tokio::io::copy(&mut from_eyeball, &mut to_service).await {
                debug!(%err, "eyeball WebSocket stream failed");
            }
            // Why the result does not matter: a service that already ended has closed its side of the pipe.
            let _ = to_service.shutdown().await;
            std::future::pending::<Infallible>().await
        };
        let outward = async {
            tokio::io::copy(&mut from_service, &mut to_eyeball).await?;
            end_transport(&mut to_eyeball).await;
            Ok::<_, io::Error>(())
        };
        tokio::select! {
            sent = outward => if let Err(err) = sent {
                debug!(%err, "eyeball left during the WebSocket exchange");
            },
            never = inward => match never {},
        }
    };
    tokio::join!(service, pump);
}

fn asks_for_websocket(request: &Request<Incoming>) -> bool {
    let lists = |name, token: &str| {
        request
            .headers()
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|item| item.trim().eq_ignore_ascii_case(token))
    };
    request.method() == Method::GET && lists(header::CONNECTION, "upgrade") && lists(header::UPGRADE, "websocket")
}

/// Rewrites a request as the public tunnel protocol delivers it: absolute, for the public host, without the framing of
/// this connection. `None` when it names no usable host.
fn as_edge_request(request: Request<Incoming>) -> Option<Request<Incoming>> {
    let (mut parts, body) = request.into_parts();
    let host = parts.headers.get(FORWARDED_HOST).or_else(|| parts.headers.get(header::HOST))?.clone();
    let authority = Authority::try_from(host.as_bytes()).ok()?;
    parts.uri = Uri::builder()
        .scheme(Scheme::HTTP)
        .authority(authority)
        .path_and_query(parts.uri.path_and_query().cloned().unwrap_or_else(|| PathAndQuery::from_static("/")))
        .build()
        .ok()?;
    parts.headers.insert(header::HOST, host);
    for name in [header::CONNECTION, header::UPGRADE, header::TRANSFER_ENCODING] {
        parts.headers.remove(name);
    }
    Some(Request::from_parts(parts, body))
}

/// An origin's `Connection` header governs the origin's connection; only an upgrade also applies to this one.
fn strip_connection_headers(response: &mut Response<()>) {
    let headers = response.headers_mut();
    headers.remove(header::CONNECTION);
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let headers = response.headers_mut();
        headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
}

/// The service ended without answering; hyper then closes the connection instead of inventing a response.
#[derive(Debug, thiserror::Error)]
#[error("the service ended without a response")]
struct AbandonedRequest;

struct Head {
    response: Response<()>,
    body: Option<PrivateBody>,
}

struct HeadSlot(oneshot::Sender<Head>);

impl HeadSlot {
    fn send(self, status: StatusCode, headers: &HeaderMap, body: Option<PrivateBody>) -> io::Result<()> {
        let mut response = Response::new(());
        *response.status_mut() = status;
        *response.headers_mut() = headers::forwarded_headers(headers);
        self.0
            .send(Head { response, body })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the eyeball left before the response head"))
    }

    fn refuse(self, status: StatusCode) {
        if let Err(err) = self.send(status, &HeaderMap::new(), None) {
            debug!(%err, "private-network request refused");
        }
    }
}

pub struct PrivateResponder {
    head: HeadSlot,
    /// The service's side of the stream after a `101`; only a WebSocket request has one.
    upgrade: Option<WriteHalf<DuplexStream>>,
}

impl PrivateResponder {
    pub(crate) fn send(self, status: StatusCode, headers: &HeaderMap, end: bool) -> io::Result<EdgeWriter> {
        if status == StatusCode::SWITCHING_PROTOCOLS {
            let Some(writer) = self.upgrade else {
                return Err(io::Error::other("the service upgraded a request that did not ask for it"));
            };
            self.head.send(status, headers, None)?;
            return Ok(EdgeWriter::Upgraded(writer));
        }
        let (frames, received) = mpsc::channel(ANSWER_FRAMES);
        let complete = Arc::new(AtomicBool::new(end));
        let body = PrivateBody { frames: received, complete: Arc::clone(&complete) };
        self.head.send(status, headers, (!end).then_some(body))?;
        Ok(EdgeWriter::Private(PrivateWriter { frames: PollSender::new(frames), complete }))
    }
}

/// Writes a response body. Dropped before its end, it aborts the response, so a cut body never looks complete.
pub struct PrivateWriter {
    frames: PollSender<Frame<Bytes>>,
    complete: Arc<AtomicBool>,
}

impl PrivateWriter {
    pub(crate) async fn send_bytes(&mut self, data: Bytes) -> io::Result<()> {
        self.send_frame(Frame::data(data)).await
    }

    pub(crate) async fn send_trailers(&mut self, trailers: HeaderMap) -> io::Result<()> {
        self.send_frame(Frame::trailers(trailers)).await?;
        self.finish();
        Ok(())
    }

    async fn send_frame(&mut self, frame: Frame<Bytes>) -> io::Result<()> {
        std::future::poll_fn(|cx| self.frames.poll_reserve(cx)).await.map_err(|_| eyeball_left())?;
        self.frames.send_item(frame).map_err(|_| eyeball_left())
    }

    fn finish(&mut self) {
        self.complete.store(true, Ordering::Release);
        self.frames.close();
    }
}

fn eyeball_left() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the eyeball left during the response")
}

impl AsyncWrite for PrivateWriter {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let writer = self.get_mut();
        ready!(writer.frames.poll_reserve(cx)).map_err(|_| eyeball_left())?;
        let taken = buf.len().min(UPGRADE_BUFFER);
        writer.frames.send_item(Frame::data(Bytes::copy_from_slice(&buf[..taken]))).map_err(|_| eyeball_left())?;
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Why: hyper flushes the connection whenever the body has nothing more to give.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().finish();
        Poll::Ready(Ok(()))
    }
}

struct PrivateBody {
    frames: mpsc::Receiver<Frame<Bytes>>,
    complete: Arc<AtomicBool>,
}

/// What hyper sends after the head. Dropping it tells the exchange that nobody reads the response any more.
struct Answer {
    body: Option<PrivateBody>,
    _exchange: DropGuard,
}

impl Body for Answer {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let Some(body) = &mut self.get_mut().body else { return Poll::Ready(None) };
        Poll::Ready(match ready!(body.frames.poll_recv(cx)) {
            Some(frame) => Some(Ok(frame)),
            None if body.complete.load(Ordering::Acquire) => None,
            None => Some(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the origin's response was cut short"))),
        })
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_none()
    }
}

#[cfg(test)]
#[path = "private_http_tests.rs"]
mod tests;
