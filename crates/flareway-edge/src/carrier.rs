//! TCP-over-WebSocket carrier, shared by the connector (TCP origins such as SSH) and the client (`flareway proxy`).
//!
//! Each chunk of the byte stream travels as one binary WebSocket message, the framing `cloudflared access tcp|ssh`
//! and `cloudflared`'s `tcpOverWSService` use.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use flareway_auth::{Secret, TCP_SECRET_HEADER};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use http::Uri;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_util::sync::CancellationToken;

// Why: cloudflared pings every 9/10 of its 60 s pong wait (`websocket/connection.go`); idle SSH sessions through
// the edge and the relay Worker stay open with this cadence (verified for 6+ minutes idle).
const PING_PERIOD: Duration = Duration::from_secs(54);
// Why: one read per burst; 32 KiB matches cloudflared's io.Copy buffer size.
const READ_CHUNK: usize = 32 * 1024;
const HTTPS_PORT: u16 = 443;

#[derive(Debug, thiserror::Error)]
pub enum CarrierError {
    #[error("WebSocket error: {0}")]
    WebSocket(#[from] tungstenite::Error),
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("carrier URL {0} must be https://host[:port]/path")]
    InvalidUrl(String),
}

/// Reusable TLS configuration and optional carrier secret for opening multiple carrier streams.
#[derive(Clone)]
pub struct CarrierClient {
    tls: Arc<ClientConfig>,
    secret: Option<Secret>,
}

impl CarrierClient {
    #[must_use]
    pub fn new(secret: Option<Secret>) -> Self {
        Self { tls: public_tls_config(), secret }
    }

    pub async fn connect(&self, url: &Uri) -> Result<WebSocketStream<TlsStream<TcpStream>>, CarrierError> {
        connect_with_tls(url, self.secret.as_ref(), Arc::clone(&self.tls)).await
    }

    pub async fn forward(&self, url: &Uri, tcp: TcpStream) -> Result<(), CarrierError> {
        let socket = self.connect(url).await?;
        let (read, write) = tcp.into_split();
        pipe(socket, read, write).await
    }
}

/// Opens a carrier WebSocket to an `https://` URL.
pub async fn connect(
    url: &Uri,
    secret: Option<&Secret>,
) -> Result<WebSocketStream<TlsStream<TcpStream>>, CarrierError> {
    connect_with_tls(url, secret, public_tls_config()).await
}

async fn connect_with_tls(
    url: &Uri,
    secret: Option<&Secret>,
    tls: Arc<ClientConfig>,
) -> Result<WebSocketStream<TlsStream<TcpStream>>, CarrierError> {
    let invalid = || CarrierError::InvalidUrl(url.to_string());
    if url.scheme_str() != Some("https") {
        return Err(invalid());
    }
    let host = url.host().ok_or_else(invalid)?;
    let port = url.port_u16().unwrap_or(HTTPS_PORT);
    let server_name = ServerName::try_from(host.to_owned()).map_err(|_| invalid())?;

    let tcp = TcpStream::connect((host, port)).await?;
    tcp.set_nodelay(true)?;
    let tls = TlsConnector::from(tls).connect(server_name, tcp).await?;
    let ws_url = Uri::builder()
        .scheme("wss")
        .authority(url.authority().ok_or_else(invalid)?.clone())
        .path_and_query(url.path_and_query().map_or("/", http::uri::PathAndQuery::as_str))
        .build()
        .map_err(|_| invalid())?;
    let request = handshake_request(ws_url, secret)?;
    let (socket, _response) = tokio_tungstenite::client_async(request, tls).await?;
    Ok(socket)
}

fn handshake_request(
    url: Uri,
    secret: Option<&Secret>,
) -> Result<tungstenite::handshake::client::Request, CarrierError> {
    let mut request = url.into_client_request()?;
    if let Some(secret) = secret {
        let mut value =
            http::HeaderValue::from_str(secret.expose()).expect("invariant: secrets contain only visible ASCII");
        value.set_sensitive(true);
        request.headers_mut().insert(TCP_SECRET_HEADER, value);
    }
    Ok(request)
}

fn public_tls_config() -> Arc<ClientConfig> {
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    Arc::new(ClientConfig::builder().with_root_certificates(roots).with_no_client_auth())
}

/// Carries bytes between `socket` and a byte stream until both directions have closed.
///
/// Why two directions: a single loop that blocks writing to one side while the other side's buffers fill can
/// deadlock full-duplex protocols; independent directions keep each one flowing.
///
/// # Panics
///
/// Never in practice: the only `expect` rejoins the two halves of the socket this function split itself.
pub async fn pipe<S, R, W>(socket: WebSocketStream<S>, read: R, write: W) -> Result<(), CarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut sink, mut stream) = socket.split();
    // Why: tungstenite queues pong and close replies inside the sink; the inbound side asks the outbound side to
    // flush them, and tells it once the peer has finished so it stops reading a byte stream nobody will receive.
    let (pong_due, pong_requests) = mpsc::channel(1);
    let peer_done = CancellationToken::new();
    tokio::try_join!(
        inbound(&mut stream, write, pong_due, peer_done.clone()),
        outbound(read, &mut sink, pong_requests, peer_done)
    )?;
    // Why: end the transport explicitly (HTTP/2 END_STREAM, TLS close_notify). Dropping an h2 stream resets it, and
    // a reset discards frames still queued for sending, which lost the final WebSocket close frame.
    let socket = sink.reunite(stream).expect("invariant: both halves come from the same split");
    let mut transport = socket.into_inner();
    if let Err(err) = transport.shutdown().await {
        tracing::debug!(%err, "carrier transport was already gone at shutdown");
    }
    Ok(())
}

async fn inbound<S, W>(
    stream: &mut SplitStream<WebSocketStream<S>>,
    mut write: W,
    pong_due: mpsc::Sender<()>,
    peer_done: CancellationToken,
) -> Result<(), CarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    W: AsyncWrite + Unpin,
{
    let _signal_on_exit = peer_done.drop_guard();
    while let Some(message) = stream.next().await {
        match message {
            Ok(Message::Binary(data)) => deliver(&mut write, &data).await?,
            Ok(Message::Text(text)) => deliver(&mut write, text.as_bytes()).await?,
            Ok(Message::Ping(_)) => {
                // Why: a full channel already holds a pending flush request, which covers this ping too.
                let _ = pong_due.try_send(());
            }
            Ok(Message::Close(_)) => break,
            Ok(Message::Pong(_) | Message::Frame(_)) => {}
            Err(err) if is_closed(&err) => break,
            Err(err) => return Err(err.into()),
        }
    }
    write.shutdown().await?;
    Ok(())
}

/// Writes one message's payload and pushes it out.
///
/// Why flush: buffered writers such as `tokio::io::Stdout` hold data until flushed, and an interactive protocol
/// like SSH waits for each reply (a missing flush hung the SSH handshake behind `ProxyCommand`).
async fn deliver<W: AsyncWrite + Unpin>(write: &mut W, data: &[u8]) -> io::Result<()> {
    write.write_all(data).await?;
    write.flush().await
}

async fn outbound<S, R>(
    mut read: R,
    sink: &mut SplitSink<WebSocketStream<S>, Message>,
    mut pong_requests: mpsc::Receiver<()>,
    peer_done: CancellationToken,
) -> Result<(), CarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let mut buf = vec![0u8; READ_CHUNK];
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + PING_PERIOD, PING_PERIOD);
    loop {
        let sent = tokio::select! {
            read = read.read(&mut buf) => match read? {
                0 => return close(sink).await,
                n => sink.send(Message::Binary(Bytes::copy_from_slice(&buf[..n]))).await,
            },
            _ = ping.tick() => sink.send(Message::Ping(Bytes::new())).await,
            Some(()) = pong_requests.recv() => sink.flush().await,
            () = peer_done.cancelled() => return finish_peer_close(sink).await,
        };
        match sent {
            Ok(()) => {}
            Err(err) if is_closed(&err) => return Ok(()),
            Err(err) => return Err(err.into()),
        }
    }
}

/// Sends the queued close reply after the peer closed; the session is over either way.
async fn finish_peer_close<S>(sink: &mut SplitSink<WebSocketStream<S>, Message>) -> Result<(), CarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match sink.flush().await {
        Err(err) if !is_closed(&err) => Err(err.into()),
        _ => Ok(()),
    }
}

async fn close<S>(sink: &mut SplitSink<WebSocketStream<S>, Message>) -> Result<(), CarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match sink.close().await {
        Err(err) if !is_closed(&err) => Err(err.into()),
        _ => Ok(()),
    }
}

/// The peer already finished the closing handshake; nothing more can or needs to be sent.
fn is_closed(err: &tungstenite::Error) -> bool {
    matches!(err, tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_carries_the_secret_only_in_a_sensitive_header() {
        let secret = Secret::random().expect("secret");
        let url = "wss://relay.example/.flareway/ssh".parse().expect("URL");
        let request = handshake_request(url, Some(&secret)).expect("handshake");
        assert_eq!(request.headers()[TCP_SECRET_HEADER].to_str().expect("header"), secret.expose());
        assert!(request.headers()[TCP_SECRET_HEADER].is_sensitive());
        assert!(!format!("{request:?}").contains(secret.expose()));
    }
    use tokio::io::duplex;
    use tokio_tungstenite::tungstenite::protocol::Role;

    #[tokio::test]
    async fn carries_bytes_both_ways_and_closes_cleanly() {
        let (client_io, server_io) = duplex(64 * 1024);
        let client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;

        // Each side is piped to its own in-memory "application".
        let (client_app, client_end) = duplex(64 * 1024);
        let (server_app, server_end) = duplex(64 * 1024);
        let (client_read, client_write) = tokio::io::split(client_end);
        let (server_read, server_write) = tokio::io::split(server_end);
        let client = tokio::spawn(pipe(client_ws, client_read, client_write));
        let server = tokio::spawn(pipe(server_ws, server_read, server_write));

        let (mut client_app_read, mut client_app_write) = tokio::io::split(client_app);
        let (mut server_app_read, mut server_app_write) = tokio::io::split(server_app);
        let payload: Vec<u8> = (0..200_000u32).map(|i| u8::try_from(i % 251).expect("below 256")).collect();
        client_app_write.write_all(&payload).await.expect("client writes");
        let mut received = vec![0u8; payload.len()];
        server_app_read.read_exact(&mut received).await.expect("server reads the payload");
        assert_eq!(received, payload);

        server_app_write.write_all(b"reply").await.expect("server writes");
        let mut reply = [0u8; 5];
        client_app_read.read_exact(&mut reply).await.expect("client reads the reply");
        assert_eq!(&reply, b"reply");

        // Why: a WebSocket close ends both directions, like closing an SSH connection's socket.
        client_app_write.shutdown().await.expect("client closes");
        let mut rest = Vec::new();
        server_app_read.read_to_end(&mut rest).await.expect("server sees EOF");
        assert_eq!(rest, b"");
        server_app_write.shutdown().await.expect("server closes");

        client.await.expect("client task").expect("client pipe ends cleanly");
        server.await.expect("server task").expect("server pipe ends cleanly");
    }

    #[tokio::test]
    async fn flushes_each_message_through_a_buffered_writer() {
        let (client_io, server_io) = duplex(4096);
        let mut client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let (app, pipe_end) = duplex(4096);
        let (pipe_read, pipe_write) = tokio::io::split(pipe_end);
        let _server = tokio::spawn(pipe(server_ws, pipe_read, tokio::io::BufWriter::new(pipe_write)));

        client_ws.send(Message::Binary(Bytes::from_static(b"SSH-2.0-test\r\n"))).await.expect("sent");
        let (mut app_read, _app_write) = tokio::io::split(app);
        let mut banner = [0u8; 14];
        tokio::time::timeout(Duration::from_secs(5), app_read.read_exact(&mut banner))
            .await
            .expect("delivered without waiting for more data")
            .expect("readable");
        assert_eq!(&banner, b"SSH-2.0-test\r\n");
    }

    #[tokio::test]
    async fn answers_a_peer_close_and_stops_while_the_local_side_is_still_open() {
        let (client_io, server_io) = duplex(4096);
        let client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let mut server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        // Why: the app keeps its end open, like an SSH client whose stdin has not reached EOF yet.
        let (_app, pipe_end) = duplex(4096);
        let (pipe_read, pipe_write) = tokio::io::split(pipe_end);
        let client = tokio::spawn(pipe(client_ws, pipe_read, pipe_write));

        server_ws.send(Message::Close(None)).await.expect("close sent");
        let reply = tokio::time::timeout(Duration::from_secs(5), server_ws.next()).await.expect("close answered");
        assert!(matches!(reply, Some(Ok(Message::Close(_))) | None), "{reply:?}");
        tokio::time::timeout(Duration::from_secs(5), client)
            .await
            .expect("pipe finished")
            .expect("client task")
            .expect("clean end");
    }

    /// A transport that records whether it was shut down, which a plain drop cannot be told apart from on `duplex`.
    struct RecordsShutdown {
        inner: tokio::io::DuplexStream,
        shut_down: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl AsyncRead for RecordsShutdown {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for RecordsShutdown {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.shut_down.store(true, std::sync::atomic::Ordering::SeqCst);
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn shuts_the_transport_down_when_the_session_ends() {
        let (client_io, server_io) = duplex(4096);
        let shut_down = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let transport = RecordsShutdown { inner: server_io, shut_down: std::sync::Arc::clone(&shut_down) };
        let server_ws = WebSocketStream::from_raw_socket(transport, Role::Server, None).await;
        let mut client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let (app, pipe_end) = duplex(4096);
        let (pipe_read, pipe_write) = tokio::io::split(pipe_end);
        let server = tokio::spawn(pipe(server_ws, pipe_read, pipe_write));

        drop(app);
        let reply = tokio::time::timeout(Duration::from_secs(5), client_ws.next()).await.expect("close arrives");
        assert!(matches!(reply, Some(Ok(Message::Close(_)))), "{reply:?}");
        // Why: tungstenite answers the close while reading; draining the stream sends that answer.
        let drained = tokio::time::timeout(Duration::from_secs(5), async { while client_ws.next().await.is_some() {} });
        drained.await.expect("client stream ends");
        tokio::time::timeout(Duration::from_secs(5), server).await.expect("pipe ends").expect("task").expect("clean");
        assert!(shut_down.load(std::sync::atomic::Ordering::SeqCst), "transport ended with a shutdown, not a drop");
    }

    #[tokio::test]
    async fn rejects_non_https_urls() {
        let url: Uri = "http://example.com/x".parse().expect("valid uri");
        assert!(matches!(connect(&url, None).await, Err(CarrierError::InvalidUrl(_))));
    }
}
