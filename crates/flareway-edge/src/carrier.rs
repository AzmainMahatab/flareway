//! TCP-over-WebSocket carrier, shared by the connector (TCP origins such as SSH) and the client (`flareway proxy`,
//! `flareway forward`).
//!
//! Each chunk of the byte stream travels as one binary WebSocket message, the framing `cloudflared access tcp|ssh`
//! and `cloudflared`'s `tcpOverWSService` use.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use flareway_auth::carrier::{CarrierRoute, CarrierSigningKey, CarrierToken, normalize_host_port, sign_pop_header};
use flareway_auth::noise::{
    HANDSHAKE_MESSAGE_BYTES, MAX_NOISE_PLAINTEXT_BYTES, NoiseInitiator, NoisePrivateKey, NoisePublicKey,
    NoiseResponder, NoiseTransport,
};
use flareway_auth::{AuthError, CARRIER_POP_HEADER, CARRIER_TOKEN_HEADER, Secret, TCP_SECRET_HEADER};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use http::{HeaderName, HeaderValue, Uri};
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

use crate::tls::crypto_provider;

mod stream;

pub use stream::CarrierStream;

// Why: cloudflared pings every 9/10 of its 60 s pong wait (`websocket/connection.go`); idle SSH sessions through
// the edge and the relay Worker stay open with this cadence (verified for 6+ minutes idle).
const PING_PERIOD: Duration = Duration::from_secs(54);
// Why: one read per burst; 32 KiB matches cloudflared's io.Copy buffer size and stays under Noise's 65519 B limit.
const READ_CHUNK: usize = 32 * 1024;
const _: () = assert!(READ_CHUNK <= MAX_NOISE_PLAINTEXT_BYTES);
const HTTPS_PORT: u16 = 443;
// Why: a revoked session must close promptly even if the remote peer or the origin stops reading.
const CANCEL_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const E2E_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum CarrierError {
    #[error("WebSocket error: {0}")]
    WebSocket(#[from] tungstenite::Error),
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("carrier URL {0} must be https://host[:port]/path")]
    InvalidUrl(String),
    #[error("carrier authentication failed: {0}")]
    Auth(#[from] AuthError),
    #[error("E2E encryption failed: {0}")]
    E2e(&'static str),
    #[error("carrier session cancelled")]
    Cancelled,
}

impl CarrierError {
    /// Returns whether the relay or connector rejected the carrier WebSocket upgrade for authentication (`401`/`403`).
    #[must_use]
    pub fn is_auth_rejected(&self) -> bool {
        matches!(
            self,
            Self::WebSocket(tungstenite::Error::Http(response))
                if matches!(response.status(), http::StatusCode::UNAUTHORIZED | http::StatusCode::FORBIDDEN)
        )
    }
}

/// Connected TLS-backed client carrier WebSocket stream.
pub type CarrierSocket = WebSocketStream<TlsStream<TcpStream>>;

/// Client credential attached to outbound carrier WebSocket upgrades.
#[derive(Clone, Default)]
pub enum CarrierAuth {
    #[default]
    None,
    SharedSecret(Secret),
    Token(CarrierToken),
    SigningKey(Arc<CarrierSigningKey>),
}

impl fmt::Debug for CarrierAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("CarrierAuth::None"),
            Self::SharedSecret(_) => f.write_str("CarrierAuth::SharedSecret([redacted])"),
            Self::Token(_) => f.write_str("CarrierAuth::Token([redacted])"),
            Self::SigningKey(_) => f.write_str("CarrierAuth::SigningKey([redacted])"),
        }
    }
}

/// Byte counts and cancellation status produced by a finished carrier pipe.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PipeStats {
    /// Bytes received from the carrier WebSocket and delivered to `write`.
    pub bytes_in: u64,
    /// Bytes read from `read` and sent over the carrier WebSocket.
    pub bytes_out: u64,
    /// Whether the session stopped due to an explicit cancellation signal.
    pub cancelled: bool,
}

/// Reusable TLS configuration and credential source for opening multiple carrier streams.
#[derive(Clone)]
pub struct CarrierClient {
    tls: Arc<ClientConfig>,
    auth: CarrierAuth,
}

impl CarrierClient {
    #[must_use]
    pub fn new(auth: CarrierAuth) -> Self {
        Self { tls: public_tls_config(), auth }
    }

    /// Verifies the relay with `tls` instead of the public web roots.
    ///
    /// The carrier is an HTTP/1.1 WebSocket upgrade, so `tls` must not offer `h2` in its ALPN protocols.
    #[must_use]
    pub const fn with_tls_config(auth: CarrierAuth, tls: Arc<ClientConfig>) -> Self {
        Self { tls, auth }
    }

    pub async fn connect(&self, url: &Uri) -> Result<WebSocketStream<TlsStream<TcpStream>>, CarrierError> {
        self.connect_with_auth(url, &self.auth).await
    }

    pub async fn connect_with_auth(
        &self,
        url: &Uri,
        auth: &CarrierAuth,
    ) -> Result<WebSocketStream<TlsStream<TcpStream>>, CarrierError> {
        self.connect_with_auth_and_subprotocol(url, auth, None).await
    }

    pub async fn connect_with_auth_and_subprotocol(
        &self,
        url: &Uri,
        auth: &CarrierAuth,
        subprotocol: Option<&str>,
    ) -> Result<WebSocketStream<TlsStream<TcpStream>>, CarrierError> {
        connect_with_tls(url, auth, subprotocol, Arc::clone(&self.tls)).await
    }

    pub async fn forward(&self, url: &Uri, tcp: TcpStream) -> Result<(), CarrierError> {
        self.forward_with_auth(url, &self.auth, tcp).await
    }

    pub async fn forward_with_auth(&self, url: &Uri, auth: &CarrierAuth, tcp: TcpStream) -> Result<(), CarrierError> {
        let socket = self.connect_with_auth(url, auth).await?;
        let (read, write) = tcp.into_split();
        pipe(socket, read, write).await
    }
}

/// Opens a carrier WebSocket to an `https://` URL.
pub async fn connect(url: &Uri, auth: &CarrierAuth) -> Result<WebSocketStream<TlsStream<TcpStream>>, CarrierError> {
    connect_with_tls(url, auth, None, public_tls_config()).await
}

async fn connect_with_tls(
    url: &Uri,
    auth: &CarrierAuth,
    subprotocol: Option<&str>,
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
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| io::Error::other("system clock predates the Unix epoch"))?
        .as_secs();
    let request = handshake_request(ws_url, auth, subprotocol, unix_secs)?;
    let (socket, response) = tokio_tungstenite::client_async(request, tls).await?;
    if let Some(expected) = subprotocol {
        let matched = response
            .headers()
            .get(http::header::SEC_WEBSOCKET_PROTOCOL)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.trim() == expected);
        if !matched {
            return Err(CarrierError::E2e("server did not negotiate E2E encryption on this route"));
        }
    }
    Ok(socket)
}

fn handshake_request(
    url: Uri,
    auth: &CarrierAuth,
    subprotocol: Option<&str>,
    unix_secs: u64,
) -> Result<tungstenite::handshake::client::Request, CarrierError> {
    let header_pair = match auth {
        CarrierAuth::None => None,
        CarrierAuth::SharedSecret(secret) => Some((TCP_SECRET_HEADER, secret.expose().to_owned())),
        CarrierAuth::Token(token) => Some((CARRIER_TOKEN_HEADER, token.expose().to_owned())),
        CarrierAuth::SigningKey(key) => {
            let host = url.host().ok_or_else(|| CarrierError::InvalidUrl(url.to_string()))?;
            let normalized_host = normalize_host_port(host, url.port_u16())?;
            let pop = sign_pop_header(key, &normalized_host, url.path(), unix_secs)?;
            Some((CARRIER_POP_HEADER, pop))
        }
    };
    let mut request = url.into_client_request()?;
    if let Some((name, raw_value)) = header_pair {
        let header_name = HeaderName::from_static(name);
        let mut value =
            HeaderValue::from_str(&raw_value).map_err(|_| AuthError::Invalid("invalid credential header"))?;
        value.set_sensitive(true);
        request.headers_mut().insert(header_name, value);
    }
    if let Some(proto) = subprotocol {
        let value = HeaderValue::from_str(proto).map_err(|_| CarrierError::E2e("invalid WebSocket subprotocol"))?;
        request.headers_mut().insert(http::header::SEC_WEBSOCKET_PROTOCOL, value);
    }
    Ok(request)
}

fn public_tls_config() -> Arc<ClientConfig> {
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let config = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("invariant: the crypto backend supports default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

#[derive(Clone)]
enum FrameCodec {
    Plain,
    Noise(Arc<Mutex<NoiseTransport>>),
}

impl FrameCodec {
    fn is_encrypted(&self) -> bool {
        matches!(self, Self::Noise(_))
    }

    fn encode(&self, plaintext: &[u8]) -> Result<Bytes, CarrierError> {
        match self {
            Self::Plain => Ok(Bytes::copy_from_slice(plaintext)),
            Self::Noise(transport) => {
                let mut guard = transport.lock().expect("invariant: Noise transport mutex is not poisoned");
                Ok(Bytes::from(guard.encrypt(plaintext)?))
            }
        }
    }

    fn decode(&self, payload: Bytes) -> Result<Bytes, CarrierError> {
        match self {
            Self::Plain => Ok(payload),
            Self::Noise(transport) => {
                let mut guard = transport.lock().expect("invariant: Noise transport mutex is not poisoned");
                Ok(Bytes::from(guard.decrypt(&payload)?))
            }
        }
    }
}

async fn recv_handshake_msg<S>(
    socket: &mut WebSocketStream<S>,
    cancel: &CancellationToken,
) -> Result<[u8; HANDSHAKE_MESSAGE_BYTES], CarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(CarrierError::E2e("cancelled during E2E handshake")),
            message = socket.next() => message,
        };
        let Some(message) = next else {
            return Err(CarrierError::E2e("peer closed carrier before E2E handshake completed"));
        };
        match message? {
            Message::Binary(data) => {
                let frame: [u8; HANDSHAKE_MESSAGE_BYTES] = data
                    .as_ref()
                    .try_into()
                    .map_err(|_| CarrierError::E2e("unexpected Noise handshake frame length"))?;
                return Ok(frame);
            }
            Message::Ping(payload) => socket.send(Message::Pong(payload)).await?,
            Message::Pong(_) => {}
            Message::Text(_) | Message::Close(_) | Message::Frame(_) => {
                return Err(CarrierError::E2e("unexpected WebSocket message during E2E handshake"));
            }
        }
    }
}

/// Runs the client side of the 1-RTT `Noise_NK_25519_ChaChaPoly_SHA256` handshake over `socket`.
pub async fn handshake_e2e_client<S>(
    socket: &mut WebSocketStream<S>,
    server_pubkey: &NoisePublicKey,
    route: &CarrierRoute,
    cancel: CancellationToken,
) -> Result<NoiseTransport, CarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(E2E_HANDSHAKE_TIMEOUT, async {
        let mut initiator = NoiseInitiator::new(server_pubkey, route)?;
        let msg1 = initiator.write_handshake_message()?;
        socket.send(Message::Binary(Bytes::copy_from_slice(&msg1))).await?;
        let msg2 = recv_handshake_msg(socket, &cancel).await?;
        Ok(initiator.read_handshake_response(&msg2)?)
    })
    .await
    .map_err(|_| CarrierError::E2e("E2E handshake timed out"))?
}

/// Runs the server side of the 1-RTT `Noise_NK_25519_ChaChaPoly_SHA256` handshake over `socket`.
pub async fn handshake_e2e_server<S>(
    socket: &mut WebSocketStream<S>,
    server_key: &NoisePrivateKey,
    route: &CarrierRoute,
    cancel: CancellationToken,
) -> Result<NoiseTransport, CarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(E2E_HANDSHAKE_TIMEOUT, async {
        let msg1 = recv_handshake_msg(socket, &cancel).await?;
        let responder = NoiseResponder::new(server_key, route)?;
        let (msg2, transport) = responder.respond(&msg1)?;
        socket.send(Message::Binary(Bytes::copy_from_slice(&msg2))).await?;
        Ok(transport)
    })
    .await
    .map_err(|_| CarrierError::E2e("E2E handshake timed out"))?
}

/// Carries bytes between `socket` and a byte stream until both directions have closed.
///
/// Why two directions: a single loop that blocks writing to one side while the other side's buffers fill can
/// deadlock full-duplex protocols; independent directions keep each one flowing.
pub async fn pipe<S, R, W>(socket: WebSocketStream<S>, read: R, write: W) -> Result<(), CarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let _stats = pipe_cancellable(socket, read, write, CancellationToken::new()).await?;
    Ok(())
}

/// Carries bytes between `socket` and a byte stream until EOF or `cancel`, returning transferred byte counts.
///
/// # Panics
/// Never in practice: the only `expect` rejoins the two halves of the socket this function split itself.
pub async fn pipe_cancellable<S, R, W>(
    socket: WebSocketStream<S>,
    read: R,
    write: W,
    cancel: CancellationToken,
) -> Result<PipeStats, CarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    pipe_with_codec(socket, read, write, FrameCodec::Plain, cancel, CancellationToken::new()).await
}

/// Carries Noise-encrypted binary messages between `socket` and a plaintext byte stream until EOF or `cancel`.
///
/// # Panics
/// Never in practice: the only `expect` rejoins the two halves of the socket this function split itself.
pub async fn pipe_cancellable_encrypted<S, R, W>(
    socket: WebSocketStream<S>,
    transport: NoiseTransport,
    read: R,
    write: W,
    cancel: CancellationToken,
) -> Result<PipeStats, CarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let codec = FrameCodec::Noise(Arc::new(Mutex::new(transport)));
    pipe_with_codec(socket, read, write, codec, cancel, CancellationToken::new()).await
}

/// The framing core of every carrier session; `close_sent` fires once the outbound direction has ended without a
/// failure, its last bytes and close frame flushed.
async fn pipe_with_codec<S, R, W>(
    socket: WebSocketStream<S>,
    read: R,
    write: W,
    codec: FrameCodec,
    cancel: CancellationToken,
    close_sent: CancellationToken,
) -> Result<PipeStats, CarrierError>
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
    let directions = async {
        tokio::try_join!(
            inbound(&mut stream, write, codec.clone(), pong_due, peer_done.clone(), cancel.clone()),
            async {
                let total = outbound(read, &mut sink, codec, pong_requests, peer_done, cancel.clone()).await?;
                close_sent.cancel();
                Ok(total)
            }
        )
    };
    // Why: a direction blocked in a write, because the origin or the peer stopped reading, does not see `cancel`.
    let stalled_after_cancel = async {
        cancel.cancelled().await;
        tokio::time::sleep(CANCEL_CLOSE_TIMEOUT).await;
    };
    let (bytes_in, bytes_out) = tokio::select! {
        biased;
        ended = directions => ended?,
        () = stalled_after_cancel => return Err(CarrierError::Cancelled),
    };
    // Why: end the transport explicitly (HTTP/2 END_STREAM, TLS close_notify). Dropping an h2 stream resets it, and
    // a reset discards frames still queued for sending, which lost the final WebSocket close frame.
    let socket = sink.reunite(stream).expect("invariant: both halves come from the same split");
    let mut transport = socket.into_inner();
    if let Err(err) = transport.shutdown().await {
        tracing::debug!(%err, "carrier transport was already gone at shutdown");
    }
    Ok(PipeStats { bytes_in, bytes_out, cancelled: cancel.is_cancelled() })
}

async fn inbound<S, W>(
    stream: &mut SplitStream<WebSocketStream<S>>,
    mut write: W,
    codec: FrameCodec,
    pong_due: mpsc::Sender<()>,
    peer_done: CancellationToken,
    cancel: CancellationToken,
) -> Result<u64, CarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    W: AsyncWrite + Unpin,
{
    let _signal_on_exit = peer_done.drop_guard();
    let mut total: u64 = 0;
    loop {
        let next = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            message = stream.next() => message,
        };
        let Some(message) = next else { break };
        match message {
            Ok(Message::Binary(data)) => {
                let plaintext = codec.decode(data)?;
                deliver(&mut write, &plaintext).await?;
                total = total.saturating_add(u64::try_from(plaintext.len()).unwrap_or(u64::MAX));
            }
            Ok(Message::Text(text)) => {
                if codec.is_encrypted() {
                    return Err(CarrierError::E2e("unexpected text WebSocket message on E2E stream"));
                }
                let bytes = text.as_bytes();
                deliver(&mut write, bytes).await?;
                total = total.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            }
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
    Ok(total)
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
    codec: FrameCodec,
    mut pong_requests: mpsc::Receiver<()>,
    peer_done: CancellationToken,
    cancel: CancellationToken,
) -> Result<u64, CarrierError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let mut buf = vec![0u8; READ_CHUNK];
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + PING_PERIOD, PING_PERIOD);
    let mut total: u64 = 0;
    loop {
        let sent = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                let _ = tokio::time::timeout(CANCEL_CLOSE_TIMEOUT, close(sink)).await;
                return Ok(total);
            }
            () = peer_done.cancelled() => {
                finish_peer_close(sink).await?;
                return Ok(total);
            }
            read = read.read(&mut buf) => match read? {
                0 => {
                    close(sink).await?;
                    return Ok(total);
                }
                n => {
                    total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                    let payload = codec.encode(&buf[..n])?;
                    sink.send(Message::Binary(payload)).await
                }
            },
            _ = ping.tick() => sink.send(Message::Ping(Bytes::new())).await,
            Some(()) = pong_requests.recv() => sink.flush().await,
        };
        match sent {
            Ok(()) => {}
            Err(err) if is_closed(&err) => return Ok(total),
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
    use tokio::io::duplex;
    use tokio_tungstenite::tungstenite::protocol::Role;

    #[test]
    fn handshake_carries_credentials_only_in_sensitive_headers_with_fresh_pop_nonces() {
        let url: Uri = "wss://relay.example/.flareway/ssh".parse().expect("URL");

        let secret = Secret::random().expect("secret");
        let req_secret = handshake_request(url.clone(), &CarrierAuth::SharedSecret(secret.clone()), None, 100)
            .expect("secret handshake");
        assert_eq!(req_secret.headers()[TCP_SECRET_HEADER].to_str().expect("header"), secret.expose());
        assert!(req_secret.headers()[TCP_SECRET_HEADER].is_sensitive());
        assert!(!req_secret.headers().contains_key(http::header::SEC_WEBSOCKET_PROTOCOL));
        assert!(!format!("{req_secret:?}").contains(secret.expose()));

        let token: CarrierToken = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.c2ln".parse().expect("token");
        let req_token =
            handshake_request(url.clone(), &CarrierAuth::Token(token.clone()), Some("flareway-e2e-noise-nk-v1"), 100)
                .expect("token handshake");
        assert_eq!(req_token.headers()[CARRIER_TOKEN_HEADER].to_str().expect("header"), token.expose());
        assert!(req_token.headers()[CARRIER_TOKEN_HEADER].is_sensitive());
        assert_eq!(req_token.headers()[http::header::SEC_WEBSOCKET_PROTOCOL], "flareway-e2e-noise-nk-v1");
        assert!(!format!("{req_token:?}").contains(token.expose()));

        let key = Arc::new(CarrierSigningKey::generate().expect("key"));
        let auth_key = CarrierAuth::SigningKey(Arc::clone(&key));
        let pop1 = handshake_request(url.clone(), &auth_key, None, 500).expect("pop 1");
        let pop2 = handshake_request(url, &auth_key, None, 500).expect("pop 2");
        let h1 = pop1.headers()[CARRIER_POP_HEADER].to_str().expect("pop1");
        let h2 = pop2.headers()[CARRIER_POP_HEADER].to_str().expect("pop2");
        assert!(pop1.headers()[CARRIER_POP_HEADER].is_sensitive());
        assert_ne!(h1, h2, "each handshake must mint a fresh random nonce");
        assert!(!format!("{auth_key:?}").contains("BEGIN"));
    }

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
        let client = tokio::spawn(pipe_cancellable(client_ws, client_read, client_write, CancellationToken::new()));
        let server = tokio::spawn(pipe_cancellable(server_ws, server_read, server_write, CancellationToken::new()));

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

        let client_stats = client.await.expect("client task").expect("client pipe ends cleanly");
        let server_stats = server.await.expect("server task").expect("server pipe ends cleanly");
        assert!(!client_stats.cancelled && !server_stats.cancelled);
        assert_eq!(client_stats.bytes_out, 200_000);
        assert_eq!(client_stats.bytes_in, 5);
        assert_eq!(server_stats.bytes_in, 200_000);
        assert_eq!(server_stats.bytes_out, 5);
    }

    // The paused clock advances only once every task is blocked, so the pipe is stalled when the time limit runs.
    #[tokio::test(start_paused = true)]
    async fn cancelling_ends_a_pipe_whose_origin_stopped_reading() {
        let (peer_io, carrier_io) = duplex(16 * 1024);
        let mut peer = WebSocketStream::from_raw_socket(peer_io, Role::Client, None).await;
        let carrier = WebSocketStream::from_raw_socket(carrier_io, Role::Server, None).await;
        // An origin that accepts one byte and never reads it.
        let (mut origin, origin_end) = duplex(1);
        let (read, write) = tokio::io::split(origin_end);
        let cancel = CancellationToken::new();
        let session = tokio::spawn(pipe_cancellable(carrier, read, write, cancel.clone()));
        peer.send(Message::Binary(Bytes::from_static(b"unread"))).await.expect("sent");
        // Seeing the first byte proves the pipe is writing; the remaining ones do not fit.
        assert_eq!(origin.read_u8().await.expect("first byte"), b'u');

        cancel.cancel();
        let ended =
            tokio::time::timeout(Duration::from_secs(5), session).await.expect("the session ends").expect("task");
        assert!(matches!(ended, Err(CarrierError::Cancelled)), "{ended:?}");
    }

    #[tokio::test]
    async fn cancelling_pipe_stops_active_stream_and_reports_bytes() {
        let (client_io, server_io) = duplex(16 * 1024);
        let client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;

        let (client_app, client_end) = duplex(16 * 1024);
        let (server_app, server_end) = duplex(16 * 1024);
        let (client_read, client_write) = tokio::io::split(client_end);
        let (server_read, server_write) = tokio::io::split(server_end);
        let cancel = CancellationToken::new();
        let client = tokio::spawn(pipe_cancellable(client_ws, client_read, client_write, CancellationToken::new()));
        let server = tokio::spawn(pipe_cancellable(server_ws, server_read, server_write, cancel.clone()));

        let (mut client_read_app, mut client_write_app) = tokio::io::split(client_app);
        let (mut server_read_app, _server_write_app) = tokio::io::split(server_app);
        client_write_app.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        server_read_app.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ping");

        cancel.cancel();
        let stats = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("cancelled server finishes")
            .expect("task")
            .expect("stats");
        assert!(stats.cancelled);
        assert_eq!(stats.bytes_in, 4);

        let mut eof = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client_read_app.read_to_end(&mut eof))
            .await
            .expect("client sees EOF")
            .expect("eof");
        let _ = client.await.expect("client task");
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
        assert!(matches!(connect(&url, &CarrierAuth::None).await, Err(CarrierError::InvalidUrl(_))));
    }

    #[test]
    fn carrier_error_identifies_auth_rejections() {
        let unauthorized = tungstenite::http::Response::builder().status(401).body(None).expect("resp");
        let forbidden = tungstenite::http::Response::builder().status(403).body(None).expect("resp");
        let bad_gateway = tungstenite::http::Response::builder().status(502).body(None).expect("resp");

        assert!(CarrierError::WebSocket(tungstenite::Error::Http(Box::new(unauthorized))).is_auth_rejected());
        assert!(CarrierError::WebSocket(tungstenite::Error::Http(Box::new(forbidden))).is_auth_rejected());
        assert!(!CarrierError::WebSocket(tungstenite::Error::Http(Box::new(bad_gateway))).is_auth_rejected());
        assert!(!CarrierError::InvalidUrl("bad".into()).is_auth_rejected());
        assert!(!CarrierError::Io(io::Error::other("io")).is_auth_rejected());
    }

    #[tokio::test]
    async fn e2e_noise_pipe_hides_wire_plaintext_and_preserves_stats() {
        let server_key = NoisePrivateKey::generate().expect("server key");
        let server_pub = server_key.public_key();
        let route = CarrierRoute::Tcp("pg".into());

        // Tap wire bytes through a proxy duplex stream to verify ciphertext never contains plaintext sentinels.
        let (client_io, tap_client) = duplex(256 * 1024);
        let (tap_server, server_io) = duplex(256 * 1024);
        let tap = tokio::spawn(async move {
            let (mut rc, mut wc) = tokio::io::split(tap_client);
            let (mut rs, mut ws) = tokio::io::split(tap_server);
            let captured_c2s = Arc::new(Mutex::new(Vec::<u8>::new()));
            let captured_s2c = Arc::clone(&captured_c2s);
            let c2s = async {
                let mut buf = [0u8; 8192];
                loop {
                    let n = rc.read(&mut buf).await.expect("read c");
                    if n == 0 {
                        let _ = ws.shutdown().await;
                        break;
                    }
                    captured_c2s.lock().expect("lock").extend_from_slice(&buf[..n]);
                    ws.write_all(&buf[..n]).await.expect("write s");
                }
            };
            let s2c = async {
                let mut buf = [0u8; 8192];
                loop {
                    let n = rs.read(&mut buf).await.expect("read s");
                    if n == 0 {
                        let _ = wc.shutdown().await;
                        break;
                    }
                    captured_s2c.lock().expect("lock").extend_from_slice(&buf[..n]);
                    wc.write_all(&buf[..n]).await.expect("write c");
                }
            };
            tokio::join!(c2s, s2c);
            captured_c2s.lock().expect("lock").clone()
        });

        let mut client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let mut server_ws = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
        let (c_res, s_res) = tokio::join!(
            handshake_e2e_client(&mut client_ws, &server_pub, &route, CancellationToken::new()),
            handshake_e2e_server(&mut server_ws, &server_key, &route, CancellationToken::new()),
        );
        let (client_tx, server_tx) = (c_res.expect("client handshake"), s_res.expect("server handshake"));

        let (client_app, client_end) = duplex(256 * 1024);
        let (server_app, server_end) = duplex(256 * 1024);
        let (client_read, client_write) = tokio::io::split(client_end);
        let (server_read, server_write) = tokio::io::split(server_end);
        let client = tokio::spawn(pipe_cancellable_encrypted(
            client_ws,
            client_tx,
            client_read,
            client_write,
            CancellationToken::new(),
        ));
        let server = tokio::spawn(pipe_cancellable_encrypted(
            server_ws,
            server_tx,
            server_read,
            server_write,
            CancellationToken::new(),
        ));

        let (mut client_app_read, mut client_app_write) = tokio::io::split(client_app);
        let (mut server_app_read, mut server_app_write) = tokio::io::split(server_app);
        let sentinel = b"TOP-SECRET-REDIS-AUTH-PASSWORD";
        let mut payload = sentinel.to_vec();
        payload.extend(std::iter::repeat_n(b'Z', 120_000));
        client_app_write.write_all(&payload).await.expect("client write");
        let mut received = vec![0u8; payload.len()];
        server_app_read.read_exact(&mut received).await.expect("server read");
        assert_eq!(received, payload);

        let reply_sentinel = b"SERVER-PONG-SECRET";
        server_app_write.write_all(reply_sentinel).await.expect("server reply");
        let mut reply = vec![0u8; reply_sentinel.len()];
        client_app_read.read_exact(&mut reply).await.expect("client read");
        assert_eq!(reply, reply_sentinel);

        client_app_write.shutdown().await.expect("shutdown c");
        let mut eof = Vec::new();
        server_app_read.read_to_end(&mut eof).await.expect("eof");
        assert_eq!(eof, [] as [u8; 0]);
        server_app_write.shutdown().await.expect("shutdown s");

        let client_stats = client.await.expect("join c").expect("c ok");
        let server_stats = server.await.expect("join s").expect("s ok");
        assert_eq!(client_stats.bytes_out, u64::try_from(payload.len()).expect("len"));
        assert_eq!(client_stats.bytes_in, u64::try_from(reply_sentinel.len()).expect("len"));
        assert_eq!(server_stats.bytes_in, u64::try_from(payload.len()).expect("len"));
        assert_eq!(server_stats.bytes_out, u64::try_from(reply_sentinel.len()).expect("len"));

        let captured = tap.await.expect("tap");
        assert_ne!(captured, [] as [u8; 0]);
        assert!(!captured.windows(sentinel.len()).any(|w| w == sentinel));
        assert!(!captured.windows(reply_sentinel.len()).any(|w| w == reply_sentinel));
    }

    #[tokio::test]
    async fn e2e_noise_rejects_wrong_key_and_text_frames() {
        let server_key = NoisePrivateKey::generate().expect("server key");
        let wrong_key = NoisePrivateKey::generate().expect("wrong key");
        let server_pub = server_key.public_key();
        let wrong_pub = wrong_key.public_key();
        let route = CarrierRoute::Tcp("pg".into());

        let (c_bad, s_bad) = duplex(16 * 1024);
        let mut c_ws = WebSocketStream::from_raw_socket(c_bad, Role::Client, None).await;
        let server_reject = tokio::spawn({
            let server_key = server_key.clone();
            let route = route.clone();
            async move {
                let mut s_ws = WebSocketStream::from_raw_socket(s_bad, Role::Server, None).await;
                handshake_e2e_server(&mut s_ws, &server_key, &route, CancellationToken::new()).await
            }
        });
        let (c_err, s_err) =
            tokio::join!(handshake_e2e_client(&mut c_ws, &wrong_pub, &route, CancellationToken::new()), server_reject,);
        assert!(c_err.is_err() && s_err.expect("join").is_err());

        let (c_txt, s_txt) = duplex(16 * 1024);
        let mut c_ws = WebSocketStream::from_raw_socket(c_txt, Role::Client, None).await;
        let mut s_ws = WebSocketStream::from_raw_socket(s_txt, Role::Server, None).await;
        let (c_tx, s_tx) = tokio::join!(
            handshake_e2e_client(&mut c_ws, &server_pub, &route, CancellationToken::new()),
            handshake_e2e_server(&mut s_ws, &server_key, &route, CancellationToken::new()),
        );
        let _ = c_tx.expect("c tx");
        let s_tx = s_tx.expect("s tx");
        let (_app_r, end_r) = duplex(4096);
        let (pr, pw) = tokio::io::split(end_r);
        let server_task = tokio::spawn(pipe_cancellable_encrypted(s_ws, s_tx, pr, pw, CancellationToken::new()));
        c_ws.send(Message::Text("plaintext".into())).await.expect("send text");
        assert!(matches!(server_task.await.expect("join"), Err(CarrierError::E2e(_))));
    }
}
