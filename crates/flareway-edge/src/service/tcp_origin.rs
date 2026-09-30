//! TCP-over-WebSocket, the carrier `cloudflared access tcp|ssh` and `flareway proxy` speak
//! (`cloudflared` `ingress/origin_service.go` `tcpOverWSService`).
//!
//! The connector completes the WebSocket handshake itself and exchanges the TCP bytes as binary messages.

use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Message, Role};
use tracing::{debug, warn};

use super::{EdgeRequest, Exchange, respond_with_status};
use crate::h2io::{H2Duplex, duplex};
use crate::headers::origin_response;

// Why: cloudflared pings every 9/10 of its 60 s pong wait (`websocket/connection.go`); idle SSH sessions through
// the edge and the relay Worker stay open with this cadence (verified for 6+ minutes idle).
const PING_PERIOD: Duration = Duration::from_secs(54);
// Why: one read per TCP segment burst; 32 KiB matches cloudflared's io.Copy buffer size.
const READ_CHUNK: usize = 32 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

type EyeballSocket = WebSocketStream<H2Duplex>;

/// A local TCP service (usually `sshd`), addressed as `host:port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpOrigin {
    address: String,
}

impl TcpOrigin {
    #[must_use]
    pub fn new(address: String) -> Self {
        Self { address }
    }

    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    pub(super) async fn serve(&self, req: EdgeRequest) {
        if req.exchange != Exchange::WebSocket {
            return respond_with_status(req.respond, StatusCode::UPGRADE_REQUIRED);
        }
        let Some(accept) = websocket_accept(req.request.headers()) else {
            return respond_with_status(req.respond, StatusCode::BAD_REQUEST);
        };
        let tcp = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&self.address)).await {
            Ok(Ok(tcp)) => tcp,
            Ok(Err(err)) => {
                warn!(%err, origin = %self.address, "TCP origin unreachable");
                return respond_with_status(req.respond, StatusCode::BAD_GATEWAY);
            }
            Err(_) => {
                warn!(origin = %self.address, "TCP origin connect timed out");
                return respond_with_status(req.respond, StatusCode::GATEWAY_TIMEOUT);
            }
        };
        if let Err(err) = tcp.set_nodelay(true) {
            debug!(%err, "could not disable Nagle on the origin socket");
        }

        let mut respond = req.respond;
        let send = match respond
            .send_response(origin_response(StatusCode::SWITCHING_PROTOCOLS, &upgrade_headers(accept)), false)
        {
            Ok(send) => send,
            Err(err) => return debug!(%err, "eyeball left before the WebSocket handshake"),
        };
        let recv = req.request.into_body();
        let socket = WebSocketStream::from_raw_socket(duplex(recv, send), Role::Server, None).await;
        if let Err(err) = pipe(socket, tcp).await {
            debug!(%err, origin = %self.address, "TCP-over-WebSocket session ended with an error");
        }
    }
}

fn websocket_accept(headers: &HeaderMap) -> Option<HeaderValue> {
    let key = headers.get(header::SEC_WEBSOCKET_KEY)?;
    HeaderValue::try_from(derive_accept_key(key.as_bytes())).ok()
}

fn upgrade_headers(accept: HeaderValue) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
    headers
}

/// Carries bytes both ways until each side has closed.
///
/// Why two tasks: a single loop that blocks writing to one side while the other side's buffers fill can deadlock
/// full-duplex protocols; independent directions keep each one flowing.
async fn pipe(socket: EyeballSocket, tcp: TcpStream) -> Result<(), BoxError> {
    let (sink, stream) = socket.split();
    let (tcp_read, tcp_write) = tcp.into_split();
    // Why: tungstenite queues pong replies inside the sink; the uplink asks the downlink to flush them promptly.
    let (pong_due, pong_requests) = mpsc::channel(1);
    let uplink = uplink(stream, tcp_write, pong_due);
    let downlink = downlink(tcp_read, sink, pong_requests);
    tokio::try_join!(uplink, downlink)?;
    Ok(())
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type EyeballStream = futures_util::stream::SplitStream<EyeballSocket>;
type EyeballSink = futures_util::stream::SplitSink<EyeballSocket, Message>;

async fn uplink(
    mut stream: EyeballStream,
    mut tcp: OwnedWriteHalf,
    pong_due: mpsc::Sender<()>,
) -> Result<(), BoxError> {
    while let Some(message) = stream.next().await {
        match message? {
            Message::Binary(data) => tcp.write_all(&data).await?,
            Message::Text(text) => tcp.write_all(text.as_bytes()).await?,
            Message::Ping(_) => {
                // Why: a full channel already holds a pending flush request, which covers this ping too.
                let _ = pong_due.try_send(());
            }
            Message::Close(_) => break,
            Message::Pong(_) | Message::Frame(_) => {}
        }
    }
    tcp.shutdown().await?;
    Ok(())
}

async fn downlink(
    mut tcp: OwnedReadHalf,
    mut sink: EyeballSink,
    mut pong_requests: mpsc::Receiver<()>,
) -> Result<(), BoxError> {
    let mut buf = vec![0u8; READ_CHUNK];
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + PING_PERIOD, PING_PERIOD);
    loop {
        tokio::select! {
            read = tcp.read(&mut buf) => {
                let n = read?;
                if n == 0 {
                    sink.send(Message::Close(None)).await?;
                    return Ok(());
                }
                sink.send(Message::Binary(Bytes::copy_from_slice(&buf[..n]))).await?;
            }
            _ = ping.tick() => sink.send(Message::Ping(Bytes::new())).await?,
            Some(()) = pong_requests.recv() => sink.flush().await?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_the_rfc6455_accept_key() {
        let mut headers = HeaderMap::new();
        headers.insert(header::SEC_WEBSOCKET_KEY, HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="));
        assert_eq!(websocket_accept(&headers).expect("key present"), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn requires_a_websocket_key() {
        assert!(websocket_accept(&HeaderMap::new()).is_none());
    }
}
