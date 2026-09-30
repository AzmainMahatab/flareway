//! TCP-over-WebSocket, the carrier `cloudflared access tcp|ssh` and `flareway proxy` speak
//! (`cloudflared` `ingress/origin_service.go` `tcpOverWSService`).
//!
//! The connector completes the WebSocket handshake itself and exchanges the TCP bytes as binary messages.

use std::time::Duration;

use http::{HeaderMap, HeaderValue, StatusCode, header};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tracing::{debug, warn};

use super::{EdgeRequest, Exchange, respond_with_status};
use crate::carrier;
use crate::h2io::duplex;
use crate::headers::origin_response;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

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
        let (tcp_read, tcp_write) = tcp.into_split();
        if let Err(err) = carrier::pipe(socket, tcp_read, tcp_write).await {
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
