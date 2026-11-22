//! TCP-over-WebSocket, the carrier `cloudflared access tcp|ssh`, `flareway proxy` and `flareway forward`
//! speak (`cloudflared` `ingress/origin_service.go` `tcpOverWSService`).
//!
//! The connector completes the WebSocket handshake itself and exchanges the TCP bytes as binary messages.

use std::time::Instant;

use flareway_auth::CLIENT_IP_HEADER;
use flareway_auth::carrier::{CarrierIdentity, CarrierRoute, TokenId};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::sessions::{AUDIT_TARGET, ActiveSessionGuard, SessionRegistry};
use super::{CONNECT_TIMEOUT, EdgeRequest, Exchange, respond_with_status};
use crate::carrier;
use crate::transport::duplex;

/// A local TCP service (`sshd` or a named `--tcp` target), addressed as `host:port`.
#[derive(Debug, Clone)]
pub struct TcpOrigin {
    address: String,
    route: CarrierRoute,
    sessions: Option<SessionRegistry>,
}

impl TcpOrigin {
    #[must_use]
    pub fn new(address: String, route: CarrierRoute) -> Self {
        Self { address, route, sessions: None }
    }

    #[must_use]
    pub fn with_sessions(mut self, sessions: SessionRegistry) -> Self {
        self.sessions = Some(sessions);
        self
    }

    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    #[must_use]
    pub fn route(&self) -> &CarrierRoute {
        &self.route
    }

    pub(super) async fn serve(&self, req: EdgeRequest) {
        if req.exchange != Exchange::WebSocket {
            return respond_with_status(req.respond, StatusCode::UPGRADE_REQUIRED).await;
        }
        let Some(accept) = websocket_accept(req.request.headers()) else {
            return respond_with_status(req.respond, StatusCode::BAD_REQUEST).await;
        };
        let identity =
            req.request.extensions().get::<CarrierIdentity>().cloned().unwrap_or_else(CarrierIdentity::public);
        let client_ip =
            req.request.headers().get(CLIENT_IP_HEADER).and_then(|value| value.to_str().ok()).map(str::to_owned);

        let (_guard, cancel): (Option<ActiveSessionGuard>, CancellationToken) = match &self.sessions {
            Some(registry) => match registry.register_if_permitted(self.route.clone(), identity.clone()) {
                Ok((guard, cancel)) => (Some(guard), cancel),
                Err(reason) => {
                    audit_denied(&self.route, &self.address, &identity, client_ip.as_deref(), reason);
                    return respond_with_status(req.respond, StatusCode::FORBIDDEN).await;
                }
            },
            None => (None, CancellationToken::new()),
        };

        let connected = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                audit_denied(&self.route, &self.address, &identity, client_ip.as_deref(), "revoked_before_origin_connect");
                return respond_with_status(req.respond, StatusCode::FORBIDDEN).await;
            }
            dial = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&self.address)) => dial,
        };
        let tcp = match connected {
            Ok(Ok(tcp)) => tcp,
            Ok(Err(err)) => {
                warn!(%err, origin = %self.address, "TCP origin unreachable");
                return respond_with_status(req.respond, StatusCode::BAD_GATEWAY).await;
            }
            Err(_) => {
                warn!(origin = %self.address, "TCP origin connect timed out");
                return respond_with_status(req.respond, StatusCode::GATEWAY_TIMEOUT).await;
            }
        };
        if let Err(err) = tcp.set_nodelay(true) {
            debug!(%err, "could not disable Nagle on the origin socket");
        }

        let respond = req.respond;
        let send = match respond.send_origin(StatusCode::SWITCHING_PROTOCOLS, &upgrade_headers(accept), false).await {
            Ok(send) => send,
            Err(err) => return debug!(%err, "eyeball left before the WebSocket handshake"),
        };

        let route_label = self.route.label();
        let jti = identity.jti.as_ref().map_or("-", TokenId::as_str);
        let kid = identity.kid.as_deref().unwrap_or("-");
        let ip = client_ip.as_deref().unwrap_or("-");
        info!(
            target: AUDIT_TARGET,
            event = "carrier_connect",
            route = %route_label,
            origin = %self.address,
            sub = %identity.sub_label(),
            auth = identity.auth.as_str(),
            jti,
            kid,
            client_ip = ip,
            "carrier session opened"
        );

        let started = Instant::now();
        let recv = req.request.into_body();
        let socket = WebSocketStream::from_raw_socket(duplex(recv, send), Role::Server, None).await;
        let (tcp_read, tcp_write) = tcp.into_split();
        let result = carrier::pipe_cancellable(socket, tcp_read, tcp_write, cancel.clone()).await;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (bytes_in, bytes_out, outcome) = match result {
            Ok(stats) => (stats.bytes_in, stats.bytes_out, if stats.cancelled { "revoked" } else { "closed" }),
            Err(err) => {
                debug!(%err, origin = %self.address, "TCP-over-WebSocket session ended with an error");
                (0, 0, if cancel.is_cancelled() { "revoked" } else { "error" })
            }
        };
        info!(
            target: AUDIT_TARGET,
            event = "carrier_disconnect",
            route = %route_label,
            origin = %self.address,
            sub = %identity.sub_label(),
            auth = identity.auth.as_str(),
            jti,
            kid,
            client_ip = ip,
            duration_ms,
            bytes_in,
            bytes_out,
            outcome,
            "carrier session closed"
        );
    }
}

pub(super) fn audit_denied(
    route: &CarrierRoute,
    origin: &str,
    identity: &CarrierIdentity,
    client_ip: Option<&str>,
    reason: &str,
) {
    warn!(
        target: AUDIT_TARGET,
        event = "carrier_denied",
        route = %route.label(),
        origin,
        sub = %identity.sub_label(),
        auth = identity.auth.as_str(),
        jti = identity.jti.as_ref().map_or("-", TokenId::as_str),
        kid = identity.kid.as_deref().unwrap_or("-"),
        client_ip = client_ip.unwrap_or("-"),
        reason,
        "carrier request denied"
    );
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
    use flareway_auth::carrier::{AccessPolicy, CarrierAuthKind, CarrierSigningKey};
    use http::{Method, Request};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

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

    #[tokio::test]
    async fn live_revocation_terminates_an_active_tcp_origin_session() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("echo listener");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        let echo_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        });

        let issuer = CarrierSigningKey::generate().expect("issuer");
        let mut policy = AccessPolicy::empty();
        policy.add_issuer(issuer.public_key()).expect("issuer");
        let registry = SessionRegistry::new(Some(policy.clone()), true);
        let origin =
            TcpOrigin::new(echo_addr.to_string(), CarrierRoute::Tcp("pg".into())).with_sessions(registry.clone());

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.expect("server h2");
            if let Some(Ok((mut request, respond))) = connection.accept().await {
                request.extensions_mut().insert(CarrierIdentity {
                    sub: Some("alice".parse().expect("sub")),
                    auth: CarrierAuthKind::Token,
                    jti: Some("jti-active-1".parse().expect("jti")),
                    kid: Some(issuer.public_key().key_id()),
                    iat: Some(1_000),
                });
                let request = request.map(crate::transport::EdgeBody::http2);
                let respond = crate::transport::EdgeResponder::Http2(respond);
                tokio::spawn(async move {
                    origin.serve(EdgeRequest { exchange: Exchange::WebSocket, request, respond }).await;
                });
            }
            while let Some(next) = connection.accept().await {
                let _ = next;
            }
        });

        let (mut sender, connection) = h2::client::handshake(client_io).await.expect("client h2");
        tasks.spawn(async move {
            let _ = connection.await;
        });

        let req = Request::builder()
            .method(Method::GET)
            .uri("https://test.trycloudflare.com/.flareway/tcp/pg")
            .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
            .body(())
            .expect("req");
        let (response, send_body) = sender.send_request(req, false).expect("send");
        let response =
            tokio::time::timeout(Duration::from_secs(5), response).await.expect("upgrade deadline").expect("upgrade");
        // Why: HTTP/2 forbids status 101, so origin_response encodes upgraded edge streams as 200.
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body();
        let client_ws = WebSocketStream::from_raw_socket(
            duplex(
                crate::transport::EdgeBody::http2(body),
                crate::transport::EdgeWriter::Http2(crate::h2io::H2Writer::new(send_body)),
            ),
            Role::Client,
            None,
        )
        .await;

        let (app_end, pipe_end) = tokio::io::duplex(4096);
        let (pipe_read, pipe_write) = tokio::io::split(pipe_end);
        let client_pipe =
            tokio::spawn(carrier::pipe_cancellable(client_ws, pipe_read, pipe_write, CancellationToken::new()));

        let (mut app_read, mut app_write) = tokio::io::split(app_end);
        app_write.write_all(b"hello").await.expect("write");
        let mut reply = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(5), app_read.read_exact(&mut reply))
            .await
            .expect("echo deadline")
            .expect("echo");
        assert_eq!(&reply, b"hello");
        assert_eq!(registry.active_count(), 1);

        policy.revoke_sub("alice".parse().expect("sub")).expect("revoke");
        assert_eq!(registry.update_policy(policy), 1);

        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), app_read.read_to_end(&mut rest))
            .await
            .expect("revoked session closes client promptly")
            .expect("eof");
        let _ = client_pipe.await;
        tasks.abort_all();
        echo_task.abort();
    }
}
