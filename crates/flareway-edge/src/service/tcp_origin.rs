//! TCP-over-WebSocket, the carrier `cloudflared access tcp|ssh`, `flareway proxy` and `flareway forward`
//! speak (`cloudflared` `ingress/origin_service.go` `tcpOverWSService`).
//!
//! The connector completes the WebSocket handshake itself and exchanges the TCP bytes as binary messages.

use std::sync::Arc;
use std::time::Instant;

use flareway_auth::CLIENT_IP_HEADER;
use flareway_auth::carrier::{CarrierIdentity, CarrierRoute, TokenId};
use flareway_auth::noise::{E2E_SUBPROTOCOL, NoisePrivateKey};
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
    e2e: Option<Arc<NoisePrivateKey>>,
}

impl TcpOrigin {
    #[must_use]
    pub fn new(address: String, route: CarrierRoute) -> Self {
        Self { address, route, sessions: None, e2e: None }
    }

    #[must_use]
    pub fn with_sessions(mut self, sessions: SessionRegistry) -> Self {
        self.sessions = Some(sessions);
        self
    }

    #[must_use]
    pub fn with_e2e(mut self, key: Arc<NoisePrivateKey>) -> Self {
        self.e2e = Some(key);
        self
    }

    #[must_use]
    pub fn is_e2e(&self) -> bool {
        self.e2e.is_some()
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
        if self.e2e.is_some() && !requests_subprotocol(req.request.headers(), E2E_SUBPROTOCOL) {
            audit_denied(&self.route, &self.address, &identity, client_ip.as_deref(), "e2e_required");
            return respond_with_status(req.respond, StatusCode::BAD_REQUEST).await;
        }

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
        self.handshake_and_pipe(req, tcp, accept, &identity, client_ip.as_deref(), cancel).await;
    }

    async fn handshake_and_pipe(
        &self,
        req: EdgeRequest,
        tcp: TcpStream,
        accept: HeaderValue,
        identity: &CarrierIdentity,
        client_ip: Option<&str>,
        cancel: CancellationToken,
    ) {
        let respond = req.respond;
        let subprotocol = self.e2e.as_ref().map(|_| E2E_SUBPROTOCOL);
        let send = match respond
            .send_origin(StatusCode::SWITCHING_PROTOCOLS, &upgrade_headers(accept, subprotocol), false)
            .await
        {
            Ok(send) => send,
            Err(err) => return debug!(%err, "eyeball left before the WebSocket handshake"),
        };

        let recv = req.request.into_body();
        let mut socket = WebSocketStream::from_raw_socket(duplex(recv, send), Role::Server, None).await;
        let Some(transport) = self.complete_e2e_handshake(&mut socket, identity, client_ip, &cancel).await else {
            return;
        };
        pipe_upgraded_session(&self.address, &self.route, socket, tcp, transport, identity, client_ip, cancel).await;
    }

    async fn complete_e2e_handshake<S>(
        &self,
        socket: &mut WebSocketStream<S>,
        identity: &CarrierIdentity,
        client_ip: Option<&str>,
        cancel: &CancellationToken,
    ) -> Option<Option<flareway_auth::noise::NoiseTransport>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let Some(key) = &self.e2e else { return Some(None) };
        match carrier::handshake_e2e_server(socket, key, &self.route, cancel.clone()).await {
            Ok(transport) => Some(Some(transport)),
            Err(err) => {
                let reason =
                    if cancel.is_cancelled() { "revoked_during_e2e_handshake" } else { "e2e_handshake_failed" };
                debug!(%err, origin = %self.address, "E2E handshake failed");
                audit_denied(&self.route, &self.address, identity, client_ip, reason);
                None
            }
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "preserves structured audit context alongside connected streams")]
async fn pipe_upgraded_session<S>(
    address: &str,
    route: &CarrierRoute,
    socket: WebSocketStream<S>,
    tcp: TcpStream,
    transport: Option<flareway_auth::noise::NoiseTransport>,
    identity: &CarrierIdentity,
    client_ip: Option<&str>,
    cancel: CancellationToken,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let route_label = route.label();
    let jti = identity.jti.as_ref().map_or("-", TokenId::as_str);
    let kid = identity.kid.as_deref().unwrap_or("-");
    let ip = client_ip.unwrap_or("-");
    let e2e = transport.is_some();
    info!(
        target: AUDIT_TARGET,
        event = "carrier_connect",
        route = %route_label,
        origin = %address,
        sub = %identity.sub_label(),
        auth = identity.auth.as_str(),
        jti,
        kid,
        client_ip = ip,
        e2e,
        "carrier session opened"
    );

    let started = Instant::now();
    let (tcp_read, tcp_write) = tcp.into_split();
    let result = match transport {
        Some(transport) => {
            carrier::pipe_cancellable_encrypted(socket, transport, tcp_read, tcp_write, cancel.clone()).await
        }
        None => carrier::pipe_cancellable(socket, tcp_read, tcp_write, cancel.clone()).await,
    };
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let (bytes_in, bytes_out, outcome) = match result {
        Ok(stats) => (stats.bytes_in, stats.bytes_out, if stats.cancelled { "revoked" } else { "closed" }),
        Err(err) => {
            debug!(%err, origin = %address, "TCP-over-WebSocket session ended with an error");
            (0, 0, if cancel.is_cancelled() { "revoked" } else { "error" })
        }
    };
    info!(
        target: AUDIT_TARGET,
        event = "carrier_disconnect",
        route = %route_label,
        origin = %address,
        sub = %identity.sub_label(),
        auth = identity.auth.as_str(),
        jti,
        kid,
        client_ip = ip,
        e2e,
        duration_ms,
        bytes_in,
        bytes_out,
        outcome,
        "carrier session closed"
    );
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

fn requests_subprotocol(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get_all(header::SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .any(|value| value.to_str().is_ok_and(|raw| raw.split(',').map(str::trim).any(|token| token == expected)))
}

fn websocket_accept(headers: &HeaderMap) -> Option<HeaderValue> {
    let key = headers.get(header::SEC_WEBSOCKET_KEY)?;
    HeaderValue::try_from(derive_accept_key(key.as_bytes())).ok()
}

fn upgrade_headers(accept: HeaderValue, subprotocol: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
    if let Some(subprotocol) = subprotocol
        && let Ok(value) = HeaderValue::from_str(subprotocol)
    {
        headers.insert(header::SEC_WEBSOCKET_PROTOCOL, value);
    }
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
                crate::transport::EdgeWriter::Http2(flareway_protocol::h2io::H2Writer::new(send_body)),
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

    struct E2eOriginHarness {
        server_key: Arc<NoisePrivateKey>,
        origin_accepts: Arc<std::sync::atomic::AtomicUsize>,
        origin_bytes: Arc<std::sync::atomic::AtomicUsize>,
        registry: SessionRegistry,
        policy: AccessPolicy,
        sender: h2::client::SendRequest<bytes::Bytes>,
        tasks: tokio::task::JoinSet<()>,
        echo_task: tokio::task::JoinHandle<()>,
    }

    async fn start_e2e_origin_harness() -> E2eOriginHarness {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let server_key = Arc::new(NoisePrivateKey::generate().expect("server key"));
        let origin_accepts = Arc::new(AtomicUsize::new(0));
        let origin_bytes = Arc::new(AtomicUsize::new(0));
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("echo listener");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        let echo_accepts = Arc::clone(&origin_accepts);
        let echo_bytes = Arc::clone(&origin_bytes);
        let echo_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = echo_listener.accept().await {
                echo_accepts.fetch_add(1, Ordering::SeqCst);
                let echo_bytes = Arc::clone(&echo_bytes);
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        echo_bytes.fetch_add(n, Ordering::SeqCst);
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let issuer = CarrierSigningKey::generate().expect("issuer");
        let mut policy = AccessPolicy::empty();
        policy.add_issuer(issuer.public_key()).expect("issuer");
        let registry = SessionRegistry::new(Some(policy.clone()), true);
        let origin = TcpOrigin::new(echo_addr.to_string(), CarrierRoute::Tcp("pg".into()))
            .with_sessions(registry.clone())
            .with_e2e(Arc::clone(&server_key));

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.expect("server h2");
            while let Some(Ok((mut request, respond))) = connection.accept().await {
                request.extensions_mut().insert(CarrierIdentity {
                    sub: Some("alice".parse().expect("sub")),
                    auth: CarrierAuthKind::Token,
                    jti: Some("jti-e2e-1".parse().expect("jti")),
                    kid: Some(issuer.public_key().key_id()),
                    iat: Some(1_000),
                });
                let request = request.map(crate::transport::EdgeBody::http2);
                let respond = crate::transport::EdgeResponder::Http2(respond);
                let origin = origin.clone();
                tokio::spawn(async move {
                    origin.serve(EdgeRequest { exchange: Exchange::WebSocket, request, respond }).await;
                });
            }
        });

        let (sender, connection) = h2::client::handshake(client_io).await.expect("client h2");
        tasks.spawn(async move {
            let _ = connection.await;
        });

        E2eOriginHarness { server_key, origin_accepts, origin_bytes, registry, policy, sender, tasks, echo_task }
    }

    #[tokio::test]
    async fn e2e_tcp_origin_rejects_plain_clients_before_dial() {
        use std::sync::atomic::Ordering;

        let mut harness = start_e2e_origin_harness().await;
        let wrong_key = NoisePrivateKey::generate().expect("wrong key");

        // Missing E2E subprotocol fails before dialing the local TCP origin.
        let plain_req = Request::builder()
            .method(Method::GET)
            .uri("https://test.trycloudflare.com/.flareway/tcp/pg")
            .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
            .body(())
            .expect("plain req");
        let (plain_resp, _) = harness.sender.send_request(plain_req, true).expect("send plain");
        let plain_resp =
            tokio::time::timeout(Duration::from_secs(5), plain_resp).await.expect("deadline").expect("resp");
        assert_eq!(plain_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(harness.origin_accepts.load(Ordering::SeqCst), 0);

        // Wrong E2E public key fails handshake without sending any bytes to origin.
        let wrong_req = Request::builder()
            .method(Method::GET)
            .uri("https://test.trycloudflare.com/.flareway/tcp/pg")
            .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
            .header(header::SEC_WEBSOCKET_PROTOCOL, E2E_SUBPROTOCOL)
            .body(())
            .expect("wrong req");
        let (wrong_resp, wrong_send) = harness.sender.send_request(wrong_req, false).expect("send wrong");
        let wrong_resp =
            tokio::time::timeout(Duration::from_secs(5), wrong_resp).await.expect("deadline").expect("resp");
        assert_eq!(wrong_resp.status(), StatusCode::OK);
        let mut wrong_ws = WebSocketStream::from_raw_socket(
            duplex(
                crate::transport::EdgeBody::http2(wrong_resp.into_body()),
                crate::transport::EdgeWriter::Http2(flareway_protocol::h2io::H2Writer::new(wrong_send)),
            ),
            Role::Client,
            None,
        )
        .await;
        assert!(
            carrier::handshake_e2e_client(
                &mut wrong_ws,
                &wrong_key.public_key(),
                &CarrierRoute::Tcp("pg".into()),
                CancellationToken::new(),
            )
            .await
            .is_err()
        );
        assert_eq!(harness.origin_bytes.load(Ordering::SeqCst), 0);

        harness.tasks.abort_all();
        harness.echo_task.abort();
    }

    #[tokio::test]
    async fn e2e_tcp_origin_verifies_noise_handshake_and_revokes_live() {
        let mut harness = start_e2e_origin_harness().await;

        let ok_req = Request::builder()
            .method(Method::GET)
            .uri("https://test.trycloudflare.com/.flareway/tcp/pg")
            .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
            .header(header::SEC_WEBSOCKET_PROTOCOL, format!("other, {E2E_SUBPROTOCOL}"))
            .body(())
            .expect("ok req");
        let (ok_resp, ok_send) = harness.sender.send_request(ok_req, false).expect("send ok");
        let ok_resp = tokio::time::timeout(Duration::from_secs(5), ok_resp).await.expect("deadline").expect("resp");
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let resp_headers = crate::service::user_headers::decode_user_headers(ok_resp.headers());
        assert!(
            resp_headers.iter().any(|(k, v)| k == "sec-websocket-protocol" && v == E2E_SUBPROTOCOL),
            "expected echoed subprotocol in {resp_headers:?}"
        );
        let mut ok_ws = WebSocketStream::from_raw_socket(
            duplex(
                crate::transport::EdgeBody::http2(ok_resp.into_body()),
                crate::transport::EdgeWriter::Http2(flareway_protocol::h2io::H2Writer::new(ok_send)),
            ),
            Role::Client,
            None,
        )
        .await;
        let tx = carrier::handshake_e2e_client(
            &mut ok_ws,
            &harness.server_key.public_key(),
            &CarrierRoute::Tcp("pg".into()),
            CancellationToken::new(),
        )
        .await
        .expect("valid e2e handshake");

        let (app_end, pipe_end) = tokio::io::duplex(4096);
        let (pipe_read, pipe_write) = tokio::io::split(pipe_end);
        let client_pipe = tokio::spawn(carrier::pipe_cancellable_encrypted(
            ok_ws,
            tx,
            pipe_read,
            pipe_write,
            CancellationToken::new(),
        ));
        let (mut app_read, mut app_write) = tokio::io::split(app_end);
        app_write.write_all(b"e2e-hello").await.expect("write");
        let mut reply = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(5), app_read.read_exact(&mut reply)).await.expect("dd").expect("echo");
        assert_eq!(&reply, b"e2e-hello");

        harness.policy.revoke_sub("alice".parse().expect("sub")).expect("revoke");
        assert_eq!(harness.registry.update_policy(harness.policy), 1);
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), app_read.read_to_end(&mut rest)).await.expect("dd").expect("eof");
        let _ = client_pipe.await;
        harness.tasks.abort_all();
        harness.echo_task.abort();
    }
}
