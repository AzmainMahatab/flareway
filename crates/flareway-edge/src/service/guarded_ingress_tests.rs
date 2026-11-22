use super::*;
use crate::ingress::PathPrefix;
use crate::service::{SSH_PATH, TCP_PATH_PREFIX, TcpOrigin};
use flareway_auth::broker::Identity;
use flareway_auth::carrier::{AccessPolicy, CarrierSigningKey};
use flareway_auth::{CLIENT_AUTH_HEADER, CLIENT_IAT_HEADER, CLIENT_JTI_HEADER, CLIENT_KID_HEADER, CLIENT_SUB_HEADER};
use tokio::task::JoinSet;

fn guard(ssh: bool, email: bool) -> GuardedIngress {
    guard_with_carrier(ssh, email, CarrierGuardConfig::default())
}

fn guard_with_carrier(ssh: bool, email: bool, carrier: CarrierGuardConfig) -> GuardedIngress {
    let mut inner = Ingress::default()
        .fallback(Service::Status(StatusCode::ACCEPTED))
        .route(PathPrefix::new(READY_PATH).expect("path"), Service::Status(StatusCode::NO_CONTENT))
        .route(PathPrefix::new(TCP_PATH_PREFIX).expect("path"), Service::Status(StatusCode::NOT_FOUND));
    if ssh {
        let mut ssh_origin = TcpOrigin::new("127.0.0.1:0".into(), CarrierRoute::Ssh);
        let mut pg_origin = TcpOrigin::new("127.0.0.1:0".into(), CarrierRoute::Tcp("pg".into()));
        if let Some(sessions) = &carrier.sessions {
            ssh_origin = ssh_origin.with_sessions(sessions.clone());
            pg_origin = pg_origin.with_sessions(sessions.clone());
        }
        inner = inner
            .route(PathPrefix::new(SSH_PATH).expect("path"), Service::TcpOverWebSocket(ssh_origin))
            .route(PathPrefix::new("/.flareway/tcp/pg").expect("path"), Service::TcpOverWebSocket(pg_origin));
    }
    let email = email.then(|| {
        EmailOtp::new(vec!["dev@example.com".parse().expect("rule")], Arc::new(Broker::new().expect("broker")))
            .expect("email")
    });
    GuardedIngress::new(
        inner,
        "test-proof-secret-at-least-32-bytes".parse().expect("proof"),
        "test.trycloudflare.com".into(),
        &"https://relay.example/".parse().expect("relay"),
        email,
        carrier,
    )
    .expect("guard")
}

fn request(path: &str, method: Method, proof: bool) -> Request<Bytes> {
    let mut request = Request::builder()
        .uri(format!("https://test.trycloudflare.com{path}"))
        .method(method)
        .body(Bytes::new())
        .expect("request");
    if proof {
        request
            .headers_mut()
            .insert(RELAY_SECRET_HEADER, HeaderValue::from_static("test-proof-secret-at-least-32-bytes"));
        request.headers_mut().insert(RELAY_HOST_HEADER, HeaderValue::from_static("relay.example"));
        request.headers_mut().insert("x-forwarded-proto", HeaderValue::from_static("https"));
    }
    request
}

async fn call(guard: GuardedIngress, request: Request<Bytes>, exchange: Exchange) -> Response<Bytes> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut connection = h2::server::handshake(server).await.expect("server");
        let (request, respond) = connection.accept().await.expect("request").expect("stream");
        let request = request.map(crate::transport::EdgeBody::http2);
        let respond = crate::transport::EdgeResponder::Http2(respond);
        let serving = guard.serve(EdgeRequest { exchange, request, respond });
        tokio::pin!(serving);
        tokio::select! {
            () = &mut serving => {},
            next = connection.accept() => { assert!(next.is_none(), "only one request"); return; }
        }
        while let Some(next) = connection.accept().await {
            next.expect("stream");
        }
    });
    let (mut sender, connection) = h2::client::handshake(client).await.expect("client");
    tasks.spawn(async move {
        connection.await.expect("connection");
    });
    let (parts, data) = request.into_parts();
    let (response, mut send) = sender.send_request(Request::from_parts(parts, ()), data.is_empty()).expect("send");
    if !data.is_empty() {
        send.send_data(data, true).expect("body");
    }
    let (parts, mut body) = response.await.expect("response").into_parts();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.expect("body chunk");
        body.flow_control().release_capacity(chunk.len()).expect("capacity");
        data.extend_from_slice(&chunk);
    }
    Response::from_parts(parts, Bytes::from(data))
}

#[tokio::test]
async fn direct_origin_is_refused_and_readiness_remains_public() {
    assert_eq!(
        call(guard(false, true), request("/", Method::GET, false), Exchange::Http).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(guard(false, true), request(READY_PATH, Method::GET, false), Exchange::Http).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(guard(false, false), request("/", Method::GET, true), Exchange::Http).await.status(),
        StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn unconfigured_ssh_paths_cannot_bypass_http_authentication() {
    for path in
        [SSH_PATH, "/.flareway/ssh/child", "/.flareway/ssh-other", "/.flareway/tcp/pg", "/.flareway/tcp/other", "/page"]
    {
        let response = call(guard(false, true), request(path, Method::GET, true), Exchange::Http).await;
        assert_eq!(response.status(), StatusCode::FOUND, "{path}");
    }
    assert_eq!(
        call(guard(true, true), request("/.flareway/tcp/pg", Method::GET, true), Exchange::Http).await.status(),
        StatusCode::UPGRADE_REQUIRED
    );
    assert_eq!(
        call(guard(true, true), request("/.flareway/tcp/other", Method::GET, true), Exchange::Http).await.status(),
        StatusCode::FOUND
    );
    assert_eq!(
        call(guard(false, true), request("/", Method::POST, true), Exchange::Http).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(guard(false, true), request("/", Method::GET, true), Exchange::WebSocket).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn finish_requires_the_browser_cookie_and_replay_is_refused() {
    let guard = guard(false, true);
    let state = Secret::random().expect("state");
    let browser = Secret::random().expect("browser");
    let ticket = Secret::random().expect("ticket");
    let email = guard.email.as_ref().expect("email");
    {
        let mut flow = email.flow.lock().expect("lock");
        flow.begin("/project?q=1".parse().expect("path"), &state, browser.clone(), Instant::now()).expect("begin");
        flow.accept_callback(
            &state,
            &ticket,
            Identity { expires_at: unix_seconds().expect("clock") + 100 },
            Instant::now(),
        )
        .expect("callback");
    }
    let path = format!("{FINISH_PATH}?ticket={}", ticket.expose());
    assert_eq!(
        call(guard.clone(), request(&path, Method::GET, true), Exchange::Http).await.status(),
        StatusCode::FORBIDDEN
    );
    let mut request = request(&path, Method::GET, true);
    request.headers_mut().insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("{}={}", cookies::pending_name(&state), browser.expose())).expect("cookie"),
    );
    let response = call(guard.clone(), request.clone(), Exchange::Http).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(call(guard, request, Exchange::Http).await.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn callback_requires_exact_post_form_host_and_pending_state() {
    for (method, content_type, body) in [
        (Method::GET, "application/x-www-form-urlencoded", "state=x&assertion=x"),
        (Method::POST, "application/json", "{}"),
        (Method::POST, "application/x-www-form-urlencoded", "state=x&assertion=x&extra=x"),
    ] {
        let mut request = request(CALLBACK_PATH, method, false);
        request.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_str(content_type).expect("type"));
        *request.body_mut() = Bytes::from_static(body.as_bytes());
        assert_eq!(call(guard(false, true), request, Exchange::Http).await.status(), StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn carrier_policy_enforces_identity_headers_and_hot_revocation() {
    let issuer = CarrierSigningKey::generate().expect("issuer");
    let mut policy = AccessPolicy::empty();
    policy.add_issuer(issuer.public_key()).expect("issuer");
    let registry = SessionRegistry::new(Some(policy.clone()), true);
    let guard = guard_with_carrier(
        true,
        false,
        CarrierGuardConfig { sessions: Some(registry.clone()), ssh_secret: true, tcp_secret: false },
    );

    // Direct spoofing without relay proof is always forbidden even with client identity headers.
    let mut spoofed = request("/.flareway/tcp/pg", Method::GET, false);
    spoofed.headers_mut().insert(CLIENT_SUB_HEADER, HeaderValue::from_static("shared-secret"));
    spoofed.headers_mut().insert(CLIENT_AUTH_HEADER, HeaderValue::from_static("shared-secret"));
    assert_eq!(call(guard.clone(), spoofed, Exchange::Http).await.status(), StatusCode::FORBIDDEN);

    // Missing carrier identity or malformed identity headers fail closed when policy is active.
    assert_eq!(
        call(guard.clone(), request("/.flareway/tcp/pg", Method::GET, true), Exchange::Http).await.status(),
        StatusCode::FORBIDDEN
    );
    let mut malformed = request("/.flareway/tcp/pg", Method::GET, true);
    malformed.headers_mut().insert(CLIENT_AUTH_HEADER, HeaderValue::from_static("token"));
    assert_eq!(call(guard.clone(), malformed, Exchange::Http).await.status(), StatusCode::FORBIDDEN);

    // Shared-secret works on SSH (ssh_secret=true) and is refused on /tcp/pg (tcp_secret=false).
    for (path, expected) in [(SSH_PATH, StatusCode::UPGRADE_REQUIRED), ("/.flareway/tcp/pg", StatusCode::FORBIDDEN)] {
        let mut req = request(path, Method::GET, true);
        req.headers_mut().insert(CLIENT_SUB_HEADER, HeaderValue::from_static("shared-secret"));
        req.headers_mut().insert(CLIENT_AUTH_HEADER, HeaderValue::from_static("shared-secret"));
        assert_eq!(call(guard.clone(), req, Exchange::Http).await.status(), expected);
    }

    // Valid token identity passes connector gate, then stops immediately once hot-revoked in registry.
    let mut token_req = request("/.flareway/tcp/pg", Method::GET, true);
    token_req.headers_mut().insert(CLIENT_SUB_HEADER, HeaderValue::from_static("alice"));
    token_req.headers_mut().insert(CLIENT_AUTH_HEADER, HeaderValue::from_static("token"));
    token_req.headers_mut().insert(CLIENT_JTI_HEADER, HeaderValue::from_static("jti-123456"));
    token_req
        .headers_mut()
        .insert(CLIENT_KID_HEADER, HeaderValue::from_str(&issuer.public_key().key_id()).expect("kid"));
    token_req.headers_mut().insert(CLIENT_IAT_HEADER, HeaderValue::from_static("1000"));
    assert_eq!(call(guard.clone(), token_req.clone(), Exchange::Http).await.status(), StatusCode::UPGRADE_REQUIRED);

    policy.revoke_sub("alice".parse().expect("sub")).expect("revoke");
    assert_eq!(registry.update_policy(policy), 0);
    assert_eq!(call(guard, token_req, Exchange::Http).await.status(), StatusCode::FORBIDDEN);
}
