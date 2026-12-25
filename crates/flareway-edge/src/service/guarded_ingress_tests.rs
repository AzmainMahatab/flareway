use std::time::Instant;

use super::*;
use crate::ingress::PathPrefix;
use crate::service::{EmailOtp, Exchange, SSH_PATH, SignInOptions, TCP_PATH_PREFIX, TcpOrigin};
use flareway_auth::broker::Broker;
use flareway_auth::carrier::{
    AccessPolicy, CarrierScope, CarrierSigningKey, effective_policy, sign_pop_header, verify_token,
};
use flareway_auth::flow::{LoginKind, LoginMethod, SignedIn};
use flareway_auth::pkce::{CliExchangeRequest, CliExchangeResponse, CodeVerifier};
use flareway_auth::{
    CLIENT_AUTH_HEADER, CLIENT_IAT_HEADER, CLIENT_JTI_HEADER, CLIENT_KID_HEADER, CLIENT_SUB_HEADER, FINISH_PATH,
    SESSION_COOKIE, cookies,
};
use http::{HeaderValue, header};
use tokio::task::JoinSet;

fn guard(ssh: bool, email: bool) -> GuardedIngress {
    guard_with_carrier(ssh, email, CarrierGuardConfig::default())
}

fn guard_with_carrier(ssh: bool, email: bool, carrier: CarrierGuardConfig) -> GuardedIngress {
    let email = email.then(|| email_sign_in(&["dev@example.com"], &[], None));
    guard_with_sign_in(ssh, email, carrier)
}

pub(in crate::service) fn relay_origin() -> PublicOrigin {
    PublicOrigin::new(&"https://relay.example/".parse().expect("relay")).expect("origin")
}

fn email_sign_in(http: &[&str], tcp: &[&str], token_issuer: Option<Arc<CarrierSigningKey>>) -> SignIn {
    let rules = |rules: &[&str]| rules.iter().map(|rule| rule.parse().expect("rule")).collect();
    let broker = Arc::new(Broker::new().expect("broker"));
    let email = EmailOtp::new("test.trycloudflare.com".into(), rules(http), rules(tcp), broker).expect("email");
    SignIn::new(relay_origin(), SignInOptions { email: Some(email), token_issuer, ..SignInOptions::default() })
        .expect("sign-in")
}

pub(in crate::service) fn user(email: &str) -> SignedIn {
    SignedIn { subject: email.parse().expect("subject"), method: LoginMethod::Email }
}

pub(in crate::service) fn guard_with_sign_in(
    ssh: bool,
    sign_in: Option<SignIn>,
    carrier: CarrierGuardConfig,
) -> GuardedIngress {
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
    GuardedIngress::new(
        inner,
        Front::Relay("test-proof-secret-at-least-32-bytes".parse().expect("proof")),
        relay_origin(),
        sign_in,
        carrier,
    )
}

pub(in crate::service) fn request(path: &str, method: Method, proof: bool) -> Request<Bytes> {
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

pub(in crate::service) async fn call(
    guard: GuardedIngress,
    request: Request<Bytes>,
    exchange: Exchange,
) -> Response<Bytes> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut connection = h2::server::handshake(server).await.expect("server");
        let (request, respond) = connection.accept().await.expect("request").expect("stream");
        let request = request.map(crate::transport::EdgeBody::http2);
        let respond = crate::transport::EdgeResponder::Http2(respond);
        let serving = guard.serve(EdgeRequest { exchange, request, respond, tunnel: "relay.example".into() });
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
    {
        let mut flow = guard.sign_in.as_ref().expect("sign-in").flow();
        flow.begin("/project?q=1".parse().expect("path"), &state, browser.clone(), Instant::now()).expect("begin");
        flow.accept_callback(&state, &ticket, user("dev@example.com"), Instant::now()).expect("callback");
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
        CarrierGuardConfig {
            sessions: Some(registry.clone()),
            ssh_secret: Some(Secret::random().expect("secret")),
            tcp_secret: None,
        },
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

    // Shared-secret works on SSH (ssh_secret) and is refused on /tcp/pg (no tcp_secret).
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

/// Opens `path` as a carrier with `credentials`; an admitted request gets as far as the missing WebSocket upgrade.
async fn open_directly(guard: &GuardedIngress, path: &str, credentials: &[(&'static str, &str)]) -> StatusCode {
    let mut carrier = request(path, Method::GET, false);
    for (name, value) in credentials {
        carrier.headers_mut().append(*name, value.parse().expect("header"));
    }
    call(guard.clone(), carrier, Exchange::Http).await.status()
}

const PG_PATH: &str = "/.flareway/tcp/pg";

#[tokio::test]
async fn without_a_worker_the_connector_checks_the_shared_secret_of_each_route() {
    let (ssh, tcp) = (Secret::random().expect("secret"), Secret::random().expect("secret"));
    let guard = |ssh_secret: Option<&Secret>, tcp_secret: Option<&Secret>| {
        let carrier =
            CarrierGuardConfig { sessions: None, ssh_secret: ssh_secret.cloned(), tcp_secret: tcp_secret.cloned() };
        guard_with_carrier(true, false, carrier).without_worker()
    };
    let (admitted, refused) = (StatusCode::UPGRADE_REQUIRED, StatusCode::FORBIDDEN);
    for (guard, path, secret, expected) in [
        (guard(Some(&ssh), Some(&tcp)), SSH_PATH, Some(&ssh), admitted),
        (guard(Some(&ssh), Some(&tcp)), SSH_PATH, Some(&tcp), refused),
        (guard(Some(&ssh), Some(&tcp)), PG_PATH, Some(&tcp), admitted),
        (guard(Some(&ssh), Some(&tcp)), PG_PATH, Some(&ssh), refused),
        (guard(Some(&ssh), Some(&tcp)), PG_PATH, None, refused),
        (guard(None, Some(&tcp)), SSH_PATH, Some(&tcp), admitted),
        (guard(Some(&ssh), None), PG_PATH, None, admitted),
        (guard(Some(&ssh), None), PG_PATH, Some(&ssh), admitted),
    ] {
        let credentials: Vec<_> = secret.iter().map(|secret| (TCP_SECRET_HEADER, secret.expose())).collect();
        assert_eq!(open_directly(&guard, path, &credentials).await, expected, "{path}");
    }
    let twice = [(TCP_SECRET_HEADER, tcp.expose()), (TCP_SECRET_HEADER, tcp.expose())];
    assert_eq!(open_directly(&guard(None, Some(&tcp)), PG_PATH, &twice).await, refused);
}

#[tokio::test]
async fn without_a_worker_a_client_key_opens_its_routes_once_per_proof_until_it_is_revoked() {
    let key = CarrierSigningKey::generate().expect("key");
    let mut policy = AccessPolicy::empty();
    policy
        .upsert_key("bob".parse().expect("subject"), key.public_key(), vec![CarrierScope::Tcp("pg".into())])
        .expect("key");
    let registry = SessionRegistry::new(Some(policy.clone()), true);
    let carrier = CarrierGuardConfig { sessions: Some(registry.clone()), ..CarrierGuardConfig::default() };
    let guard = guard_with_carrier(true, false, carrier).without_worker();
    let proof = |host, path| sign_pop_header(&key, host, path, unix_seconds().expect("now")).expect("proof");
    let (admitted, refused) = (StatusCode::UPGRADE_REQUIRED, StatusCode::FORBIDDEN);

    let first = proof("relay.example", PG_PATH);
    for expected in [admitted, refused] {
        assert_eq!(open_directly(&guard, PG_PATH, &[(CARRIER_POP_HEADER, &first)]).await, expected);
    }
    for (path, header) in [
        (SSH_PATH, proof("relay.example", SSH_PATH)),
        (PG_PATH, proof("other.example", PG_PATH)),
        (PG_PATH, proof("relay.example", SSH_PATH)),
    ] {
        assert_eq!(open_directly(&guard, path, &[(CARRIER_POP_HEADER, &header)]).await, refused, "{path}");
    }
    let (next, token) = (proof("relay.example", PG_PATH), (CARRIER_TOKEN_HEADER, "not.a.token"));
    assert_eq!(open_directly(&guard, PG_PATH, &[(CARRIER_POP_HEADER, &next), token]).await, refused);
    assert_eq!(open_directly(&guard, PG_PATH, &[(CARRIER_POP_HEADER, &next)]).await, admitted);

    policy.revoke_sub("bob".parse().expect("subject")).expect("revoke");
    assert_eq!(registry.update_policy(policy), 0);
    let late = proof("relay.example", PG_PATH);
    assert_eq!(open_directly(&guard, PG_PATH, &[(CARRIER_POP_HEADER, &late)]).await, refused);
}

fn build_cli_guard(
    http_rules: &[&str],
    tcp_rules: &[&str],
    issuer: Arc<CarrierSigningKey>,
    policy: &AccessPolicy,
) -> (GuardedIngress, SessionRegistry) {
    let registry = SessionRegistry::new(Some(policy.clone()), true);
    let guard = guard_with_sign_in(
        true,
        Some(email_sign_in(http_rules, tcp_rules, Some(issuer))),
        CarrierGuardConfig { sessions: Some(registry.clone()), ..CarrierGuardConfig::default() },
    );
    (guard, registry)
}

async fn issue_cli_code(
    guard: &GuardedIngress,
    verifier: &CodeVerifier,
    cli_state: &Secret,
    scope: &str,
    email_addr: &str,
) -> Secret {
    let start_path = format!(
        "{CLI_START_PATH}?port=41234&challenge={}&state={}&scope={scope}",
        verifier.challenge().as_str(),
        cli_state.expose()
    );
    let start_resp = call(guard.clone(), request(&start_path, Method::GET, true), Exchange::Http).await;
    assert_eq!(start_resp.status(), StatusCode::FOUND);
    let start_headers = crate::service::user_headers::decode_user_headers(start_resp.headers());
    let start_location =
        start_headers.iter().find_map(|(name, value)| (name == "location").then_some(value.as_str())).expect("loc");
    let location = url::Url::parse(start_location).expect("url");
    let broker_state =
        location.query_pairs().find_map(|(k, v)| (k == "state").then(|| v.into_owned())).expect("broker state");
    let set_cookie = start_headers
        .iter()
        .find_map(|(name, value)| (name == "set-cookie").then_some(value.as_str()))
        .expect("cookie");
    let cookie_pair = set_cookie.split(';').next().expect("cookie pair").to_owned();

    let ticket = Secret::random().expect("ticket");
    {
        let mut flow = guard.sign_in.as_ref().expect("sign-in").flow();
        let parsed_state = Secret::nonce(&broker_state).expect("nonce");
        assert_eq!(flow.awaiting_callback(&parsed_state, Instant::now()).expect("awaiting"), LoginKind::Cli);
        flow.accept_callback(&parsed_state, &ticket, user(email_addr), Instant::now()).expect("callback");
    }

    let mut finish_req = request(&format!("{FINISH_PATH}?ticket={}", ticket.expose()), Method::GET, true);
    finish_req.headers_mut().insert(header::COOKIE, HeaderValue::from_str(&cookie_pair).expect("cookie header"));
    let finish_resp = call(guard.clone(), finish_req, Exchange::Http).await;
    assert_eq!(finish_resp.status(), StatusCode::FOUND);
    let finish_headers = crate::service::user_headers::decode_user_headers(finish_resp.headers());
    let has_session_cookie =
        finish_headers.iter().any(|(name, value)| name == "set-cookie" && value.starts_with(SESSION_COOKIE));
    assert!(!has_session_cookie, "CLI OTP finish must not set an HTTP session cookie");

    let loopback_location =
        finish_headers.iter().find_map(|(name, value)| (name == "location").then_some(value.as_str())).expect("loc");
    let loopback = url::Url::parse(loopback_location).expect("loopback");
    assert_eq!((loopback.host_str(), loopback.port(), loopback.path()), (Some("127.0.0.1"), Some(41234), "/callback"));
    let code = loopback.query_pairs().find_map(|(k, v)| (k == "code").then(|| v.into_owned())).expect("code");
    let returned_state =
        loopback.query_pairs().find_map(|(k, v)| (k == "state").then(|| v.into_owned())).expect("state");
    assert_eq!(returned_state, cli_state.expose());
    Secret::nonce(&code).expect("code nonce")
}

async fn post_cli_exchange(guard: &GuardedIngress, code: &str, verifier: &CodeVerifier) -> Response<Bytes> {
    let mut req = request(CLI_EXCHANGE_PATH, Method::POST, true);
    req.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    *req.body_mut() = Bytes::from(
        serde_json::to_vec(&CliExchangeRequest { code: code.to_owned(), code_verifier: verifier.expose().to_owned() })
            .expect("json"),
    );
    call(guard.clone(), req, Exchange::Http).await
}

#[tokio::test]
async fn cli_pkce_flow_mints_scoped_token_and_keeps_http_public_for_tcp_only_email() {
    let issuer = Arc::new(CarrierSigningKey::generate().expect("issuer"));
    let merged = effective_policy(None, Some(&issuer.public_key())).expect("merge").expect("policy");
    let (guard, _) = build_cli_guard(&[], &["ops@example.com"], issuer, &merged);

    assert_eq!(
        call(guard.clone(), request("/", Method::GET, true), Exchange::Http).await.status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(
        call(guard.clone(), request(SSH_PATH, Method::GET, true), Exchange::Http).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(guard.clone(), request(CLI_START_PATH, Method::GET, false), Exchange::Http).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(guard.clone(), request(CLI_EXCHANGE_PATH, Method::POST, false), Exchange::Http).await.status(),
        StatusCode::FORBIDDEN
    );

    let verifier = CodeVerifier::generate().expect("verifier");
    let cli_state = Secret::random().expect("cli state");
    let privileged =
        format!("{CLI_START_PATH}?port=80&challenge={}&state={}", verifier.challenge().as_str(), cli_state.expose());
    assert_eq!(
        call(guard.clone(), request(&privileged, Method::GET, true), Exchange::Http).await.status(),
        StatusCode::FORBIDDEN
    );

    let code = issue_cli_code(&guard, &verifier, &cli_state, "tcp:pg", "ops@example.com").await;
    let exchange_resp = post_cli_exchange(&guard, code.expose(), &verifier).await;
    assert_eq!(exchange_resp.status(), StatusCode::OK);
    let body: CliExchangeResponse = serde_json::from_slice(exchange_resp.body()).expect("exchange response");
    assert_eq!(body.sub.as_str(), "ops@example.com");
    assert_eq!(body.scopes, vec![CarrierScope::Tcp("pg".into())]);
    let identity = verify_token(
        body.token.expose(),
        "relay.example",
        &CarrierRoute::Tcp("pg".into()),
        &merged,
        unix_seconds().expect("now"),
    )
    .expect("token verifies");
    assert_eq!(identity.sub_label(), "ops@example.com");
    assert!(
        verify_token(body.token.expose(), "relay.example", &CarrierRoute::Ssh, &merged, unix_seconds().expect("now"))
            .is_err()
    );
}

#[tokio::test]
async fn cli_exchange_rejects_replay_wrong_verifier_revoked_sub_and_disabled_mode() {
    let issuer = Arc::new(CarrierSigningKey::generate().expect("issuer"));
    let merged = effective_policy(None, Some(&issuer.public_key())).expect("merge").expect("policy");
    let (guard, registry) = build_cli_guard(&["web@example.com"], &["ops@example.com"], Arc::clone(&issuer), &merged);

    // Wrong verifier burns the single-use code cleanly and prevents subsequent replay.
    let verifier = CodeVerifier::generate().expect("verifier");
    let wrong_verifier = CodeVerifier::generate().expect("wrong verifier");
    let cli_state = Secret::random().expect("cli state");
    let code = issue_cli_code(&guard, &verifier, &cli_state, "ssh", "ops@example.com").await;
    assert_eq!(post_cli_exchange(&guard, code.expose(), &wrong_verifier).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(post_cli_exchange(&guard, code.expose(), &verifier).await.status(), StatusCode::FORBIDDEN);

    // Revoked subjects are refused at exchange even with a freshly minted authorization code.
    let mut revoked = merged;
    revoked.revoke_sub("ops@example.com".parse().expect("sub")).expect("revoke");
    assert_eq!(registry.update_policy(revoked), 0);
    let code2 = issue_cli_code(&guard, &verifier, &cli_state, "*", "ops@example.com").await;
    assert_eq!(post_cli_exchange(&guard, code2.expose(), &verifier).await.status(), StatusCode::FORBIDDEN);

    // Disabled CLI OTP returns 404 on both /cli/start and /cli/exchange.
    let http_only_guard = super::tests::guard(false, true);
    assert_eq!(
        call(http_only_guard.clone(), request(CLI_START_PATH, Method::GET, true), Exchange::Http).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(http_only_guard, request(CLI_EXCHANGE_PATH, Method::POST, true), Exchange::Http).await.status(),
        StatusCode::NOT_FOUND
    );
}

async fn spawn_echo_prefix_origin() -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let mut filled = 0usize;
            while !buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf[filled..]).await.expect("read");
                if n == 0 {
                    break;
                }
                filled += n;
            }
            let head = String::from_utf8_lossy(&buf[..filled]);
            let target = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
            let body = format!("docs:{target}");
            let response =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (port, task)
}

#[tokio::test]
async fn email_otp_protects_prefixed_http_routes_and_returns_to_original_prefix_and_query() {
    use crate::service::HttpOrigin;

    let (port, origin_task) = spawn_echo_prefix_origin().await;

    let docs_prefix = PathPrefix::new("/docs").expect("docs");
    let docs_origin =
        HttpOrigin::new(format!("127.0.0.1:{port}").parse().expect("authority")).with_strip_prefix(docs_prefix.clone());
    let inner = Ingress::default()
        .route(PathPrefix::new(READY_PATH).expect("path"), Service::Status(StatusCode::NO_CONTENT))
        .route(PathPrefix::new(TCP_PATH_PREFIX).expect("path"), Service::Status(StatusCode::NOT_FOUND))
        .route(docs_prefix, Service::Http(docs_origin));
    let guard = GuardedIngress::new(
        inner,
        Front::Relay("test-proof-secret-at-least-32-bytes".parse().expect("proof")),
        relay_origin(),
        Some(email_sign_in(&["dev@example.com"], &[], None)),
        CarrierGuardConfig::default(),
    );

    // 1. Unauthenticated GET /docs/guide?p=2 redirects to broker with a pending cookie.
    let unauth = call(guard.clone(), request("/docs/guide?p=2", Method::GET, true), Exchange::Http).await;
    assert_eq!(unauth.status(), StatusCode::FOUND);
    let headers = crate::service::user_headers::decode_user_headers(unauth.headers());
    let location =
        headers.iter().find_map(|(name, val)| (name == "location").then_some(val.as_str())).expect("location");
    let broker_state = url::Url::parse(location)
        .expect("url")
        .query_pairs()
        .find_map(|(k, v)| (k == "state").then(|| v.into_owned()))
        .expect("state");
    let pending_cookie = headers
        .iter()
        .find_map(|(name, val)| (name == "set-cookie").then_some(val.as_str()))
        .expect("pending cookie")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_owned();

    // 2. Accept callback, finish login -> 302 Location: /docs/guide?p=2 + session cookie.
    let ticket = Secret::random().expect("ticket");
    {
        let mut flow = guard.sign_in.as_ref().expect("sign-in").flow();
        let parsed_state = Secret::nonce(&broker_state).expect("nonce");
        assert_eq!(flow.awaiting_callback(&parsed_state, Instant::now()).expect("awaiting"), LoginKind::Http);
        flow.accept_callback(&parsed_state, &ticket, user("dev@example.com"), Instant::now()).expect("accept");
    }
    let mut finish_req = request(&format!("{FINISH_PATH}?ticket={}", ticket.expose()), Method::GET, true);
    finish_req.headers_mut().insert(header::COOKIE, HeaderValue::from_str(&pending_cookie).expect("cookie"));
    let finish_resp = call(guard.clone(), finish_req, Exchange::Http).await;
    assert_eq!(finish_resp.status(), StatusCode::FOUND);
    let finish_headers = crate::service::user_headers::decode_user_headers(finish_resp.headers());
    let return_to = finish_headers
        .iter()
        .find_map(|(name, val)| (name == "location").then_some(val.as_str()))
        .expect("return location");
    assert_eq!(return_to, "/docs/guide?p=2");
    let session_cookie = finish_headers
        .iter()
        .find_map(|(name, val)| (name == "set-cookie" && val.starts_with(SESSION_COOKIE)).then_some(val.as_str()))
        .expect("session cookie")
        .split(';')
        .next()
        .expect("session pair")
        .to_owned();

    // 3. Replay /docs/guide?p=2 with session cookie -> stripped /guide?p=2 hits the docs origin.
    let mut authed_req = request("/docs/guide?p=2", Method::GET, true);
    authed_req.headers_mut().insert(header::COOKIE, HeaderValue::from_str(&session_cookie).expect("cookie"));
    let authed_resp = call(guard, authed_req, Exchange::Http).await;
    assert_eq!(authed_resp.status(), StatusCode::OK);
    assert_eq!(authed_resp.body().as_ref(), b"docs:/guide?p=2");
    origin_task.await.expect("origin task");
}

impl GuardedIngress {
    /// The same guard as it stands on a tunnel that clients reach directly.
    pub(in crate::service) fn without_worker(self) -> Self {
        Self { front: Front::Edge, ..self }
    }
}
