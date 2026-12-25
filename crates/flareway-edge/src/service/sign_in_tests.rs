use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flareway_auth::carrier::effective_policy;
use flareway_auth::password::{PasswordAccounts, PasswordHash};
use flareway_auth::{CARRIER_TOKEN_HEADER, CLIENT_AUTH_HEADER, CLIENT_IP_HEADER, CLIENT_SUB_HEADER};
use http::HeaderValue;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::super::guarded_ingress::tests::{call, guard_with_sign_in, relay_origin, request};
use super::*;
use crate::ingress::Ingress;
use crate::service::{CarrierGuardConfig, Front, GuardedIngress, HttpOrigin, SSH_PATH, Service};

pub const PASSWORD: &str = "correct horse+battery & 100%";

pub fn accounts() -> PasswordAccounts {
    // Why shared: hashing is slow on purpose.
    static HASH: LazyLock<PasswordHash> = LazyLock::new(|| PasswordHash::new(PASSWORD).expect("hash"));
    PasswordAccounts::new([("alice".parse().expect("name"), HASH.clone())]).expect("accounts")
}

fn options(basic: bool) -> SignInOptions {
    SignInOptions { password: Some(PasswordOptions { accounts: accounts(), basic }), ..SignInOptions::default() }
}

fn guard(options: SignInOptions) -> GuardedIngress {
    let sign_in = SignIn::new(relay_origin(), options).expect("sign-in");
    guard_with_sign_in(false, Some(sign_in), CarrierGuardConfig::default())
}

fn email(http: &[&str], tcp: &[&str]) -> EmailOtp {
    let rules = |rules: &[&str]| rules.iter().map(|rule| rule.parse().expect("rule")).collect();
    let broker = Arc::new(Broker::new().expect("broker"));
    EmailOtp::new("test.trycloudflare.com".into(), rules(http), rules(tcp), broker).expect("email")
}

/// One browser: keeps the cookies it is given and sends every one of them back.
pub struct Browser {
    guard: GuardedIngress,
    pub cookies: Vec<(String, String)>,
    address: &'static str,
}

pub struct Answer {
    pub status: StatusCode,
    pub location: Option<String>,
    headers: Vec<(String, String)>,
    pub body: String,
}

impl Answer {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find_map(|(key, value)| (key == name).then_some(value.as_str()))
    }
}

impl Browser {
    pub fn new(guard: &GuardedIngress) -> Self {
        Self { guard: guard.clone(), cookies: Vec::new(), address: "192.0.2.1" }
    }

    pub async fn send(&mut self, method: Method, path: &str, form: &[(&str, &str)]) -> Answer {
        let body = serde_urlencoded::to_string(form).expect("form");
        self.request(method, path, (!form.is_empty()).then_some((FORM, body))).await
    }

    pub async fn send_as(&mut self, content_type: &'static str, path: &str, body: String) -> Answer {
        self.request(Method::POST, path, Some((content_type, body))).await
    }

    async fn request(&mut self, method: Method, path: &str, content: Option<(&'static str, String)>) -> Answer {
        let mut request = request(path, method, true);
        let headers = request.headers_mut();
        headers.insert(CLIENT_IP_HEADER, HeaderValue::from_static(self.address));
        headers.insert(header::ACCEPT, HeaderValue::from_static("text/html,*/*;q=0.8"));
        if !self.cookies.is_empty() {
            let cookies: Vec<_> = self.cookies.iter().map(|(name, value)| format!("{name}={value}")).collect();
            headers.insert(header::COOKIE, cookies.join("; ").parse().expect("cookies"));
        }
        if let Some((content_type, body)) = content {
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
            *request.body_mut() = body.into();
        }
        let response = call(self.guard.clone(), request, Exchange::Http).await;
        let headers = crate::service::user_headers::decode_user_headers(response.headers());
        for (_, cookie) in headers.iter().filter(|(name, _)| name == "set-cookie") {
            let (name, rest) = cookie.split_once('=').expect("cookie");
            self.cookies.retain(|(known, _)| known != name);
            let value = rest.split(';').next().expect("value");
            if !value.is_empty() {
                self.cookies.push((name.to_owned(), value.to_owned()));
            }
        }
        let answer = Answer {
            status: response.status(),
            location: None,
            body: String::from_utf8(response.body().to_vec()).expect("text"),
            headers,
        };
        Answer { location: answer.header("location").map(str::to_owned), ..answer }
    }

    pub async fn get(&mut self, path: &str) -> Answer {
        self.send(Method::GET, path, &[]).await
    }

    /// Opens `path` and returns the state of the login it leads to.
    pub async fn begin(&mut self, path: &str) -> String {
        let location = self.get(path).await.location.expect("a redirect to the login page");
        location.strip_prefix("/.flareway/auth/login?state=").expect("login page").to_owned()
    }

    pub async fn submit(&mut self, state: &str, name: &str, password: &str) -> Answer {
        let form = [("state", state), ("username", name), ("password", password)];
        self.send(Method::POST, LOGIN_PATH, &form).await
    }
}

#[tokio::test]
async fn a_password_opens_a_session_that_signing_out_ends() {
    let mut browser = Browser::new(&guard(options(false)));
    let state = browser.begin("/files?sort=name").await;

    let page = browser.get(&format!("{LOGIN_PATH}?state={state}")).await;
    assert_eq!(page.status, StatusCode::OK);
    for needed in ["autocomplete=username", "autocomplete=current-password", "type=password", "relay.example"] {
        assert!(page.body.contains(needed), "{needed}");
    }
    assert!(!page.body.contains("email"), "no other method is configured");
    assert_eq!(page.header("cache-control"), Some("no-store"));

    for (name, password) in [("alice", "wrong"), ("bob", PASSWORD), ("alice", "")] {
        let refused = browser.submit(&state, name, password).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        assert!(refused.body.contains("Wrong name or password."));
    }
    assert!(!browser.cookies.iter().any(|(name, _)| name == SESSION_COOKIE));

    let signed_in = browser.submit(&state, "alice", PASSWORD).await;
    assert_eq!((signed_in.status, signed_in.location.as_deref()), (StatusCode::FOUND, Some("/files?sort=name")));
    assert_eq!(browser.get("/files?sort=name").await.status, StatusCode::ACCEPTED);
    assert_eq!(browser.submit(&state, "alice", PASSWORD).await.location.as_deref(), Some("/"), "used up");

    assert_eq!(browser.get(LOGOUT_PATH).await.status, StatusCode::OK);
    assert_eq!(browser.get("/").await.status, StatusCode::ACCEPTED, "opening the page alone signs nobody out");
    let session = browser.cookies.clone();
    assert_eq!(browser.send(Method::POST, LOGOUT_PATH, &[]).await.status, StatusCode::OK);
    assert_eq!(browser.cookies.len(), 0);
    browser.cookies = session;
    assert_eq!(browser.get("/").await.status, StatusCode::FOUND, "the old cookie is worthless");
}

#[tokio::test]
async fn a_login_form_only_works_in_the_browser_it_was_served_to() {
    let guard = guard(options(false));
    let mut victim = Browser::new(&guard);
    let mut attacker = Browser::new(&guard);
    let state = attacker.begin("/").await;
    assert_eq!(victim.submit(&state, "alice", PASSWORD).await.status, StatusCode::FORBIDDEN);
    victim.begin("/").await;
    assert_eq!(victim.submit(&state, "alice", PASSWORD).await.status, StatusCode::FORBIDDEN);
    assert!(!victim.cookies.iter().any(|(name, _)| name == SESSION_COOKIE));

    // A saved login address has no open login behind it, and starts over at the front page.
    for path in [LOGIN_PATH.to_owned(), format!("{LOGIN_PATH}?state=x")] {
        assert_eq!(victim.get(&path).await.location.as_deref(), Some("/"));
    }
}

#[tokio::test]
async fn guessing_is_slowed_down_per_address() {
    let guard = guard(options(false));
    let mut guesser = Browser::new(&guard);
    let state = guesser.begin("/").await;
    for _ in 0..5 {
        assert_eq!(guesser.submit(&state, "alice", "guess").await.status, StatusCode::UNAUTHORIZED);
    }
    // Why two: the first wait is one second, which a slow machine can outlast between the requests.
    let mut answers = Vec::new();
    for _ in 0..2 {
        answers.push(guesser.submit(&state, "alice", "guess").await);
    }
    let slowed = answers.iter().find(|answer| answer.status == StatusCode::TOO_MANY_REQUESTS).expect("slowed down");
    assert!(slowed.header("retry-after").is_some_and(|wait| wait.parse::<u64>().is_ok_and(|wait| wait >= 1)));
    assert!(slowed.body.contains("Too many attempts."));

    let mut other = Browser { address: "192.0.2.2", ..Browser::new(&guard) };
    let state = other.begin("/").await;
    assert_eq!(other.submit(&state, "alice", PASSWORD).await.status, StatusCode::FOUND);
}

/// An HTTP server that answers every request with the head it received.
async fn echo_origin() -> HttpOrigin {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address").to_string();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.expect("request head"));
            }
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", head.len());
            stream.write_all(&[reply.as_bytes(), &head].concat()).await.expect("reply");
        }
    });
    HttpOrigin::new(address.parse().expect("authority"))
}

#[tokio::test]
async fn basic_credentials_work_where_enabled_and_stop_at_the_connector() {
    let send = async |basic: bool, credentials: Option<&str>, agent: (&'static str, &'static str)| {
        let inner = Ingress::default().fallback(Service::Http(echo_origin().await));
        let sign_in = SignIn::new(relay_origin(), options(basic)).expect("sign-in");
        let front = Front::Relay("test-proof-secret-at-least-32-bytes".parse().expect("proof"));
        let guard = GuardedIngress::new(inner, front, relay_origin(), Some(sign_in), CarrierGuardConfig::default());
        let mut request = request("/dav", Method::GET, true);
        request.headers_mut().insert(agent.0, HeaderValue::from_static(agent.1));
        if let Some(credentials) = credentials {
            let value = format!("Basic {}", STANDARD.encode(credentials));
            request.headers_mut().insert(header::AUTHORIZATION, value.parse().expect("credentials"));
        }
        let response = call(guard, request, Exchange::Http).await;
        let headers = crate::service::user_headers::decode_user_headers(response.headers());
        let challenged = headers.iter().any(|(name, value)| name == "www-authenticate" && value.starts_with("Basic "));
        (response.status(), challenged, String::from_utf8_lossy(response.body()).to_lowercase())
    };
    let (client, browser) = (("accept", "*/*"), ("sec-fetch-mode", "navigate"));
    let right = format!("alice:{PASSWORD}");

    let (status, _, seen_by_origin) = send(true, Some(&right), client).await;
    assert_eq!(status, StatusCode::OK);
    assert!(seen_by_origin.starts_with("get /dav") && !seen_by_origin.contains("authorization"), "{seen_by_origin}");

    assert!(matches!(send(true, Some("alice:wrong"), client).await, (StatusCode::UNAUTHORIZED, true, _)));
    assert!(matches!(send(true, None, client).await, (StatusCode::UNAUTHORIZED, true, _)));
    assert!(matches!(send(true, None, browser).await, (StatusCode::FOUND, false, _)));
    assert!(matches!(send(false, Some(&right), client).await, (StatusCode::FOUND, false, _)));
}

#[tokio::test]
async fn a_login_offers_email_only_where_its_rules_apply() {
    let issuer = Arc::new(CarrierSigningKey::generate().expect("issuer"));
    let options =
        SignInOptions { email: Some(email(&["web@example.com"], &[])), token_issuer: Some(issuer), ..options(false) };
    let mut browser = Browser::new(&guard(options));

    let state = browser.begin("/").await;
    let link = format!("{LOGIN_EMAIL_PATH}?state={state}");
    assert!(browser.get(&format!("{LOGIN_PATH}?state={state}")).await.body.contains(&link));
    let broker = browser.get(&link).await.location.expect("redirect to the broker");
    assert!(broker.starts_with(AUTHORIZE_URL) && broker.contains(&state), "{broker}");

    let verifier = CodeVerifier::generate().expect("verifier");
    let state = browser.begin(&cli_start(&verifier, &Secret::random().expect("state"))).await;
    assert!(!browser.get(&format!("{LOGIN_PATH}?state={state}")).await.body.contains(LOGIN_EMAIL_PATH));
    let refused = browser.get(&format!("{LOGIN_EMAIL_PATH}?state={state}")).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

fn cli_start(verifier: &CodeVerifier, state: &Secret) -> String {
    format!("{CLI_START_PATH}?port=41234&challenge={}&state={}", verifier.challenge().as_str(), state.expose())
}

#[tokio::test]
async fn a_cli_login_by_password_opens_carrier_routes_without_a_worker() {
    let issuer = Arc::new(CarrierSigningKey::generate().expect("issuer"));
    let policy = effective_policy(None, Some(&issuer.public_key())).expect("policy");
    let sessions = SessionRegistry::new(policy, true);
    let sign_in = SignIn::new(relay_origin(), SignInOptions { token_issuer: Some(issuer), ..options(false) });
    let carrier = CarrierGuardConfig { sessions: Some(sessions), ..CarrierGuardConfig::default() };
    let guard = guard_with_sign_in(true, Some(sign_in.expect("sign-in")), carrier).without_worker();

    let mut browser = Browser::new(&guard);
    let verifier = CodeVerifier::generate().expect("verifier");
    let cli_state = Secret::random().expect("state");
    let state = browser.begin(&cli_start(&verifier, &cli_state)).await;
    let callback = browser.submit(&state, "alice", PASSWORD).await.location.expect("loopback redirect");
    let callback = Url::parse(&callback).expect("URL");
    assert_eq!((callback.host_str(), callback.port()), (Some("127.0.0.1"), Some(41234)));
    let parameter = |name| callback.query_pairs().find(|(key, _)| key == name).expect("parameter").1.into_owned();
    assert_eq!(parameter("state"), cli_state.expose());

    let mut exchange = request(CLI_EXCHANGE_PATH, Method::POST, false);
    exchange.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let code = CliExchangeRequest { code: parameter("code"), code_verifier: verifier.expose().to_owned() };
    *exchange.body_mut() = serde_json::to_vec(&code).expect("JSON").into();
    let grant = call(guard.clone(), exchange, Exchange::Http).await;
    let grant: CliExchangeResponse = serde_json::from_slice(grant.body()).expect("token");
    assert_eq!(grant.sub.as_str(), "alice");

    let open = async |headers: &[(&'static str, &str)]| {
        let mut carrier = request(SSH_PATH, Method::GET, false);
        for (name, value) in headers {
            carrier.headers_mut().insert(*name, value.parse().expect("header"));
        }
        call(guard.clone(), carrier, Exchange::Http).await.status()
    };
    // An admitted request gets as far as the missing WebSocket upgrade.
    assert_eq!(open(&[(CARRIER_TOKEN_HEADER, grant.token.expose())]).await, StatusCode::UPGRADE_REQUIRED);
    assert_eq!(open(&[]).await, StatusCode::FORBIDDEN);
    assert_eq!(open(&[(CARRIER_TOKEN_HEADER, "not.a.token")]).await, StatusCode::FORBIDDEN);
    // Only a Worker may vouch for an identity.
    assert_eq!(open(&[(CLIENT_SUB_HEADER, "alice"), (CLIENT_AUTH_HEADER, "token")]).await, StatusCode::FORBIDDEN);
}
