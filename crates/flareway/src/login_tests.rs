use std::collections::BTreeMap;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use flareway_auth::pkce::CodeChallenge;
use tokio_util::task::AbortOnDropHandle;

use super::*;
use crate::error::Error;

// Why: loopback IO finishes in milliseconds; reaching this means a hang.
const DEADLINE: Duration = Duration::from_secs(20);
const GRANT: &str =
    r#"{"token":"header.payload.fresh","sub":"alice@example.com","exp":4102444800,"scopes":["tcp:pg"]}"#;

async fn bounded<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, work).await.expect("finished before the deadline")
}

/// A relay's token exchange endpoint giving one fixed answer.
struct Exchange {
    url: Url,
    requests: Arc<StdMutex<Vec<CliExchangeRequest>>>,
    _server: AbortOnDropHandle<()>,
}

impl Exchange {
    async fn answering(status: u16, body: &str) -> Self {
        let body = body.to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}/ignored/path?query", listener.local_addr().expect("address"));
        let requests = Arc::<StdMutex<Vec<_>>>::default();
        let seen = Arc::clone(&requests);
        let server = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.expect("request head"));
                }
                let head = String::from_utf8(head).expect("ASCII head").to_ascii_lowercase();
                assert!(head.starts_with("post /.flareway/auth/cli/exchange http/1.1\r\n"), "{head}");
                let length = head.split("content-length: ").nth(1).expect("length").lines().next().expect("line");
                let mut request = vec![0; length.parse().expect("length")];
                stream.read_exact(&mut request).await.expect("body");
                seen.lock().expect("lock").push(serde_json::from_slice(&request).expect("exchange request"));
                let reply = format!(
                    "HTTP/1.1 {status} Reply\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await.expect("reply");
                // Why: the side that closes first blocks its port pair for a while. Windows may give the client's next
                // connection the same port, and that connection then hangs.
                let _ = stream.read(&mut [0]).await;
            }
        });
        Self { url: url.parse().expect("URL"), requests, _server: AbortOnDropHandle::new(server) }
    }

    fn requests(&self) -> Vec<CliExchangeRequest> {
        self.requests.lock().expect("lock").clone()
    }
}

fn query(url: &Url) -> BTreeMap<String, String> {
    url.query_pairs().into_owned().collect()
}

async fn visit(port: &str, path: &str) -> (u16, String) {
    let http = flareway_auth::http_client_builder().expect("backend").no_proxy().build().expect("client");
    let response = http.get(format!("http://127.0.0.1:{port}{path}")).send().await.expect("loopback answer");
    (response.status().as_u16(), response.text().await.expect("text"))
}

/// A launcher whose browser completes every sign-in, counting them.
fn signing_in(launches: &Arc<AtomicUsize>) -> impl Fn(&Url) + Send + Sync + 'static {
    let launches = Arc::clone(launches);
    move |url| {
        launches.fetch_add(1, Ordering::SeqCst);
        let start = query(url);
        tokio::spawn(async move {
            let code = Secret::random().expect("code");
            visit(&start["port"], &format!("/callback?code={}&state={}", code.expose(), start["state"])).await;
        });
    }
}

#[tokio::test]
async fn sign_in_refuses_other_callbacks_and_exchanges_the_code_with_its_pkce_verifier() {
    let relay = Exchange::answering(200, GRANT).await;
    let code = Secret::random().expect("code");
    let (opened, opened_rx) = std::sync::mpsc::channel();
    let browser_code = code.clone();
    let login = BrowserLogin::new(&relay.url, move |url| {
        let start = query(url);
        assert_eq!(url.path(), "/.flareway/auth/cli/start");
        opened.send(start.clone()).expect("test runs");
        let code = browser_code.clone();
        tokio::spawn(async move {
            let (port, state, code) = (&start["port"], &start["state"], code.expose());
            let other_state = Secret::random().expect("state");
            assert_eq!(visit(port, "/favicon.ico").await.0, 404);
            for refused in [
                format!("/callback?code={code}&state={}", other_state.expose()),
                format!("/callback?code={code}"),
                format!("/callback?state={state}"),
                format!("/callback?code={code}&state={state}&state={state}"),
                format!("/callback?code=short&state={state}"),
                format!("/callback?code={code}&state={state}&padding={}", "x".repeat(9000)),
            ] {
                assert_eq!(visit(port, &refused).await.0, 400, "{refused}");
            }
            let (status, page) = visit(port, &format!("/callback?code={code}&state={state}")).await;
            assert_eq!(status, 200);
            assert!(page.contains("Signed in to flareway"));
        });
    })
    .expect("login");

    let scope = CarrierScope::Tcp("pg".into());
    let token = bounded(login.sign_in(&scope, CancellationToken::new())).await.expect("signed in");
    assert_eq!(token.token.expose(), "header.payload.fresh");
    assert_eq!(token.sub.as_str(), "alice@example.com");
    assert_eq!(token.exp, 4_102_444_800);
    assert_eq!(token.scopes, [scope]);
    assert_eq!(token.host, login.host());
    assert!(format!("{token:?}").contains("[redacted]") && !format!("{token:?}").contains("header.payload"));

    let start = opened_rx.try_recv().expect("browser opened");
    assert_eq!(start["scope"], "tcp:pg");
    let requests = relay.requests();
    assert_eq!(requests.len(), 1, "a refused callback must not reach the exchange");
    assert_eq!(requests[0].code, code.expose());
    let challenge: CodeChallenge = start["challenge"].parse().expect("challenge");
    assert!(challenge.matches_verifier(&requests[0].code_verifier.parse().expect("verifier")));
}

#[tokio::test]
async fn sign_in_with_only_a_wrong_state_times_out_without_an_exchange() {
    let relay = Exchange::answering(200, GRANT).await;
    let login = BrowserLogin::new(&relay.url, |url| {
        let start = query(url);
        tokio::spawn(async move {
            let (code, state) = (Secret::random().expect("code"), Secret::random().expect("state"));
            let path = format!("/callback?code={}&state={}", code.expose(), state.expose());
            assert_eq!(visit(&start["port"], &path).await.0, 400);
        });
    })
    .expect("login")
    .timeout(Duration::from_millis(500));
    let outcome = bounded(login.sign_in(&CarrierScope::All, CancellationToken::new())).await;
    assert!(matches!(outcome, Err(Error::Login(LoginError::TimedOut))), "{outcome:?}");
    assert!(relay.requests().is_empty());
}

#[tokio::test]
async fn cancelling_ends_a_sign_in_waiting_for_the_browser() {
    let shutdown = CancellationToken::new();
    let cancel = shutdown.clone();
    let relay = "https://box.example.workers.dev".parse().expect("URL");
    let login = BrowserLogin::new(&relay, move |_| cancel.cancel()).expect("login");
    let outcome = bounded(login.sign_in(&CarrierScope::All, shutdown)).await;
    assert!(matches!(outcome, Err(Error::Login(LoginError::Cancelled))), "{outcome:?}");
}

#[tokio::test]
async fn rejected_exchanges_fail_without_quoting_the_response() {
    let oversized = format!("{GRANT}{}", " ".repeat(17 * 1024));
    for (status, body, expected) in [
        (403, "secret-body", "HTTP 403"),
        (302, "secret-body", "HTTP 302"),
        (200, r#"{"token":"header.payload.secret-body","sub":"a","exp":"secret-body","scopes":["*"]}"#, "invalid JSON"),
        (200, r#"{"token":"header.payload.secret-body","sub":"a","exp":9,"scopes":[]}"#, "invalid token claim set"),
        (200, oversized.as_str(), "maximum size"),
    ] {
        let relay = Exchange::answering(status, body).await;
        let login = BrowserLogin::new(&relay.url, signing_in(&Arc::default())).expect("login");
        let err = bounded(login.sign_in(&CarrierScope::All, CancellationToken::new())).await.expect_err("rejected");
        assert!(err.to_string().contains(expected), "{err}");
        assert!(!format!("{err:?} {err}").contains("secret-body"), "{err:?}");
    }
}

#[test]
fn only_tls_or_loopback_relays_may_receive_login_codes() {
    let login = |url: &str| BrowserLogin::new(&url.parse().expect("URL"), |_| {});
    for (url, host) in [
        ("https://BOX.example.workers.dev/path", "box.example.workers.dev"),
        ("https://[::1]:8443/", "[::1]:8443"),
        ("http://127.0.0.1:8080/", "127.0.0.1:8080"),
    ] {
        assert_eq!(login(url).expect(url).host(), host);
    }
    for url in [
        "http://box.example.workers.dev/",
        "http://localhost:8080/",
        "http://192.0.2.1/",
        "https://user@box.example.workers.dev/",
        "ftp://127.0.0.1/",
        "data:text/plain,x",
    ] {
        assert!(matches!(login(url).map(drop), Err(Error::Login(LoginError::InvalidRelay))), "{url}");
    }
}

#[derive(Clone, Default)]
struct MemoryTokens(Arc<StdMutex<BTreeMap<String, LoginToken>>>);

impl TokenStore for MemoryTokens {
    fn load(&self, host: &str) -> Result<Option<LoginToken>, TokenStoreError> {
        Ok(self.0.lock().expect("lock").get(host).cloned())
    }

    fn save(&self, token: &LoginToken) -> Result<(), TokenStoreError> {
        self.0.lock().expect("lock").insert(token.host.clone(), token.clone());
        Ok(())
    }

    fn remove(&self, host: &str, rejected: &CarrierToken) -> Result<(), TokenStoreError> {
        self.0.lock().expect("lock").retain(|saved, token| saved != host || token.token.expose() != rejected.expose());
        Ok(())
    }
}

fn login_token(host: &str, exp: u64) -> LoginToken {
    LoginToken {
        host: host.into(),
        sub: "alice@example.com".parse().expect("subject"),
        exp,
        scopes: vec![CarrierScope::Tcp("pg".into())],
        token: "header.payload.saved".parse().expect("token"),
    }
}

#[test]
fn a_token_permits_only_its_host_and_routes_until_it_expires() {
    let token = login_token("BOX.example.workers.dev:443", 2_000);
    let pg = CarrierRoute::Tcp("pg".into());
    for (host, route, now, permitted) in [
        ("box.example.workers.dev", Some(&pg), 1_939, true),
        ("box.example.workers.dev", None, 1_939, true),
        ("box.example.workers.dev", Some(&pg), 1_940, false),
        ("box.example.workers.dev", Some(&CarrierRoute::Ssh), 1_000, false),
        ("other.example.workers.dev", Some(&pg), 1_000, false),
    ] {
        assert_eq!(token.permits(host, route, now, 60), permitted, "{host} {route:?} {now}");
    }
}

#[tokio::test]
async fn a_token_source_reuses_saved_tokens_and_signs_in_once_for_concurrent_rejections() {
    let relay = Exchange::answering(200, GRANT).await;
    let launches = Arc::new(AtomicUsize::new(0));
    let login = BrowserLogin::new(&relay.url, signing_in(&launches)).expect("login");
    let tokens = MemoryTokens::default();
    let saved = login_token(login.host(), unix_seconds().expect("clock") + 3_600);
    let source = TokenSource::new(login, tokens.clone());
    let pg = CarrierRoute::Tcp("pg".into());
    let stop = CancellationToken::new;

    assert!(source.saved(Some(&pg)).expect("load").is_none());
    tokens.save(&saved).expect("save");
    assert_eq!(source.saved(Some(&pg)).expect("load").expect("saved").expose(), "header.payload.saved");
    assert!(source.saved(Some(&CarrierRoute::Ssh)).expect("load").is_none());
    assert_eq!(bounded(source.token(Some(&pg), stop())).await.expect("token").expose(), "header.payload.saved");
    assert_eq!(launches.load(Ordering::SeqCst), 0);

    let other = source.clone();
    let (a, b) = bounded(async {
        tokio::join!(source.renew(Some(&pg), &saved.token, stop()), other.renew(Some(&pg), &saved.token, stop()))
    })
    .await;
    assert_eq!(a.expect("renewed").expose(), "header.payload.fresh");
    assert_eq!(b.expect("renewed").expose(), "header.payload.fresh");
    assert_eq!(launches.load(Ordering::SeqCst), 1);
    assert_eq!(source.saved(Some(&pg)).expect("load").expect("saved").expose(), "header.payload.fresh");
}
