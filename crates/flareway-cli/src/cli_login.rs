//! Browser PKCE loopback login and single-flight carrier token acquisition.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use flareway_auth::carrier::{CarrierRoute, CarrierScope, CarrierToken, normalize_host_port};
use flareway_auth::pkce::{CliExchangeRequest, CliExchangeResponse, CodeVerifier, MIN_LOOPBACK_PORT};
use flareway_auth::{CLI_EXCHANGE_PATH, CLI_START_PATH, Secret};
use flareway_edge::carrier::{CarrierAuth, CarrierClient, CarrierSocket};
use http::Uri;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use url::Url;

use crate::auth_options::ClientAuthMode;
use crate::platform;
use crate::token_cache::{CachedToken, DEFAULT_EXPIRY_MARGIN_SECS, TokenCache};

// Why: matches broker pending-state TTL so interactive OTP entry has the same window as HTTP login.
pub const LOGIN_TIMEOUT: Duration = Duration::from_mins(10);
const CALLBACK_CONN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_REQUEST_BYTES: usize = 8 * 1024;
const MAX_EXCHANGE_RESPONSE_BYTES: usize = 16 * 1024;
const API_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

const SUCCESS_HTML: &str = "<!doctype html><meta charset=\"utf-8\"><title>Flareway signed in</title>\
<body style=\"font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem\">\
<h1>Signed in to flareway</h1><p>You may close this tab and return to your terminal.</p></body>";

pub type BrowserLauncher = Arc<dyn Fn(&Url) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct LoginOptions {
    pub scope: CarrierScope,
    pub open_browser: bool,
    pub timeout: Duration,
}

pub fn login_http_client() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("flareway/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .timeout(API_HTTP_TIMEOUT)
        .build()?)
}

fn default_browser_launcher() -> BrowserLauncher {
    Arc::new(|url| {
        if let Err(err) = open::that_detached(url.as_str()) {
            warn!(%err, "could not open a web browser automatically");
        }
    })
}

/// Runs the browser PKCE S256 loopback sign-in flow against `relay_origin`.
pub async fn perform_browser_login(
    relay_origin: &Url,
    options: LoginOptions,
    shutdown: CancellationToken,
) -> anyhow::Result<CachedToken> {
    let http = login_http_client()?;
    let launcher = default_browser_launcher();
    perform_login_with_launcher(&http, relay_origin, options, shutdown, launcher.as_ref()).await
}

/// Runs the browser PKCE flow using a caller-supplied HTTP client and URL launcher (testable offline).
pub async fn perform_login_with_launcher(
    http: &reqwest::Client,
    relay_origin: &Url,
    options: LoginOptions,
    shutdown: CancellationToken,
    launch: &(dyn Fn(&Url) + Send + Sync),
) -> anyhow::Result<CachedToken> {
    let raw_host = relay_origin.host_str().context("relay URL has no hostname")?;
    let host = normalize_host_port(raw_host, relay_origin.port())?;
    let verifier = CodeVerifier::generate()?;
    let cli_state = Secret::random()?;

    let listener = TcpListener::bind("127.0.0.1:0").await.context("binding loopback HTTP callback listener")?;
    let port = listener.local_addr().context("reading loopback callback port")?.port();
    anyhow::ensure!(port >= MIN_LOOPBACK_PORT, "ephemeral loopback port {port} is below {MIN_LOOPBACK_PORT}");

    let mut start_url = relay_origin.clone();
    start_url.set_path(CLI_START_PATH);
    start_url.set_query(None);
    start_url
        .query_pairs_mut()
        .append_pair("port", &port.to_string())
        .append_pair("challenge", verifier.challenge().as_str())
        .append_pair("state", cli_state.expose())
        .append_pair("scope", &options.scope.to_string());

    // Why: interactive sign-in prompt must reach the terminal at any log level while keeping SSH stdout clean.
    eprintln!("Open this URL to sign in with Cloudflare Email OTP:\n  {start_url}");
    if options.open_browser {
        launch(&start_url);
    }

    let code = await_loopback_code(&listener, &cli_state, options.timeout, shutdown.clone()).await?;
    exchange_cli_code(http, relay_origin, &host, &code, &verifier, shutdown).await
}

async fn await_loopback_code(
    listener: &TcpListener,
    cli_state: &Secret,
    timeout: Duration,
    shutdown: CancellationToken,
) -> anyhow::Result<Secret> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let accepted = tokio::select! {
            biased;
            () = shutdown.cancelled() => anyhow::bail!("login cancelled"),
            () = tokio::time::sleep_until(deadline) => anyhow::bail!("login timed out waiting for browser callback"),
            accepted = listener.accept() => accepted.context("accepting loopback callback connection")?,
        };
        let (stream, _peer) = accepted;
        match tokio::time::timeout(CALLBACK_CONN_TIMEOUT, handle_loopback_connection(stream, cli_state)).await {
            Ok(Ok(Some(code))) => return Ok(code),
            Ok(Ok(None)) => {}
            Ok(Err(err)) => debug!(%err, "loopback callback connection error"),
            Err(_) => debug!("loopback callback connection timed out"),
        }
    }
}

async fn handle_loopback_connection(mut stream: TcpStream, cli_state: &Secret) -> anyhow::Result<Option<Secret>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        let n = stream.read(&mut chunk).await.context("reading loopback callback request")?;
        if n == 0 {
            return Ok(None);
        }
        if buf.len() + n > MAX_HTTP_REQUEST_BYTES {
            write_http_response(&mut stream, "400 Bad Request", "text/plain; charset=utf-8", b"Request too large.\n")
                .await?;
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
    };
    let head = std::str::from_utf8(&buf[..head_end]).context("non-UTF-8 callback request head")?;
    let request_line = head.lines().next().context("empty callback request")?;
    let mut parts = request_line.split_ascii_whitespace();
    let (Some(method), Some(target), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        write_http_response(&mut stream, "400 Bad Request", "text/plain; charset=utf-8", b"Malformed request line.\n")
            .await?;
        return Ok(None);
    };
    if method != "GET" || !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        write_http_response(&mut stream, "404 Not Found", "text/plain; charset=utf-8", b"Not found.\n").await?;
        return Ok(None);
    }
    let Ok(parsed) = Url::parse(&format!("http://127.0.0.1{target}")) else {
        write_http_response(&mut stream, "400 Bad Request", "text/plain; charset=utf-8", b"Invalid callback URL.\n")
            .await?;
        return Ok(None);
    };
    if parsed.path() != "/callback" {
        write_http_response(&mut stream, "404 Not Found", "text/plain; charset=utf-8", b"Not found.\n").await?;
        return Ok(None);
    }
    let Some(code) = extract_callback_code(&parsed, cli_state) else {
        write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            b"Invalid or stale login callback.\n",
        )
        .await?;
        return Ok(None);
    };

    write_http_response(&mut stream, "200 OK", "text/html; charset=utf-8", SUCCESS_HTML.as_bytes()).await?;
    Ok(Some(code))
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn extract_callback_code(url: &Url, expected_state: &Secret) -> Option<Secret> {
    let mut code_value = None;
    let mut state_value = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "code" if code_value.is_none() => code_value = Some(value.into_owned()),
            "state" if state_value.is_none() => state_value = Some(value.into_owned()),
            "code" | "state" => return None,
            _ => {}
        }
    }
    let state = state_value?;
    if !expected_state.matches(&state) {
        return None;
    }
    let raw_code = code_value?;
    Secret::nonce(&raw_code).ok()
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> anyhow::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn exchange_cli_code(
    http: &reqwest::Client,
    relay_origin: &Url,
    host: &str,
    code: &Secret,
    verifier: &CodeVerifier,
    shutdown: CancellationToken,
) -> anyhow::Result<CachedToken> {
    let mut exchange_url = relay_origin.clone();
    exchange_url.set_path(CLI_EXCHANGE_PATH);
    exchange_url.set_query(None);
    let payload = serde_json::to_vec(&CliExchangeRequest {
        code: code.expose().to_owned(),
        code_verifier: verifier.expose().to_owned(),
    })
    .context("serializing CLI exchange request")?;
    let response = tokio::select! {
        biased;
        () = shutdown.cancelled() => anyhow::bail!("login cancelled"),
        resp = http
            .post(exchange_url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(payload)
            .send() => resp.context("exchanging CLI login code for token")?,
    };
    let status = response.status();
    if !status.is_success() {
        anyhow::bail!("CLI token exchange failed with HTTP {}", status.as_u16());
    }
    let bytes = read_bounded_reqwest(response, MAX_EXCHANGE_RESPONSE_BYTES).await?;
    let parsed: CliExchangeResponse = serde_json::from_slice(&bytes).context("parsing CLI token exchange response")?;
    anyhow::ensure!(
        parsed.exp > 0 && !parsed.scopes.is_empty(),
        "CLI token exchange returned an empty or invalid token claim set"
    );
    Ok(CachedToken {
        host: host.to_owned(),
        sub: parsed.sub,
        exp: parsed.exp,
        scopes: parsed.scopes,
        token: parsed.token,
    })
}

async fn read_bounded_reqwest(mut response: reqwest::Response, limit: usize) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.context("reading CLI exchange response body")? {
        anyhow::ensure!(
            chunk.len() <= limit.saturating_sub(bytes.len()),
            "CLI exchange response exceeded maximum size"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Resolves and renews carrier credentials across static secrets/keys, cached tokens and interactive OTP login.
#[derive(Clone)]
pub struct CarrierAuthProvider {
    http: reqwest::Client,
    cache: TokenCache,
    host: String,
    relay_origin: Url,
    route: Option<CarrierRoute>,
    mode: ClientAuthMode,
    open_browser: bool,
    timeout: Duration,
    launch: BrowserLauncher,
    refresh_lock: Arc<Mutex<()>>,
}

impl CarrierAuthProvider {
    pub fn from_state_dir(target: &Uri, mode: ClientAuthMode, open_browser: bool) -> anyhow::Result<Self> {
        anyhow::ensure!(target.scheme_str() == Some("https"), "carrier URL {target} must use https://");
        let authority = target.authority().context("carrier URL has no host")?;
        let host = normalize_host_port(authority.host(), authority.port_u16())?;
        let relay_origin = Url::parse(&format!("https://{host}/")).context("constructing relay origin URL")?;
        let cache = TokenCache::open(&platform::state_root()?);
        let http = login_http_client()?;
        let route = CarrierRoute::from_path(target.path());
        Self::new_with_launcher(http, cache, relay_origin, route, mode, open_browser, default_browser_launcher())
    }

    pub fn new_with_launcher(
        http: reqwest::Client,
        cache: TokenCache,
        relay_origin: Url,
        route: Option<CarrierRoute>,
        mode: ClientAuthMode,
        open_browser: bool,
        launch: BrowserLauncher,
    ) -> anyhow::Result<Self> {
        let raw_host = relay_origin.host_str().context("relay URL has no host")?;
        let host = normalize_host_port(raw_host, relay_origin.port())?;
        Ok(Self {
            http,
            cache,
            host,
            relay_origin,
            route,
            mode,
            open_browser,
            timeout: LOGIN_TIMEOUT,
            launch,
            refresh_lock: Arc::new(Mutex::new(())),
        })
    }

    pub async fn initial_auth(&self, shutdown: CancellationToken) -> anyhow::Result<CarrierAuth> {
        match &self.mode {
            ClientAuthMode::Static(auth) => Ok(auth.clone()),
            ClientAuthMode::CachedOrAnonymous => {
                let now = unix_seconds()?;
                if let Some(entry) = self.cache.load_valid(&self.host, self.route.as_ref(), now, 0)? {
                    return Ok(CarrierAuth::Token(entry.token));
                }
                Ok(CarrierAuth::None)
            }
            ClientAuthMode::InteractiveLogin => {
                let _guard = self.refresh_lock.lock().await;
                let now = unix_seconds()?;
                if let Some(entry) =
                    self.cache.load_valid(&self.host, self.route.as_ref(), now, DEFAULT_EXPIRY_MARGIN_SECS)?
                {
                    return Ok(CarrierAuth::Token(entry.token));
                }
                let fresh = self.run_and_cache_login(shutdown).await?;
                Ok(CarrierAuth::Token(fresh.token))
            }
        }
    }

    /// Re-authenticates once via browser login when an interactive `--login` token is rejected by the relay.
    pub async fn refresh_after_rejection(
        &self,
        failed: &CarrierToken,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Option<CarrierAuth>> {
        if !matches!(self.mode, ClientAuthMode::InteractiveLogin) {
            return Ok(None);
        }
        let _guard = self.refresh_lock.lock().await;
        let now = unix_seconds()?;
        if let Some(existing) =
            self.cache.load_valid(&self.host, self.route.as_ref(), now, DEFAULT_EXPIRY_MARGIN_SECS)?
            && existing.token.expose() != failed.expose()
        {
            return Ok(Some(CarrierAuth::Token(existing.token)));
        }
        let _ = self.cache.remove_if_matches(&self.host, failed)?;
        let fresh = self.run_and_cache_login(shutdown).await?;
        Ok(Some(CarrierAuth::Token(fresh.token)))
    }

    /// Connects a carrier socket using the resolved credential, retrying once if an interactive `--login` token is rejected.
    pub async fn connect_carrier(
        &self,
        client: &CarrierClient,
        url: &Uri,
        shutdown: CancellationToken,
    ) -> anyhow::Result<CarrierSocket> {
        self.connect_carrier_with_subprotocol(client, url, None, shutdown).await
    }

    /// Connects a carrier socket with an optional WebSocket subprotocol and single-flight `--login` retry.
    pub async fn connect_carrier_with_subprotocol(
        &self,
        client: &CarrierClient,
        url: &Uri,
        subprotocol: Option<&str>,
        shutdown: CancellationToken,
    ) -> anyhow::Result<CarrierSocket> {
        let auth = self.initial_auth(shutdown.clone()).await?;
        match client.connect_with_auth_and_subprotocol(url, &auth, subprotocol).await {
            Ok(socket) => Ok(socket),
            Err(err) if err.is_auth_rejected() => {
                if let CarrierAuth::Token(failed) = &auth
                    && let Some(refreshed) = self.refresh_after_rejection(failed, shutdown).await?
                {
                    return client
                        .connect_with_auth_and_subprotocol(url, &refreshed, subprotocol)
                        .await
                        .with_context(|| format!("connecting to {url}"));
                }
                Err(err).with_context(|| format!("connecting to {url}"))
            }
            Err(err) => Err(err).with_context(|| format!("connecting to {url}")),
        }
    }

    async fn run_and_cache_login(&self, shutdown: CancellationToken) -> anyhow::Result<CachedToken> {
        let entry = perform_login_with_launcher(
            &self.http,
            &self.relay_origin,
            LoginOptions { scope: CarrierScope::All, open_browser: self.open_browser, timeout: self.timeout },
            shutdown,
            self.launch.as_ref(),
        )
        .await?;
        self.cache.save(&entry)?;
        Ok(entry)
    }
}

pub fn unix_seconds() -> anyhow::Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH).context("system clock predates the Unix epoch")?.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flareway_auth::pkce::CodeChallenge;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn start_mock_exchange_server(
        expected_verifier: Arc<Mutex<Option<String>>>,
        counter: Arc<AtomicUsize>,
    ) -> Url {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("mock server");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let expected_verifier = Arc::clone(&expected_verifier);
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    while let Ok(n) = stream.read(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = find_header_end(&buf) {
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            let content_len = head
                                .lines()
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                                })
                                .unwrap_or(0);
                            while buf.len() < pos + 4 + content_len {
                                let Ok(m) = stream.read(&mut tmp).await else { return };
                                if m == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&tmp[..m]);
                            }
                            let body_bytes = &buf[pos + 4..];
                            let req: CliExchangeRequest = serde_json::from_slice(body_bytes).expect("exchange json");
                            let verifier: CodeVerifier = req.code_verifier.parse().expect("valid verifier");
                            let challenge = verifier.challenge();
                            if let Some(expected) = expected_verifier.lock().await.as_deref() {
                                assert_eq!(challenge, expected.parse::<CodeChallenge>().expect("challenge"));
                            }
                            let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                            let resp = CliExchangeResponse {
                                token: format!("header.payload.{n:08}").parse().expect("token"),
                                sub: "alice@example.com".parse().expect("sub"),
                                exp: unix_seconds().expect("now") + 3600,
                                scopes: vec![CarrierScope::All],
                            };
                            let json = serde_json::to_vec(&resp).expect("resp json");
                            let _ = write_http_response(&mut stream, "200 OK", "application/json", &json).await;
                            break;
                        }
                    }
                });
            }
        });
        Url::parse(&format!("http://127.0.0.1:{port}/")).expect("mock url")
    }

    #[tokio::test]
    async fn loopback_login_tolerates_noise_verifies_pkce_and_exchanges_token() {
        let expected_challenge = Arc::new(Mutex::new(None));
        let calls = Arc::new(AtomicUsize::new(0));
        let origin = start_mock_exchange_server(Arc::clone(&expected_challenge), Arc::clone(&calls)).await;
        let challenge_holder = Arc::clone(&expected_challenge);

        let entry = perform_login_with_launcher(
            &login_http_client().expect("http"),
            &origin,
            LoginOptions { scope: CarrierScope::Tcp("pg".into()), open_browser: true, timeout: Duration::from_secs(5) },
            CancellationToken::new(),
            &move |start_url| {
                let start_url = start_url.clone();
                let challenge_holder = Arc::clone(&challenge_holder);
                tokio::spawn(async move {
                    let port: u16 = start_url
                        .query_pairs()
                        .find_map(|(k, v)| (k == "port").then(|| v.parse().ok())?)
                        .expect("port");
                    let challenge = start_url
                        .query_pairs()
                        .find_map(|(k, v)| (k == "challenge").then(|| v.into_owned()))
                        .expect("challenge");
                    let state = start_url
                        .query_pairs()
                        .find_map(|(k, v)| (k == "state").then(|| v.into_owned()))
                        .expect("state");
                    *challenge_holder.lock().await = Some(challenge);

                    let client = reqwest::Client::new();
                    let favicon = client.get(format!("http://127.0.0.1:{port}/favicon.ico")).send().await.expect("fav");
                    assert_eq!(favicon.status().as_u16(), 404);

                    let bad_state = client
                        .get(format!("http://127.0.0.1:{port}/callback?code=abc&state=wrong-state-value-1234567890"))
                        .send()
                        .await
                        .expect("bad state");
                    assert_eq!(bad_state.status().as_u16(), 400);

                    let code = Secret::random().expect("code");
                    let ok = client
                        .get(format!("http://127.0.0.1:{port}/callback?code={}&state={state}", code.expose()))
                        .send()
                        .await
                        .expect("valid callback");
                    assert_eq!(ok.status().as_u16(), 200);
                    assert!(ok.text().await.expect("html").contains("Signed in to flareway"));
                });
            },
        )
        .await
        .expect("login ok");

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(entry.sub.as_str(), "alice@example.com");
        assert_eq!(entry.token.expose(), "header.payload.00000001");
    }

    #[tokio::test]
    async fn single_flight_refresh_executes_one_browser_login_for_concurrent_rejections() {
        let expected_challenge = Arc::new(Mutex::new(None));
        let exchange_calls = Arc::new(AtomicUsize::new(0));
        let launch_calls = Arc::new(AtomicUsize::new(0));
        let origin = start_mock_exchange_server(expected_challenge, Arc::clone(&exchange_calls)).await;

        let dir = tempfile::tempdir().expect("tempdir");
        let cache = TokenCache::open(dir.path());
        let stale: CarrierToken = "stale.payload.signature".parse().expect("stale");
        let host = format!("127.0.0.1:{}", origin.port().expect("port"));
        cache
            .save(&CachedToken {
                host: host.clone(),
                sub: "alice@example.com".parse().expect("sub"),
                exp: unix_seconds().expect("now") + 3600,
                scopes: vec![CarrierScope::All],
                token: stale.clone(),
            })
            .expect("seed cache");

        let launches_ref = Arc::clone(&launch_calls);
        let launcher: BrowserLauncher = Arc::new(move |start_url| {
            launches_ref.fetch_add(1, Ordering::SeqCst);
            let start_url = start_url.clone();
            tokio::spawn(async move {
                // Delay briefly so both callers contend cleanly under the single-flight lock.
                tokio::time::sleep(Duration::from_millis(40)).await;
                let port: u16 =
                    start_url.query_pairs().find_map(|(k, v)| (k == "port").then(|| v.parse().ok())?).expect("port");
                let cli_state =
                    start_url.query_pairs().find_map(|(k, v)| (k == "state").then(|| v.into_owned())).expect("state");
                let code = Secret::random().expect("code");
                let _ = reqwest::Client::new()
                    .get(format!("http://127.0.0.1:{port}/callback?code={}&state={cli_state}", code.expose()))
                    .send()
                    .await;
            });
        });

        let provider = CarrierAuthProvider::new_with_launcher(
            login_http_client().expect("http"),
            cache.clone(),
            origin,
            Some(CarrierRoute::Tcp("pg".into())),
            ClientAuthMode::InteractiveLogin,
            true,
            launcher,
        )
        .expect("provider");

        // CachedOrAnonymous and Static never trigger interactive login on rejection.
        let (a, b) = tokio::join!(
            provider.refresh_after_rejection(&stale, CancellationToken::new()),
            provider.refresh_after_rejection(&stale, CancellationToken::new()),
        );
        let (Some(CarrierAuth::Token(t1)), Some(CarrierAuth::Token(t2))) = (a.expect("a ok"), b.expect("b ok")) else {
            panic!("expected renewed tokens");
        };
        assert_eq!(t1.expose(), "header.payload.00000001");
        assert_eq!(t2.expose(), "header.payload.00000001");
        assert_eq!(launch_calls.load(Ordering::SeqCst), 1);
        assert_eq!(exchange_calls.load(Ordering::SeqCst), 1);
    }
}
