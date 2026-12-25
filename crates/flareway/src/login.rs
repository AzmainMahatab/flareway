//! Browser login for SSH and TCP routes, yielding short-lived carrier tokens.
//!
//! [`BrowserLogin`] runs one PKCE (RFC 7636 `S256`) sign-in through a loopback callback. [`TokenSource`] adds a
//! caller-provided [`TokenStore`] so that a saved token is reused and concurrent callers share one sign-in.

use std::error::Error as StdError;
use std::sync::Arc;
use std::time::{Duration, SystemTime, SystemTimeError, UNIX_EPOCH};

use flareway_auth::carrier::{
    CarrierRoute, CarrierScope, CarrierToken, Subject, normalize_authority, normalize_host_port,
};
use flareway_auth::pkce::{CliExchangeRequest, CliExchangeResponse, CodeVerifier, MIN_LOOPBACK_PORT};
use flareway_auth::{CLI_EXCHANGE_PATH, CLI_START_PATH, Secret};
use reqwest::{StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::error::Category;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::debug;
use url::{Host, Url};

use crate::error::Result;

// Why: matches broker pending-state TTL so interactive OTP entry has the same window as HTTP login.
pub const LOGIN_TIMEOUT: Duration = Duration::from_mins(10);
// Why: renew tokens slightly ahead of exact expiry so SSH/TCP upgrades do not race boundary seconds.
const EXPIRY_MARGIN_SECS: u64 = 60;
// Why: a browser sends its small callback request at once; a stalled connection must not block the real callback.
const CALLBACK_CONN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CALLBACK_REQUEST_BYTES: usize = 8 * 1024;
const MAX_EXCHANGE_RESPONSE_BYTES: usize = 16 * 1024;
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

const PLAIN_TEXT: &str = "text/plain; charset=utf-8";
const SUCCESS_HTML: &str = "<!doctype html><meta charset=\"utf-8\"><title>Flareway signed in</title>\
<body style=\"font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem\">\
<h1>Signed in to flareway</h1><p>You may close this tab and return to your terminal.</p></body>";

/// Why a browser login or its token storage failed. No variant carries a login code, verifier or token.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("relay URL must be https://host[:port] without user information (http:// only for a loopback address)")]
    InvalidRelay,
    #[error("binding the loopback login callback failed: {0}")]
    Listener(#[source] std::io::Error),
    #[error("loopback callback port {0} is below {MIN_LOOPBACK_PORT}")]
    PrivilegedPort(u16),
    #[error("accepting the loopback login callback failed: {0}")]
    Callback(#[source] std::io::Error),
    #[error("login cancelled")]
    Cancelled,
    #[error("login timed out waiting for browser callback")]
    TimedOut,
    #[error("exchanging the login code for a token failed: {0}")]
    Exchange(#[source] reqwest::Error),
    #[error("CLI token exchange failed with HTTP {}", .0.as_u16())]
    Refused(StatusCode),
    #[error("CLI token exchange response exceeded maximum size")]
    ResponseTooLarge,
    // Why: the parser's own message may quote the response, which holds the token.
    #[error("CLI token exchange returned invalid JSON ({category:?} error at line {line}, column {column})")]
    InvalidResponse { category: Category, line: usize, column: usize },
    #[error("CLI token exchange returned an empty or invalid token claim set")]
    InvalidClaims,
    #[error("system clock predates the Unix epoch")]
    Clock(#[from] SystemTimeError),
    #[error("token store failed: {0}")]
    Store(#[source] TokenStoreError),
}

/// Failure of a [`TokenStore`], whatever it is built on.
pub type TokenStoreError = Box<dyn StdError + Send + Sync>;

/// A carrier token obtained by login, with the claims needed to decide whether it is still useful.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginToken {
    /// Relay `host[:port]`, normalized.
    pub host: String,
    pub sub: Subject,
    /// Expiry in Unix seconds.
    pub exp: u64,
    pub scopes: Vec<CarrierScope>,
    pub token: CarrierToken,
}

impl LoginToken {
    /// Whether the token is for `host`, covers `route`, and stays valid for more than `margin_secs` after `unix_secs`.
    #[must_use]
    pub fn permits(&self, host: &str, route: Option<&CarrierRoute>, unix_secs: u64, margin_secs: u64) -> bool {
        let Ok(expected) = normalize_authority(host) else { return false };
        let Ok(actual) = normalize_authority(&self.host) else { return false };
        if actual != expected || self.exp <= unix_secs.saturating_add(margin_secs) {
            return false;
        }
        route.is_none_or(|route| self.scopes.iter().any(|scope| scope.matches_route(route)))
    }
}

/// Where login tokens are kept between uses, at most one per relay host. Tokens are credentials: store them privately.
pub trait TokenStore: Send + Sync {
    /// The token saved for `host`, whether or not it is still valid.
    fn load(&self, host: &str) -> Result<Option<LoginToken>, TokenStoreError>;
    /// Saves `token` for its host, replacing any other.
    fn save(&self, token: &LoginToken) -> Result<(), TokenStoreError>;
    /// Removes the token saved for `host` if it still is `rejected`, so that a newer one survives.
    fn remove(&self, host: &str, rejected: &CarrierToken) -> Result<(), TokenStoreError>;
}

type Launch = dyn Fn(&Url) + Send + Sync;

/// Browser sign-in to one tunnel, by whichever methods it offers.
#[derive(Clone)]
pub struct BrowserLogin {
    http: reqwest::Client,
    relay: Url,
    host: String,
    timeout: Duration,
    launch: Arc<Launch>,
}

impl BrowserLogin {
    /// Prepares sign-in to the relay at `relay`, whose path and query are ignored.
    ///
    /// `launch` is called once per sign-in with the URL the user must open, in a browser on this machine. It should
    /// return promptly. The URL holds that sign-in's state value, so show it to the user but keep it out of logs.
    pub fn new(relay: &Url, launch: impl Fn(&Url) + Send + Sync + 'static) -> Result<Self> {
        if !is_trusted_origin(relay) {
            return Err(LoginError::InvalidRelay.into());
        }
        let host = normalize_host_port(relay.host_str().ok_or(LoginError::InvalidRelay)?, relay.port())?;
        let http = flareway_auth::http_client_builder()?
            .user_agent(concat!("flareway/", env!("CARGO_PKG_VERSION")))
            // Why: a redirect could send the login code and its verifier to another host.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(EXCHANGE_TIMEOUT)
            .build()?;
        Ok(Self { http, relay: relay.clone(), host, timeout: LOGIN_TIMEOUT, launch: Arc::new(launch) })
    }

    /// Limits how long a sign-in waits for the browser; defaults to [`LOGIN_TIMEOUT`].
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The relay's normalized `host[:port]`, which keys its token in a [`TokenStore`].
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Has the user sign in and returns a token limited to `scope`.
    pub async fn sign_in(&self, scope: &CarrierScope, shutdown: CancellationToken) -> Result<LoginToken> {
        let verifier = CodeVerifier::generate()?;
        let state = Secret::random()?;
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(LoginError::Listener)?;
        let port = listener.local_addr().map_err(LoginError::Listener)?.port();
        if port < MIN_LOOPBACK_PORT {
            return Err(LoginError::PrivilegedPort(port).into());
        }

        let mut start_url = self.endpoint(CLI_START_PATH);
        start_url
            .query_pairs_mut()
            .append_pair("port", &port.to_string())
            .append_pair("challenge", verifier.challenge().as_str())
            .append_pair("state", state.expose())
            .append_pair("scope", &scope.to_string());
        (self.launch)(&start_url);

        let code = await_code(&listener, &state, self.timeout, &shutdown).await?;
        tokio::select! {
            biased;
            () = shutdown.cancelled() => Err(LoginError::Cancelled.into()),
            token = self.exchange(&code, &verifier) => Ok(token?),
        }
    }

    fn endpoint(&self, path: &str) -> Url {
        let mut url = self.relay.clone();
        url.set_path(path);
        url.set_query(None);
        url.set_fragment(None);
        url
    }

    async fn exchange(&self, code: &Secret, verifier: &CodeVerifier) -> Result<LoginToken, LoginError> {
        let request =
            CliExchangeRequest { code: code.expose().to_owned(), code_verifier: verifier.expose().to_owned() };
        let body = serde_json::to_vec(&request).expect("invariant: the exchange request is plain strings");
        let response = self
            .http
            .post(self.endpoint(CLI_EXCHANGE_PATH))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(LoginError::Exchange)?;
        if !response.status().is_success() {
            return Err(LoginError::Refused(response.status()));
        }
        let body = read_bounded(response, MAX_EXCHANGE_RESPONSE_BYTES).await?;
        let grant: CliExchangeResponse = serde_json::from_slice(&body).map_err(|err| LoginError::InvalidResponse {
            category: err.classify(),
            line: err.line(),
            column: err.column(),
        })?;
        if grant.exp == 0 || grant.scopes.is_empty() {
            return Err(LoginError::InvalidClaims);
        }
        Ok(LoginToken {
            host: self.host.clone(),
            sub: grant.sub,
            exp: grant.exp,
            scopes: grant.scopes,
            token: grant.token,
        })
    }
}

/// Whether login codes may be sent to `relay`: over TLS, or without leaving this machine.
fn is_trusted_origin(relay: &Url) -> bool {
    let loopback = match relay.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(_)) => false,
        None => return false,
    };
    (relay.scheme() == "https" || (relay.scheme() == "http" && loopback))
        && relay.username().is_empty()
        && relay.password().is_none()
}

/// Supplies carrier tokens for one relay from a [`TokenStore`], signing in when it has no usable one.
///
/// Clones share one lock, so callers that need a new token at the same time cause a single sign-in.
#[derive(Clone)]
pub struct TokenSource {
    login: BrowserLogin,
    store: Arc<dyn TokenStore>,
    sign_in: Arc<Mutex<()>>,
}

impl TokenSource {
    #[must_use]
    pub fn new(login: BrowserLogin, store: impl TokenStore + 'static) -> Self {
        Self { login, store: Arc::new(store), sign_in: Arc::new(Mutex::new(())) }
    }

    /// The saved token if it is unexpired and covers `route` (`None`: any route). Never opens a browser.
    pub fn saved(&self, route: Option<&CarrierRoute>) -> Result<Option<CarrierToken>> {
        self.load_valid(route, 0)
    }

    /// The saved token, or a new one from a browser sign-in.
    pub async fn token(&self, route: Option<&CarrierRoute>, shutdown: CancellationToken) -> Result<CarrierToken> {
        let _single_flight = self.sign_in.lock().await;
        match self.load_valid(route, EXPIRY_MARGIN_SECS)? {
            Some(saved) => Ok(saved),
            None => self.sign_in_and_save(shutdown).await,
        }
    }

    /// Replaces a token the relay `rejected`, by one saved in the meantime or a new browser sign-in.
    pub async fn renew(
        &self,
        route: Option<&CarrierRoute>,
        rejected: &CarrierToken,
        shutdown: CancellationToken,
    ) -> Result<CarrierToken> {
        let _single_flight = self.sign_in.lock().await;
        if let Some(saved) = self.load_valid(route, EXPIRY_MARGIN_SECS)?
            && saved.expose() != rejected.expose()
        {
            return Ok(saved);
        }
        self.store.remove(self.login.host(), rejected).map_err(LoginError::Store)?;
        self.sign_in_and_save(shutdown).await
    }

    fn load_valid(&self, route: Option<&CarrierRoute>, margin_secs: u64) -> Result<Option<CarrierToken>> {
        let host = self.login.host();
        let now = unix_seconds()?;
        let saved = self.store.load(host).map_err(LoginError::Store)?;
        Ok(saved.filter(|saved| saved.permits(host, route, now, margin_secs)).map(|saved| saved.token))
    }

    async fn sign_in_and_save(&self, shutdown: CancellationToken) -> Result<CarrierToken> {
        // Why: every route of a relay shares one saved token, so a narrower scope would make them evict each other.
        let fresh = self.login.sign_in(&CarrierScope::All, shutdown).await?;
        self.store.save(&fresh).map_err(LoginError::Store)?;
        Ok(fresh.token)
    }
}

fn unix_seconds() -> Result<u64, LoginError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

async fn await_code(
    listener: &TcpListener,
    state: &Secret,
    timeout: Duration,
    shutdown: &CancellationToken,
) -> Result<Secret, LoginError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let (stream, _peer) = tokio::select! {
            biased;
            () = shutdown.cancelled() => return Err(LoginError::Cancelled),
            () = tokio::time::sleep_until(deadline) => return Err(LoginError::TimedOut),
            accepted = listener.accept() => accepted.map_err(LoginError::Callback)?,
        };
        match tokio::time::timeout(CALLBACK_CONN_TIMEOUT, answer_callback(stream, state)).await {
            Ok(Ok(Some(code))) => return Ok(code),
            Ok(Ok(None)) => {}
            Ok(Err(err)) => debug!(%err, "loopback callback connection error"),
            Err(_) => debug!("loopback callback connection timed out"),
        }
    }
}

/// One answer to a request on the loopback callback listener.
struct CallbackAnswer {
    status: &'static str,
    content_type: &'static str,
    body: &'static str,
    code: Option<Secret>,
}

impl CallbackAnswer {
    const fn refused(status: &'static str, body: &'static str) -> Self {
        Self { status, content_type: PLAIN_TEXT, body, code: None }
    }

    fn for_request(head: &[u8], state: &Secret) -> Self {
        let Some(line) = RequestLine::parse(head) else {
            return Self::refused("400 Bad Request", "Malformed request.\n");
        };
        let Some(target) = line.get_target() else {
            return Self::refused("404 Not Found", "Not found.\n");
        };
        let Ok(url) = Url::parse(&format!("http://127.0.0.1{target}")) else {
            return Self::refused("400 Bad Request", "Invalid callback URL.\n");
        };
        if url.path() != "/callback" {
            return Self::refused("404 Not Found", "Not found.\n");
        }
        match callback_code(&url, state) {
            Some(code) => Self {
                status: "200 OK",
                content_type: "text/html; charset=utf-8",
                body: SUCCESS_HTML,
                code: Some(code),
            },
            None => Self::refused("400 Bad Request", "Invalid or stale login callback.\n"),
        }
    }

    async fn write(&self, stream: &mut TcpStream) -> std::io::Result<()> {
        let head = format!(
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
             Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
             Content-Security-Policy: default-src 'none'\r\nConnection: close\r\n\r\n",
            self.status,
            self.content_type,
            self.body.len()
        );
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(self.body.as_bytes()).await?;
        stream.flush().await?;
        if let Err(err) = stream.shutdown().await {
            debug!(%err, "browser closed the loopback callback connection first");
        }
        Ok(())
    }
}

struct RequestLine<'a> {
    method: &'a str,
    target: &'a str,
    version: &'a str,
}

impl<'a> RequestLine<'a> {
    fn parse(head: &'a [u8]) -> Option<Self> {
        let mut parts = std::str::from_utf8(head).ok()?.lines().next()?.split_ascii_whitespace();
        let line = Self { method: parts.next()?, target: parts.next()?, version: parts.next()? };
        parts.next().is_none().then_some(line)
    }

    /// The target of an HTTP/1 `GET` for a path, the only request a browser's redirect makes.
    fn get_target(&self) -> Option<&'a str> {
        (self.method == "GET" && self.version.starts_with("HTTP/1.") && self.target.starts_with('/'))
            .then_some(self.target)
    }
}

/// Answers one loopback connection; returns the login code if it was the browser's callback for `state`.
async fn answer_callback(mut stream: TcpStream, state: &Secret) -> std::io::Result<Option<Secret>> {
    let mut request = Vec::new();
    let mut chunk = [0u8; 2048];
    let answer = loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        if request.len() + read > MAX_CALLBACK_REQUEST_BYTES {
            break CallbackAnswer::refused("400 Bad Request", "Request too large.\n");
        }
        request.extend_from_slice(&chunk[..read]);
        if let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            break CallbackAnswer::for_request(&request[..end], state);
        }
    };
    answer.write(&mut stream).await?;
    Ok(answer.code)
}

/// The single `code` of a callback URL whose single `state` matches.
fn callback_code(url: &Url, expected_state: &Secret) -> Option<Secret> {
    let mut code = None;
    let mut state = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "code" if code.is_none() => code = Some(value),
            "state" if state.is_none() => state = Some(value),
            "code" | "state" => return None,
            _ => {}
        }
    }
    if !expected_state.matches(&state?) {
        return None;
    }
    Secret::nonce(&code?).ok()
}

async fn read_bounded(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, LoginError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(LoginError::Exchange)? {
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Err(LoginError::ResponseTooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "login_tests.rs"]
mod tests;
