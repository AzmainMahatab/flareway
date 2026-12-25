use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use flareway_auth::broker::{AUTHORIZE_URL, Broker};
use flareway_auth::carrier::{
    CarrierAuthKind, CarrierIdentity, CarrierRoute, CarrierScope, CarrierSigningKey, Subject, TOKEN_ISSUER,
    TokenClaims, TokenId, mint_token, normalize_authority,
};
use flareway_auth::flow::{Finished, Flow, LoginKind, PENDING_TTL};
use flareway_auth::pkce::{CliExchangeRequest, CliExchangeResponse, CliLoginRequest, CodeChallenge, CodeVerifier};
use flareway_auth::{
    AuthError, CALLBACK_PATH, CLI_EXCHANGE_PATH, CLI_START_PATH, CLIENT_IP_HEADER, FINISH_PATH, MailRule,
    RELAY_HOST_HEADER, RELAY_SECRET_HEADER, SESSION_COOKIE, Secret, cookies,
};
use http::uri::Authority;
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use http_body_util::BodyExt;
use serde::Deserialize;
use url::Url;

use super::audit::{AUDIT_TARGET, CarrierAudit};
use super::sessions::SessionRegistry;
use super::{EdgeRequest, Exchange, READY_PATH, Service};
use crate::ingress::Ingress;
use crate::transport::{EdgeBody, EdgeResponder};

// Why: matches cloudflared's maximum broker callback form size.
const MAX_CALLBACK_BYTES: usize = 4 * 1024;
// Why: CLI code+verifier JSON bodies are ~150 bytes; 2 KiB bounds malformed or hostile requests cleanly.
const MAX_EXCHANGE_BYTES: usize = 2 * 1024;
// Why: matches the upstream recipient-policy limit while bounding policy checks per request.
const MAX_MAIL_RULES: usize = 100;

pub struct EmailOtp {
    /// The quick tunnel's host, which the broker sends browsers back to.
    login_host: String,
    http_rules: Vec<MailRule>,
    tcp_rules: Vec<MailRule>,
    cli_issuer: Option<Arc<CarrierSigningKey>>,
    broker: Arc<Broker>,
    // Why: all four HA connections share one flow; transitions hold the lock without awaiting IO.
    flow: Mutex<Flow>,
}

impl EmailOtp {
    pub fn new(
        login_host: String,
        http_rules: Vec<MailRule>,
        tcp_rules: Vec<MailRule>,
        cli_issuer: Option<Arc<CarrierSigningKey>>,
        broker: Arc<Broker>,
    ) -> Result<Self, AuthError> {
        if http_rules.is_empty() && tcp_rules.is_empty() {
            return Err(AuthError::Invalid("email authentication requires 1 to 100 allowed-mail rules"));
        }
        if http_rules.len() > MAX_MAIL_RULES || tcp_rules.len() > MAX_MAIL_RULES {
            return Err(AuthError::Invalid("at most 100 allowed-mail rules may be supplied"));
        }
        if tcp_rules.is_empty() != cli_issuer.is_none() {
            return Err(AuthError::Invalid("CLI email authentication requires an issuer signing key"));
        }
        Ok(Self { login_host, http_rules, tcp_rules, cli_issuer, broker, flow: Mutex::new(Flow::default()) })
    }

    #[must_use]
    pub fn has_http(&self) -> bool {
        !self.http_rules.is_empty()
    }

    #[must_use]
    pub fn has_cli(&self) -> bool {
        !self.tcp_rules.is_empty() && self.cli_issuer.is_some()
    }

    #[must_use]
    pub fn rules_for(&self, kind: LoginKind) -> &[MailRule] {
        match kind {
            LoginKind::Http => &self.http_rules,
            LoginKind::Cli => &self.tcp_rules,
        }
    }

    fn begin(&self, req: &EdgeRequest, now: Instant) -> Result<Response<Bytes>, AuthError> {
        let path = req.request.uri().path_and_query().cloned().ok_or(AuthError::Invalid("missing return path"))?;
        let state = Secret::random()?;
        let browser = Secret::random()?;
        {
            let mut flow = self.flow.lock().expect("invariant: authentication flow mutex is not poisoned");
            flow.begin(path, &state, browser.clone(), now)?;
        }
        broker_redirect_response(&self.login_host, &state, &browser)
    }

    fn cli_start(&self, req: &EdgeRequest, now: Instant) -> Result<Response<Bytes>, AuthError> {
        if req.request.method() != Method::GET || req.exchange != Exchange::Http {
            return Err(AuthError::Invalid("CLI login start requires GET"));
        }
        let raw_query = req.request.uri().query().ok_or(AuthError::Invalid("missing CLI login query parameters"))?;
        let query: CliStartQuery = serde_urlencoded::from_str(raw_query)
            .map_err(|_| AuthError::Invalid("invalid CLI login query parameters"))?;
        let request = CliLoginRequest {
            loopback_port: query.port,
            code_challenge: query.challenge.parse::<CodeChallenge>()?,
            cli_state: Secret::nonce(&query.state)?,
            scope: query.scope.as_deref().map_or(Ok(CarrierScope::All), str::parse)?,
        };
        let state = Secret::random()?;
        let browser = Secret::random()?;
        {
            let mut flow = self.flow.lock().expect("invariant: authentication flow mutex is not poisoned");
            flow.expire(now);
            flow.begin_cli(request, &state, browser.clone(), now)?;
        }
        broker_redirect_response(&self.login_host, &state, &browser)
    }
}

/// Carrier-specific connector authorization settings complementing the relay Worker.
#[derive(Debug, Clone, Default)]
pub struct CarrierGuardConfig {
    pub sessions: Option<SessionRegistry>,
    pub ssh_secret: bool,
    pub tcp_secret: bool,
}

#[derive(Clone)]
pub struct GuardedIngress {
    inner: Arc<Ingress>,
    proof: Secret,
    relay: Url,
    email: Option<Arc<EmailOtp>>,
    carrier: CarrierGuardConfig,
}

impl std::fmt::Debug for GuardedIngress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("GuardedIngress").field("relay", &self.relay).finish_non_exhaustive()
    }
}

impl GuardedIngress {
    pub fn new(
        inner: Ingress,
        proof: Secret,
        relay: &Uri,
        email: Option<EmailOtp>,
        carrier: CarrierGuardConfig,
    ) -> Result<Self, AuthError> {
        let relay = Url::parse(&relay.to_string()).map_err(|_| AuthError::Invalid("invalid relay URL"))?;
        if relay.scheme() != "https"
            || relay.host_str().is_none()
            || relay.port().is_some()
            || !relay.username().is_empty()
            || relay.password().is_some()
            || relay.path() != "/"
            || relay.query().is_some()
            || relay.fragment().is_some()
        {
            return Err(AuthError::Invalid("relay must be an HTTPS origin"));
        }
        Ok(Self { inner: Arc::new(inner), proof, relay, email: email.map(Arc::new), carrier })
    }

    pub(super) async fn serve(&self, mut req: EdgeRequest) {
        let head_only = req.request.method() == Method::HEAD;
        match self.authorize(&mut req).await {
            Ok(None) => self.inner.resolve(req.request.uri().path()).serve(req).await,
            Ok(Some(response)) => send_auth_response(req.respond, response, head_only).await,
            Err(err) => {
                tracing::debug!(%err, "authentication request refused");
                send_auth_response(req.respond, error_response(&err), head_only).await;
            }
        }
    }

    async fn authorize(&self, req: &mut EdgeRequest) -> Result<Option<Response<Bytes>>, AuthError> {
        let path = req.request.uri().path();
        if path == READY_PATH {
            return Ok(None);
        }
        if path == CALLBACK_PATH {
            let email = self.email.as_ref().ok_or(AuthError::Invalid("email authentication is disabled"))?;
            return self.callback(req, email).await.map(Some);
        }
        if !self.via_relay(&req.request) {
            return Ok(Some(text_response(StatusCode::FORBIDDEN, "use the fixed relay URL\n")));
        }
        if let Service::TcpOverWebSocket(origin) = self.inner.resolve(path) {
            return Ok(self.authorize_carrier(req, origin.route(), origin.address()));
        }
        if path == CLI_START_PATH {
            let Some(email) = self.email.as_deref().filter(|otp| otp.has_cli()) else {
                return Ok(Some(text_response(StatusCode::NOT_FOUND, "CLI email login is disabled\n")));
            };
            return email.cli_start(req, Instant::now()).map(Some);
        }
        if path == CLI_EXCHANGE_PATH {
            let Some(email) = self.email.as_deref().filter(|otp| otp.has_cli()) else {
                return Ok(Some(text_response(StatusCode::NOT_FOUND, "CLI email login is disabled\n")));
            };
            return self.cli_exchange(req, email).await.map(Some);
        }
        let Some(email) = &self.email else { return Ok(None) };
        // Why: CLI-only Email OTP still uses /.flareway/auth/finish on the relay host even when HTTP is public.
        if path == FINISH_PATH {
            return Self::finish(req, email).map(Some);
        }
        if !email.has_http() {
            return Ok(None);
        }
        let now = Instant::now();
        let session = cookies::find(req.request.headers(), SESSION_COOKIE)?;
        let authenticated = {
            let mut flow = email.flow.lock().expect("invariant: authentication flow mutex is not poisoned");
            flow.expire(now);
            session.as_ref().is_some_and(|session| flow.authenticated(session, now))
        };
        if authenticated {
            return Ok(None);
        }
        if req.exchange != Exchange::Http || !matches!(*req.request.method(), Method::GET | Method::HEAD) {
            return Ok(Some(text_response(StatusCode::UNAUTHORIZED, "sign in through the HTTP URL first\n")));
        }
        email.begin(req, now).map(Some)
    }

    fn authorize_carrier(
        &self,
        req: &mut EdgeRequest,
        route: &CarrierRoute,
        origin_addr: &str,
    ) -> Option<Response<Bytes>> {
        let client_ip =
            req.request.headers().get(CLIENT_IP_HEADER).and_then(|value| value.to_str().ok()).map(str::to_owned);
        let tunnel = Arc::clone(&req.tunnel);
        let denied = |identity: &CarrierIdentity, reason| {
            let client_ip = client_ip.as_deref();
            CarrierAudit { tunnel: &tunnel, route, origin: origin_addr, identity, client_ip }.denied(reason);
        };
        let parsed = CarrierIdentity::from_relay_headers(req.request.headers());
        let Ok(maybe_identity) = parsed else {
            denied(&CarrierIdentity::public(), "malformed_identity_headers");
            return Some(text_response(StatusCode::FORBIDDEN, "carrier authentication required\n"));
        };

        let policy_required = self.carrier.sessions.as_ref().is_some_and(SessionRegistry::is_policy_required);
        let shared_secret_for_route = match route {
            CarrierRoute::Ssh => self.carrier.ssh_secret,
            CarrierRoute::Tcp(_) => self.carrier.tcp_secret,
        };
        let auth_required = policy_required || shared_secret_for_route;

        let Some(identity) = maybe_identity else {
            if auth_required {
                denied(&CarrierIdentity::public(), "missing_carrier_identity");
                return Some(text_response(StatusCode::FORBIDDEN, "carrier authentication required\n"));
            }
            req.request.extensions_mut().insert(CarrierIdentity::public());
            return None;
        };

        let allowed = match identity.auth {
            CarrierAuthKind::SharedSecret => shared_secret_for_route,
            CarrierAuthKind::Token | CarrierAuthKind::Pubkey => self
                .carrier
                .sessions
                .as_ref()
                .is_some_and(|reg| reg.is_policy_required() && reg.permits(&identity, route)),
            CarrierAuthKind::Public => false,
        };
        if !allowed {
            let reason = match identity.auth {
                CarrierAuthKind::SharedSecret => "shared_secret_disabled",
                CarrierAuthKind::Token | CarrierAuthKind::Pubkey | CarrierAuthKind::Public => "revoked_or_unauthorized",
            };
            denied(&identity, reason);
            return Some(text_response(StatusCode::FORBIDDEN, "carrier authentication required\n"));
        }
        req.request.extensions_mut().insert(identity);
        None
    }

    fn via_relay(&self, request: &Request<EdgeBody>) -> bool {
        let headers = request.headers();
        let proof = headers.get(RELAY_SECRET_HEADER).and_then(|value| value.to_str().ok());
        let relay_host = headers.get(RELAY_HOST_HEADER).and_then(|value| value.to_str().ok());
        proof.is_some_and(|proof| self.proof.matches(proof))
            && relay_host == self.relay.host_str()
            && headers.get_all(RELAY_SECRET_HEADER).iter().count() == 1
    }

    async fn callback(&self, req: &mut EdgeRequest, email: &EmailOtp) -> Result<Response<Bytes>, AuthError> {
        validate_callback(&req.request, req.exchange, &email.login_host)?;
        let body = read_bounded_body(req.request.body_mut(), MAX_CALLBACK_BYTES).await?;
        let form: CallbackForm = serde_urlencoded::from_bytes(&body)
            .map_err(|_| AuthError::Invalid("expected exactly one state and assertion field"))?;
        let state = Secret::nonce(&form.state)?;
        let login_kind = {
            let mut flow = email.flow.lock().expect("invariant: authentication flow mutex is not poisoned");
            let now = Instant::now();
            flow.expire(now);
            flow.awaiting_callback(&state, now)?
        };
        let assertion = email.broker.resolve(&form.assertion).await?;
        // Why: key discovery can await IO; assertion expiry must use the clock after that wait.
        let identity = assertion.validate(&email.login_host, &state, email.rules_for(login_kind), unix_seconds()?)?;
        let ticket = Secret::random()?;
        let mut finish = self.relay.clone();
        finish.set_path(FINISH_PATH);
        finish.query_pairs_mut().append_pair("ticket", ticket.expose());
        {
            let mut flow = email.flow.lock().expect("invariant: authentication flow mutex is not poisoned");
            flow.expire(Instant::now());
            flow.accept_callback(&state, &ticket, identity, Instant::now())?;
        }
        // Why: the broker's cross-site form flow requires a 200 landing page before navigating to workers.dev.
        let location = finish.as_str().replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;");
        let body = format!(
            "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url={location}\"><title>Signing you in</title><p>Signing you in… <a href=\"{location}\">continue</a></p>"
        );
        let mut response = text_response(StatusCode::OK, &body);
        set_header(&mut response, header::CONTENT_TYPE, "text/html; charset=utf-8")?;
        Ok(response)
    }

    fn finish(req: &EdgeRequest, email: &EmailOtp) -> Result<Response<Bytes>, AuthError> {
        if req.request.method() != Method::GET || req.exchange != Exchange::Http {
            return Err(AuthError::Invalid("login finish requires GET"));
        }
        let ticket = finish_ticket(req.request.uri())?;
        let issued = Secret::random()?;
        let now = Instant::now();
        let mut flow = email.flow.lock().expect("invariant: authentication flow mutex is not poisoned");
        flow.expire(now);
        let state = flow.finish_state(&ticket, now)?;
        let browser = cookies::find(req.request.headers(), &cookies::pending_name(state))?.ok_or(AuthError::Browser)?;
        match flow.finish(&ticket, &browser, &issued, now, unix_seconds()?)? {
            Finished::Http { state, return_path, lifetime } => {
                let mut response = text_response(StatusCode::FOUND, "");
                set_header(&mut response, header::LOCATION, return_path.as_str())?;
                set_header(&mut response, header::SET_COOKIE, &cookies::session_cookie(&issued, lifetime))?;
                append_clear_pending(&mut response, &state);
                Ok(response)
            }
            Finished::Cli { state, loopback_port, cli_state, code, .. } => {
                let mut callback = Url::parse(&format!("http://127.0.0.1:{loopback_port}/callback"))
                    .expect("invariant: 127.0.0.1 loopback URL is valid");
                callback.query_pairs_mut().append_pair("code", code.expose()).append_pair("state", cli_state.expose());
                let mut response = text_response(StatusCode::FOUND, "");
                set_header(&mut response, header::LOCATION, callback.as_str())?;
                append_clear_pending(&mut response, &state);
                Ok(response)
            }
        }
    }

    async fn cli_exchange(&self, req: &mut EdgeRequest, email: &EmailOtp) -> Result<Response<Bytes>, AuthError> {
        validate_json_post(&req.request, req.exchange)?;
        let body = read_bounded_body(req.request.body_mut(), MAX_EXCHANGE_BYTES).await?;
        let payload: CliExchangeRequest =
            serde_json::from_slice(&body).map_err(|_| AuthError::Invalid("invalid CLI token exchange body"))?;
        let code = Secret::nonce(&payload.code)?;
        let verifier: CodeVerifier = payload.code_verifier.parse()?;

        let unix_now = unix_seconds()?;
        let grant = {
            let mut flow = email.flow.lock().expect("invariant: authentication flow mutex is not poisoned");
            let now = Instant::now();
            flow.expire(now);
            flow.exchange_cli_code(&code, &verifier, now, unix_now)?
        };
        let sub: Subject = grant.email.parse()?;
        if self.carrier.sessions.as_ref().is_some_and(|sessions| sessions.is_sub_revoked(&sub)) {
            let client_ip =
                req.request.headers().get(CLIENT_IP_HEADER).and_then(|v| v.to_str().ok()).map(str::to_owned);
            let route = audit_route_for_scope(&grant.scope);
            let identity =
                CarrierIdentity { sub: Some(sub), auth: CarrierAuthKind::Token, jti: None, kid: None, iat: None };
            CarrierAudit {
                tunnel: &req.tunnel,
                route: &route,
                origin: "cli-otp",
                identity: &identity,
                client_ip: client_ip.as_deref(),
            }
            .denied("revoked_sub");
            return Err(AuthError::Recipient);
        }

        let signing_key =
            email.cli_issuer.as_deref().ok_or(AuthError::Invalid("CLI email authentication is disabled"))?;
        let relay_host =
            normalize_authority(self.relay.host_str().ok_or(AuthError::Invalid("relay URL has no hostname"))?)?;
        let jti = TokenId::random()?;
        let scopes = vec![grant.scope.clone()];
        let claims = TokenClaims {
            iss: TOKEN_ISSUER.to_owned(),
            aud: relay_host,
            sub: sub.clone(),
            jti: jti.clone(),
            scopes: scopes.clone(),
            iat: unix_now,
            exp: grant.expires_at,
        };
        let token = mint_token(signing_key, &claims)?;
        let kid = signing_key.public_key().key_id();
        let client_ip = req.request.headers().get(CLIENT_IP_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("-");
        tracing::info!(
            target: AUDIT_TARGET,
            event = "carrier_token_issued",
            tunnel = &*req.tunnel,
            sub = %sub,
            auth = "email-otp",
            jti = %jti,
            kid = %kid,
            scope = %grant.scope,
            exp = grant.expires_at,
            client_ip,
            "CLI email OTP carrier token issued"
        );
        let payload = serde_json::to_vec(&CliExchangeResponse { token, sub, exp: grant.expires_at, scopes })?;
        Ok(security_response(StatusCode::OK, "application/json", Bytes::from(payload)))
    }
}

fn audit_route_for_scope(scope: &CarrierScope) -> CarrierRoute {
    match scope {
        CarrierScope::Tcp(name) => CarrierRoute::Tcp(name.clone()),
        CarrierScope::Ssh | CarrierScope::TcpAll | CarrierScope::All => CarrierRoute::Ssh,
    }
}

fn broker_redirect_response(quick_host: &str, state: &Secret, browser: &Secret) -> Result<Response<Bytes>, AuthError> {
    let mut broker = Url::parse(AUTHORIZE_URL).expect("invariant: the broker authorize URL is valid");
    broker.query_pairs_mut().append_pair("hostname", quick_host).append_pair("state", state.expose());
    let cookie = cookies::pending_cookie(state, browser, PENDING_TTL.as_secs());
    let mut response = text_response(StatusCode::FOUND, "");
    set_header(&mut response, header::LOCATION, broker.as_str())?;
    set_header(&mut response, header::SET_COOKIE, &cookie)?;
    Ok(response)
}

fn append_clear_pending(response: &mut Response<Bytes>, state: &Secret) {
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookies::clear_pending(state))
            .expect("invariant: generated cookie contains only validated text"),
    );
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CliStartQuery {
    port: u16,
    challenge: String,
    state: String,
    scope: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallbackForm {
    state: String,
    assertion: String,
}

fn validate_callback(request: &Request<EdgeBody>, exchange: Exchange, hostname: &str) -> Result<(), AuthError> {
    let host = request.uri().authority().map(Authority::host).map(str::to_owned).or_else(|| {
        request
            .headers()
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<Authority>().ok())
            .map(|authority| authority.host().to_owned())
    });
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<mime::Mime>().ok());
    if request.method() != Method::POST
        || exchange != Exchange::Http
        || request.uri().query().is_some()
        || host.as_deref() != Some(hostname)
        || content_type.is_none_or(|content_type| content_type.essence_str() != "application/x-www-form-urlencoded")
    {
        return Err(AuthError::Invalid("invalid broker callback request"));
    }
    Ok(())
}

fn validate_json_post(request: &Request<EdgeBody>, exchange: Exchange) -> Result<(), AuthError> {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<mime::Mime>().ok());
    if request.method() != Method::POST
        || exchange != Exchange::Http
        || request.uri().query().is_some()
        || content_type.is_none_or(|content_type| content_type.essence_str() != "application/json")
    {
        return Err(AuthError::Invalid("invalid CLI token exchange request"));
    }
    Ok(())
}

async fn read_bounded_body(body: &mut EdgeBody, limit: usize) -> Result<Vec<u8>, AuthError> {
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        let Ok(chunk) = frame.into_data() else { continue };
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Err(AuthError::BodyTooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn finish_ticket(uri: &Uri) -> Result<Secret, AuthError> {
    let query = uri.query().ok_or(AuthError::Ticket)?;
    let fields: Vec<(String, String)> = serde_urlencoded::from_str(query).map_err(|_| AuthError::Ticket)?;
    if fields.len() != 1 || fields[0].0 != "ticket" {
        return Err(AuthError::Ticket);
    }
    Secret::nonce(&fields[0].1)
}

fn unix_seconds() -> Result<u64, AuthError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| AuthError::Invalid("system clock predates the Unix epoch"))
}

fn text_response(status: StatusCode, text: &str) -> Response<Bytes> {
    security_response(status, "text/plain; charset=utf-8", Bytes::copy_from_slice(text.as_bytes()))
}

fn security_response(status: StatusCode, content_type: &'static str, body: Bytes) -> Response<Bytes> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::CONTENT_SECURITY_POLICY, "default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        .header(header::CONTENT_LENGTH, body.len())
        .body(body)
        .expect("invariant: authentication response headers are valid literals")
}

fn set_header(response: &mut Response<Bytes>, name: header::HeaderName, value: &str) -> Result<(), AuthError> {
    let value =
        HeaderValue::from_str(value).map_err(|_| AuthError::Invalid("invalid authentication response header"))?;
    response.headers_mut().insert(name, value);
    Ok(())
}

fn error_response(error: &AuthError) -> Response<Bytes> {
    let status = match error {
        AuthError::Capacity => StatusCode::TOO_MANY_REQUESTS,
        AuthError::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        AuthError::Network(_) | AuthError::Json(_) | AuthError::Key => StatusCode::SERVICE_UNAVAILABLE,
        AuthError::Random(_) | AuthError::Io(_) | AuthError::Tls(_) => StatusCode::INTERNAL_SERVER_ERROR,
        AuthError::Invalid(_)
        | AuthError::Crypto(_)
        | AuthError::Pending
        | AuthError::Ticket
        | AuthError::Browser
        | AuthError::Recipient
        | AuthError::Assertion(_)
        | AuthError::Lifetime { .. } => StatusCode::FORBIDDEN,
    };
    text_response(status, "sign-in failed; start a new login\n")
}

async fn send_auth_response(respond: EdgeResponder, response: Response<Bytes>, head_only: bool) {
    let empty = head_only || response.body().is_empty();
    let mut writer = match respond.send_origin(response.status(), response.headers(), empty).await {
        Ok(send) => send,
        Err(err) => return tracing::debug!(%err, "client left before authentication response"),
    };
    if empty {
        return;
    }
    if let Err(err) = writer.send_bytes(response.into_body()).await {
        return tracing::debug!(%err, "client left during authentication response");
    }
    if let Err(err) = tokio::io::AsyncWriteExt::shutdown(&mut writer).await {
        tracing::debug!(%err, "authentication response stream could not finish");
    }
}

#[cfg(test)]
#[path = "guarded_ingress_tests.rs"]
mod tests;
