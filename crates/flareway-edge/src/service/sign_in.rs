//! Signing in at the tunnel's own origin: the login page, the mailed code's round trip, CLI logins and signing out.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use flareway_auth::broker::{AUTHORIZE_URL, Broker};
use flareway_auth::carrier::{
    CarrierAuthKind, CarrierIdentity, CarrierRoute, CarrierScope, CarrierSigningKey, TOKEN_ISSUER, TokenClaims,
    TokenId, mint_token,
};
use flareway_auth::flow::{Finished, Flow, LoginKind, LoginLifetime, LoginMethod, PENDING_TTL, SignedIn};
use flareway_auth::passkey::{PasskeyBook, PasskeyLabel};
use flareway_auth::pkce::{CliExchangeRequest, CliExchangeResponse, CliLoginRequest, CodeChallenge, CodeVerifier};
use flareway_auth::{
    AuthError, CLI_EXCHANGE_PATH, CLI_START_PATH, ENROLL_PASSKEY_PATH, FINISH_PATH, LOGIN_EMAIL_PATH,
    LOGIN_PASSKEY_PATH, LOGIN_PATH, LOGOUT_PATH, MailRule, SESSION_COOKIE, Secret, cookies,
};
use http::uri::Authority;
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, header};
use http_body_util::BodyExt;
use serde::Deserialize;
use url::Url;

use super::audit::{AUDIT_TARGET, CarrierAudit};
use super::auth_response::{self, LoginPage, Notice, add_header, redirect};
use super::guarded_ingress::PublicOrigin;
use super::passkey_login::{PasskeyLogin, PasskeyStore};
use super::password_login::{Credentials, PasswordLogin, PasswordOptions, Refusal};
use super::sessions::SessionRegistry;
use super::{EdgeRequest, Exchange};
use crate::transport::EdgeBody;

// Why: matches cloudflared's maximum broker callback form size.
const MAX_CALLBACK_BYTES: usize = 4 * 1024;
// Why: CLI code+verifier JSON bodies are ~150 bytes; 2 KiB bounds malformed or hostile requests cleanly.
const MAX_EXCHANGE_BYTES: usize = 2 * 1024;
// Why: holds the longest accepted password with every byte percent-encoded, beside a name and the login state.
const MAX_LOGIN_BYTES: usize = 5 * 1024;
// Why: a passkey's answer is 1 to 3 KiB, more with a long attestation, and grows when it is percent-encoded.
const MAX_PASSKEY_BYTES: usize = 32 * 1024;
// Why: revoking a passkey should end its sessions about as fast as a changed access policy does.
const REVOCATION_POLL: Duration = Duration::from_secs(1);
// Why: matches the upstream recipient-policy limit while bounding policy checks per request.
const MAX_MAIL_RULES: usize = 100;

const FORM: &str = "application/x-www-form-urlencoded";
const BASIC_CHALLENGE: &str = "Basic realm=\"flareway\", charset=\"UTF-8\"";

/// Sign-in with a code that Cloudflare's broker mails, for addresses that match a rule.
pub struct EmailOtp {
    /// The quick tunnel's host, which the broker sends browsers back to.
    login_host: String,
    http_rules: Vec<MailRule>,
    tcp_rules: Vec<MailRule>,
    broker: Arc<Broker>,
}

impl EmailOtp {
    pub fn new(
        login_host: String,
        http_rules: Vec<MailRule>,
        tcp_rules: Vec<MailRule>,
        broker: Arc<Broker>,
    ) -> Result<Self, AuthError> {
        if http_rules.is_empty() && tcp_rules.is_empty() {
            return Err(AuthError::Invalid("email authentication requires 1 to 100 allowed-mail rules"));
        }
        if http_rules.len() > MAX_MAIL_RULES || tcp_rules.len() > MAX_MAIL_RULES {
            return Err(AuthError::Invalid("at most 100 allowed-mail rules may be supplied"));
        }
        Ok(Self { login_host, http_rules, tcp_rules, broker })
    }

    fn rules_for(&self, kind: LoginKind) -> &[MailRule] {
        match kind {
            LoginKind::Http => &self.http_rules,
            LoginKind::Cli => &self.tcp_rules,
        }
    }

    /// Sends the browser to the broker, which returns it to [`Self::login_host`] with `state`.
    fn redirect(&self, state: &Secret) -> Result<Response<Bytes>, AuthError> {
        let mut broker = Url::parse(AUTHORIZE_URL).expect("invariant: the broker authorize URL is valid");
        broker.query_pairs_mut().append_pair("hostname", &self.login_host).append_pair("state", state.expose());
        redirect(broker.as_str())
    }
}

/// How people can sign in, and what a login gives them.
#[derive(Default)]
pub struct SignInOptions {
    pub email: Option<EmailOtp>,
    /// Protects HTTP routes and, when there is a `token_issuer`, carrier routes.
    pub password: Option<PasswordOptions>,
    /// Protects the same routes as a password does. The tunnel's address must be permanent.
    pub passkeys: Option<Arc<dyn PasskeyStore>>,
    /// Signs the tokens that CLI logins receive for carrier routes; without it there are no CLI logins.
    pub token_issuer: Option<Arc<CarrierSigningKey>>,
    pub lifetime: LoginLifetime,
}

pub struct SignIn {
    origin: PublicOrigin,
    email: Option<EmailOtp>,
    password: Option<PasswordLogin>,
    passkeys: Option<PasskeyLogin>,
    token_issuer: Option<Arc<CarrierSigningKey>>,
    // Why: all four HA connections share one flow; transitions hold the lock without awaiting IO.
    flow: Mutex<Flow>,
}

impl SignIn {
    pub fn new(origin: PublicOrigin, options: SignInOptions) -> Result<Self, AuthError> {
        let passkeys = options.passkeys.map(|store| PasskeyLogin::new(&origin, store)).transpose()?;
        let sign_in = Self {
            origin,
            email: options.email,
            password: options.password.map(PasswordLogin::new).transpose()?,
            passkeys,
            token_issuer: options.token_issuer,
            flow: Mutex::new(Flow::new(options.lifetime)),
        };
        let has_tcp_rules = sign_in.offers_email(LoginKind::Cli);
        if has_tcp_rules && sign_in.token_issuer.is_none() {
            return Err(AuthError::Invalid("CLI email authentication requires an issuer signing key"));
        }
        if sign_in.token_issuer.is_some() && !has_tcp_rules && !sign_in.has_accounts() {
            return Err(AuthError::Invalid("an issuer signing key requires a way to sign in for carrier routes"));
        }
        if sign_in.email.is_none() && !sign_in.has_accounts() {
            return Err(AuthError::Invalid("sign-in requires at least one method"));
        }
        Ok(sign_in)
    }

    fn offers_email(&self, kind: LoginKind) -> bool {
        self.email.as_ref().is_some_and(|email| !email.rules_for(kind).is_empty())
    }

    /// Whether people sign in on the tunnel's own page, which opens every kind of route.
    const fn has_accounts(&self) -> bool {
        self.password.is_some() || self.passkeys.is_some()
    }

    pub(super) const fn offers_passkeys(&self) -> bool {
        self.passkeys.is_some()
    }

    fn protects_http(&self) -> bool {
        self.has_accounts() || self.offers_email(LoginKind::Http)
    }

    pub(super) fn flow(&self) -> MutexGuard<'_, Flow> {
        let mut flow = self.flow.lock().expect("invariant: authentication flow mutex is not poisoned");
        flow.expire(Instant::now());
        flow
    }

    /// Answers a request for one of the sign-in's own paths; `None` for any other.
    pub(super) async fn answer(
        &self,
        req: &mut EdgeRequest,
        client: IpAddr,
        sessions: Option<&SessionRegistry>,
    ) -> Result<Option<Response<Bytes>>, AuthError> {
        let response = match (req.request.uri().path(), &self.passkeys) {
            (CLI_START_PATH, _) if self.token_issuer.is_some() => self.start_cli(req)?,
            (CLI_EXCHANGE_PATH, _) if let Some(issuer) = &self.token_issuer => {
                self.exchange_cli(req, client, issuer, sessions).await?
            }
            (FINISH_PATH, _) => self.finish_email(req)?,
            (LOGIN_PASSKEY_PATH, Some(passkeys)) => self.login_with_passkey(req, client, passkeys).await?,
            (ENROLL_PASSKEY_PATH, Some(passkeys)) => self.add_passkey(req, passkeys).await?,
            (LOGIN_PATH, _) if self.has_accounts() => self.login(req, client).await?,
            (LOGIN_EMAIL_PATH, _) if self.has_accounts() => self.continue_with_email(req)?,
            (LOGOUT_PATH, _) if self.protects_http() => self.logout(req)?,
            _ => return Ok(None),
        };
        Ok(Some(response))
    }

    /// Admits a request to an HTTP route with `None`, or answers it by asking for a login.
    pub(super) async fn admit(
        &self,
        req: &mut EdgeRequest,
        client: IpAddr,
    ) -> Result<Option<Response<Bytes>>, AuthError> {
        if !self.protects_http() {
            return Ok(None);
        }
        let session = cookies::find(req.request.headers(), SESSION_COOKIE)?;
        if session.is_some_and(|session| self.flow().authenticated(&session, Instant::now())) {
            return Ok(None);
        }
        if let Some(password) = self.password.as_ref().filter(|password| password.accepts_basic()) {
            if let Some(credentials) = Credentials::from_headers(req.request.headers()) {
                if let Err(refusal) = password.verify_repeated(client, credentials).await {
                    return basic_refusal(refusal).map(Some);
                }
                // Why: the origin did not ask for this password and must not learn it.
                req.request.headers_mut().remove(header::AUTHORIZATION);
                return Ok(None);
            }
            if !is_from_browser(req.request.headers()) {
                return basic_refusal(Refusal::Wrong).map(Some);
            }
        }
        if req.exchange != Exchange::Http || !matches!(*req.request.method(), Method::GET | Method::HEAD) {
            return Ok(Some(auth_response::text(StatusCode::UNAUTHORIZED, "sign in through the HTTP URL first\n")));
        }
        let path = req.request.uri().path_and_query().cloned().ok_or(AuthError::Invalid("missing return path"))?;
        self.begin(|flow, state, browser| flow.begin(path, state, browser, Instant::now())).map(Some)
    }

    fn start_cli(&self, req: &EdgeRequest) -> Result<Response<Bytes>, AuthError> {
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
        self.begin(|flow, state, browser| flow.begin_cli(request, state, browser, Instant::now()))
    }

    /// Registers a login bound to this browser and shows it the way to sign in.
    fn begin(
        &self,
        register: impl FnOnce(&mut Flow, &Secret, Secret) -> Result<(), AuthError>,
    ) -> Result<Response<Bytes>, AuthError> {
        let state = Secret::random()?;
        let browser = Secret::random()?;
        register(&mut self.flow(), &state, browser.clone())?;
        let mut response = match (self.has_accounts(), &self.email) {
            (true, _) => redirect(&format!("{LOGIN_PATH}?state={}", state.expose()))?,
            (false, Some(email)) => email.redirect(&state)?,
            (false, None) => unreachable!("invariant: a sign-in has at least one method"),
        };
        let cookie = cookies::pending_cookie(&state, &browser, PENDING_TTL.as_secs());
        add_header(&mut response, header::SET_COOKIE, &cookie)?;
        Ok(response)
    }

    async fn login(&self, req: &mut EdgeRequest, client: IpAddr) -> Result<Response<Bytes>, AuthError> {
        if req.exchange != Exchange::Http {
            return Err(AuthError::Invalid("the login page is not a WebSocket"));
        }
        if matches!(*req.request.method(), Method::GET | Method::HEAD) {
            // Why: password managers save the address of this page, so it also has to lead somewhere on its own.
            let Some(login) = self.open_login(state_parameter(req.request.uri()), req.request.headers())? else {
                return redirect("/");
            };
            return self.login_page(&login, Notice::None);
        }
        let password = self.password.as_ref().ok_or(AuthError::Invalid("password authentication is disabled"))?;
        require_post(&req.request, req.exchange, FORM, "invalid login form")?;
        let body = read_bounded_body(req.request.body_mut(), MAX_LOGIN_BYTES).await?;
        let form: LoginForm =
            serde_urlencoded::from_bytes(&body).map_err(|_| AuthError::Invalid("invalid login form"))?;
        // Why before the password: only a page of this connector, in the browser it was served to, may submit one.
        let Some(login) = self.open_login(Some(form.state), req.request.headers())? else { return redirect("/") };
        match password.verify(client, form.username, form.password).await {
            Ok(subject) => self.complete(login, SignedIn { subject, method: LoginMethod::Password }),
            Err(Refusal::Wrong) => self.login_page(&login, Notice::WrongPassword),
            Err(Refusal::Wait(wait)) => self.login_page(&login, Notice::Wait { seconds: whole_seconds(wait) }),
        }
    }

    fn complete(&self, login: OpenLogin, user: SignedIn) -> Result<Response<Bytes>, AuthError> {
        let issued = Secret::random()?;
        let finished =
            self.flow().complete(login.state, &login.browser, user, &issued, Instant::now(), unix_seconds()?)?;
        finished_response(finished, &issued)
    }

    async fn login_with_passkey(
        &self,
        req: &mut EdgeRequest,
        client: IpAddr,
        passkeys: &PasskeyLogin,
    ) -> Result<Response<Bytes>, AuthError> {
        require_post(&req.request, req.exchange, FORM, "invalid passkey login form")?;
        let body = read_bounded_body(req.request.body_mut(), MAX_PASSKEY_BYTES).await?;
        let form: PasskeyForm =
            serde_urlencoded::from_bytes(&body).map_err(|_| AuthError::Invalid("invalid passkey login form"))?;
        let Some(login) = self.open_login(Some(form.state), req.request.headers())? else { return redirect("/") };
        let challenge = self.flow().take_passkey_challenge(&login.state);
        let Some(challenge) = challenge else { return self.login_page(&login, Notice::None) };
        match passkeys.finish(challenge, &form.answer).await {
            Ok((id, subject)) => {
                tracing::info!(
                    target: AUDIT_TARGET, event = "login", auth = "passkey", sub = %subject, passkey = %id, client = %client,
                    "signed in"
                );
                self.complete(login, SignedIn { subject, method: LoginMethod::Passkey(id) })
            }
            Err(error @ (AuthError::Passkey | AuthError::Webauthn(_))) => {
                tracing::info!(
                    target: AUDIT_TARGET, event = "login_refused", auth = "passkey", client = %client, %error,
                    "passkey refused"
                );
                self.login_page(&login, Notice::WrongPasskey)
            }
            Err(error) => Err(error),
        }
    }

    /// Shows an invited person the page to add a passkey, and stores the one it submits.
    async fn add_passkey(&self, req: &mut EdgeRequest, passkeys: &PasskeyLogin) -> Result<Response<Bytes>, AuthError> {
        let outcome = if matches!(*req.request.method(), Method::GET | Method::HEAD) && req.exchange == Exchange::Http {
            let query: InviteQuery = serde_urlencoded::from_str(req.request.uri().query().unwrap_or_default())
                .map_err(|_| AuthError::Invalid("missing passkey invitation"))?;
            let invite = Secret::nonce(&query.invite)?;
            match passkeys.open_invitation(&invite).await {
                Ok(open) => auth_response::enroll_page(self.origin.host(), &open.user, &invite, &open.options),
                Err(error) => Err(error),
            }
        } else {
            require_post(&req.request, req.exchange, FORM, "invalid passkey form")?;
            let body = read_bounded_body(req.request.body_mut(), MAX_PASSKEY_BYTES).await?;
            let form: EnrollForm =
                serde_urlencoded::from_bytes(&body).map_err(|_| AuthError::Invalid("invalid passkey form"))?;
            let label = PasskeyLabel::try_from(form.label)?;
            let invite = Secret::nonce(&form.invite)?;
            match passkeys.enroll(invite.clone(), label, &form.answer).await {
                Ok(true) => Ok(auth_response::enrolled_page()),
                // Why: the invitation may still be good, and its page starts over or says that it is not.
                Ok(false) => redirect(&format!("{ENROLL_PASSKEY_PATH}?invite={}", invite.expose())),
                Err(error) => Err(error),
            }
        };
        match outcome {
            Err(AuthError::Invite) => Ok(auth_response::invite_refused_page()),
            outcome => outcome,
        }
    }

    /// Ends what logins with revoked passkeys gave: sessions, unused codes and tokens with their streams.
    fn end_revoked(&self, book: &PasskeyBook, sessions: Option<&SessionRegistry>, now: u64) {
        self.flow().end_revoked(|id| book.contains(id));
        if let Some(sessions) = sessions {
            sessions.withdraw_revoked(|id| book.contains(id), now);
        }
    }

    fn login_page(&self, login: &OpenLogin, notice: Notice) -> Result<Response<Bytes>, AuthError> {
        let passkey = match &self.passkeys {
            Some(passkeys) => {
                let (options, challenge) = passkeys.begin()?;
                self.flow().offer_passkey(&login.state, challenge, Instant::now())?;
                Some(options)
            }
            None => None,
        };
        LoginPage {
            passkey,
            offers_password: self.password.is_some(),
            host: self.origin.host(),
            state: &login.state,
            for_cli: login.kind == LoginKind::Cli,
            offers_email: self.offers_email(login.kind),
            notice,
        }
        .respond()
    }

    /// The login that `state` names, if it is still open, after checking that this browser began it.
    fn open_login(&self, state: Option<String>, headers: &HeaderMap) -> Result<Option<OpenLogin>, AuthError> {
        let Some(state) = state.and_then(|state| Secret::nonce(&state).ok()) else { return Ok(None) };
        let flow = self.flow();
        let now = Instant::now();
        let Ok(kind) = flow.kind(&state, now) else { return Ok(None) };
        let browser = cookies::find(headers, &cookies::pending_name(&state))?.ok_or(AuthError::Browser)?;
        flow.check_browser(&state, &browser, now)?;
        Ok(Some(OpenLogin { state, browser, kind }))
    }

    fn continue_with_email(&self, req: &EdgeRequest) -> Result<Response<Bytes>, AuthError> {
        if req.request.method() != Method::GET || req.exchange != Exchange::Http {
            return Err(AuthError::Invalid("continuing with email requires GET"));
        }
        let Some(login) = self.open_login(state_parameter(req.request.uri()), req.request.headers())? else {
            return redirect("/");
        };
        match &self.email {
            Some(email) if self.offers_email(login.kind) => email.redirect(&login.state),
            _ => Err(AuthError::Invalid("email authentication is disabled")),
        }
    }

    /// Accepts the broker's assertion, which arrives at the quick tunnel's host, and sends the browser to its login.
    pub(super) async fn broker_callback(&self, req: &mut EdgeRequest) -> Result<Response<Bytes>, AuthError> {
        let email = self.email.as_ref().ok_or(AuthError::Invalid("email authentication is disabled"))?;
        require_post(&req.request, req.exchange, FORM, "invalid broker callback request")?;
        if request_host(&req.request).as_deref() != Some(&email.login_host) {
            return Err(AuthError::Invalid("invalid broker callback request"));
        }
        let body = read_bounded_body(req.request.body_mut(), MAX_CALLBACK_BYTES).await?;
        let form: CallbackForm = serde_urlencoded::from_bytes(&body)
            .map_err(|_| AuthError::Invalid("expected exactly one state and assertion field"))?;
        let state = Secret::nonce(&form.state)?;
        let kind = self.flow().awaiting_callback(&state, Instant::now())?;
        let assertion = email.broker.resolve(&form.assertion).await?;
        // Why: key discovery can await IO; assertion expiry must use the clock after that wait.
        let identity = assertion.validate(&email.login_host, &state, email.rules_for(kind), unix_seconds()?)?;
        let user = SignedIn { subject: identity.email.parse()?, method: LoginMethod::Email };
        let ticket = Secret::random()?;
        self.flow().accept_callback(&state, &ticket, user, Instant::now())?;
        // Why: the broker's cross-site form flow requires a 200 landing page before navigating to the public origin.
        let location = format!("{}?ticket={}", self.origin.at(FINISH_PATH), ticket.expose());
        let body = format!(
            "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url={location}\"><title>Signing you in</title><p>Signing you in… <a href=\"{location}\">continue</a></p>"
        );
        Ok(auth_response::respond(StatusCode::OK, "text/html; charset=utf-8", body.into()))
    }

    fn finish_email(&self, req: &EdgeRequest) -> Result<Response<Bytes>, AuthError> {
        if req.request.method() != Method::GET || req.exchange != Exchange::Http {
            return Err(AuthError::Invalid("login finish requires GET"));
        }
        let ticket = finish_ticket(req.request.uri())?;
        let issued = Secret::random()?;
        let now = Instant::now();
        let mut flow = self.flow();
        let state = flow.finish_state(&ticket, now)?;
        let browser = cookies::find(req.request.headers(), &cookies::pending_name(state))?.ok_or(AuthError::Browser)?;
        finished_response(flow.finish(&ticket, &browser, &issued, now, unix_seconds()?)?, &issued)
    }

    fn logout(&self, req: &EdgeRequest) -> Result<Response<Bytes>, AuthError> {
        if req.exchange != Exchange::Http {
            return Err(AuthError::Invalid("the logout page is not a WebSocket"));
        }
        if matches!(*req.request.method(), Method::GET | Method::HEAD) {
            return Ok(auth_response::logout_page(self.origin.host()));
        }
        if req.request.method() != Method::POST {
            return Err(AuthError::Invalid("signing out requires POST"));
        }
        let mut response = auth_response::logged_out_page();
        // Why the cookie decides: a page of another site can post here too, but the browser then withholds it.
        if let Some(session) = cookies::find(req.request.headers(), SESSION_COOKIE)? {
            self.flow().end_session(&session);
            add_header(&mut response, header::SET_COOKIE, &cookies::clear_session())?;
        }
        Ok(response)
    }

    async fn exchange_cli(
        &self,
        req: &mut EdgeRequest,
        client: IpAddr,
        issuer: &CarrierSigningKey,
        sessions: Option<&SessionRegistry>,
    ) -> Result<Response<Bytes>, AuthError> {
        require_post(&req.request, req.exchange, "application/json", "invalid CLI token exchange request")?;
        let body = read_bounded_body(req.request.body_mut(), MAX_EXCHANGE_BYTES).await?;
        let payload: CliExchangeRequest =
            serde_json::from_slice(&body).map_err(|_| AuthError::Invalid("invalid CLI token exchange body"))?;
        let code = Secret::nonce(&payload.code)?;
        let verifier: CodeVerifier = payload.code_verifier.parse()?;

        let iat = unix_seconds()?;
        let grant = self.flow().exchange_cli_code(&code, &verifier, Instant::now(), iat)?;
        let SignedIn { subject: sub, method } = grant.user;
        let client = client.to_string();
        if sessions.is_some_and(|sessions| sessions.is_sub_revoked(&sub)) {
            let route = audit_route_for_scope(&grant.scope);
            let identity =
                CarrierIdentity { sub: Some(sub), auth: CarrierAuthKind::Token, jti: None, kid: None, iat: None };
            CarrierAudit {
                tunnel: &req.tunnel,
                route: &route,
                origin: "cli-login",
                identity: &identity,
                client_ip: Some(&client),
            }
            .denied("revoked_sub");
            return Err(AuthError::Recipient);
        }

        let jti = TokenId::random()?;
        let scopes = vec![grant.scope.clone()];
        let claims = TokenClaims {
            iss: TOKEN_ISSUER.to_owned(),
            aud: self.origin.host().to_owned(),
            sub: sub.clone(),
            jti: jti.clone(),
            scopes: scopes.clone(),
            iat,
            exp: grant.expires_at,
        };
        let token = mint_token(issuer, &claims)?;
        if let (LoginMethod::Passkey(passkey), Some(sessions)) = (method, sessions) {
            sessions.record_passkey_token(jti.clone(), passkey, grant.expires_at);
        }
        tracing::info!(
            target: AUDIT_TARGET,
            event = "carrier_token_issued",
            tunnel = &*req.tunnel,
            sub = %sub,
            auth = method.label(),
            jti = %jti,
            kid = %issuer.public_key().key_id(),
            scope = %grant.scope,
            exp = grant.expires_at,
            client_ip = client,
            "CLI login carrier token issued"
        );
        let payload = CliExchangeResponse { token, sub, exp: grant.expires_at, scopes };
        Ok(auth_response::json(serde_json::to_vec(&payload)?))
    }
}

/// Ends the logins of revoked passkeys, until the sign-in itself is gone.
pub(super) async fn enforce_revocations(sign_in: Weak<SignIn>, sessions: Option<SessionRegistry>) {
    let mut readable = true;
    loop {
        tokio::time::sleep(REVOCATION_POLL).await;
        let Some(sign_in) = sign_in.upgrade() else { return };
        let Some(passkeys) = &sign_in.passkeys else { return };
        let checked = match (passkeys.load().await, unix_seconds()) {
            (Ok(book), Ok(now)) => {
                sign_in.end_revoked(&book, sessions.as_ref(), now);
                Ok(())
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        // Why only on a change: a file that stays broken would otherwise repeat this every second.
        if let (Err(error), true) = (&checked, readable) {
            tracing::warn!(%error, "cannot read the passkeys; revoked ones keep their open logins until this is fixed");
        }
        readable = checked.is_ok();
    }
}

struct OpenLogin {
    state: Secret,
    browser: String,
    kind: LoginKind,
}

/// Hands over what a completed login gives: a session cookie, or the code a waiting command exchanges.
fn finished_response(finished: Finished, issued: &Secret) -> Result<Response<Bytes>, AuthError> {
    let (mut response, state) = match finished {
        Finished::Http { state, return_path, lifetime } => {
            let mut response = redirect(return_path.as_str())?;
            add_header(&mut response, header::SET_COOKIE, &cookies::session_cookie(issued, lifetime))?;
            (response, state)
        }
        Finished::Cli { state, loopback_port, cli_state, code, .. } => {
            let mut callback = Url::parse(&format!("http://127.0.0.1:{loopback_port}/callback"))
                .expect("invariant: 127.0.0.1 loopback URL is valid");
            callback.query_pairs_mut().append_pair("code", code.expose()).append_pair("state", cli_state.expose());
            (redirect(callback.as_str())?, state)
        }
    };
    add_header(&mut response, header::SET_COOKIE, &cookies::clear_pending(&state))?;
    Ok(response)
}

fn basic_refusal(refusal: Refusal) -> Result<Response<Bytes>, AuthError> {
    let (status, name, value) = match refusal {
        Refusal::Wrong => (StatusCode::UNAUTHORIZED, header::WWW_AUTHENTICATE, BASIC_CHALLENGE.to_owned()),
        Refusal::Wait(wait) => (StatusCode::TOO_MANY_REQUESTS, header::RETRY_AFTER, whole_seconds(wait).to_string()),
    };
    let mut response = auth_response::text(status, "sign in with a name and password\n");
    add_header(&mut response, name, &value)?;
    Ok(response)
}

/// Whether to answer with the login page rather than a Basic challenge, which browsers turn into a bare prompt.
fn is_from_browser(headers: &HeaderMap) -> bool {
    headers.contains_key("sec-fetch-mode")
        || headers.get_all(header::ACCEPT).iter().any(|accept| {
            accept.to_str().is_ok_and(|accept| accept.to_ascii_lowercase().contains(mime::TEXT_HTML.essence_str()))
        })
}

/// A wait in the whole seconds that `Retry-After` counts in, never shorter than the wait.
fn whole_seconds(wait: std::time::Duration) -> u64 {
    wait.as_secs() + u64::from(wait.subsec_nanos() > 0)
}

fn audit_route_for_scope(scope: &CarrierScope) -> CarrierRoute {
    match scope {
        CarrierScope::Tcp(name) => CarrierRoute::Tcp(name.clone()),
        CarrierScope::Ssh | CarrierScope::TcpAll | CarrierScope::All => CarrierRoute::Ssh,
    }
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

#[derive(Deserialize)]
struct LoginForm {
    state: String,
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct PasskeyForm {
    state: String,
    answer: String,
}

#[derive(Deserialize)]
struct InviteQuery {
    invite: String,
}

#[derive(Deserialize)]
struct EnrollForm {
    invite: String,
    label: String,
    answer: String,
}

#[derive(Deserialize)]
struct StateQuery {
    state: String,
}

fn state_parameter(uri: &Uri) -> Option<String> {
    serde_urlencoded::from_str::<StateQuery>(uri.query()?).ok().map(|query| query.state)
}

fn finish_ticket(uri: &Uri) -> Result<Secret, AuthError> {
    let query = uri.query().ok_or(AuthError::Ticket)?;
    let fields: Vec<(String, String)> = serde_urlencoded::from_str(query).map_err(|_| AuthError::Ticket)?;
    if fields.len() != 1 || fields[0].0 != "ticket" {
        return Err(AuthError::Ticket);
    }
    Secret::nonce(&fields[0].1)
}

fn request_host(request: &Request<EdgeBody>) -> Option<String> {
    request.uri().authority().map(Authority::host).map(str::to_owned).or_else(|| {
        let host = request.headers().get(header::HOST)?.to_str().ok()?;
        host.parse::<Authority>().ok().map(|authority| authority.host().to_owned())
    })
}

/// Checks that a request is a plain POST of `content_type` without a query.
fn require_post(
    request: &Request<EdgeBody>,
    exchange: Exchange,
    content_type: &str,
    problem: &'static str,
) -> Result<(), AuthError> {
    let supplied = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<mime::Mime>().ok());
    if request.method() != Method::POST
        || exchange != Exchange::Http
        || request.uri().query().is_some()
        || supplied.is_none_or(|supplied| supplied.essence_str() != content_type)
    {
        return Err(AuthError::Invalid(problem));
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

pub(super) fn unix_seconds() -> Result<u64, AuthError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| AuthError::Invalid("system clock predates the Unix epoch"))
}

#[cfg(test)]
#[path = "sign_in_tests.rs"]
pub(super) mod tests;
