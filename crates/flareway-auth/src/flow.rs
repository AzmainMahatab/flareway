use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use http::uri::PathAndQuery;

use crate::carrier::{CarrierScope, Subject};
use crate::passkey::{PasskeyChallenge, PasskeyId};
use crate::pkce::{CLI_CODE_TTL, CliLoginRequest, CodeChallenge, CodeVerifier};
use crate::secret::SecretKey;
use crate::{AuthError, Secret};

// Why: matches cloudflared's broker login-state lifetime.
pub const PENDING_TTL: Duration = Duration::from_mins(10);
// Why: a ticket only needs to survive the immediate navigation from callback to finish.
pub const TICKET_TTL: Duration = Duration::from_mins(1);
// Why: unless configured otherwise, local HTTP sessions and login tokens last 4 hours (matching cloudflared's
// intended session cap) rather than clamping to the broker's identity_exp, which Cloudflare's
// Access app currently issues for ~5 s (cloudflare/cloudflared#1752).
pub const SESSION_TTL: Duration = Duration::from_hours(4);
// Why: bound process-local login/session memory; revise if measured concurrent use needs larger budgets.
const MAX_PENDING: usize = 1024;
const MAX_SESSIONS: usize = 4096;
const MAX_CLI_CODES: usize = 1024;
const MIN_LIFETIME: Duration = Duration::from_mins(1);
const MAX_LIFETIME: Duration = Duration::from_hours(30 * 24);

/// How long a login lasts: an HTTP session, and the token a CLI login issues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginLifetime(Duration);

impl LoginLifetime {
    pub const DEFAULT: Self = Self(SESSION_TTL);

    pub fn new(lifetime: Duration) -> Result<Self, AuthError> {
        if !(MIN_LIFETIME..=MAX_LIFETIME).contains(&lifetime) {
            return Err(AuthError::Invalid("a login may last between one minute and 30 days"));
        }
        Ok(Self(lifetime))
    }
}

impl Default for LoginLifetime {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// How a user proved who they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginMethod {
    Email,
    Password,
    Passkey(PasskeyId),
}

impl LoginMethod {
    /// The name used in audit records.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Email => "email-otp",
            Self::Password => "password",
            Self::Passkey(_) => "passkey",
        }
    }

    /// Whether the credential behind the login still counts, given which passkeys do.
    fn is_valid(self, is_known: impl Fn(PasskeyId) -> bool) -> bool {
        match self {
            Self::Email | Self::Password => true,
            Self::Passkey(id) => is_known(id),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedIn {
    pub subject: Subject,
    pub method: LoginMethod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginKind {
    Http,
    Cli,
}

enum PendingTarget {
    Http(PathAndQuery),
    Cli(CliLoginRequest),
}

struct Pending {
    browser: Secret,
    target: PendingTarget,
    passkey: Option<PasskeyChallenge>,
    deadline: Instant,
}

struct Session {
    method: LoginMethod,
    deadline: Instant,
}

struct Ticket {
    state: Secret,
    user: SignedIn,
    deadline: Instant,
}

struct CliCodeEntry {
    code_challenge: CodeChallenge,
    user: SignedIn,
    scope: CarrierScope,
    expires_at: u64,
    deadline: Instant,
}

pub enum Finished {
    Http { state: Secret, return_path: PathAndQuery, lifetime: u64 },
    Cli { state: Secret, loopback_port: u16, cli_state: Secret, code: Secret, lifetime: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliGrant {
    pub user: SignedIn,
    pub scope: CarrierScope,
    pub expires_at: u64,
}

#[derive(Default)]
pub struct Flow {
    lifetime: LoginLifetime,
    pending: BTreeMap<SecretKey, Pending>,
    tickets: BTreeMap<SecretKey, Ticket>,
    sessions: BTreeMap<SecretKey, Session>,
    cli_codes: BTreeMap<SecretKey, CliCodeEntry>,
}

impl Flow {
    #[must_use]
    pub fn new(lifetime: LoginLifetime) -> Self {
        Self { lifetime, ..Self::default() }
    }

    pub fn expire(&mut self, now: Instant) {
        self.pending.retain(|_, pending| now < pending.deadline);
        self.tickets.retain(|_, ticket| now < ticket.deadline && self.pending.contains_key(&ticket.state.key()));
        self.sessions.retain(|_, session| now < session.deadline);
        self.cli_codes.retain(|_, entry| now < entry.deadline);
    }

    /// Ends every session and unused CLI code of a passkey that `is_known` denies.
    pub fn end_revoked(&mut self, is_known: impl Fn(PasskeyId) -> bool) {
        self.sessions.retain(|_, session| session.method.is_valid(&is_known));
        self.cli_codes.retain(|_, entry| entry.user.method.is_valid(&is_known));
    }

    /// Lets the open login `state` be completed with an answer to `challenge`, in place of any earlier challenge.
    pub fn offer_passkey(
        &mut self,
        state: &Secret,
        challenge: PasskeyChallenge,
        now: Instant,
    ) -> Result<(), AuthError> {
        let pending = self.pending.get_mut(&state.key()).filter(|pending| now < pending.deadline);
        pending.ok_or(AuthError::Pending)?.passkey = Some(challenge);
        Ok(())
    }

    /// Takes the challenge of the open login `state`, so that it cannot be answered twice.
    pub fn take_passkey_challenge(&mut self, state: &Secret) -> Option<PasskeyChallenge> {
        self.pending.get_mut(&state.key())?.passkey.take()
    }

    /// Registers an HTTP browser login with independent browser binding and a local return path.
    ///
    /// # Panics
    /// If the caller reuses a generated state.
    pub fn begin(
        &mut self,
        path: PathAndQuery,
        state: &Secret,
        browser: Secret,
        now: Instant,
    ) -> Result<(), AuthError> {
        if self.pending.len() >= MAX_PENDING {
            return Err(AuthError::Capacity);
        }
        validate_return_path(&path)?;
        let previous = self.pending.insert(
            state.key(),
            Pending { browser, target: PendingTarget::Http(path), passkey: None, deadline: now + PENDING_TTL },
        );
        assert!(previous.is_none(), "invariant: generated login states are unique");
        Ok(())
    }

    /// Registers a CLI loopback PKCE login with independent browser binding.
    ///
    /// # Panics
    /// If the caller reuses a generated state.
    pub fn begin_cli(
        &mut self,
        request: CliLoginRequest,
        state: &Secret,
        browser: Secret,
        now: Instant,
    ) -> Result<(), AuthError> {
        if self.pending.len() >= MAX_PENDING {
            return Err(AuthError::Capacity);
        }
        request.validate()?;
        let previous = self.pending.insert(
            state.key(),
            Pending { browser, target: PendingTarget::Cli(request), passkey: None, deadline: now + PENDING_TTL },
        );
        assert!(previous.is_none(), "invariant: generated login states are unique");
        Ok(())
    }

    pub fn awaiting_callback(&self, state: &Secret, now: Instant) -> Result<LoginKind, AuthError> {
        let key = state.key();
        let kind = self.kind(state, now)?;
        if self.tickets.values().any(|ticket| ticket.state.key() == key) {
            return Err(AuthError::Pending);
        }
        Ok(kind)
    }

    /// What the open login `state` is for.
    pub fn kind(&self, state: &Secret, now: Instant) -> Result<LoginKind, AuthError> {
        Ok(match self.open(state, now)?.target {
            PendingTarget::Http(_) => LoginKind::Http,
            PendingTarget::Cli(_) => LoginKind::Cli,
        })
    }

    fn open(&self, state: &Secret, now: Instant) -> Result<&Pending, AuthError> {
        self.pending.get(&state.key()).filter(|pending| now < pending.deadline).ok_or(AuthError::Pending)
    }

    /// Checks that `browser` is the one that began the login `state`.
    pub fn check_browser(&self, state: &Secret, browser: &str, now: Instant) -> Result<(), AuthError> {
        if self.open(state, now)?.browser.matches(browser) { Ok(()) } else { Err(AuthError::Browser) }
    }

    /// Exchanges a validated assertion for a short-lived ticket.
    ///
    /// # Panics
    /// If the caller reuses a generated ticket.
    pub fn accept_callback(
        &mut self,
        state: &Secret,
        ticket: &Secret,
        user: SignedIn,
        now: Instant,
    ) -> Result<(), AuthError> {
        self.awaiting_callback(state, now)?;
        let previous =
            self.tickets.insert(ticket.key(), Ticket { state: state.clone(), user, deadline: now + TICKET_TTL });
        assert!(previous.is_none(), "invariant: generated login tickets are unique");
        Ok(())
    }

    pub fn finish_state(&self, ticket: &Secret, now: Instant) -> Result<&Secret, AuthError> {
        let ticket = self.tickets.get(&ticket.key()).filter(|ticket| now < ticket.deadline).ok_or(AuthError::Ticket)?;
        self.open(&ticket.state, now)?;
        Ok(&ticket.state)
    }

    /// Consumes a browser-bound ticket once and completes its login.
    ///
    /// # Panics
    /// If the caller reuses a generated secret.
    pub fn finish(
        &mut self,
        ticket_id: &Secret,
        browser: &str,
        issued: &Secret,
        now: Instant,
        unix_seconds: u64,
    ) -> Result<Finished, AuthError> {
        let state = self.finish_state(ticket_id, now)?.clone();
        let user = self.tickets[&ticket_id.key()].user.clone();
        let finished = self.complete(state, browser, user, issued, now, unix_seconds)?;
        self.tickets.remove(&ticket_id.key());
        Ok(finished)
    }

    /// Ends the login `state` for a verified `user`, and either issues a session or creates a CLI exchange code.
    ///
    /// # Panics
    /// If the caller reuses a generated secret.
    pub fn complete(
        &mut self,
        state: Secret,
        browser: &str,
        user: SignedIn,
        issued: &Secret,
        now: Instant,
        unix_seconds: u64,
    ) -> Result<Finished, AuthError> {
        self.check_browser(&state, browser, now)?;
        match self.open(&state, now)?.target {
            PendingTarget::Http(_) if self.sessions.len() >= MAX_SESSIONS => return Err(AuthError::Capacity),
            PendingTarget::Cli(_) if self.cli_codes.len() >= MAX_CLI_CODES => return Err(AuthError::Capacity),
            PendingTarget::Http(_) | PendingTarget::Cli(_) => {}
        }
        // Why: once the user is verified, the connector owns its local session/token lifetime and revocation
        // (process restart or AccessPolicy).
        // Clamping to identity_exp breaks logins while Cloudflare's broker issues ~5 s identities
        // (cloudflare/cloudflared#1752).
        let lifetime = self.lifetime.0.as_secs();
        let pending =
            self.pending.remove(&state.key()).expect("invariant: pending login was validated under exclusive access");
        match pending.target {
            PendingTarget::Http(return_path) => {
                let previous = self
                    .sessions
                    .insert(issued.key(), Session { method: user.method, deadline: now + self.lifetime.0 });
                assert!(previous.is_none(), "invariant: generated sessions are unique");
                Ok(Finished::Http { state, return_path, lifetime })
            }
            PendingTarget::Cli(request) => {
                let expires_at = unix_seconds.saturating_add(lifetime);
                let previous = self.cli_codes.insert(
                    issued.key(),
                    CliCodeEntry {
                        code_challenge: request.code_challenge,
                        user,
                        scope: request.scope,
                        expires_at,
                        deadline: now + CLI_CODE_TTL,
                    },
                );
                assert!(previous.is_none(), "invariant: generated CLI authorization codes are unique");
                Ok(Finished::Cli {
                    state,
                    loopback_port: request.loopback_port,
                    cli_state: request.cli_state,
                    code: issued.clone(),
                    lifetime,
                })
            }
        }
    }

    /// Consumes a single-use CLI authorization code after verifying the RFC 7636 PKCE verifier.
    pub fn exchange_cli_code(
        &mut self,
        code: &Secret,
        verifier: &CodeVerifier,
        now: Instant,
        unix_seconds: u64,
    ) -> Result<CliGrant, AuthError> {
        let entry = self.cli_codes.remove(&code.key()).ok_or(AuthError::Ticket)?;
        if now >= entry.deadline {
            return Err(AuthError::Ticket);
        }
        if entry.expires_at <= unix_seconds {
            return Err(AuthError::Invalid("CLI login grant has expired"));
        }
        if !entry.code_challenge.matches_verifier(verifier) {
            return Err(AuthError::Invalid("PKCE code verifier does not match login challenge"));
        }
        Ok(CliGrant { user: entry.user, scope: entry.scope, expires_at: entry.expires_at })
    }

    #[must_use]
    pub fn authenticated(&self, cookie: &str, now: Instant) -> bool {
        Secret::nonce(cookie)
            .ok()
            .and_then(|session| self.sessions.get(&session.key()))
            .is_some_and(|session| now < session.deadline)
    }

    /// Ends the session behind `cookie`; one that is unknown or over already has no effect to undo.
    pub fn end_session(&mut self, cookie: &str) {
        if let Ok(session) = Secret::nonce(cookie) {
            self.sessions.remove(&session.key());
        }
    }
}

pub fn validate_return_path(path: &PathAndQuery) -> Result<(), AuthError> {
    if !path.path().starts_with('/') || path.path().starts_with("//") || path.path().contains('\\') {
        return Err(AuthError::Invalid("login return path must remain on the relay host"));
    }
    Ok(())
}
