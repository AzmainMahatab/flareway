use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use http::uri::PathAndQuery;

use crate::broker::Identity;
use crate::carrier::CarrierScope;
use crate::pkce::{CLI_CODE_TTL, CliLoginRequest, CodeChallenge, CodeVerifier};
use crate::secret::SecretKey;
use crate::{AuthError, Secret};

// Why: matches cloudflared's broker login-state lifetime.
pub const PENDING_TTL: Duration = Duration::from_mins(10);
// Why: a ticket only needs to survive the immediate navigation from callback to finish.
pub const TICKET_TTL: Duration = Duration::from_mins(1);
// Why: local HTTP sessions and ephemeral OTP carrier tokens last 4 hours (matching cloudflared's
// intended session cap) rather than clamping to the broker's identity_exp, which Cloudflare's
// Access app currently issues for ~5 s (cloudflare/cloudflared#1752).
pub const SESSION_TTL: Duration = Duration::from_hours(4);
// Why: bound process-local login/session memory; revise if measured concurrent use needs larger budgets.
const MAX_PENDING: usize = 1024;
const MAX_SESSIONS: usize = 4096;
const MAX_CLI_CODES: usize = 1024;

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
    deadline: Instant,
}

struct Ticket {
    state: Secret,
    identity: Identity,
    deadline: Instant,
}

struct CliCodeEntry {
    code_challenge: CodeChallenge,
    email: String,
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
    pub email: String,
    pub scope: CarrierScope,
    pub expires_at: u64,
}

#[derive(Default)]
pub struct Flow {
    pending: BTreeMap<SecretKey, Pending>,
    tickets: BTreeMap<SecretKey, Ticket>,
    sessions: BTreeMap<SecretKey, Instant>,
    cli_codes: BTreeMap<SecretKey, CliCodeEntry>,
}

impl Flow {
    pub fn expire(&mut self, now: Instant) {
        self.pending.retain(|_, pending| now < pending.deadline);
        self.tickets.retain(|_, ticket| now < ticket.deadline && self.pending.contains_key(&ticket.state.key()));
        self.sessions.retain(|_, deadline| now < *deadline);
        self.cli_codes.retain(|_, entry| now < entry.deadline);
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
        let previous = self
            .pending
            .insert(state.key(), Pending { browser, target: PendingTarget::Http(path), deadline: now + PENDING_TTL });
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
        let previous = self
            .pending
            .insert(state.key(), Pending { browser, target: PendingTarget::Cli(request), deadline: now + PENDING_TTL });
        assert!(previous.is_none(), "invariant: generated login states are unique");
        Ok(())
    }

    pub fn awaiting_callback(&self, state: &Secret, now: Instant) -> Result<LoginKind, AuthError> {
        let key = state.key();
        let Some(pending) = self.pending.get(&key).filter(|pending| now < pending.deadline) else {
            return Err(AuthError::Pending);
        };
        if self.tickets.values().any(|ticket| ticket.state.key() == key) {
            return Err(AuthError::Pending);
        }
        Ok(match pending.target {
            PendingTarget::Http(_) => LoginKind::Http,
            PendingTarget::Cli(_) => LoginKind::Cli,
        })
    }

    /// Exchanges a validated assertion for a short-lived ticket.
    ///
    /// # Panics
    /// If the caller reuses a generated ticket.
    pub fn accept_callback(
        &mut self,
        state: &Secret,
        ticket: &Secret,
        identity: Identity,
        now: Instant,
    ) -> Result<(), AuthError> {
        self.awaiting_callback(state, now)?;
        let previous =
            self.tickets.insert(ticket.key(), Ticket { state: state.clone(), identity, deadline: now + TICKET_TTL });
        assert!(previous.is_none(), "invariant: generated login tickets are unique");
        Ok(())
    }

    pub fn finish_state(&self, ticket: &Secret, now: Instant) -> Result<&Secret, AuthError> {
        let ticket = self.tickets.get(&ticket.key()).filter(|ticket| now < ticket.deadline).ok_or(AuthError::Ticket)?;
        if self.pending.get(&ticket.state.key()).is_none_or(|pending| now >= pending.deadline) {
            return Err(AuthError::Pending);
        }
        Ok(&ticket.state)
    }

    /// Consumes a browser-bound ticket once and either issues a session or creates a CLI exchange code.
    ///
    /// # Panics
    /// If internal maps violate their validated relationships, or the caller reuses a generated secret.
    pub fn finish(
        &mut self,
        ticket_id: &Secret,
        browser: &str,
        issued: &Secret,
        now: Instant,
        unix_seconds: u64,
    ) -> Result<Finished, AuthError> {
        let state = self.finish_state(ticket_id, now)?;
        let pending = self.pending.get(&state.key()).expect("invariant: finish_state validated this pending login");
        if !pending.browser.matches(browser) {
            return Err(AuthError::Browser);
        }
        match &pending.target {
            PendingTarget::Http(_) if self.sessions.len() >= MAX_SESSIONS => return Err(AuthError::Capacity),
            PendingTarget::Cli(_) if self.cli_codes.len() >= MAX_CLI_CODES => return Err(AuthError::Capacity),
            PendingTarget::Http(_) | PendingTarget::Cli(_) => {}
        }
        let ticket_key = ticket_id.key();
        // Why: once the fresh broker assertion is verified at callback, the connector owns its local
        // session/token lifetime (SESSION_TTL) and revocation (process restart or AccessPolicy).
        // Clamping to identity_exp breaks logins while Cloudflare's broker issues ~5 s identities
        // (cloudflare/cloudflared#1752).
        let lifetime = SESSION_TTL.as_secs();
        let ticket = self.tickets.remove(&ticket_key).expect("invariant: ticket was validated under exclusive access");
        let pending = self
            .pending
            .remove(&ticket.state.key())
            .expect("invariant: pending login was validated under exclusive access");
        match pending.target {
            PendingTarget::Http(return_path) => {
                let previous = self.sessions.insert(issued.key(), now + SESSION_TTL);
                assert!(previous.is_none(), "invariant: generated sessions are unique");
                Ok(Finished::Http { state: ticket.state, return_path, lifetime })
            }
            PendingTarget::Cli(request) => {
                let expires_at = unix_seconds.saturating_add(lifetime);
                let previous = self.cli_codes.insert(
                    issued.key(),
                    CliCodeEntry {
                        code_challenge: request.code_challenge,
                        email: ticket.identity.email,
                        scope: request.scope,
                        expires_at,
                        deadline: now + CLI_CODE_TTL,
                    },
                );
                assert!(previous.is_none(), "invariant: generated CLI authorization codes are unique");
                Ok(Finished::Cli {
                    state: ticket.state,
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
        Ok(CliGrant { email: entry.email, scope: entry.scope, expires_at: entry.expires_at })
    }

    #[must_use]
    pub fn authenticated(&self, cookie: &str, now: Instant) -> bool {
        Secret::nonce(cookie)
            .ok()
            .and_then(|session| self.sessions.get(&session.key()))
            .is_some_and(|deadline| now < *deadline)
    }
}

pub fn validate_return_path(path: &PathAndQuery) -> Result<(), AuthError> {
    if !path.path().starts_with('/') || path.path().starts_with("//") || path.path().contains('\\') {
        return Err(AuthError::Invalid("login return path must remain on the relay host"));
    }
    Ok(())
}
