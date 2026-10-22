use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use http::uri::PathAndQuery;

use crate::broker::Identity;
use crate::secret::SecretKey;
use crate::{AuthError, Secret};

// Why: matches cloudflared's broker login-state lifetime.
pub const PENDING_TTL: Duration = Duration::from_mins(10);
// Why: a ticket only needs to survive the immediate navigation from callback to finish.
pub const TICKET_TTL: Duration = Duration::from_secs(60);
// Why: matches cloudflared's session cap; the Access identity expiry may shorten it.
pub const SESSION_TTL: Duration = Duration::from_hours(4);
// Why: bound process-local login/session memory; revise if measured concurrent use needs larger budgets.
const MAX_PENDING: usize = 1024;
const MAX_SESSIONS: usize = 4096;

struct Pending {
    browser: Secret,
    return_path: PathAndQuery,
    deadline: Instant,
}

struct Ticket {
    state: Secret,
    identity: Identity,
    deadline: Instant,
}

pub struct Finished {
    pub state: Secret,
    pub return_path: PathAndQuery,
    pub lifetime: u64,
}

#[derive(Default)]
pub struct Flow {
    pending: BTreeMap<SecretKey, Pending>,
    tickets: BTreeMap<SecretKey, Ticket>,
    sessions: BTreeMap<SecretKey, Instant>,
}

impl Flow {
    pub fn expire(&mut self, now: Instant) {
        self.pending.retain(|_, pending| now < pending.deadline);
        self.tickets.retain(|_, ticket| now < ticket.deadline && self.pending.contains_key(&ticket.state.key()));
        self.sessions.retain(|_, deadline| now < *deadline);
    }

    /// Registers a login with independent browser binding and a local return path.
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
        let previous =
            self.pending.insert(state.key(), Pending { browser, return_path: path, deadline: now + PENDING_TTL });
        assert!(previous.is_none(), "invariant: generated login states are unique");
        Ok(())
    }

    pub fn awaiting_callback(&self, state: &Secret, now: Instant) -> Result<(), AuthError> {
        let key = state.key();
        if self.pending.get(&key).is_none_or(|pending| now >= pending.deadline)
            || self.tickets.values().any(|ticket| ticket.state.key() == key)
        {
            return Err(AuthError::Pending);
        }
        Ok(())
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

    /// Consumes a browser-bound ticket exactly once and issues a process-local session.
    ///
    /// # Panics
    /// If internal maps violate their validated relationships, or the caller reuses a generated session.
    pub fn finish(
        &mut self,
        ticket_id: &Secret,
        browser: &str,
        session: &Secret,
        now: Instant,
        unix_seconds: u64,
    ) -> Result<Finished, AuthError> {
        let state = self.finish_state(ticket_id, now)?;
        let pending = self.pending.get(&state.key()).expect("invariant: finish_state validated this pending login");
        if !pending.browser.matches(browser) {
            return Err(AuthError::Browser);
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(AuthError::Capacity);
        }
        let ticket_key = ticket_id.key();
        let ticket = self.tickets.get(&ticket_key).expect("invariant: finish_state validated this ticket");
        let remaining = ticket
            .identity
            .expires_at
            .checked_sub(unix_seconds)
            .filter(|seconds| *seconds > 0)
            .ok_or(AuthError::Invalid("Access identity has expired"))?;
        let lifetime = remaining.min(SESSION_TTL.as_secs());
        let ticket = self.tickets.remove(&ticket_key).expect("invariant: ticket was validated under exclusive access");
        let pending = self
            .pending
            .remove(&ticket.state.key())
            .expect("invariant: pending login was validated under exclusive access");
        let previous = self.sessions.insert(session.key(), now + Duration::from_secs(lifetime));
        assert!(previous.is_none(), "invariant: generated sessions are unique");
        Ok(Finished { state: ticket.state, return_path: pending.return_path, lifetime })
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
