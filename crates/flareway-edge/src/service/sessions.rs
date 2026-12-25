//! Process-local registry of active carrier sessions for live revocation cancellation.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use flareway_auth::AuthError;
use flareway_auth::carrier::{
    AccessPolicy, CarrierAuthKind, CarrierIdentity, CarrierRoute, SeenProofs, Subject, TokenId, verify_pop_header,
    verify_token,
};
use flareway_auth::passkey::PasskeyId;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct RegistryState {
    policy: Option<AccessPolicy>,
    require_policy: bool,
    next_id: u64,
    active: BTreeMap<u64, ActiveSession>,
    /// Tokens issued to passkey logins that have not expired. Kept here because a sign-in is rebuilt with its tunnel.
    passkey_tokens: BTreeMap<TokenId, PasskeyToken>,
    seen_proofs: SeenProofs,
}

struct PasskeyToken {
    passkey: PasskeyId,
    /// Unix seconds.
    expires: u64,
    /// The passkey was revoked, so the token is refused whatever the policy says.
    withdrawn: bool,
}

struct ActiveSession {
    route: CarrierRoute,
    identity: CarrierIdentity,
    cancel: CancellationToken,
}

/// Coordinates active `TcpOverWebSocket` streams with live access-policy updates.
#[derive(Clone)]
pub struct SessionRegistry {
    inner: Arc<Mutex<RegistryState>>,
}

impl fmt::Debug for SessionRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (active, require_policy) = {
            let state = self.inner.lock().expect("invariant: session registry mutex is not poisoned");
            (state.active.len(), state.require_policy)
        };
        f.debug_struct("SessionRegistry")
            .field("active", &active)
            .field("require_policy", &require_policy)
            .finish_non_exhaustive()
    }
}

/// Removes an active carrier session from `SessionRegistry` as soon as its handler returns.
pub struct ActiveSessionGuard {
    id: u64,
    inner: Arc<Mutex<RegistryState>>,
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        let mut state = self.inner.lock().expect("invariant: session registry mutex is not poisoned");
        state.active.remove(&self.id);
    }
}

impl SessionRegistry {
    #[must_use]
    pub fn new(policy: Option<AccessPolicy>, require_policy: bool) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RegistryState {
                policy,
                require_policy,
                next_id: 1,
                ..RegistryState::default()
            })),
        }
    }

    /// Returns whether this registry requires an access policy before permitting carrier requests.
    ///
    /// # Panics
    /// Never in practice: the lock protects only short synchronous memory updates.
    #[must_use]
    pub fn is_policy_required(&self) -> bool {
        self.inner.lock().expect("invariant: session registry mutex is not poisoned").require_policy
    }

    /// Checks whether `identity` is permitted to access `route` under the current policy snapshot.
    ///
    /// # Panics
    /// Never in practice: the lock protects only short synchronous memory updates.
    #[must_use]
    pub fn permits(&self, identity: &CarrierIdentity, route: &CarrierRoute) -> bool {
        let state = self.inner.lock().expect("invariant: session registry mutex is not poisoned");
        permits_locked(&state, identity, route)
    }

    /// Verifies a capability token for `route` on `host` under the current policy snapshot.
    pub(super) fn verify_token(
        &self,
        token: &str,
        host: &str,
        route: &CarrierRoute,
        unix_seconds: u64,
    ) -> Result<CarrierIdentity, AuthError> {
        let state = self.inner.lock().expect("invariant: session registry mutex is not poisoned");
        let policy = state.policy.as_ref().ok_or(AuthError::Invalid("no access policy is in force"))?;
        verify_token(token, host, route, policy, unix_seconds)
    }

    /// Verifies a client's proof that it holds its key, for `route` at `path` on `host`, and accepts it only once.
    pub(super) fn verify_proof(
        &self,
        proof: &str,
        host: &str,
        path: &str,
        route: &CarrierRoute,
        unix_seconds: u64,
    ) -> Result<CarrierIdentity, AuthError> {
        let mut state = self.inner.lock().expect("invariant: session registry mutex is not poisoned");
        let RegistryState { policy, seen_proofs, .. } = &mut *state;
        let policy = policy.as_ref().ok_or(AuthError::Invalid("no access policy is in force"))?;
        verify_pop_header(proof, host, path, route, policy, seen_proofs, unix_seconds)
    }

    /// Checks whether the current active policy has explicitly revoked `sub`.
    ///
    /// # Panics
    /// Never in practice: the lock protects only short synchronous memory updates.
    #[must_use]
    pub fn is_sub_revoked(&self, sub: &Subject) -> bool {
        let state = self.inner.lock().expect("invariant: session registry mutex is not poisoned");
        state.policy.as_ref().is_some_and(|policy| policy.revoked_subs.contains(sub))
    }

    /// Atomically verifies `identity` against the current policy and registers an active cancellable session.
    ///
    /// # Panics
    /// Never in practice: the lock protects only short synchronous memory updates.
    pub fn register_if_permitted(
        &self,
        route: CarrierRoute,
        identity: CarrierIdentity,
    ) -> Result<(ActiveSessionGuard, CancellationToken), &'static str> {
        let mut state = self.inner.lock().expect("invariant: session registry mutex is not poisoned");
        if !permits_locked(&state, &identity, &route) {
            return Err("carrier identity is revoked or lacks route scope");
        }
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        let cancel = CancellationToken::new();
        state.active.insert(id, ActiveSession { route, identity, cancel: cancel.clone() });
        Ok((ActiveSessionGuard { id, inner: Arc::clone(&self.inner) }, cancel))
    }

    /// Installs a new policy snapshot and cancels any active sessions it no longer permits.
    ///
    /// # Panics
    /// Never in practice: the lock protects only short synchronous memory updates.
    #[must_use]
    pub fn update_policy(&self, policy: AccessPolicy) -> usize {
        let mut state = self.inner.lock().expect("invariant: session registry mutex is not poisoned");
        let mut cancelled = 0;
        for session in state.active.values() {
            if !policy.permits_active_identity(&session.identity, &session.route) && !session.cancel.is_cancelled() {
                session.cancel.cancel();
                cancelled += 1;
            }
        }
        state.policy = Some(policy);
        cancelled
    }

    /// Remembers that the token `jti`, valid until `expires`, stands on `passkey`.
    pub(super) fn record_passkey_token(&self, jti: TokenId, passkey: PasskeyId, expires: u64) {
        let mut state = self.inner.lock().expect("invariant: session registry mutex is not poisoned");
        state.passkey_tokens.insert(jti, PasskeyToken { passkey, expires, withdrawn: false });
    }

    /// Refuses the tokens of every passkey that `is_known` denies, and ends their streams.
    pub(super) fn withdraw_revoked(&self, is_known: impl Fn(PasskeyId) -> bool, now: u64) {
        let mut state = self.inner.lock().expect("invariant: session registry mutex is not poisoned");
        let RegistryState { active, passkey_tokens, .. } = &mut *state;
        for token in passkey_tokens.values_mut() {
            token.withdrawn |= !is_known(token.passkey);
        }
        let is_withdrawn = |jti| passkey_tokens.get(jti).is_some_and(|token| token.withdrawn);
        for session in active.values().filter(|session| session.identity.jti.as_ref().is_some_and(is_withdrawn)) {
            session.cancel.cancel();
        }
        // Why last: an open stream may outlive its token, and must still end with the passkey.
        let in_use = |jti: &TokenId| active.values().any(|session| session.identity.jti.as_ref() == Some(jti));
        passkey_tokens.retain(|jti, token| now < token.expires || in_use(jti));
    }

    /// Returns the number of currently active carrier sessions tracked by this registry.
    ///
    /// # Panics
    /// Never in practice: the lock protects only short synchronous memory updates.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.inner.lock().expect("invariant: session registry mutex is not poisoned").active.len()
    }
}

fn permits_locked(state: &RegistryState, identity: &CarrierIdentity, route: &CarrierRoute) -> bool {
    if identity.jti.as_ref().is_some_and(|jti| state.passkey_tokens.get(jti).is_some_and(|token| token.withdrawn)) {
        return false;
    }
    match (state.require_policy, &state.policy) {
        (true, None) => false,
        (true, Some(_)) if identity.auth == CarrierAuthKind::Public => false,
        (_, Some(policy)) => policy.permits_active_identity(identity, route),
        (false, None) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flareway_auth::carrier::{CarrierScope, CarrierSigningKey, TokenId};

    #[test]
    fn registration_is_atomic_and_revocation_cancels_only_matching_sessions() {
        let issuer = CarrierSigningKey::generate().expect("issuer");
        let bob_key = CarrierSigningKey::generate().expect("bob");
        let mut initial = AccessPolicy::empty();
        initial.add_issuer(issuer.public_key()).expect("issuer");
        initial
            .upsert_key(
                "bob".parse().expect("sub"),
                bob_key.public_key(),
                vec![CarrierScope::Ssh, CarrierScope::Tcp("pg".into())],
            )
            .expect("bob");

        let registry = SessionRegistry::new(Some(initial.clone()), true);
        let alice_id = CarrierIdentity {
            sub: Some("alice".parse().expect("sub")),
            auth: CarrierAuthKind::Token,
            jti: Some(TokenId::random().expect("jti")),
            kid: Some(issuer.public_key().key_id()),
            iat: Some(1_000),
        };
        let bob_id = CarrierIdentity {
            sub: Some("bob".parse().expect("sub")),
            auth: CarrierAuthKind::Pubkey,
            jti: None,
            kid: Some(bob_key.public_key().key_id()),
            iat: None,
        };

        assert!(registry.register_if_permitted(CarrierRoute::Ssh, CarrierIdentity::public()).is_err());

        let (alice_guard, alice_cancel) =
            registry.register_if_permitted(CarrierRoute::Tcp("pg".into()), alice_id.clone()).expect("alice ok");
        let (bob_pg_guard, bob_pg_cancel) =
            registry.register_if_permitted(CarrierRoute::Tcp("pg".into()), bob_id.clone()).expect("bob pg ok");
        let (bob_ssh_guard, bob_ssh_cancel) =
            registry.register_if_permitted(CarrierRoute::Ssh, bob_id.clone()).expect("bob ssh ok");
        assert_eq!(registry.active_count(), 3);

        // Narrow Bob's scopes to SSH only and revoke Alice.
        let mut updated = initial;
        updated.revoke_sub("alice".parse().expect("sub")).expect("revoke alice");
        updated
            .upsert_key("bob".parse().expect("sub"), bob_key.public_key(), vec![CarrierScope::Ssh])
            .expect("narrow bob");

        let cancelled = registry.update_policy(updated);
        assert_eq!(cancelled, 2);
        assert!(alice_cancel.is_cancelled());
        assert!(bob_pg_cancel.is_cancelled());
        assert!(!bob_ssh_cancel.is_cancelled());
        assert!(registry.register_if_permitted(CarrierRoute::Tcp("pg".into()), alice_id).is_err());
        assert!(registry.register_if_permitted(CarrierRoute::Tcp("pg".into()), bob_id).is_err());

        drop(alice_guard);
        drop(bob_pg_guard);
        drop(bob_ssh_guard);
        assert_eq!(registry.active_count(), 0);
    }
}
