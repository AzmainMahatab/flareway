//! Changing a running relay tunnel's access policy.
//!
//! [`LivePolicy::update`] enforces a policy in the connector at once, then asks the tunnel's supervisor to bring the
//! Worker in line. The supervisor owns every deployment and reads the newest policy for each, so concurrent updates
//! and tunnel replacements cannot put an older policy back.

use std::sync::{Arc, Mutex};

use flareway_auth::carrier::{AccessPolicy, effective_policy};
use flareway_edge::service::SessionRegistry;
use tokio::sync::{mpsc, oneshot};
use tracing::info;

use super::relay_auth::ResolvedAuth;
use crate::error::{Error, Result};

type Reply = oneshot::Sender<Result<()>>;

/// The policy in force, shared by the tunnel handle and the supervisor.
pub(super) struct LivePolicy {
    issuer: Option<flareway_auth::carrier::CarrierPublicKey>,
    sessions: SessionRegistry,
    // Why: also held while installing a policy in `sessions`, so both always hold the same one.
    current: Mutex<Option<AccessPolicy>>,
    // Why: unbounded because each entry belongs to one caller, whose policy must reach the Worker even if it stops
    // waiting.
    requests: mpsc::UnboundedSender<Reply>,
}

impl LivePolicy {
    pub(super) fn new(auth: &ResolvedAuth) -> (Arc<Self>, PolicyRequests) {
        let (requests, queue) = mpsc::unbounded_channel();
        let live = Self {
            issuer: auth.issuer_pubkey.clone(),
            sessions: SessionRegistry::new(auth.policy.clone(), auth.policy.is_some()),
            current: Mutex::new(auth.policy.clone()),
            requests,
        };
        (Arc::new(live), PolicyRequests { queue, active: None })
    }

    pub(super) const fn sessions(&self) -> &SessionRegistry {
        &self.sessions
    }

    pub(super) fn current(&self) -> Option<AccessPolicy> {
        self.current.lock().expect("invariant: access policy mutex is not poisoned").clone()
    }

    pub(super) async fn update(&self, policy: &AccessPolicy) -> Result<()> {
        // Why: without a policy at start, the Worker forwards no client identities to decide on.
        if !self.sessions.is_policy_required() {
            return Err(Error::AccessPolicyNotEnabled);
        }
        self.enforce(policy)?;
        let (reply, outcome) = oneshot::channel();
        self.requests.send(reply).map_err(|_| Error::TunnelStopped)?;
        outcome
            .await
            .map_err(|_| Error::TunnelStopped)?
            .map_err(|source| Error::PolicyRedeploy { source: Box::new(source) })
    }

    fn enforce(&self, policy: &AccessPolicy) -> Result<()> {
        let policy = effective_policy(Some(policy), self.issuer.as_ref())?
            .expect("invariant: merging into a given policy yields a policy");
        let mut current = self.current.lock().expect("invariant: access policy mutex is not poisoned");
        if current.as_ref() == Some(&policy) {
            return Ok(());
        }
        let cancelled_sessions = self.sessions.update_policy(policy.clone());
        *current = Some(policy);
        drop(current);
        info!(cancelled_sessions, "connector enforces the updated carrier access policy");
        Ok(())
    }
}

/// The supervisor's side: callers waiting for the Worker to carry their policy or a newer one.
pub(super) struct PolicyRequests {
    queue: mpsc::UnboundedReceiver<Reply>,
    // Why: outlives a deployment interrupted by a tunnel replacement, so the next tunnel answers this caller.
    active: Option<Reply>,
}

impl PolicyRequests {
    /// Waits for the next unanswered caller. Cancel-safe.
    pub(super) async fn next(&mut self) {
        if self.active.is_none() {
            self.active = self.queue.recv().await;
        }
    }

    pub(super) fn answer(&mut self, outcome: Result<()>) {
        if let Some(reply) = self.active.take() {
            // Why: a caller that stopped waiting needs no answer.
            let _ = reply.send(outcome);
        }
    }

    /// Tells current and future callers that the tunnel has stopped, by dropping their reply channels.
    pub(super) fn close(&mut self) {
        self.active = None;
        self.queue.close();
        while self.queue.try_recv().is_ok() {}
    }
}
