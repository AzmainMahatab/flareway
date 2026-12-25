//! Password protection of a quick tunnel, which the connector enforces alone: there is no Worker in front of it.

use std::sync::Arc;

use flareway_auth::carrier::{CarrierSigningKey, effective_policy};
use flareway_auth::flow::LoginLifetime;
use flareway_edge::ingress::Ingress;
use flareway_edge::service::{
    CarrierGuardConfig, Front, GuardedIngress, PasswordOptions, PublicOrigin, Service, SessionRegistry, SignIn,
    SignInOptions,
};
use http::Uri;

use crate::error::Result;
use crate::origin::RouteSet;

/// The gate of one quick tunnel, before its address is known.
pub(super) struct QuickGate {
    options: SignInOptions,
    sessions: SessionRegistry,
}

impl QuickGate {
    pub(super) fn new(password: PasswordOptions, lifetime: LoginLifetime, routes: &RouteSet) -> Result<Self> {
        let token_issuer = routes.has_carrier().then(CarrierSigningKey::generate).transpose()?.map(Arc::new);
        let issuer_key = token_issuer.as_deref().map(CarrierSigningKey::public_key);
        let policy = effective_policy(None, issuer_key.as_ref())?;
        let sessions = SessionRegistry::new(policy, token_issuer.is_some());
        let options = SignInOptions { password: Some(password), token_issuer, lifetime, ..SignInOptions::default() };
        Ok(Self { options, sessions })
    }

    pub(super) const fn sessions(&self) -> &SessionRegistry {
        &self.sessions
    }

    pub(super) fn guard(self, inner: Ingress, url: &Uri) -> Result<Ingress> {
        let origin = PublicOrigin::new(url)?;
        let sign_in = SignIn::new(origin.clone(), self.options)?;
        let carrier = CarrierGuardConfig { sessions: Some(self.sessions), ..CarrierGuardConfig::default() };
        let guard = GuardedIngress::new(inner, Front::Edge, origin, Some(sign_in), carrier);
        Ok(Ingress::default().fallback(Service::Guarded(guard)))
    }
}
