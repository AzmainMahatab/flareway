//! The gate in front of a protected tunnel's routes.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use bytes::Bytes;
use flareway_auth::carrier::{CarrierAuthKind, CarrierIdentity, CarrierRoute};
use flareway_auth::{
    AuthError, CALLBACK_PATH, CARRIER_POP_HEADER, CARRIER_TOKEN_HEADER, CLI_EXCHANGE_PATH, CLI_START_PATH,
    CLIENT_IP_HEADER, RELAY_HOST_HEADER, RELAY_SECRET_HEADER, Secret, TCP_SECRET_HEADER,
};
use http::{HeaderMap, HeaderName, Method, Request, Response, StatusCode, Uri};
use tracing::debug;
use url::Url;

use super::audit::CarrierAudit;
use super::auth_response::{self, text};
use super::sessions::SessionRegistry;
use super::sign_in::{self, SignIn, unix_seconds};
use super::{EdgeRequest, READY_PATH, Service};
use crate::ingress::Ingress;

const CONNECTING_IP: HeaderName = HeaderName::from_static("cf-connecting-ip");

/// The HTTPS origin that clients open, without a port or path.
#[derive(Debug, Clone)]
pub struct PublicOrigin(Url);

impl PublicOrigin {
    pub fn new(url: &Uri) -> Result<Self, AuthError> {
        let url = Url::parse(&url.to_string()).map_err(|_| AuthError::Invalid("invalid public URL"))?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(AuthError::Invalid("the public URL must be an HTTPS origin"));
        }
        Ok(Self(url))
    }

    pub(super) fn host(&self) -> &str {
        self.0.host_str().expect("invariant: a public origin has a host")
    }

    pub(super) const fn url(&self) -> &Url {
        &self.0
    }

    pub(super) fn at(&self, path: &str) -> String {
        let mut url = self.0.clone();
        url.set_path(path);
        url.into()
    }
}

/// What stands between clients and this connector.
#[derive(Debug, Clone)]
pub enum Front {
    /// A relay Worker, which checks carrier credentials and proves itself with this secret.
    Relay(Secret),
    /// Nothing but Cloudflare's edge, so this connector checks carrier credentials itself.
    Edge,
}

/// Who may open SSH and TCP streams.
#[derive(Debug, Clone, Default)]
pub struct CarrierGuardConfig {
    pub sessions: Option<SessionRegistry>,
    /// Opens the SSH route instead of `tcp_secret`.
    pub ssh_secret: Option<Secret>,
    /// Opens TCP routes, and the SSH route unless `ssh_secret` is set.
    pub tcp_secret: Option<Secret>,
}

impl CarrierGuardConfig {
    fn secret_for(&self, route: &CarrierRoute) -> Option<&Secret> {
        match route {
            CarrierRoute::Ssh => self.ssh_secret.as_ref().or(self.tcp_secret.as_ref()),
            CarrierRoute::Tcp(_) => self.tcp_secret.as_ref(),
        }
    }

    fn protects(&self, route: &CarrierRoute) -> bool {
        self.sessions.as_ref().is_some_and(SessionRegistry::is_policy_required) || self.secret_for(route).is_some()
    }

    /// Whom the one credential in `headers` stands for, or `None` if there is no credential or `route` needs none.
    fn verify_credential(
        &self,
        headers: &HeaderMap,
        host: &str,
        path: &str,
        route: &CarrierRoute,
    ) -> Result<Option<CarrierIdentity>, AuthError> {
        if !self.protects(route) {
            return Ok(None);
        }
        let mut presented = [TCP_SECRET_HEADER, CARRIER_TOKEN_HEADER, CARRIER_POP_HEADER]
            .into_iter()
            .flat_map(|name| headers.get_all(name).iter().map(move |value| (name, value)));
        let Some((name, value)) = presented.next() else { return Ok(None) };
        if presented.next().is_some() {
            return Err(AuthError::Invalid("more than one carrier credential"));
        }
        let value = value.to_str().map_err(|_| AuthError::Invalid("malformed carrier credential"))?;
        if name == TCP_SECRET_HEADER {
            let accepted = self.secret_for(route).is_some_and(|secret| secret.matches(value));
            return accepted
                .then(|| Some(CarrierIdentity::shared_secret()))
                .ok_or(AuthError::Invalid("wrong shared secret for this route"));
        }
        let sessions = self.sessions.as_ref().ok_or(AuthError::Invalid("no access policy is in force"))?;
        let now = unix_seconds()?;
        if name == CARRIER_TOKEN_HEADER {
            sessions.verify_token(value, host, route, now).map(Some)
        } else {
            sessions.verify_proof(value, host, path, route, now).map(Some)
        }
    }
}

#[derive(Clone)]
pub struct GuardedIngress {
    inner: Arc<Ingress>,
    front: Front,
    origin: PublicOrigin,
    sign_in: Option<Arc<SignIn>>,
    carrier: CarrierGuardConfig,
}

impl std::fmt::Debug for GuardedIngress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuardedIngress")
            .field("front", &self.front)
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl GuardedIngress {
    /// # Panics
    /// If `sign_in` offers passkeys and this is called outside a Tokio runtime, which watches for revoked ones.
    #[must_use]
    pub fn new(
        inner: Ingress,
        front: Front,
        origin: PublicOrigin,
        sign_in: Option<SignIn>,
        carrier: CarrierGuardConfig,
    ) -> Self {
        let sign_in = sign_in.map(Arc::new);
        if let Some(sign_in) = sign_in.as_ref().filter(|sign_in| sign_in.offers_passkeys()) {
            // Why unowned: the task holds only a weak reference and ends with this gate.
            tokio::spawn(sign_in::enforce_revocations(Arc::downgrade(sign_in), carrier.sessions.clone()));
        }
        Self { inner: Arc::new(inner), front, origin, sign_in, carrier }
    }

    pub(super) async fn serve(&self, mut req: EdgeRequest) {
        let head_only = req.request.method() == Method::HEAD;
        match self.authorize(&mut req).await {
            Ok(None) => self.inner.resolve(req.request.uri().path()).serve(req).await,
            Ok(Some(response)) => auth_response::send(req.respond, response, head_only).await,
            Err(err) => {
                debug!(%err, "authentication request refused");
                auth_response::send(req.respond, auth_response::refusal(&err), head_only).await;
            }
        }
    }

    async fn authorize(&self, req: &mut EdgeRequest) -> Result<Option<Response<Bytes>>, AuthError> {
        let path = req.request.uri().path();
        if path == READY_PATH {
            return Ok(None);
        }
        if path == CALLBACK_PATH {
            let sign_in = self.sign_in.as_ref().ok_or(AuthError::Invalid("email authentication is disabled"))?;
            return sign_in.broker_callback(req).await.map(Some);
        }
        if !self.accept_front(req.request.headers_mut()) {
            return Ok(Some(text(StatusCode::FORBIDDEN, "use the fixed relay URL\n")));
        }
        if let Service::TcpOverWebSocket(origin) = self.inner.resolve(req.request.uri().path()) {
            return Ok(self.authorize_carrier(req, origin.route(), origin.address()));
        }
        let client = client_address(req.request.headers());
        if let Some(sign_in) = &self.sign_in
            && let Some(response) = sign_in.answer(req, client, self.carrier.sessions.as_ref()).await?
        {
            return Ok(Some(response));
        }
        if matches!(req.request.uri().path(), CLI_START_PATH | CLI_EXCHANGE_PATH) {
            return Ok(Some(text(StatusCode::NOT_FOUND, "CLI login is disabled\n")));
        }
        match &self.sign_in {
            Some(sign_in) => sign_in.admit(req, client).await,
            None => Ok(None),
        }
    }

    /// Whether the request came the intended way. Afterwards the client address header can be trusted.
    fn accept_front(&self, headers: &mut HeaderMap) -> bool {
        match &self.front {
            Front::Relay(proof) => self.proves_relay(headers, proof),
            Front::Edge => {
                headers.remove(CLIENT_IP_HEADER);
                if let Some(address) = headers.get(CONNECTING_IP).cloned() {
                    headers.insert(CLIENT_IP_HEADER, address);
                }
                true
            }
        }
    }

    fn proves_relay(&self, headers: &HeaderMap, expected: &Secret) -> bool {
        let proof = headers.get(RELAY_SECRET_HEADER).and_then(|value| value.to_str().ok());
        let relay_host = headers.get(RELAY_HOST_HEADER).and_then(|value| value.to_str().ok());
        proof.is_some_and(|proof| expected.matches(proof))
            && relay_host == Some(self.origin.host())
            && headers.get_all(RELAY_SECRET_HEADER).iter().count() == 1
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
        let maybe_identity = match self.carrier_identity(&req.request, route) {
            Ok(identity) => identity,
            Err(err) => {
                debug!(%err, "carrier credentials refused");
                let reason = match self.front {
                    Front::Relay(_) => "malformed_identity_headers",
                    Front::Edge => "invalid_credential",
                };
                denied(&CarrierIdentity::public(), reason);
                return Some(text(StatusCode::FORBIDDEN, "carrier authentication required\n"));
            }
        };

        let Some(identity) = maybe_identity else {
            if self.carrier.protects(route) {
                denied(&CarrierIdentity::public(), "missing_carrier_identity");
                return Some(text(StatusCode::FORBIDDEN, "carrier authentication required\n"));
            }
            req.request.extensions_mut().insert(CarrierIdentity::public());
            return None;
        };

        let allowed = match identity.auth {
            CarrierAuthKind::SharedSecret => self.carrier.secret_for(route).is_some(),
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
            return Some(text(StatusCode::FORBIDDEN, "carrier authentication required\n"));
        }
        req.request.extensions_mut().insert(identity);
        None
    }

    /// Who opens a carrier stream: the Worker's word for it, or else the credential the client presents.
    fn carrier_identity<B>(
        &self,
        request: &Request<B>,
        route: &CarrierRoute,
    ) -> Result<Option<CarrierIdentity>, AuthError> {
        let headers = request.headers();
        match self.front {
            Front::Relay(_) => CarrierIdentity::from_relay_headers(headers),
            Front::Edge => self.carrier.verify_credential(headers, self.origin.host(), request.uri().path(), route),
        }
    }
}

/// The address to count password attempts by. Requests without a usable one share a single count.
fn client_address(headers: &HeaderMap) -> IpAddr {
    headers
        .get(CLIENT_IP_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

#[cfg(test)]
#[path = "guarded_ingress_tests.rs"]
pub(super) mod tests;
