//! High-level tunnel builders (`QuickTunnelBuilder`, `RelayTunnelBuilder`) and running [`TunnelHandle`].

use std::sync::Arc;
use std::time::Duration;

use flareway_auth::flow::LoginLifetime;
use flareway_auth::noise::{NoisePrivateKey, NoisePublicKey};
use flareway_edge::EdgeError;
use flareway_edge::discovery::IpVersion;
use flareway_edge::quick::{self, AuthMode};
use flareway_edge::service::PasswordOptions;
use flareway_edge::tunnel::ProtocolMode;
use http::Uri;
use tokio::sync::{oneshot, watch};
use tokio::task::{JoinError, JoinHandle};
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::endpoints::CloudflareEndpoints;
use crate::error::{Error, Result};
use crate::health::{HealthHandle, HealthMeta, HealthSnapshot};
use crate::origin::{HttpRoute, RouteSet, parse_prefixed_http_route};
use crate::ready::{Lookup, READY_DEADLINE, wait_until_ready};
use crate::retry;
use crate::session;
use crate::transport::EdgeTransport;
use quick_auth::QuickGate;

#[cfg(feature = "relay")]
mod backend;
#[cfg(feature = "relay")]
mod live_policy;
mod quick_auth;
#[cfg(feature = "relay")]
mod relay;
#[cfg(feature = "relay")]
mod relay_auth;

#[cfg(feature = "relay")]
pub use backend::{BackendTunnel, RelayBackend};
#[cfg(feature = "relay")]
pub use relay::{CredentialStore, MemoryCredentialStore, RelayCheckpoint, RelayTunnelBuilder};
#[cfg(feature = "relay")]
pub use relay_auth::RelayAuth;

// Why: Cloudflare's API and quick-tunnel calls answered within a few seconds in live runs, and the largest request is
// the few-kilobyte relay script; 30 s bounds a stalled connection so the transient-failure retry can act on it.
const API_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Builds the default HTTP client used for Cloudflare API and quick-tunnel calls.
pub fn default_http_client() -> Result<reqwest::Client> {
    Ok(flareway_auth::http_client_builder()?
        .user_agent(concat!("flareway/", env!("CARGO_PKG_VERSION")))
        .timeout(API_REQUEST_TIMEOUT)
        .build()?)
}

enum E2eOption {
    Off,
    Ephemeral,
    Explicit(NoisePrivateKey),
}

/// Builder for an account-free Cloudflare quick tunnel (`https://<random>.trycloudflare.com`).
pub struct QuickTunnelBuilder {
    routes: RouteSet,
    e2e: E2eOption,
    transport: EdgeTransport,
    ready_deadline: Option<Duration>,
    http: Option<reqwest::Client>,
    endpoints: CloudflareEndpoints,
    health: Option<HealthHandle>,
    password: Option<PasswordOptions>,
    login_lifetime: LoginLifetime,
}

impl Default for QuickTunnelBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl QuickTunnelBuilder {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            routes: RouteSet { http: Vec::new(), ssh: None, tcp: Vec::new() },
            e2e: E2eOption::Off,
            transport: EdgeTransport { protocol: ProtocolMode::Auto, ip_version: IpVersion::Auto },
            ready_deadline: Some(READY_DEADLINE),
            http: None,
            endpoints: CloudflareEndpoints::cloudflare(),
            health: None,
            password: None,
            login_lifetime: LoginLifetime::DEFAULT,
        }
    }

    /// Exposes an HTTP/HTTPS/Unix origin under `prefix` (e.g. `"/"`, `"/api"`).
    pub fn http(mut self, prefix: &str, target: &str) -> Result<Self> {
        self.routes.http.push(parse_prefixed_http_route(prefix, target, false)?);
        Ok(self)
    }

    /// Exposes an HTTP/HTTPS/Unix origin under a non-root `prefix`, stripping `prefix` before forwarding.
    pub fn http_strip(mut self, prefix: &str, target: &str) -> Result<Self> {
        self.routes.http.push(parse_prefixed_http_route(prefix, target, true)?);
        Ok(self)
    }

    /// Adds a pre-configured [`HttpRoute`].
    #[must_use]
    pub fn http_route(mut self, route: HttpRoute) -> Self {
        self.routes.http.push(route);
        self
    }

    /// Exposes a local SSH server (`"22"`, `"127.0.0.1:22"`, etc.) on `/.flareway/ssh`.
    pub fn ssh(mut self, origin: &str) -> Result<Self> {
        self.routes.ssh = Some(origin.parse()?);
        Ok(self)
    }

    /// Exposes a named local TCP origin on `/.flareway/tcp/<name>`.
    pub fn tcp(mut self, name: &str, origin: &str) -> Result<Self> {
        self.routes.tcp.push(crate::origin::TcpRoute { name: name.parse()?, origin: origin.parse()? });
        Ok(self)
    }

    /// Replaces the full [`RouteSet`].
    #[must_use]
    pub fn routes(mut self, routes: RouteSet) -> Self {
        self.routes = routes;
        self
    }

    /// Enables Noise NK E2E encryption on TCP routes using a freshly generated ephemeral X25519 key.
    #[must_use]
    pub fn e2e_ephemeral(mut self) -> Self {
        self.e2e = E2eOption::Ephemeral;
        self
    }

    /// Enables Noise NK E2E encryption on TCP routes using an explicit X25519 private key.
    #[must_use]
    pub fn e2e_key(mut self, key: NoisePrivateKey) -> Self {
        self.e2e = E2eOption::Explicit(key);
        self
    }

    /// Lets only the accounts in `password` in, on every route. [`crate::BrowserLogin`] signs in to SSH and TCP routes.
    #[must_use]
    pub fn password(mut self, password: PasswordOptions) -> Self {
        self.password = Some(password);
        self
    }

    /// Sets how long a login lasts instead of four hours.
    #[must_use]
    pub const fn login_lifetime(mut self, lifetime: LoginLifetime) -> Self {
        self.login_lifetime = lifetime;
        self
    }

    #[must_use]
    pub const fn transport(mut self, transport: EdgeTransport) -> Self {
        self.transport = transport;
        self
    }

    #[must_use]
    pub const fn protocol(mut self, protocol: ProtocolMode) -> Self {
        self.transport.protocol = protocol;
        self
    }

    #[must_use]
    pub const fn ip_version(mut self, ip_version: IpVersion) -> Self {
        self.transport.ip_version = ip_version;
        self
    }

    #[must_use]
    pub const fn ready_deadline(mut self, deadline: Duration) -> Self {
        self.ready_deadline = Some(deadline);
        self
    }

    /// Returns [`TunnelHandle`] immediately after edge registration without waiting for public DNS propagation.
    #[must_use]
    pub const fn skip_readiness_check(mut self) -> Self {
        self.ready_deadline = None;
        self
    }

    #[must_use]
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http = Some(client);
        self
    }

    /// Reports into an existing handle, whose subscribers then also see the phases before the tunnel is live.
    #[must_use]
    pub fn health_handle(mut self, health: HealthHandle) -> Self {
        self.health = Some(health);
        self
    }

    /// Talks to `endpoints` instead of Cloudflare's servers.
    #[must_use]
    pub fn endpoints(mut self, endpoints: CloudflareEndpoints) -> Self {
        self.endpoints = endpoints;
        self
    }

    /// Validates configuration, provisions a quick tunnel, waits until live, and returns a running [`TunnelHandle`].
    pub async fn start(self, shutdown: CancellationToken) -> Result<TunnelHandle> {
        self.routes.validate()?;
        let e2e_key = resolve_e2e(&self.e2e, !self.routes.tcp.is_empty())?;
        let e2e_pubkey = e2e_key.as_deref().map(NoisePrivateKey::public_key);
        let gate =
            self.password.map(|password| QuickGate::new(password, self.login_lifetime, &self.routes)).transpose()?;
        let ingress = self.routes.build_ingress(gate.as_ref().map(QuickGate::sessions), e2e_key.as_ref())?;
        let http = match self.http {
            Some(client) => client,
            None => default_http_client()?,
        };
        let Some(quick) = session::unless_cancelled(&shutdown, async {
            retry::transient("provisioning a quick tunnel", EdgeError::is_transient_api_failure, || {
                quick::provision(&http, self.endpoints.quick_api(), AuthMode::Public)
            })
            .await
            .map_err(Error::from)
        })
        .await?
        else {
            return Err(Error::Cancelled);
        };
        info!(hostname = %quick.hostname, "quick tunnel provisioned");
        let url: Uri = quick
            .url()
            .parse()
            .map_err(|_| Error::InvalidConfig(format!("invalid quick tunnel URL: {}", quick.url())))?;
        let ingress = match gate {
            Some(gate) => gate.guard(ingress, &url)?,
            None => ingress,
        };
        let hostname = quick.hostname.clone();
        let health = self.health.unwrap_or_else(|| HealthHandle::detached(HealthMeta::quick(self.transport)));
        health.set_public_url(url.to_string());

        let stop = shutdown.child_token();
        let (ready_tx, ready_rx) = oneshot::channel::<()>();
        let task_health = health.clone();
        let task_stop = stop.clone();
        let task_hostname = hostname.clone();
        let ready_deadline = self.ready_deadline;
        let mut config = self.transport.tunnel_config(quick.credentials, ingress, hostname.as_str());
        config.edge = self.endpoints.edge;

        let task = tokio::spawn(async move {
            let _stopping = task_stop.clone().drop_guard();
            let mut ready_tx = Some(ready_tx);
            let outcome = session::run(config, &task_health, task_stop, move || async move {
                if let Some(deadline) = ready_deadline {
                    wait_until_ready(&task_hostname, Lookup::Cloudflare, deadline).await?;
                }
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(());
                }
                Ok(())
            })
            .await
            .map_err(Error::from);
            task_health.mark_stopped();
            outcome
        });

        let handle = TunnelHandle {
            url,
            hostname,
            e2e_pubkey,
            health,
            stop,
            task,
            #[cfg(feature = "relay")]
            policy: None,
        };
        await_ready(ready_rx, handle).await
    }
}

/// Handle to a live tunnel; call [`Self::shutdown`] to unregister cleanly or [`Self::wait`] to run until exit.
pub struct TunnelHandle {
    url: Uri,
    hostname: String,
    e2e_pubkey: Option<NoisePublicKey>,
    health: HealthHandle,
    stop: CancellationToken,
    task: JoinHandle<Result<()>>,
    /// Absent on a quick tunnel, which has no Worker to enforce a policy.
    #[cfg(feature = "relay")]
    policy: Option<Arc<live_policy::LivePolicy>>,
}

impl TunnelHandle {
    #[must_use]
    pub const fn url(&self) -> &Uri {
        &self.url
    }

    #[must_use]
    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    #[must_use]
    pub const fn e2e_public_key(&self) -> Option<&NoisePublicKey> {
        self.e2e_pubkey.as_ref()
    }

    #[must_use]
    pub fn health(&self) -> HealthSnapshot {
        self.health.snapshot()
    }

    #[must_use]
    pub fn subscribe_health(&self) -> watch::Receiver<HealthSnapshot> {
        self.health.subscribe()
    }

    /// Replaces the access policy of a running relay tunnel; the issuer of email logins stays accepted.
    ///
    /// The connector enforces `policy` before this first waits: streams it no longer permits are cancelled and new
    /// ones refused. The relay Worker is then redeployed if its settings changed, and `Ok` means that it carries
    /// `policy` or one passed to a later call. While a lost tunnel is being replaced, this waits for the replacement.
    /// Dropping the future after its first poll leaves the policy enforced and its deployment requested.
    ///
    /// # Errors
    /// - [`Error::Auth`]: `policy` is invalid or too large; nothing changed.
    /// - [`Error::PolicyRedeploy`]: the connector enforces `policy`, but the Worker may still have the previous one.
    ///   Call again with the same policy to retry.
    /// - [`Error::AccessPolicyNotEnabled`]: a quick tunnel, or a relay tunnel started without an access policy or
    ///   carrier email rules; nothing changed.
    /// - [`Error::TunnelStopped`]: the tunnel is stopping or has stopped, so the Worker may still have the previous
    ///   policy. A relay tunnel started later with `policy` deploys it.
    #[cfg(feature = "relay")]
    pub async fn update_access_policy(&self, policy: &flareway_auth::carrier::AccessPolicy) -> Result<()> {
        match &self.policy {
            Some(live) => live.update(policy).await,
            None => Err(Error::AccessPolicyNotEnabled),
        }
    }

    /// Waits until the tunnel begins to stop, whether on request or after a fatal failure.
    pub async fn stopping(&self) {
        self.stop.cancelled().await;
    }

    /// Requests graceful shutdown without consuming the handle.
    pub fn cancel(&self) {
        self.stop.cancel();
    }

    /// Cancels the tunnel and waits for edge unregistration and clean drain.
    pub async fn shutdown(self) -> Result<()> {
        self.stop.cancel();
        self.wait().await
    }

    /// Waits for the tunnel task to complete (returning `Ok(())` on graceful cancellation or `Err` on fatal failure).
    pub async fn wait(self) -> Result<()> {
        match self.task.await {
            Ok(outcome) => outcome,
            Err(err) => Err(Error::InvalidConfig(format!("tunnel task panicked: {err}"))),
        }
    }
}

fn resolve_e2e(option: &E2eOption, has_tcp: bool) -> Result<Option<Arc<NoisePrivateKey>>> {
    match option {
        E2eOption::Off => Ok(None),
        E2eOption::Ephemeral => {
            if !has_tcp {
                return Err(Error::InvalidConfig("E2E encryption requires at least one TCP route".into()));
            }
            Ok(Some(Arc::new(NoisePrivateKey::generate()?)))
        }
        E2eOption::Explicit(key) => {
            if !has_tcp {
                return Err(Error::InvalidConfig("E2E encryption requires at least one TCP route".into()));
            }
            Ok(Some(Arc::new(key.clone())))
        }
    }
}

/// Returns `handle` once its task reports the tunnel live, or the task's failure.
async fn await_ready(ready_rx: oneshot::Receiver<()>, mut handle: TunnelHandle) -> Result<TunnelHandle> {
    let ready = tokio::select! {
        ready = ready_rx => ready.is_ok(),
        joined = &mut handle.task => return Err(ended_early(joined)),
    };
    if ready { Ok(handle) } else { Err(ended_early(handle.task.await)) }
}

fn ended_early(joined: std::result::Result<Result<()>, JoinError>) -> Error {
    match joined {
        Ok(Err(err)) => err,
        Ok(Ok(())) => Error::Cancelled,
        Err(err) => Error::InvalidConfig(format!("tunnel task panicked: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn quick_builder_rejects_empty_routes_and_e2e_without_tcp() {
        let stop = CancellationToken::new();
        assert!(QuickTunnelBuilder::new().start(stop.clone()).await.is_err());
        let with_http_only = QuickTunnelBuilder::new().http("/", "8080").expect("http").e2e_ephemeral();
        assert!(with_http_only.start(stop).await.is_err());
    }
}
