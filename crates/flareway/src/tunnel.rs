//! High-level tunnel builders (`QuickTunnelBuilder`, `RelayTunnelBuilder`) and running [`TunnelHandle`].

use std::sync::Arc;
use std::time::Duration;

use flareway_auth::noise::{NoisePrivateKey, NoisePublicKey};
use flareway_edge::EdgeError;
use flareway_edge::discovery::IpVersion;
#[cfg(feature = "relay")]
use flareway_edge::quick::QuickTunnel;
use flareway_edge::quick::{self, AuthMode};
use flareway_edge::tunnel::ProtocolMode;
use http::Uri;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::info;

#[cfg(feature = "relay")]
use flareway_auth::Secret;
#[cfg(feature = "relay")]
use flareway_auth::carrier::AccessPolicy;
#[cfg(feature = "relay")]
use flareway_edge::ingress::Ingress;
#[cfg(feature = "relay")]
use flareway_edge::service::{CarrierGuardConfig, GuardedIngress, Service, SessionRegistry};
#[cfg(feature = "relay")]
use flareway_relay::api::{ApiError, CloudflareApi, Credentials};
#[cfg(feature = "relay")]
use flareway_relay::worker::{Relay, RelaySettings, WorkerName, relay_url};
#[cfg(feature = "relay")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "relay")]
use std::sync::Mutex;
#[cfg(feature = "relay")]
use tracing::warn;

use crate::error::{Error, Result};
use crate::health::{HealthHandle, HealthMeta, HealthSnapshot};
use crate::origin::{HttpRoute, RouteSet, parse_prefixed_http_route};
use crate::ready::{Lookup, READY_DEADLINE, wait_until_ready};
use crate::retry;
use crate::session;
#[cfg(feature = "relay")]
use crate::session::SessionError;
use crate::transport::EdgeTransport;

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

    /// Validates configuration, provisions a quick tunnel, waits until live, and returns a running [`TunnelHandle`].
    pub async fn start(self, shutdown: CancellationToken) -> Result<TunnelHandle> {
        self.routes.validate()?;
        let e2e_key = resolve_e2e(&self.e2e, !self.routes.tcp.is_empty())?;
        let e2e_pubkey = e2e_key.as_deref().map(NoisePrivateKey::public_key);
        let ingress = self.routes.build_ingress(None, e2e_key.as_ref())?;
        let http = match self.http {
            Some(client) => client,
            None => default_http_client()?,
        };
        let Some(quick) = session::unless_cancelled(&shutdown, async {
            retry::transient("provisioning a quick tunnel", EdgeError::is_transient_api_failure, || {
                quick::provision(&http, AuthMode::Public)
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
        let hostname = quick.hostname.clone();
        let health = HealthHandle::detached(HealthMeta::quick(self.transport));
        health.set_public_url(url.to_string());

        let stop = shutdown.child_token();
        let (ready_tx, ready_rx) = oneshot::channel::<Result<()>>();
        let task_health = health.clone();
        let task_stop = stop.clone();
        let task_hostname = hostname.clone();
        let ready_deadline = self.ready_deadline;
        let transport = self.transport;
        let credentials = quick.credentials;

        let task = tokio::spawn(async move {
            let mut ready_tx = Some(ready_tx);
            let outcome = session::run(credentials, ingress, transport, &task_health, task_stop, move || async move {
                if let Some(deadline) = ready_deadline {
                    wait_until_ready(&task_hostname, Lookup::Cloudflare, deadline).await?;
                }
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Ok(()));
                }
                Ok(())
            })
            .await
            .map_err(Error::from);
            task_health.mark_stopped();
            outcome
        });

        await_ready(ready_rx, task, url, hostname, e2e_pubkey, health, stop).await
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

async fn await_ready(
    ready_rx: oneshot::Receiver<Result<()>>,
    mut task: JoinHandle<Result<()>>,
    url: Uri,
    hostname: String,
    e2e_pubkey: Option<NoisePublicKey>,
    health: HealthHandle,
    stop: CancellationToken,
) -> Result<TunnelHandle> {
    tokio::select! {
        ready = ready_rx => match ready {
            Ok(Ok(())) => Ok(TunnelHandle { url, hostname, e2e_pubkey, health, stop, task }),
            Ok(Err(err)) => {
                stop.cancel();
                let _ = task.await;
                Err(err)
            }
            Err(_) => match task.await {
                Ok(Err(err)) => Err(err),
                Ok(Ok(())) => Err(Error::Cancelled),
                Err(err) => Err(Error::InvalidConfig(format!("tunnel task panicked: {err}"))),
            },
        },
        joined = &mut task => match joined {
            Ok(Err(err)) => Err(err),
            Ok(Ok(())) => Err(Error::Cancelled),
            Err(err) => Err(Error::InvalidConfig(format!("tunnel task panicked: {err}"))),
        },
    }
}

// ---------------------------------------------------------------------------
// Fixed workers.dev relay tunnel (`feature = "relay"`)
// ---------------------------------------------------------------------------

/// Persisted checkpoint enabling a [`RelayTunnelBuilder`] to reuse tunnel credentials and skip redundant Worker deploys.
#[cfg(feature = "relay")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayCheckpoint {
    pub quick: QuickTunnel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployed_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_secret: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployed_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2e_key: Option<NoisePrivateKey>,
}

/// Pluggable persistence hook for [`RelayTunnelBuilder`] checkpoints (in-memory, database, or filesystem).
#[cfg(feature = "relay")]
pub trait CredentialStore: Send + Sync {
    fn load(&self) -> Result<Option<RelayCheckpoint>>;
    fn save(&self, checkpoint: &RelayCheckpoint) -> Result<()>;
}

/// Default in-memory [`CredentialStore`] (no filesystem access).
#[cfg(feature = "relay")]
#[derive(Default)]
pub struct MemoryCredentialStore {
    checkpoint: Mutex<Option<RelayCheckpoint>>,
}

#[cfg(feature = "relay")]
impl CredentialStore for MemoryCredentialStore {
    fn load(&self) -> Result<Option<RelayCheckpoint>> {
        Ok(self.checkpoint.lock().expect("invariant: memory store mutex not poisoned").clone())
    }

    fn save(&self, checkpoint: &RelayCheckpoint) -> Result<()> {
        *self.checkpoint.lock().expect("invariant: memory store mutex not poisoned") = Some(checkpoint.clone());
        Ok(())
    }
}

/// Builder for a fixed `https://<name>.<account-subdomain>.workers.dev` relay tunnel.
#[cfg(feature = "relay")]
pub struct RelayTunnelBuilder {
    credentials: Credentials,
    name: WorkerName,
    routes: RouteSet,
    e2e: E2eOption,
    tcp_secret: Option<Secret>,
    ssh_secret: Option<Secret>,
    access_policy: Option<AccessPolicy>,
    transport: EdgeTransport,
    ready_deadline: Option<Duration>,
    http: Option<reqwest::Client>,
    store: Box<dyn CredentialStore>,
}

#[cfg(feature = "relay")]
impl RelayTunnelBuilder {
    /// Creates a builder targeting `https://<name>.<account>.workers.dev`.
    pub fn new(credentials: Credentials, name: &str) -> Result<Self> {
        let name: WorkerName = name.parse()?;
        Ok(Self::with_worker_name(credentials, name))
    }

    #[must_use]
    pub fn with_worker_name(credentials: Credentials, name: WorkerName) -> Self {
        Self {
            credentials,
            name,
            routes: RouteSet { http: Vec::new(), ssh: None, tcp: Vec::new() },
            e2e: E2eOption::Off,
            tcp_secret: None,
            ssh_secret: None,
            access_policy: None,
            transport: EdgeTransport::default(),
            ready_deadline: Some(READY_DEADLINE),
            http: None,
            store: Box::new(MemoryCredentialStore::default()),
        }
    }

    pub fn http(mut self, prefix: &str, target: &str) -> Result<Self> {
        self.routes.http.push(parse_prefixed_http_route(prefix, target, false)?);
        Ok(self)
    }

    pub fn http_strip(mut self, prefix: &str, target: &str) -> Result<Self> {
        self.routes.http.push(parse_prefixed_http_route(prefix, target, true)?);
        Ok(self)
    }

    #[must_use]
    pub fn http_route(mut self, route: HttpRoute) -> Self {
        self.routes.http.push(route);
        self
    }

    pub fn ssh(mut self, origin: &str) -> Result<Self> {
        self.routes.ssh = Some(origin.parse()?);
        Ok(self)
    }

    pub fn tcp(mut self, name: &str, origin: &str) -> Result<Self> {
        self.routes.tcp.push(crate::origin::TcpRoute { name: name.parse()?, origin: origin.parse()? });
        Ok(self)
    }

    #[must_use]
    pub fn routes(mut self, routes: RouteSet) -> Self {
        self.routes = routes;
        self
    }

    #[must_use]
    pub fn e2e_ephemeral(mut self) -> Self {
        self.e2e = E2eOption::Ephemeral;
        self
    }

    #[must_use]
    pub fn e2e_key(mut self, key: NoisePrivateKey) -> Self {
        self.e2e = E2eOption::Explicit(key);
        self
    }

    #[must_use]
    pub fn tcp_secret(mut self, secret: Secret) -> Self {
        self.tcp_secret = Some(secret);
        self
    }

    #[must_use]
    pub fn ssh_secret(mut self, secret: Secret) -> Self {
        self.ssh_secret = Some(secret);
        self
    }

    #[must_use]
    pub fn access_policy(mut self, policy: AccessPolicy) -> Self {
        self.access_policy = Some(policy);
        self
    }

    #[must_use]
    pub fn credential_store(mut self, store: impl CredentialStore + 'static) -> Self {
        self.store = Box::new(store);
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

    /// Deploys or reuses the relay Worker, starts auto-recovering tunnel supervision, and returns [`TunnelHandle`] once live.
    pub async fn start(self, shutdown: CancellationToken) -> Result<TunnelHandle> {
        let explicit_e2e = self.validate_config()?;
        let wants_e2e = !matches!(self.e2e, E2eOption::Off);
        let http = match self.http {
            Some(client) => client,
            None => default_http_client()?,
        };
        let relay = Relay::new(CloudflareApi::new(http.clone(), self.credentials));
        let (url, hostname) = resolve_relay_public_url(&relay, &self.name, &shutdown).await?;

        let health = HealthHandle::detached(HealthMeta::serve(self.name.as_str(), self.transport));
        health.set_public_url(url.to_string());

        let (mut checkpoint, reusable) = load_or_provision_checkpoint(&*self.store, &http, &shutdown).await?;
        let e2e_key = resolve_relay_e2e_key(explicit_e2e, wants_e2e, &mut checkpoint, &*self.store)?;
        let e2e_pubkey = e2e_key.as_deref().map(NoisePrivateKey::public_key);

        let needs_relay_secret = self.tcp_secret.is_some() || self.ssh_secret.is_some() || self.access_policy.is_some();
        if needs_relay_secret && checkpoint.relay_secret.is_none() {
            checkpoint.relay_secret = Some(Secret::random()?);
            self.store.save(&checkpoint)?;
        }

        let stop = shutdown.child_token();
        let (ready_tx, ready_rx) = oneshot::channel::<Result<()>>();
        let supervisor = RelaySupervisor {
            http,
            relay,
            name: self.name,
            routes: self.routes,
            e2e_key,
            tcp_secret: self.tcp_secret,
            ssh_secret: self.ssh_secret,
            access_policy: self.access_policy,
            transport: self.transport,
            ready_deadline: self.ready_deadline,
            store: self.store,
            url: url.clone(),
            hostname: hostname.clone(),
            health: health.clone(),
        };
        let task_stop = stop.clone();
        let task = tokio::spawn(async move { supervisor.run(checkpoint, reusable, ready_tx, task_stop).await });

        await_ready(ready_rx, task, url, hostname, e2e_pubkey, health, stop).await
    }

    fn validate_config(&self) -> Result<Option<Arc<NoisePrivateKey>>> {
        self.routes.validate()?;
        if (self.tcp_secret.is_some() || self.access_policy.is_some()) && !self.routes.has_carrier() {
            return Err(Error::InvalidConfig(
                "tcp_secret and access_policy require at least one SSH or TCP route".into(),
            ));
        }
        if self.ssh_secret.is_some() && self.routes.ssh.is_none() {
            return Err(Error::InvalidConfig("ssh_secret requires an SSH route".into()));
        }
        match &self.e2e {
            E2eOption::Ephemeral | E2eOption::Explicit(_) if self.routes.tcp.is_empty() => {
                Err(Error::InvalidConfig("E2E encryption requires at least one TCP route".into()))
            }
            E2eOption::Off | E2eOption::Ephemeral => Ok(None),
            E2eOption::Explicit(key) => Ok(Some(Arc::new(key.clone()))),
        }
    }
}

#[cfg(feature = "relay")]
struct RelaySupervisor {
    http: reqwest::Client,
    relay: Relay,
    name: WorkerName,
    routes: RouteSet,
    e2e_key: Option<Arc<NoisePrivateKey>>,
    tcp_secret: Option<Secret>,
    ssh_secret: Option<Secret>,
    access_policy: Option<AccessPolicy>,
    transport: EdgeTransport,
    ready_deadline: Option<Duration>,
    store: Box<dyn CredentialStore>,
    url: Uri,
    hostname: String,
    health: HealthHandle,
}

#[cfg(feature = "relay")]
impl RelaySupervisor {
    async fn run(
        self,
        mut state: RelayCheckpoint,
        mut reusable: bool,
        ready_tx: oneshot::Sender<Result<()>>,
        stop: CancellationToken,
    ) -> Result<()> {
        let mut ready_tx = Some(ready_tx);
        let sessions = SessionRegistry::new(self.access_policy.clone(), self.access_policy.is_some());
        while !stop.is_cancelled() {
            let ingress = self.build_ingress(&state, &sessions)?;
            let settings = self.build_settings(&state)?;
            let target_uri: Uri = state
                .quick
                .url()
                .parse()
                .map_err(|_| Error::InvalidConfig(format!("invalid quick tunnel URL: {}", state.quick.url())))?;
            let current_hostname = state.quick.hostname.clone();
            let fingerprint = settings.fingerprint();
            let needs_deploy = state.deployed_hostname.as_deref() != Some(current_hostname.as_str())
                || state.deployed_fingerprint.as_deref() != Some(fingerprint.as_str());

            self.health.reset_for_reconnect();
            let credentials = state.quick.credentials.clone();
            let outcome = session::run(credentials, ingress, self.transport, &self.health, stop.clone(), || async {
                if needs_deploy {
                    retry::transient("deploying the relay Worker", ApiError::is_transient, || {
                        self.relay.deploy(&self.name, &target_uri, &settings)
                    })
                    .await?;
                    state.deployed_hostname = Some(current_hostname.clone());
                    state.deployed_fingerprint = Some(fingerprint.clone());
                    self.store.save(&state)?;
                }
                if let Some(deadline) = self.ready_deadline {
                    wait_until_ready(&self.hostname, Lookup::System, deadline).await?;
                }
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Ok(()));
                }
                Ok(())
            })
            .await;

            match outcome {
                Ok(()) => break,
                Err(SessionError::Tunnel { source, connected })
                    if !source.is_retryable() && (reusable || connected) =>
                {
                    warn!(%source, hostname = %state.quick.hostname, "quick tunnel refused permanently; provisioning a replacement");
                    let Some(quick) = provision_quick(&self.http, &stop).await? else {
                        break;
                    };
                    state.quick = quick;
                    self.store.save(&state)?;
                    reusable = false;
                }
                Err(err) => {
                    self.health.mark_stopped();
                    return Err(err.into());
                }
            }
        }
        self.health.mark_stopped();
        Ok(())
    }

    fn build_ingress(&self, state: &RelayCheckpoint, sessions: &SessionRegistry) -> Result<Ingress> {
        let inner = self.routes.build_ingress(Some(sessions), self.e2e_key.as_ref())?;
        let Some(relay_secret) = &state.relay_secret else { return Ok(inner) };
        let carrier = CarrierGuardConfig {
            sessions: Some(sessions.clone()),
            ssh_secret: self.ssh_secret.is_some() || self.tcp_secret.is_some(),
            tcp_secret: self.tcp_secret.is_some(),
        };
        let guard =
            GuardedIngress::new(inner, relay_secret.clone(), state.quick.hostname.clone(), &self.url, None, carrier)?;
        Ok(Ingress::default().fallback(Service::Guarded(guard)))
    }

    fn build_settings(&self, state: &RelayCheckpoint) -> Result<RelaySettings> {
        Ok(RelaySettings {
            relay_secret: state.relay_secret.clone(),
            tcp_secret: self.tcp_secret.clone(),
            ssh_secret: self.ssh_secret.clone(),
            access_policy: self.access_policy.as_ref().map(AccessPolicy::to_worker_binding_json).transpose()?,
        })
    }
}

#[cfg(feature = "relay")]
async fn resolve_relay_public_url(
    relay: &Relay,
    name: &WorkerName,
    shutdown: &CancellationToken,
) -> Result<(Uri, String)> {
    let Some(subdomain) = session::unless_cancelled(shutdown, async {
        retry::transient("checking the Cloudflare account", ApiError::is_transient, || relay.account_subdomain())
            .await
            .map_err(Error::from)
    })
    .await?
    else {
        return Err(Error::Cancelled);
    };
    let public_url_str = relay_url(name, &subdomain);
    let url: Uri =
        public_url_str.parse().map_err(|_| Error::InvalidConfig(format!("invalid relay URL: {public_url_str}")))?;
    let hostname = url.host().ok_or_else(|| Error::InvalidConfig(format!("relay URL {url} has no host")))?.to_owned();
    Ok((url, hostname))
}

#[cfg(feature = "relay")]
async fn load_or_provision_checkpoint(
    store: &dyn CredentialStore,
    http: &reqwest::Client,
    shutdown: &CancellationToken,
) -> Result<(RelayCheckpoint, bool)> {
    if let Some(cp) = store.load()? {
        info!(hostname = %cp.quick.hostname, "reusing saved quick tunnel");
        return Ok((cp, true));
    }
    let Some(quick) = provision_quick(http, shutdown).await? else {
        return Err(Error::Cancelled);
    };
    let cp = RelayCheckpoint {
        quick,
        deployed_hostname: None,
        relay_secret: None,
        deployed_fingerprint: None,
        e2e_key: None,
    };
    store.save(&cp)?;
    Ok((cp, false))
}

#[cfg(feature = "relay")]
fn resolve_relay_e2e_key(
    explicit: Option<Arc<NoisePrivateKey>>,
    wants_e2e: bool,
    checkpoint: &mut RelayCheckpoint,
    store: &dyn CredentialStore,
) -> Result<Option<Arc<NoisePrivateKey>>> {
    if let Some(key) = explicit {
        return Ok(Some(key));
    }
    if !wants_e2e {
        return Ok(None);
    }
    if let Some(saved_key) = &checkpoint.e2e_key {
        return Ok(Some(Arc::new(saved_key.clone())));
    }
    let generated = NoisePrivateKey::generate()?;
    checkpoint.e2e_key = Some(generated.clone());
    store.save(checkpoint)?;
    Ok(Some(Arc::new(generated)))
}

#[cfg(feature = "relay")]
async fn provision_quick(http: &reqwest::Client, shutdown: &CancellationToken) -> Result<Option<QuickTunnel>> {
    let quick = session::unless_cancelled(shutdown, async {
        retry::transient("provisioning a quick tunnel", EdgeError::is_transient_api_failure, || {
            quick::provision(http, AuthMode::Public)
        })
        .await
        .map_err(Error::from)
    })
    .await?;
    if let Some(q) = &quick {
        info!(hostname = %q.hostname, "quick tunnel provisioned");
    }
    Ok(quick)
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

    #[cfg(feature = "relay")]
    #[tokio::test]
    async fn relay_builder_validates_name_and_secret_requirements() {
        let creds = Credentials { account_id: "0123456789abcdef0123456789abcdef".into(), api_token: "token".into() };
        assert!(RelayTunnelBuilder::new(creds.clone(), "INVALID_NAME").is_err());
        let builder = RelayTunnelBuilder::new(creds, "mybox")
            .expect("name")
            .http("/", "8080")
            .expect("http")
            .tcp_secret(Secret::random().expect("secret"));
        assert!(builder.start(CancellationToken::new()).await.is_err());
    }
}
