//! Fixed `workers.dev` relay tunnels: the builder, the saved checkpoint and the supervisor that keeps one serving.

use std::convert::Infallible;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use flareway_auth::carrier::AccessPolicy;
use flareway_auth::noise::NoisePrivateKey;
use flareway_auth::{MailRule, Secret};
use flareway_edge::EdgeError;
use flareway_edge::discovery::{EdgeEndpoint, IpVersion};
use flareway_edge::ingress::Ingress;
use flareway_edge::quick::{self, AuthMode, QuickTunnel};
use flareway_edge::tunnel::{ProtocolMode, TunnelConfig};
use flareway_relay::api::{ApiError, CloudflareApi, Credentials};
use flareway_relay::worker::{Relay, RelaySettings, WorkerName, relay_url};
use http::Uri;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::live_policy::{LivePolicy, PolicyRequests};
use super::relay_auth::{RelayAuth, ResolvedAuth};
use super::{E2eOption, TunnelHandle, await_ready, default_http_client};
use crate::endpoints::CloudflareEndpoints;
use crate::error::{Error, Result};
use crate::health::{HealthHandle, HealthMeta};
use crate::origin::{HttpRoute, RouteSet, TcpRoute, parse_prefixed_http_route};
use crate::ready::{Lookup, READY_DEADLINE, wait_until_ready};
use crate::retry;
use crate::session::{self, SessionError};
use crate::transport::EdgeTransport;

/// Persisted checkpoint enabling a [`RelayTunnelBuilder`] to reuse tunnel credentials and skip redundant Worker deploys.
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

impl RelayCheckpoint {
    fn needs_deploy(&self, fingerprint: &str) -> bool {
        self.deployed_hostname.as_deref() != Some(self.quick.hostname.as_str())
            || self.deployed_fingerprint.as_deref() != Some(fingerprint)
    }
}

/// Pluggable persistence hook for [`RelayTunnelBuilder`] checkpoints (in-memory, database, or filesystem).
pub trait CredentialStore: Send + Sync {
    fn load(&self) -> Result<Option<RelayCheckpoint>>;
    fn save(&self, checkpoint: &RelayCheckpoint) -> Result<()>;
}

/// Default in-memory [`CredentialStore`] (no filesystem access).
#[derive(Default)]
pub struct MemoryCredentialStore {
    checkpoint: StdMutex<Option<RelayCheckpoint>>,
}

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
pub struct RelayTunnelBuilder {
    credentials: Credentials,
    name: WorkerName,
    routes: RouteSet,
    e2e: E2eOption,
    auth: RelayAuth,
    transport: EdgeTransport,
    ready_deadline: Option<Duration>,
    http: Option<reqwest::Client>,
    store: Box<dyn CredentialStore>,
    health: Option<HealthHandle>,
    // Why boxed: the builder is copied through nested futures, which are large already.
    endpoints: Box<CloudflareEndpoints>,
}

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
            auth: RelayAuth::default(),
            transport: EdgeTransport::default(),
            ready_deadline: Some(READY_DEADLINE),
            http: None,
            store: Box::new(MemoryCredentialStore::default()),
            health: None,
            endpoints: Box::default(),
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
        self.routes.tcp.push(TcpRoute { name: name.parse()?, origin: origin.parse()? });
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

    /// Requires Cloudflare email OTP from addresses matching `rule` (`user@example.com` or `*@example.com`) on every
    /// route; repeat for more rules. [`Self::allow_tcp_email`] replaces these rules on SSH and TCP routes.
    pub fn allow_email(mut self, rule: &str) -> Result<Self> {
        self.auth.allow_email.push(rule.parse::<MailRule>()?);
        Ok(self)
    }

    /// Requires Cloudflare email OTP from addresses matching `rule` on SSH and TCP routes; repeat for more rules.
    /// Without [`Self::allow_email`], HTTP routes stay public.
    pub fn allow_tcp_email(mut self, rule: &str) -> Result<Self> {
        self.auth.allow_tcp_email.push(rule.parse::<MailRule>()?);
        Ok(self)
    }

    #[must_use]
    pub fn tcp_secret(mut self, secret: Secret) -> Self {
        self.auth.tcp_secret = Some(secret);
        self
    }

    #[must_use]
    pub fn ssh_secret(mut self, secret: Secret) -> Self {
        self.auth.ssh_secret = Some(secret);
        self
    }

    /// Admits the identities in `policy` to SSH and TCP routes. [`TunnelHandle::update_access_policy`] can replace it
    /// while the tunnel runs.
    #[must_use]
    pub fn access_policy(mut self, policy: AccessPolicy) -> Self {
        self.auth.access_policy = Some(policy);
        self
    }

    /// Replaces every protection set so far.
    #[must_use]
    pub fn auth(mut self, auth: RelayAuth) -> Self {
        self.auth = auth;
        self
    }

    #[must_use]
    pub fn credential_store(mut self, store: impl CredentialStore + 'static) -> Self {
        self.store = Box::new(store);
        self
    }

    /// Reports into an existing handle, whose subscribers then also see the phases before the tunnel is live.
    #[must_use]
    pub fn health_handle(mut self, health: HealthHandle) -> Self {
        self.health = Some(health);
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

    /// Talks to `endpoints` instead of Cloudflare's servers.
    #[must_use]
    pub fn endpoints(mut self, endpoints: CloudflareEndpoints) -> Self {
        self.endpoints = Box::new(endpoints);
        self
    }

    /// Deploys or reuses the relay Worker, starts auto-recovering tunnel supervision, and returns [`TunnelHandle`] once live.
    pub async fn start(mut self, shutdown: CancellationToken) -> Result<TunnelHandle> {
        let http = match self.http.take() {
            Some(client) => client,
            None => default_http_client()?,
        };
        let credentials = self.credentials.clone();
        let api = match &self.endpoints.account_api {
            Some(base) => CloudflareApi::with_base(http.clone(), credentials, base),
            None => CloudflareApi::new(http.clone(), credentials),
        };
        let network = CloudflareNetwork {
            http,
            quick_api: self.endpoints.quick_api().to_owned(),
            edge: self.endpoints.edge.take(),
        };
        self.start_on(network, Relay::new(api), shutdown).await
    }

    async fn start_on(
        self,
        network: impl TunnelNetwork,
        relay: Relay,
        shutdown: CancellationToken,
    ) -> Result<TunnelHandle> {
        self.routes.validate()?;
        if !matches!(self.e2e, E2eOption::Off) && self.routes.tcp.is_empty() {
            return Err(Error::InvalidConfig("E2E encryption requires at least one TCP route".into()));
        }
        self.auth.warn_about_gaps(&self.routes);
        let auth = self.auth.resolve(&self.routes)?;
        let RelayUrl { url, hostname } = resolve_relay_url(&relay, &self.name, &shutdown).await?;

        let health = self
            .health
            .unwrap_or_else(|| HealthHandle::detached(HealthMeta::serve(self.name.as_str(), self.transport)));
        health.set_public_url(url.to_string());

        let SavedTunnel { mut checkpoint, reusable } =
            load_or_provision(&*self.store, &network, auth.mode(), &shutdown).await?;
        let auth_changed = auth.prepare(&mut checkpoint)?;
        let (e2e_key, e2e_changed) = resolve_e2e_key(self.e2e, &mut checkpoint)?;
        if auth_changed || e2e_changed {
            self.store.save(&checkpoint)?;
        }
        let e2e_pubkey = e2e_key.as_deref().map(NoisePrivateKey::public_key);
        if let Some(pubkey) = &e2e_pubkey {
            info!(e2e_pubkey = %pubkey, "TCP E2E encryption enabled");
        }

        let stop = shutdown.child_token();
        let (ready_tx, ready_rx) = oneshot::channel();
        let (policy, requests) = LivePolicy::new(&auth);
        let supervisor = RelaySupervisor {
            network,
            relay,
            name: self.name,
            routes: self.routes,
            e2e_key,
            auth,
            policy: Arc::clone(&policy),
            transport: self.transport,
            ready_deadline: self.ready_deadline,
            store: self.store,
            url: url.clone(),
            hostname: hostname.clone(),
            health: health.clone(),
        };
        let task_stop = stop.clone();
        let task = tokio::spawn(async move {
            let _stopping = task_stop.clone().drop_guard();
            let outcome = supervisor.supervise(checkpoint, reusable, ready_tx, requests, &task_stop).await;
            supervisor.health.mark_stopped();
            outcome
        });
        let handle = TunnelHandle { url, hostname, e2e_pubkey, health, stop, task, policy: Some(policy) };
        await_ready(ready_rx, handle).await
    }
}

/// The quick-tunnel service and the edge, so that supervision can be tested without either.
trait TunnelNetwork: Send + Sync + 'static {
    fn provision(&self, mode: AuthMode) -> impl Future<Output = Result<QuickTunnel>> + Send;

    /// Serves one tunnel lifetime like [`session::run`].
    fn serve<F, Fut>(
        &self,
        config: TunnelConfig,
        health: &HealthHandle,
        stop: CancellationToken,
        publish: F,
    ) -> impl Future<Output = Result<(), SessionError>> + Send
    where
        F: FnOnce() -> Fut + Send,
        Fut: Future<Output = Result<()>> + Send;
}

struct CloudflareNetwork {
    http: reqwest::Client,
    quick_api: String,
    edge: Option<EdgeEndpoint>,
}

impl TunnelNetwork for CloudflareNetwork {
    async fn provision(&self, mode: AuthMode) -> Result<QuickTunnel> {
        Ok(retry::transient("provisioning a quick tunnel", EdgeError::is_transient_api_failure, || {
            quick::provision(&self.http, &self.quick_api, mode)
        })
        .await?)
    }

    async fn serve<F, Fut>(
        &self,
        config: TunnelConfig,
        health: &HealthHandle,
        stop: CancellationToken,
        publish: F,
    ) -> Result<(), SessionError>
    where
        F: FnOnce() -> Fut + Send,
        Fut: Future<Output = Result<()>> + Send,
    {
        let config = TunnelConfig { edge: self.edge.clone(), ..config };
        session::run(config, health, stop, publish).await
    }
}

struct RelaySupervisor<N> {
    network: N,
    relay: Relay,
    name: WorkerName,
    routes: RouteSet,
    e2e_key: Option<Arc<NoisePrivateKey>>,
    auth: ResolvedAuth,
    policy: Arc<LivePolicy>,
    transport: EdgeTransport,
    ready_deadline: Option<Duration>,
    store: Box<dyn CredentialStore>,
    url: Uri,
    hostname: String,
    health: HealthHandle,
}

impl<N: TunnelNetwork> RelaySupervisor<N> {
    async fn supervise(
        &self,
        checkpoint: RelayCheckpoint,
        mut reusable: bool,
        ready_tx: oneshot::Sender<()>,
        mut requests: PolicyRequests,
        stop: &CancellationToken,
    ) -> Result<()> {
        let mut ready_tx = Some(ready_tx);
        // Why: publishing and policy updates share the checkpoint within this one task; the lock keeps their
        // deployments apart.
        let checkpoint = Mutex::new(checkpoint);
        while !stop.is_cancelled() {
            match self.serve_tunnel(&checkpoint, &mut ready_tx, &mut requests, stop).await {
                Ok(()) => break,
                Err(SessionError::Tunnel { source, connected })
                    if !source.is_retryable() && (reusable || connected) =>
                {
                    let mut checkpoint = checkpoint.lock().await;
                    warn!(%source, hostname = %checkpoint.quick.hostname, "quick tunnel refused permanently; provisioning a replacement");
                    let Some(quick) = provision(&self.network, self.auth.mode(), stop).await? else { break };
                    checkpoint.quick = quick;
                    self.store.save(&checkpoint)?;
                    // Why: an immediately refused fresh tunnel must stop rather than create an unbounded provisioning loop.
                    reusable = false;
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    }

    /// Runs one tunnel lifetime: publishes the tunnel once it is connected, then deploys policy updates until it ends.
    async fn serve_tunnel(
        &self,
        checkpoint: &Mutex<RelayCheckpoint>,
        ready_tx: &mut Option<oneshot::Sender<()>>,
        requests: &mut PolicyRequests,
        stop: &CancellationToken,
    ) -> Result<(), SessionError> {
        let (credentials, ingress) = {
            let checkpoint = checkpoint.lock().await;
            (checkpoint.quick.credentials.clone(), self.build_ingress(&checkpoint).map_err(SessionError::Setup)?)
        };
        // Why the relay's name: the quick tunnel behind it is replaced when it expires, and users only know the relay.
        let config = self.transport.tunnel_config(credentials, ingress, self.hostname.as_str());
        let deployed = Notify::new();
        self.health.reset_for_reconnect();
        let session = self.network.serve(config, &self.health, stop.clone(), || async {
            self.update_worker(&mut *checkpoint.lock().await).await?;
            deployed.notify_one();
            if let Some(deadline) = self.ready_deadline {
                wait_until_ready(&self.hostname, Lookup::System, deadline).await?;
            }
            if let Some(tx) = ready_tx.take() {
                // Why: a caller that dropped its start future no longer needs the signal.
                let _ = tx.send(());
            }
            Ok(())
        });
        let updates_until_stop = async {
            let updates = async {
                // Why: re-pointing the Worker before the edge accepted this tunnel would expose one it may refuse.
                deployed.notified().await;
                loop {
                    requests.next().await;
                    let outcome = self.update_worker(&mut *checkpoint.lock().await).await;
                    requests.answer(outcome);
                }
            };
            tokio::select! {
                biased;
                () = stop.cancelled() => {}
                never = updates => match never {},
            }
            requests.close();
            std::future::pending::<Infallible>().await
        };
        tokio::select! {
            outcome = session => outcome,
            never = updates_until_stop => match never {},
        }
    }

    /// Deploys the Worker if its target or settings differ from the last deployment.
    async fn update_worker(&self, checkpoint: &mut RelayCheckpoint) -> Result<()> {
        if !checkpoint.needs_deploy(&self.relay_settings(checkpoint)?.fingerprint()) {
            return Ok(());
        }
        let previous = &*checkpoint;
        let target: Uri = previous
            .quick
            .url()
            .parse()
            .map_err(|_| Error::InvalidConfig(format!("invalid quick tunnel URL: {}", previous.quick.url())))?;
        let fingerprint = retry::transient("deploying the relay Worker", is_transient, || async {
            // Why: read on every attempt, so a retry carries a policy changed in the meantime.
            let settings = self.relay_settings(previous)?;
            self.relay.deploy(&self.name, &target, &settings).await?;
            Ok::<_, Error>(settings.fingerprint())
        })
        .await?;
        info!(worker = %self.name, %target, "relay Worker deployed");
        let next = RelayCheckpoint {
            deployed_hostname: Some(previous.quick.hostname.clone()),
            deployed_fingerprint: Some(fingerprint),
            ..previous.clone()
        };
        self.store.save(&next)?;
        *checkpoint = next;
        Ok(())
    }

    fn relay_settings(&self, checkpoint: &RelayCheckpoint) -> Result<RelaySettings> {
        self.auth.relay_settings(checkpoint, self.policy.current().as_ref())
    }

    fn build_ingress(&self, checkpoint: &RelayCheckpoint) -> Result<Ingress> {
        let sessions = self.policy.sessions();
        let inner = self.routes.build_ingress(Some(sessions), self.e2e_key.as_ref())?;
        self.auth.guard(inner, checkpoint, &self.url, sessions)
    }
}

fn is_transient(err: &Error) -> bool {
    matches!(err, Error::Relay(err) if err.is_transient())
}

struct RelayUrl {
    url: Uri,
    hostname: String,
}

async fn resolve_relay_url(relay: &Relay, name: &WorkerName, shutdown: &CancellationToken) -> Result<RelayUrl> {
    let lookup =
        retry::transient("checking the Cloudflare account", ApiError::is_transient, || relay.account_subdomain());
    let subdomain = session::unless_cancelled(shutdown, lookup).await?.ok_or(Error::Cancelled)?;
    let text = relay_url(name, &subdomain);
    let url: Uri = text.parse().map_err(|_| Error::InvalidConfig(format!("invalid relay URL: {text}")))?;
    let hostname = url.host().ok_or_else(|| Error::InvalidConfig(format!("relay URL {url} has no host")))?.to_owned();
    Ok(RelayUrl { url, hostname })
}

struct SavedTunnel {
    checkpoint: RelayCheckpoint,
    /// Whether the tunnel was provisioned by an earlier run, so that a refusal means it expired.
    reusable: bool,
}

/// Loads the saved tunnel, provisioning one if none is saved or the broker mode changed.
async fn load_or_provision(
    store: &dyn CredentialStore,
    network: &impl TunnelNetwork,
    mode: AuthMode,
    shutdown: &CancellationToken,
) -> Result<SavedTunnel> {
    let checkpoint = match store.load()? {
        Some(checkpoint) if checkpoint.quick.auth_mode == mode => {
            info!(hostname = %checkpoint.quick.hostname, "reusing saved quick tunnel");
            return Ok(SavedTunnel { checkpoint, reusable: true });
        }
        Some(previous) => {
            let quick = provision(network, mode, shutdown).await?.ok_or(Error::Cancelled)?;
            RelayCheckpoint { quick, ..previous }
        }
        None => RelayCheckpoint {
            quick: provision(network, mode, shutdown).await?.ok_or(Error::Cancelled)?,
            deployed_hostname: None,
            relay_secret: None,
            deployed_fingerprint: None,
            e2e_key: None,
        },
    };
    store.save(&checkpoint)?;
    Ok(SavedTunnel { checkpoint, reusable: false })
}

/// Provisions a quick tunnel, or returns `None` if `shutdown` fires first.
async fn provision(
    network: &impl TunnelNetwork,
    mode: AuthMode,
    shutdown: &CancellationToken,
) -> Result<Option<QuickTunnel>> {
    let quick = session::unless_cancelled(shutdown, network.provision(mode)).await?;
    if let Some(quick) = &quick {
        info!(hostname = %quick.hostname, "quick tunnel provisioned");
    }
    Ok(quick)
}

/// The Noise key to serve with, and whether a newly generated one was added to `checkpoint`.
fn resolve_e2e_key(
    option: E2eOption,
    checkpoint: &mut RelayCheckpoint,
) -> Result<(Option<Arc<NoisePrivateKey>>, bool)> {
    match option {
        E2eOption::Off => Ok((None, false)),
        E2eOption::Explicit(key) => Ok((Some(Arc::new(key)), false)),
        E2eOption::Ephemeral => {
            if let Some(saved) = &checkpoint.e2e_key {
                return Ok((Some(Arc::new(saved.clone())), false));
            }
            let generated = NoisePrivateKey::generate()?;
            checkpoint.e2e_key = Some(generated.clone());
            Ok((Some(Arc::new(generated)), true))
        }
    }
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;
