//! Fixed `workers.dev` relay tunnels: the builder, the saved checkpoint and the supervisor that keeps one serving.

use std::convert::Infallible;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use flareway_auth::carrier::AccessPolicy;
use flareway_auth::flow::LoginLifetime;
use flareway_auth::noise::NoisePrivateKey;
use flareway_auth::{MailRule, Secret};
use flareway_edge::EdgeError;
use flareway_edge::credentials::TunnelCredentials;
use flareway_edge::discovery::{EdgeEndpoint, IpVersion};
use flareway_edge::ingress::Ingress;
use flareway_edge::object_relay::ObjectRelayConfig;
use flareway_edge::quick::{self, AuthMode, QuickTunnel};
use flareway_edge::reach;
use flareway_edge::service::{PasskeyStore, PasswordOptions};
use flareway_edge::tunnel::{ProtocolMode, TunnelConfig};
use flareway_relay::api::{ApiError, CloudflareApi, Credentials};
use flareway_relay::worker::{Relay, RelaySettings, WorkerName, relay_url};
use flareway_relay::zone::ZoneHostname;
use http::Uri;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::backend::{Acquired, BackendTunnel, RelayBackend, TunnelSource, zone_error};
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
    #[serde(flatten)]
    pub tunnel: BackendTunnel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_secret: Option<Secret>,
    /// Identifies the deployment that points the Worker at `tunnel`; `None` until there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployed_fingerprint: Option<String>,
    /// The hostname whose DNS record leads to this tunnel, with [`RelayBackend::Zone`]. Kept until the record is deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_hostname: Option<ZoneHostname>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2e_key: Option<NoisePrivateKey>,
}

impl RelayCheckpoint {
    pub(super) const fn new(tunnel: BackendTunnel) -> Self {
        Self { tunnel, relay_secret: None, deployed_fingerprint: None, zone_hostname: None, e2e_key: None }
    }

    /// The same relay with another tunnel, which its Worker does not know yet.
    pub(super) fn with_tunnel(self, tunnel: BackendTunnel) -> Self {
        Self { tunnel, deployed_fingerprint: None, ..self }
    }

    /// Whether the fixed address was pointed at this tunnel.
    #[must_use]
    pub const fn is_deployed(&self) -> bool {
        self.deployed_fingerprint.is_some()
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

/// Builder for a tunnel with a fixed address: `https://<name>.<account-subdomain>.workers.dev`, or a hostname in a zone
/// of the account with [`RelayBackend::Zone`].
pub struct RelayTunnelBuilder {
    credentials: Credentials,
    name: WorkerName,
    routes: RouteSet,
    e2e: E2eOption,
    auth: RelayAuth,
    backend: RelayBackend,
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
            backend: RelayBackend::default(),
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

    /// Lets the accounts in `password` sign in, on every route. Works on every [`RelayBackend`].
    #[must_use]
    pub fn password(mut self, password: PasswordOptions) -> Self {
        self.auth.password = Some(password);
        self
    }

    /// Lets the people whose passkeys are in `store` sign in, on every route. Works on every [`RelayBackend`].
    ///
    /// Invite people with [`PasskeyBook::invite`](flareway_auth::passkey::PasskeyBook::invite) and send them
    /// [`passkey_invitation_url`](crate::passkey_invitation_url). Changes to the store, revocations included, take
    /// effect within seconds.
    #[must_use]
    pub fn passkeys(mut self, store: Arc<dyn PasskeyStore>) -> Self {
        self.auth.passkeys = Some(store);
        self
    }

    /// Sets how long a login lasts instead of four hours.
    #[must_use]
    pub const fn login_lifetime(mut self, lifetime: LoginLifetime) -> Self {
        self.auth.login_lifetime = lifetime;
        self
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

    /// Chooses how the fixed address reaches this connector.
    #[must_use]
    pub fn backend(mut self, backend: RelayBackend) -> Self {
        self.backend = backend;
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
        let may_change = self.backend == RelayBackend::Auto;
        let mut source = TunnelSource::new(network, relay, self.name, auth.mode(), self.backend)?;
        // Why boxed, as `acquire` below: nested, retried requests whose state would otherwise sit in every caller.
        let RelayUrl { url, hostname } = match &source.backend {
            RelayBackend::Zone(hostname) => RelayUrl::new(&format!("https://{hostname}"))?,
            RelayBackend::Auto | RelayBackend::Vpc | RelayBackend::Relay | RelayBackend::DurableObject => {
                Box::pin(resolve_relay_url(&source.relay, &source.name, &shutdown)).await?
            }
        };
        if may_change {
            let checking = Box::pin(source.leave_blocked_port(self.transport));
            session::unless_cancelled(&shutdown, checking).await?.ok_or(Error::Cancelled)?;
        }

        let health = self
            .health
            .unwrap_or_else(|| HealthHandle::detached(HealthMeta::serve(source.name.as_str(), self.transport)));
        health.set_public_url(url.to_string());
        if source.backend == RelayBackend::DurableObject {
            health.expect_connections(1);
        }

        let Acquired { mut checkpoint, reused } = Box::pin(source.acquire(&*self.store, &shutdown)).await?;
        let auth_changed = auth.prepare(&mut checkpoint, &source.backend)?;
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
            source,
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
            let outcome = supervisor.supervise(checkpoint, reused, ready_tx, requests, &task_stop).await;
            supervisor.health.mark_stopped();
            outcome
        });
        let handle = TunnelHandle { url, hostname, e2e_pubkey, health, stop, task, policy: Some(policy) };
        await_ready(ready_rx, handle).await
    }
}

/// What connects this process to its fixed address for one lifetime.
pub(super) enum Connector {
    Tunnel(TunnelConfig),
    ObjectRelay(ObjectRelayConfig),
}

/// The quick-tunnel service and the edge, so that supervision can be tested without either.
pub(super) trait TunnelNetwork: Send + Sync + 'static {
    /// Whether the edge can be reached with these preferences.
    fn edge_answers(&self, transport: EdgeTransport) -> impl Future<Output = Result<bool>> + Send;

    fn provision(&self, mode: AuthMode) -> impl Future<Output = Result<QuickTunnel>> + Send;

    /// Serves one tunnel lifetime like [`session::run`].
    fn serve<F, Fut>(
        &self,
        connector: Connector,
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
    async fn edge_answers(&self, transport: EdgeTransport) -> Result<bool> {
        Ok(reach::edge_answers(transport.protocol, transport.ip_version, self.edge.as_ref()).await?)
    }

    async fn provision(&self, mode: AuthMode) -> Result<QuickTunnel> {
        Ok(retry::transient("provisioning a quick tunnel", EdgeError::is_transient_api_failure, || {
            quick::provision(&self.http, &self.quick_api, mode)
        })
        .await?)
    }

    async fn serve<F, Fut>(
        &self,
        connector: Connector,
        health: &HealthHandle,
        stop: CancellationToken,
        publish: F,
    ) -> Result<(), SessionError>
    where
        F: FnOnce() -> Fut + Send,
        Fut: Future<Output = Result<()>> + Send,
    {
        match connector {
            Connector::Tunnel(config) => {
                let config = TunnelConfig { edge: self.edge.clone(), ..config };
                session::run(config, health, stop, publish).await
            }
            Connector::ObjectRelay(config) => session::run_object_relay(config, health, stop, publish).await,
        }
    }
}

struct RelaySupervisor<N> {
    source: TunnelSource<N>,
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
        mut reused: bool,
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
                Err(SessionError::Tunnel { source: EdgeError::Replaced, .. }) => {
                    return Err(Error::TunnelTakenOver { name: self.source.name.to_string() });
                }
                Err(SessionError::Tunnel { source, connected }) if !source.is_retryable() && (reused || connected) => {
                    let mut checkpoint = checkpoint.lock().await;
                    warn!(%source, tunnel = %checkpoint.tunnel, "tunnel refused permanently; provisioning a replacement");
                    let Some(tunnel) = self.source.replace(&checkpoint.tunnel, stop).await? else { break };
                    self.install(tunnel, &mut checkpoint)?;
                    // Why: an immediately refused fresh tunnel must stop rather than create an unbounded provisioning loop.
                    reused = false;
                }
                Err(SessionError::Publish(refusal)) => {
                    let mut checkpoint = checkpoint.lock().await;
                    let Some(tunnel) = self.source.fall_back(&checkpoint, refusal, stop).await? else { break };
                    self.install(tunnel, &mut checkpoint)?;
                    reused = false;
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    }

    /// Saves `tunnel` as the one to serve from now on.
    fn install(&self, tunnel: BackendTunnel, checkpoint: &mut RelayCheckpoint) -> Result<()> {
        let next = checkpoint.clone().with_tunnel(tunnel);
        self.store.save(&next)?;
        *checkpoint = next;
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
        // Why first with a Durable Object: the connector connects to the Worker itself.
        if self.source.backend == RelayBackend::DurableObject {
            let publishing = async { self.publish(&mut *checkpoint.lock().await).await };
            if session::unless_cancelled(stop, publishing).await.map_err(SessionError::Publish)?.is_none() {
                return Ok(());
            }
        }
        let connector = self.connector(&*checkpoint.lock().await).map_err(SessionError::Setup)?;
        let deployed = Notify::new();
        self.health.reset_for_reconnect();
        let session = self.source.network.serve(connector, &self.health, stop.clone(), || async {
            self.publish(&mut *checkpoint.lock().await).await?;
            deployed.notify_one();
            if let Some(deadline) = self.ready_deadline {
                let lookup = match self.source.backend {
                    RelayBackend::Zone(_) => Lookup::Cloudflare,
                    RelayBackend::Auto | RelayBackend::Vpc | RelayBackend::Relay | RelayBackend::DurableObject => {
                        Lookup::System
                    }
                };
                wait_until_ready(&self.hostname, lookup, deadline).await?;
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
                    let outcome = self.publish(&mut *checkpoint.lock().await).await;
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

    /// Makes the fixed address lead to the tunnel with the current settings, unless it does already.
    async fn publish(&self, checkpoint: &mut RelayCheckpoint) -> Result<()> {
        match &self.source.backend {
            RelayBackend::Zone(hostname) => self.update_dns(hostname, checkpoint).await,
            RelayBackend::Auto | RelayBackend::Vpc | RelayBackend::Relay | RelayBackend::DurableObject => {
                self.remove_former_record(checkpoint, None).await?;
                self.update_worker(checkpoint).await
            }
        }
    }

    /// Points `hostname` at the tunnel, and deletes the record of the hostname used before.
    async fn update_dns(&self, hostname: &ZoneHostname, checkpoint: &mut RelayCheckpoint) -> Result<()> {
        let BackendTunnel::Named(TunnelCredentials { tunnel_id: tunnel, .. }) = checkpoint.tunnel else {
            unreachable!("invariant: the zone backend only acquires permanent tunnels")
        };
        let fingerprint = format!("{hostname} {tunnel}");
        if checkpoint.deployed_fingerprint.as_ref() == Some(&fingerprint) {
            return Ok(());
        }
        self.remove_former_record(checkpoint, Some(hostname)).await?;
        let (dns, name) = (self.source.relay.dns(), &self.source.name);
        // Why before the record exists: a crash in between must not leave a record that cleanup does not know.
        let next =
            RelayCheckpoint { zone_hostname: Some(hostname.clone()), deployed_fingerprint: None, ..checkpoint.clone() };
        self.store.save(&next)?;
        *checkpoint = next;
        retry::transient("updating the DNS record", ApiError::is_transient, || dns.point(hostname, name, tunnel))
            .await
            .map_err(zone_error)?;
        info!(%hostname, %tunnel, "DNS record points at the tunnel");
        let next = RelayCheckpoint { deployed_fingerprint: Some(fingerprint), ..checkpoint.clone() };
        self.store.save(&next)?;
        *checkpoint = next;
        Ok(())
    }

    /// Deletes the DNS record of an earlier run, unless this run uses the same hostname.
    async fn remove_former_record(
        &self,
        checkpoint: &mut RelayCheckpoint,
        current: Option<&ZoneHostname>,
    ) -> Result<()> {
        let Some(former) = checkpoint.zone_hostname.clone().filter(|former| Some(former) != current) else {
            return Ok(());
        };
        let dns = self.source.relay.dns();
        retry::transient("deleting the former DNS record", ApiError::is_transient, || {
            dns.remove(&former, &self.source.name)
        })
        .await
        .map_err(zone_error)?;
        info!(hostname = %former, "the DNS record of an earlier run was deleted");
        let next = RelayCheckpoint { zone_hostname: None, ..checkpoint.clone() };
        self.store.save(&next)?;
        *checkpoint = next;
        Ok(())
    }

    /// Deploys the Worker if its target or settings differ from the last deployment.
    async fn update_worker(&self, checkpoint: &mut RelayCheckpoint) -> Result<()> {
        if checkpoint.deployed_fingerprint == Some(self.relay_settings(checkpoint)?.fingerprint()) {
            return Ok(());
        }
        let previous = &*checkpoint;
        let fingerprint = retry::transient("deploying the relay Worker", is_transient, || async {
            // Why: read on every attempt, so a retry carries a policy changed in the meantime.
            let settings = self.relay_settings(previous)?;
            self.source.relay.deploy(&self.source.name, &settings).await?;
            Ok::<_, Error>(settings.fingerprint())
        })
        .await?;
        info!(worker = %self.source.name, tunnel = %previous.tunnel, "relay Worker deployed");
        let next = RelayCheckpoint { deployed_fingerprint: Some(fingerprint), ..previous.clone() };
        self.store.save(&next)?;
        *checkpoint = next;
        Ok(())
    }

    /// What serves the checkpoint's tunnel.
    fn connector(&self, checkpoint: &RelayCheckpoint) -> Result<Connector> {
        let ingress = self.build_ingress(checkpoint)?;
        // Why the relay's name: the tunnel behind it can be replaced, and users only know the relay.
        let hostname = self.hostname.as_str();
        let credentials = match &checkpoint.tunnel {
            BackendTunnel::Quick(quick) => &quick.credentials,
            BackendTunnel::Named(credentials) => credentials,
            BackendTunnel::DurableObject {} => {
                let secret = checkpoint.relay_secret.clone();
                return Ok(Connector::ObjectRelay(ObjectRelayConfig {
                    url: self.url.clone(),
                    secret: secret.expect("invariant: `prepare` gave the Durable Object relay its secret"),
                    ingress,
                    hostname: hostname.into(),
                    tls: None,
                }));
            }
        };
        Ok(Connector::Tunnel(self.transport.tunnel_config(credentials.clone(), ingress, hostname)))
    }

    fn relay_settings(&self, checkpoint: &RelayCheckpoint) -> Result<RelaySettings> {
        self.auth.relay_settings(checkpoint, self.policy.current().as_ref())
    }

    fn build_ingress(&self, checkpoint: &RelayCheckpoint) -> Result<Ingress> {
        let sessions = self.policy.sessions();
        let inner = self.routes.build_ingress(Some(sessions), self.e2e_key.as_ref())?;
        self.auth.guard(inner, checkpoint, &self.source.backend, &self.url, sessions)
    }
}

fn is_transient(err: &Error) -> bool {
    matches!(err, Error::Relay(err) if err.is_transient())
}

struct RelayUrl {
    url: Uri,
    hostname: String,
}

impl RelayUrl {
    fn new(text: &str) -> Result<Self> {
        let url: Uri = text.parse().map_err(|_| Error::InvalidConfig(format!("invalid public URL: {text}")))?;
        let hostname =
            url.host().ok_or_else(|| Error::InvalidConfig(format!("public URL {url} has no host")))?.to_owned();
        Ok(Self { url, hostname })
    }
}

async fn resolve_relay_url(relay: &Relay, name: &WorkerName, shutdown: &CancellationToken) -> Result<RelayUrl> {
    let lookup =
        retry::transient("checking the Cloudflare account", ApiError::is_transient, || relay.account_subdomain());
    let subdomain = session::unless_cancelled(shutdown, lookup).await?.ok_or(Error::Cancelled)?;
    RelayUrl::new(&relay_url(name, &subdomain))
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
