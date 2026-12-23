use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::Args;
use flareway_auth::carrier::{AccessPolicy, CarrierPublicKey, effective_policy};
use flareway_auth::noise::{NoisePrivateKey, NoisePublicKey};
use flareway_edge::EdgeError;
use flareway_edge::quick::{self, AuthMode, QuickTunnel};
use flareway_edge::service::SessionRegistry;
use flareway_relay::api::{ApiError, CloudflareApi};
use flareway_relay::worker::{Relay, RelaySettings, WorkerName, relay_url};
use http::Uri;
use tokio::sync::{Mutex, Notify};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

// Why: 1 s polling propagates local revocations promptly across all OSes without platform watcher quirks.
const POLICY_POLL_INTERVAL: Duration = Duration::from_secs(1);

use crate::account::{AccountArgs, ServeAccountArgs};
use crate::auth_options::{AuthArgs, AuthConfig};
use crate::config::{self, ServeConfig};
use crate::expose::ExposeArgs;
use crate::health::{HealthArgs, HealthHandle, HealthMeta, HealthReporter};
use crate::logging::LoggingArgs;
use crate::ready::{Lookup, READY_DEADLINE, wait_until_ready};
use crate::session::SessionError;
use crate::state::{ServeState, StateStore};
use crate::transport::{EdgeTransport, TransportArgs};
use crate::{http_client, platform, retry, session};

#[derive(Args, Default)]
pub struct ServeArgs {
    /// Path to a TOML configuration file supplying `serve` options (CLI flags and env vars take precedence).
    #[arg(short = 'c', long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Override the state root directory (used by background service definitions).
    #[arg(long, hide = true, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// Relay Worker name; the fixed URL becomes `https://NAME.<account-subdomain>.workers.dev`.
    #[arg(long)]
    name: Option<WorkerName>,
    #[command(flatten)]
    expose: ExposeArgs,
    #[command(flatten)]
    account: ServeAccountArgs,
    #[command(flatten)]
    auth: AuthArgs,
    #[command(flatten)]
    transport: TransportArgs,
    #[command(flatten)]
    health: HealthArgs,
}

pub struct ResolvedServe {
    name: WorkerName,
    expose: ExposeArgs,
    account: AccountArgs,
    auth: AuthArgs,
    transport: EdgeTransport,
    health: HealthArgs,
    state_dir: Option<PathBuf>,
}

impl ResolvedServe {
    #[must_use]
    pub fn state_dir(&self) -> Option<&Path> {
        self.state_dir.as_deref()
    }
}

pub fn resolve(args: ServeArgs, cli_logging: &LoggingArgs) -> anyhow::Result<(ResolvedServe, LoggingArgs)> {
    let config = args.config.as_deref().map(config::load_serve_config).transpose()?;
    resolve_with_config(args, config, cli_logging)
}

/// Resolves a standalone TOML configuration file for background service execution (ignoring ambient CLI flags).
pub fn resolve_config_file(
    config_path: &Path,
    state_dir: Option<PathBuf>,
) -> anyhow::Result<(ResolvedServe, LoggingArgs)> {
    let cfg = config::load_serve_config(config_path)?;
    anyhow::ensure!(
        cfg.api_token_file.is_some(),
        "background service configuration {} must set api_token_file",
        config_path.display()
    );
    let args = ServeArgs { state_dir, ..ServeArgs::default() };
    resolve_with_config(args, Some(cfg), &LoggingArgs::default())
}

/// Validates a TOML profile for `flareway service install` (including credentials, origins/CA files, E2E key, auth files and health).
pub fn validate_service_config(config_path: &Path) -> anyhow::Result<WorkerName> {
    let (resolved, _) = resolve_config_file(config_path, None)?;
    resolved.expose.validate()?;
    resolved.health.validate()?;
    let _ = resolved.expose.e2e_key_file.as_deref().map(crate::auth_options::read_noise_private_key).transpose()?;
    let _ = resolved.expose.ingress_with_options(None, None)?;
    let _ = AuthConfig::load(resolved.auth, &resolved.expose)?;
    let _ = resolved.account.load()?;
    Ok(resolved.name)
}

fn resolve_with_config(
    args: ServeArgs,
    config: Option<ServeConfig>,
    cli_logging: &LoggingArgs,
) -> anyhow::Result<(ResolvedServe, LoggingArgs)> {
    let cfg = config.unwrap_or_default();
    let name = args.name.or(cfg.name).context("provide --name on the command line or name in config")?;
    let account = args.account.resolve(cfg.account_id, cfg.api_token_file)?;

    let (http, http_strip) =
        if args.expose.has_http() { (args.expose.http, args.expose.http_strip) } else { (cfg.http, cfg.http_strip) };
    let ssh = args.expose.ssh.or(cfg.ssh);
    let tcp = if args.expose.tcp.is_empty() { cfg.tcp } else { args.expose.tcp };
    let (e2e, e2e_key_file) = if args.expose.e2e {
        (true, None)
    } else if args.expose.e2e_key_file.is_some() {
        (false, args.expose.e2e_key_file)
    } else {
        (cfg.e2e, cfg.e2e_key_file)
    };
    let expose = ExposeArgs {
        http,
        http_strip,
        http_host_header: args.expose.http_host_header,
        http_no_tls_verify: args.expose.http_no_tls_verify,
        http_ca_file: args.expose.http_ca_file,
        http_origin_server_name: args.expose.http_origin_server_name,
        ssh,
        tcp,
        e2e,
        e2e_key_file,
    };
    expose.validate()?;

    let auth = AuthArgs {
        allow_email: if args.auth.allow_email.is_empty() { cfg.auth.allow_email } else { args.auth.allow_email },
        allow_tcp_email: if args.auth.allow_tcp_email.is_empty() {
            cfg.auth.allow_tcp_email
        } else {
            args.auth.allow_tcp_email
        },
        tcp_secret_file: args.auth.tcp_secret_file.or(cfg.auth.tcp_secret_file),
        ssh_secret_file: args.auth.ssh_secret_file.or(cfg.auth.ssh_secret_file),
        access_policy: args.auth.access_policy.or(cfg.auth.access_policy),
    };
    let transport = EdgeTransport::from(&TransportArgs {
        protocol: args.transport.protocol.or(cfg.transport.protocol),
        edge_ip_version: args.transport.edge_ip_version.or(cfg.transport.edge_ip_version),
    });
    let health = HealthArgs {
        health_addr: args.health.health_addr.or(cfg.health.addr),
        health_file: args.health.health_file.or(cfg.health.file),
    };
    health.validate()?;
    if let Some(dir) = &args.state_dir {
        anyhow::ensure!(!dir.as_os_str().is_empty(), "--state-dir must not be empty");
    }
    let logging = cli_logging.with_fallback(&cfg.logging);

    Ok((ResolvedServe { name, expose, account, auth, transport, health, state_dir: args.state_dir }, logging))
}

pub async fn run(args: ResolvedServe) -> anyhow::Result<()> {
    session::until_interrupt(|shutdown| run_with_shutdown(args, shutdown)).await
}

pub async fn run_with_shutdown(args: ResolvedServe, shutdown: CancellationToken) -> anyhow::Result<()> {
    args.expose.validate()?;
    args.health.validate()?;
    let explicit_e2e_key =
        args.expose.e2e_key_file.as_deref().map(crate::auth_options::read_noise_private_key).transpose()?.map(Arc::new);
    let auth = AuthConfig::load(args.auth, &args.expose)?;
    let state_root = match args.state_dir {
        Some(dir) => dir,
        None => platform::state_root()?,
    };
    let store = StateStore::open(&state_root, args.account.account_id, &args.name)?;
    let reporter = HealthReporter::start(
        HealthMeta::serve(args.name.as_str(), args.transport),
        &args.health,
        Some(store.health_path()),
    )
    .await?;
    let health = reporter.handle().clone();
    let outcome: anyhow::Result<()> = async {
        let http = http_client()?;
        let api = CloudflareApi::new(http.clone(), args.account.load()?);
        let relay = Relay::new(api);
        let Some(subdomain) = session::unless_cancelled(&shutdown, async {
            retry::transient("checking the Cloudflare account", ApiError::is_transient, || relay.account_subdomain())
                .await
                .context("checking the Cloudflare account")
        })
        .await?
        else {
            return Ok(());
        };
        let public_url = relay_url(&args.name, &subdomain).parse::<Uri>().context("relay URL")?;
        health.set_public_url(public_url.to_string());
        let runtime = Runtime {
            store,
            http,
            relay,
            name: args.name,
            expose: args.expose,
            public_url,
            auth,
            explicit_e2e_key,
            transport: args.transport,
            health: health.clone(),
        };
        supervise(&runtime, shutdown).await
    }
    .await;
    reporter.finish().await;
    outcome
}

/// The application's setup and session boundary; the recovery policy has no network or filesystem dependencies.
trait ServeRuntime {
    fn load(&self) -> anyhow::Result<Option<ServeState>>;
    fn save(&self, state: &ServeState) -> anyhow::Result<()>;
    fn auth_mode(&self) -> AuthMode;
    async fn provision(&self) -> anyhow::Result<QuickTunnel>;
    async fn run(&self, state: &mut ServeState, shutdown: CancellationToken) -> Result<(), SessionError>;
}

async fn supervise(runtime: &impl ServeRuntime, shutdown: CancellationToken) -> anyhow::Result<()> {
    let saved = runtime.load()?;
    let mut reusable = saved.is_some();
    let mut state = if let Some(state) = saved {
        info!(hostname = %state.quick.hostname, "reusing saved quick tunnel");
        state
    } else {
        let Some(quick) = session::unless_cancelled(&shutdown, runtime.provision()).await? else { return Ok(()) };
        let state = ServeState {
            quick,
            deployed_hostname: None,
            relay_secret: None,
            deployed_fingerprint: None,
            e2e_key: None,
        };
        runtime.save(&state)?;
        state
    };
    if state.quick.auth_mode != runtime.auth_mode() {
        let Some(quick) = session::unless_cancelled(&shutdown, runtime.provision()).await? else { return Ok(()) };
        state.quick = quick;
        runtime.save(&state)?;
        reusable = false;
    }
    while !shutdown.is_cancelled() {
        let outcome = runtime.run(&mut state, shutdown.clone()).await;
        match outcome {
            Ok(()) => return Ok(()),
            Err(SessionError::Tunnel { source, connected }) if !source.is_retryable() && (reusable || connected) => {
                warn!(%source, hostname = %state.quick.hostname, "quick tunnel refused permanently; provisioning a replacement");
                let Some(quick) = session::unless_cancelled(&shutdown, runtime.provision()).await? else {
                    return Ok(());
                };
                state.quick = quick;
                runtime.save(&state)?;
                // Why: an immediately refused fresh tunnel must stop rather than create an unbounded provisioning loop.
                reusable = false;
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

struct Runtime {
    store: StateStore,
    http: reqwest::Client,
    relay: Relay,
    name: WorkerName,
    expose: ExposeArgs,
    public_url: Uri,
    auth: AuthConfig,
    explicit_e2e_key: Option<Arc<NoisePrivateKey>>,
    transport: crate::transport::EdgeTransport,
    health: HealthHandle,
}

impl ServeRuntime for Runtime {
    fn load(&self) -> anyhow::Result<Option<ServeState>> {
        self.store.load()
    }
    fn save(&self, state: &ServeState) -> anyhow::Result<()> {
        self.store.save(state)
    }
    fn auth_mode(&self) -> AuthMode {
        self.auth.mode()
    }
    async fn provision(&self) -> anyhow::Result<QuickTunnel> {
        let mode = self.auth.mode();
        let quick = retry::transient("provisioning a quick tunnel", EdgeError::is_transient_api_failure, || {
            quick::provision(&self.http, mode)
        })
        .await
        .context("provisioning a quick tunnel")?;
        info!(hostname = %quick.hostname, "quick tunnel provisioned");
        Ok(quick)
    }
    async fn run(&self, state: &mut ServeState, shutdown: CancellationToken) -> Result<(), SessionError> {
        let auth_changed = self.auth.prepare(state).map_err(SessionError::Setup)?;
        let (e2e_key, e2e_changed) =
            resolve_serve_e2e_key(&self.expose, self.explicit_e2e_key.as_ref(), state).map_err(SessionError::Setup)?;
        if auth_changed || e2e_changed {
            self.store.save(state).map_err(SessionError::Setup)?;
        }
        let e2e_pubkey = e2e_key.as_deref().map(NoisePrivateKey::public_key);
        if let Some(pubkey) = &e2e_pubkey {
            info!(e2e_pubkey = %pubkey, "TCP E2E encryption enabled");
        }
        let sessions = self.auth.session_registry();
        let inner = self.expose.ingress_with_options(Some(&sessions), e2e_key.as_ref()).map_err(SessionError::Setup)?;
        let ingress = self.auth.ingress(inner, state, &self.public_url, &sessions).map_err(SessionError::Setup)?;
        let credentials = state.quick.credentials.clone();
        let shared_state = Arc::new(Mutex::new(state.clone()));
        let published = Notify::new();
        let watcher_stop = shutdown.child_token();

        let session_fut = async {
            self.health.reset_for_reconnect();
            let outcome =
                session::run(credentials, ingress, self.transport, &self.health, shutdown.clone(), || async {
                    self.publish(&shared_state, e2e_pubkey.as_ref()).await?;
                    published.notify_one();
                    Ok(())
                })
                .await;
            watcher_stop.cancel();
            outcome
        };
        let watcher_fut = async {
            if let (Some(policy_path), Some(initial_policy)) =
                (&self.auth.access_policy_path, self.auth.initial_policy().cloned())
            {
                tokio::select! {
                    biased;
                    () = watcher_stop.cancelled() => return,
                    () = published.notified() => {}
                }
                watch_access_policy(
                    policy_path,
                    POLICY_POLL_INTERVAL,
                    self.auth.cli_issuer_pubkey(),
                    &sessions,
                    initial_policy,
                    |updated| {
                        let shared = &shared_state;
                        async move { self.redeploy_policy(shared, &updated).await }
                    },
                    watcher_stop.clone(),
                )
                .await;
            }
        };
        let (outcome, ()) = tokio::join!(session_fut, watcher_fut);
        *state = shared_state.lock().await.clone();
        outcome
    }
}

impl Runtime {
    async fn publish(
        &self,
        shared_state: &Mutex<ServeState>,
        e2e_pubkey: Option<&NoisePublicKey>,
    ) -> anyhow::Result<()> {
        {
            let mut guard = shared_state.lock().await;
            let settings = self.auth.relay_settings(&guard)?;
            self.deploy_with_settings(&mut guard, &settings).await?;
        }
        let relay_host = self.public_url.host().context("relay URL has no hostname")?;
        wait_until_ready(relay_host, Lookup::System, READY_DEADLINE).await?;
        for line in self.expose.announcement(&self.public_url, self.auth.announcement_secrets(), e2e_pubkey)? {
            // Why: URL and SSH announcements are the command's data output, separate from diagnostics.
            println!("{line}");
        }
        Ok(())
    }

    async fn redeploy_policy(&self, shared_state: &Mutex<ServeState>, policy: &AccessPolicy) -> anyhow::Result<()> {
        let mut guard = shared_state.lock().await;
        let settings = self.auth.relay_settings_with_policy(&guard, Some(policy))?;
        self.deploy_with_settings(&mut guard, &settings).await
    }

    async fn deploy_with_settings(&self, state: &mut ServeState, settings: &RelaySettings) -> anyhow::Result<()> {
        ensure_relay_target(
            state,
            &settings.fingerprint(),
            |target| async move {
                retry::transient("deploying the relay Worker", ApiError::is_transient, || {
                    self.relay.deploy(&self.name, &target, settings)
                })
                .await
                .context("deploying the relay Worker")?;
                info!(worker = %self.name, %target, "relay Worker deployed");
                Ok(())
            },
            |state| self.store.save(state),
        )
        .await
    }
}

async fn watch_access_policy<F, Fut>(
    path: &Path,
    interval: Duration,
    cli_issuer: Option<CarrierPublicKey>,
    sessions: &SessionRegistry,
    initial: AccessPolicy,
    mut deploy: F,
    stop: CancellationToken,
) where
    F: FnMut(AccessPolicy) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let mut active_policy = initial.clone();
    let mut deployed_policy = initial;
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            () = tokio::time::sleep(interval) => {}
        }
        let candidate = match crate::auth_options::read_access_policy(path) {
            Ok(policy) => policy,
            Err(err) => {
                warn!(%err, path = %path.display(), "ignoring invalid access policy update; keeping active policy");
                continue;
            }
        };
        let merged = match effective_policy(Some(&candidate), cli_issuer.as_ref()) {
            Ok(Some(policy)) => policy,
            Ok(None) => continue,
            Err(err) => {
                warn!(
                    %err,
                    path = %path.display(),
                    "ignoring access policy update that conflicts or overflows with active OTP issuer"
                );
                continue;
            }
        };
        if merged != active_policy {
            let cancelled = sessions.update_policy(merged.clone());
            info!(path = %path.display(), cancelled_sessions = cancelled, "reloaded carrier access policy in connector");
            active_policy = merged;
        }
        if deployed_policy != active_policy {
            match deploy(active_policy.clone()).await {
                Ok(()) => {
                    deployed_policy = active_policy.clone();
                    info!(path = %path.display(), "deployed updated carrier access policy to relay Worker");
                }
                Err(err) => {
                    warn!(%err, path = %path.display(), "relay Worker deploy failed after policy reload; will retry");
                }
            }
        }
    }
}

async fn ensure_relay_target<F, Fut>(
    state: &mut ServeState,
    fingerprint: &str,
    deploy: F,
    save: impl FnOnce(&ServeState) -> anyhow::Result<()>,
) -> anyhow::Result<()>
where
    F: FnOnce(Uri) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    if !state.needs_deploy(fingerprint) {
        return Ok(());
    }
    let target = state.quick.url().parse().context("quick tunnel URL")?;
    deploy(target).await?;
    state.deployed_hostname = Some(state.quick.hostname.clone());
    state.deployed_fingerprint = Some(fingerprint.to_owned());
    save(state)
}

fn resolve_serve_e2e_key(
    expose: &ExposeArgs,
    explicit: Option<&Arc<NoisePrivateKey>>,
    state: &mut ServeState,
) -> anyhow::Result<(Option<Arc<NoisePrivateKey>>, bool)> {
    if let Some(key) = explicit {
        return Ok((Some(Arc::clone(key)), false));
    }
    if !expose.e2e {
        return Ok((None, false));
    }
    if let Some(existing) = &state.e2e_key {
        return Ok((Some(Arc::new(existing.clone())), false));
    }
    let generated = NoisePrivateKey::generate()?;
    state.e2e_key = Some(generated.clone());
    Ok((Some(Arc::new(generated)), true))
}

#[cfg(test)]
mod live_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use flareway_edge::credentials::TunnelCredentials;
    use flareway_edge::{EdgeError, ProtocolError};
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use uuid::Uuid;

    enum Outcome {
        Stop,
        Refuse { connected: bool },
        PublishFailure,
        TransportFailure,
        Cancel,
    }

    struct ScriptedRuntime {
        saved: RefCell<Option<ServeState>>,
        outcomes: RefCell<VecDeque<Outcome>>,
        started: RefCell<Vec<(String, Option<String>)>>,
        provisions: Cell<usize>,
        load_error: bool,
        mode: AuthMode,
    }

    fn quick(host: &str) -> QuickTunnel {
        QuickTunnel {
            hostname: host.into(),
            auth_mode: flareway_edge::quick::AuthMode::Public,
            credentials: TunnelCredentials {
                account_tag: "test".into(),
                tunnel_id: Uuid::from_u128(1),
                secret: vec![1],
            },
        }
    }

    fn runtime(saved: bool, outcomes: impl IntoIterator<Item = Outcome>) -> ScriptedRuntime {
        ScriptedRuntime {
            saved: RefCell::new(saved.then(|| ServeState {
                quick: quick("saved.trycloudflare.com"),
                deployed_hostname: Some("saved.trycloudflare.com".into()),
                relay_secret: None,
                deployed_fingerprint: Some("test-deployment".into()),
                e2e_key: None,
            })),
            outcomes: RefCell::new(outcomes.into_iter().collect()),
            started: RefCell::new(Vec::new()),
            provisions: Cell::new(0),
            load_error: false,
            mode: AuthMode::Public,
        }
    }

    impl ServeRuntime for ScriptedRuntime {
        fn auth_mode(&self) -> AuthMode {
            self.mode
        }
        fn load(&self) -> anyhow::Result<Option<ServeState>> {
            anyhow::ensure!(!self.load_error, "corrupt state");
            Ok(self.saved.borrow().clone())
        }
        fn save(&self, state: &ServeState) -> anyhow::Result<()> {
            *self.saved.borrow_mut() = Some(state.clone());
            Ok(())
        }
        fn provision(&self) -> impl Future<Output = anyhow::Result<QuickTunnel>> {
            self.provisions.set(self.provisions.get() + 1);
            let mut quick = quick("replacement.trycloudflare.com");
            quick.auth_mode = self.mode;
            std::future::ready(Ok(quick))
        }
        fn run(
            &self,
            state: &mut ServeState,
            shutdown: CancellationToken,
        ) -> impl Future<Output = Result<(), SessionError>> {
            self.started.borrow_mut().push((state.quick.hostname.clone(), state.deployed_hostname.clone()));
            std::future::ready(match self.outcomes.borrow_mut().pop_front().expect("scripted session outcome") {
                Outcome::Stop => Ok(()),
                Outcome::Refuse { connected } => Err(SessionError::Tunnel {
                    source: EdgeError::from(ProtocolError::Registration {
                        cause: "Tunnel not found".into(),
                        retry_after: None,
                        should_retry: false,
                    }),
                    connected,
                }),
                Outcome::PublishFailure => Err(SessionError::Publish(anyhow::anyhow!("deploy failed"))),
                Outcome::TransportFailure => {
                    Err(SessionError::Tunnel { source: EdgeError::Timeout("DNS"), connected: false })
                }
                Outcome::Cancel => {
                    shutdown.cancel();
                    Ok(())
                }
            })
        }
    }

    #[tokio::test]
    async fn reuses_saved_credentials_without_provisioning() {
        let runtime = runtime(true, [Outcome::Stop]);
        supervise(&runtime, CancellationToken::new()).await.expect("served");
        assert_eq!(runtime.provisions.get(), 0);
        assert_eq!(
            *runtime.started.borrow(),
            [("saved.trycloudflare.com".into(), Some("saved.trycloudflare.com".into()))]
        );
    }

    #[tokio::test]
    async fn changing_broker_mode_replaces_the_saved_tunnel_before_serving() {
        let mut runtime = runtime(true, [Outcome::Stop]);
        runtime.mode = AuthMode::Otp;
        supervise(&runtime, CancellationToken::new()).await.expect("stopped");
        assert_eq!(runtime.provisions.get(), 1);
        assert_eq!(runtime.saved.borrow().as_ref().expect("saved").quick.auth_mode, AuthMode::Otp);
        assert_eq!(runtime.started.borrow()[0].0, "replacement.trycloudflare.com");
    }

    #[tokio::test]
    async fn replaces_permanently_refused_saved_credentials_and_preserves_the_previous_relay_target() {
        let runtime = runtime(true, [Outcome::Refuse { connected: false }, Outcome::Stop]);
        supervise(&runtime, CancellationToken::new()).await.expect("recovered");
        assert_eq!(runtime.provisions.get(), 1);
        assert_eq!(
            runtime.started.borrow()[1],
            ("replacement.trycloudflare.com".into(), Some("saved.trycloudflare.com".into()))
        );
        assert!(runtime.saved.borrow().as_ref().expect("saved replacement").needs_deploy("test-deployment"));
    }

    #[tokio::test]
    async fn replaces_a_fresh_tunnel_that_registered_before_later_refusal() {
        let runtime = runtime(false, [Outcome::Refuse { connected: true }, Outcome::Stop]);
        supervise(&runtime, CancellationToken::new()).await.expect("recovered");
        assert_eq!(runtime.provisions.get(), 2);
    }

    #[tokio::test]
    async fn a_fresh_tunnel_refused_before_registration_stops_without_a_provisioning_loop() {
        let runtime = runtime(true, [Outcome::Refuse { connected: false }, Outcome::Refuse { connected: false }]);
        assert!(supervise(&runtime, CancellationToken::new()).await.is_err());
        assert_eq!(runtime.provisions.get(), 1);
    }

    #[tokio::test]
    async fn setup_and_publish_errors_do_not_provision_replacements() {
        for outcome in [Outcome::PublishFailure, Outcome::TransportFailure] {
            let runtime = runtime(true, [outcome]);
            assert!(supervise(&runtime, CancellationToken::new()).await.is_err());
            assert_eq!(runtime.provisions.get(), 0);
        }
        let mut runtime = runtime(true, []);
        runtime.load_error = true;
        assert!(supervise(&runtime, CancellationToken::new()).await.is_err());
        assert_eq!(runtime.provisions.get(), 0);
    }

    #[tokio::test]
    async fn cancellation_is_terminal() {
        let runtime = runtime(true, [Outcome::Cancel]);
        supervise(&runtime, CancellationToken::new()).await.expect("stopped");
        assert_eq!(runtime.started.borrow().len(), 1);
        assert_eq!(runtime.provisions.get(), 0);
    }

    #[tokio::test]
    async fn deploys_a_changed_target_once_and_saves_only_after_success() {
        let mut state = ServeState {
            quick: quick("new.trycloudflare.com"),
            deployed_hostname: Some("old.trycloudflare.com".into()),
            relay_secret: None,
            deployed_fingerprint: Some("test-deployment".into()),
            e2e_key: None,
        };
        let deployed = Cell::new(0);
        let saved = Cell::new(0);
        for _ in 0..2 {
            ensure_relay_target(
                &mut state,
                "test-deployment",
                |target| {
                    assert_eq!(target, "https://new.trycloudflare.com".parse::<Uri>().expect("URI"));
                    deployed.set(deployed.get() + 1);
                    std::future::ready(Ok(()))
                },
                |state| {
                    assert_eq!(state.deployed_hostname.as_deref(), Some("new.trycloudflare.com"));
                    saved.set(saved.get() + 1);
                    Ok(())
                },
            )
            .await
            .expect("published");
        }
        assert_eq!(deployed.get(), 1);
        assert_eq!(saved.get(), 1);
    }

    #[tokio::test]
    async fn a_failed_deploy_remains_pending_for_the_next_start() {
        let mut state = ServeState {
            quick: quick("new.trycloudflare.com"),
            deployed_hostname: Some("old.trycloudflare.com".into()),
            relay_secret: None,
            deployed_fingerprint: Some("test-deployment".into()),
            e2e_key: None,
        };
        let outcome = ensure_relay_target(
            &mut state,
            "test-deployment",
            |_| async { anyhow::bail!("deploy refused") },
            |_| panic!("must not save a failed deployment"),
        )
        .await;
        assert!(outcome.is_err());
        assert_eq!(state.deployed_hostname.as_deref(), Some("old.trycloudflare.com"));
        assert!(state.needs_deploy("test-deployment"));
    }

    #[tokio::test(start_paused = true)]
    async fn live_policy_reload_cancels_revoked_sessions_ignores_broken_files_and_retries_deploy() {
        use flareway_auth::carrier::{CarrierAuthKind, CarrierIdentity, CarrierRoute, CarrierSigningKey};

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("access.json");
        let issuer = CarrierSigningKey::generate().expect("issuer");
        let mut initial = AccessPolicy::empty();
        initial.add_issuer(issuer.public_key()).expect("issuer");
        std::fs::write(&path, serde_json::to_vec_pretty(&initial).expect("json")).expect("write");

        let registry = SessionRegistry::new(Some(initial.clone()), true);
        let id = CarrierIdentity {
            sub: Some("alice".parse().expect("sub")),
            auth: CarrierAuthKind::Token,
            jti: Some("jti-watch-1".parse().expect("jti")),
            kid: Some(issuer.public_key().key_id()),
            iat: Some(1_000),
        };
        let (_guard, session_cancel) =
            registry.register_if_permitted(CarrierRoute::Tcp("pg".into()), id.clone()).expect("register");

        let stop = CancellationToken::new();
        let deploy_calls = Arc::new(Mutex::new(0usize));
        let deploy_calls_ref = Arc::clone(&deploy_calls);
        let watcher = tokio::spawn({
            let path = path.clone();
            let registry = registry.clone();
            let stop = stop.clone();
            async move {
                watch_access_policy(
                    &path,
                    Duration::from_secs(1),
                    None,
                    &registry,
                    initial,
                    move |_| {
                        let calls = Arc::clone(&deploy_calls_ref);
                        async move {
                            let mut n = calls.lock().await;
                            *n += 1;
                            if *n == 1 {
                                anyhow::bail!("transient upload failure");
                            }
                            Ok(())
                        }
                    },
                    stop,
                )
                .await;
            }
        });

        // Unchanged policy causes no deploy; corrupted JSON keeps existing active policy and session alive.
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        std::fs::write(&path, b"{broken json").expect("broken");
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(!session_cancel.is_cancelled());
        assert_eq!(*deploy_calls.lock().await, 0);

        // Valid revocation cancels open session immediately on next tick, then retries failed deploy cleanly.
        let mut revoked = AccessPolicy::empty();
        revoked.add_issuer(issuer.public_key()).expect("issuer");
        revoked.revoke_sub("alice".parse().expect("sub")).expect("revoke");
        std::fs::write(&path, serde_json::to_vec_pretty(&revoked).expect("revoked json")).expect("write revoked");

        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(session_cancel.is_cancelled());
        assert!(!registry.permits(&id, &CarrierRoute::Tcp("pg".into())));

        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert_eq!(*deploy_calls.lock().await, 2);

        stop.cancel();
        watcher.await.expect("watcher finished");
    }

    #[tokio::test(start_paused = true)]
    async fn live_policy_reload_preserves_cli_otp_issuer_and_cancels_revoked_email_session() {
        use flareway_auth::carrier::{CarrierAuthKind, CarrierIdentity, CarrierRoute, CarrierSigningKey};

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("access.json");
        let static_issuer = CarrierSigningKey::generate().expect("static issuer");
        let otp_issuer = CarrierSigningKey::generate().expect("otp issuer").public_key();
        let mut disk_initial = AccessPolicy::empty();
        disk_initial.add_issuer(static_issuer.public_key()).expect("static issuer");
        std::fs::write(&path, serde_json::to_vec_pretty(&disk_initial).expect("json")).expect("write");

        let merged_initial = effective_policy(Some(&disk_initial), Some(&otp_issuer)).expect("merge").expect("policy");
        let registry = SessionRegistry::new(Some(merged_initial.clone()), true);
        let otp_id = CarrierIdentity {
            sub: Some("ops@example.com".parse().expect("sub")),
            auth: CarrierAuthKind::Token,
            jti: Some("jti-otp-123".parse().expect("jti")),
            kid: Some(otp_issuer.key_id()),
            iat: Some(1_000),
        };
        let (_guard, otp_cancel) =
            registry.register_if_permitted(CarrierRoute::Ssh, otp_id.clone()).expect("register otp session");

        let stop = CancellationToken::new();
        let deployed = Arc::new(Mutex::new(Vec::<AccessPolicy>::new()));
        let deployed_ref = Arc::clone(&deployed);
        let watcher = tokio::spawn({
            let path = path.clone();
            let registry = registry.clone();
            let otp_issuer = otp_issuer.clone();
            let stop = stop.clone();
            async move {
                watch_access_policy(
                    &path,
                    Duration::from_secs(1),
                    Some(otp_issuer),
                    &registry,
                    merged_initial,
                    move |updated| {
                        let deployed = Arc::clone(&deployed_ref);
                        async move {
                            deployed.lock().await.push(updated);
                            Ok(())
                        }
                    },
                    stop,
                )
                .await;
            }
        });

        // Unchanged disk policy keeps exact merged policy without triggering redeploy.
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(deployed.lock().await.is_empty());

        // Revoking the OTP user email on disk preserves the ephemeral OTP issuer in the Worker policy and cancels session.
        let mut disk_revoked = disk_initial;
        disk_revoked.revoke_sub("ops@example.com".parse().expect("sub")).expect("revoke email");
        std::fs::write(&path, serde_json::to_vec_pretty(&disk_revoked).expect("revoked json")).expect("write");
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;

        assert!(otp_cancel.is_cancelled());
        assert!(!registry.permits(&otp_id, &CarrierRoute::Ssh));
        let pushed = deployed.lock().await;
        assert_eq!(pushed.len(), 1);
        assert!(pushed[0].issuers.contains(&otp_issuer));
        assert!(pushed[0].revoked_subs.contains(&"ops@example.com".parse().expect("sub")));
        drop(pushed);

        stop.cancel();
        watcher.await.expect("watcher finished");
    }

    #[test]
    fn resolve_serve_e2e_key_persists_generated_key_and_respects_explicit_override() {
        let mut state = ServeState {
            quick: quick("e2e.trycloudflare.com"),
            deployed_hostname: None,
            relay_secret: None,
            deployed_fingerprint: None,
            e2e_key: None,
        };
        let plain = ExposeArgs { tcp: vec!["pg=5432".parse().expect("route")], ..ExposeArgs::default() };
        let (none, changed) = resolve_serve_e2e_key(&plain, None, &mut state).expect("plain");
        assert!(none.is_none() && !changed);

        let e2e = ExposeArgs { tcp: vec!["pg=5432".parse().expect("route")], e2e: true, ..ExposeArgs::default() };
        let (first, changed1) = resolve_serve_e2e_key(&e2e, None, &mut state).expect("first");
        let first_pub = first.expect("key").public_key();
        assert!(changed1);
        assert_eq!(state.e2e_key.as_ref().map(NoisePrivateKey::public_key), Some(first_pub.clone()));

        // Subsequent restarts reuse the persisted E2E key without regenerating.
        let (second, changed2) = resolve_serve_e2e_key(&e2e, None, &mut state).expect("second");
        assert!(!changed2);
        assert_eq!(second.expect("key").public_key(), first_pub);

        // Explicit --e2e-key-file overrides without overwriting the persisted auto-generated key.
        let explicit = Arc::new(NoisePrivateKey::generate().expect("explicit"));
        let explicit_pub = explicit.public_key();
        let (chosen, changed3) = resolve_serve_e2e_key(&e2e, Some(&explicit), &mut state).expect("override");
        assert!(!changed3);
        assert_eq!(chosen.expect("key").public_key(), explicit_pub);
        assert_eq!(state.e2e_key.as_ref().map(NoisePrivateKey::public_key), Some(first_pub));
    }

    const SAMPLE_SERVE_TOML: &str = r#"
name = "cfgbox"
account_id = "0123456789abcdef0123456789abcdef"
api_token_file = "./cf-token"
ssh = 22
e2e = true

[[http]]
origin = 3000

[[http]]
prefix = "/api"
origin = 8080

[tcp]
pg = 5432

[auth]
allow_email = ["*@example.com"]
tcp_secret_file = "./tcp-secret"

[transport]
protocol = "quic"
edge_ip_version = 6

[logging]
log = "debug"
file_log = "warn"
log_dir = "./logs"
log_retain = 9

[health]
addr = 20241
file = "./serve-health.json"
"#;

    #[test]
    fn resolve_applies_config_defaults() {
        use crate::config::parse_serve_config;
        use clap::Parser;
        use flareway_edge::discovery::IpVersion;
        use flareway_edge::tunnel::ProtocolMode;

        #[derive(Parser)]
        struct FullCli {
            #[command(flatten)]
            logging: LoggingArgs,
            #[command(flatten)]
            serve: ServeArgs,
        }

        let dir = tempfile::tempdir().expect("dir");
        let parsed_only = FullCli::try_parse_from(["serve"]).expect("parse");
        let (resolved, log) = resolve_with_config(
            parsed_only.serve,
            Some(parse_serve_config(SAMPLE_SERVE_TOML, dir.path()).expect("cfg")),
            &parsed_only.logging,
        )
        .expect("config-only resolves");
        assert_eq!(resolved.name.as_str(), "cfgbox");
        assert_eq!(resolved.expose.http.len(), 2);
        assert_eq!(
            resolved.expose.ssh.as_ref().map(crate::origin::OriginAddr::socket_address).as_deref(),
            Some("127.0.0.1:22")
        );
        assert_eq!(resolved.expose.tcp.len(), 1);
        assert!(resolved.expose.e2e);
        assert_eq!(resolved.transport, EdgeTransport { protocol: ProtocolMode::Quic, ip_version: IpVersion::V6 });
        assert_eq!(log.log.as_deref(), Some("debug"));
        assert_eq!(log.file_log.as_deref(), Some("warn"));
        assert_eq!(log.log_dir, Some(dir.path().join("./logs")));
        assert_eq!(log.log_retain, Some(9));
        assert_eq!(
            resolved.health.health_addr.as_ref().map(crate::origin::OriginAddr::socket_address).as_deref(),
            Some("127.0.0.1:20241")
        );
        assert_eq!(resolved.health.health_file, Some(dir.path().join("./serve-health.json")));
    }

    #[test]
    fn resolve_cli_overrides_replace_config_fields_and_collections() {
        use crate::config::parse_serve_config;
        use clap::Parser;
        use flareway_edge::discovery::IpVersion;
        use flareway_edge::tunnel::ProtocolMode;

        #[derive(Parser)]
        struct FullCli {
            #[command(flatten)]
            logging: LoggingArgs,
            #[command(flatten)]
            serve: ServeArgs,
        }

        let dir = tempfile::tempdir().expect("dir");
        let key_path = dir.path().join("override-e2e.pem");
        let override_health_file = dir.path().join("override-health.json");
        let cli_override = FullCli::try_parse_from([
            "serve",
            "--log",
            "trace",
            "--log-retain",
            "3",
            "--name",
            "clibox",
            "--api-token",
            "cli-token-value",
            "--http-strip",
            "/v2=9000",
            "--tcp",
            "redis=6379",
            "--e2e-key-file",
            key_path.to_str().expect("utf8"),
            "--allow-email",
            "admin@example.com",
            "--protocol",
            "http2",
            "--edge-ip-version",
            "4",
            "--health-addr",
            "127.0.0.1:29999",
            "--health-file",
            override_health_file.to_str().expect("utf8"),
        ])
        .expect("parse");
        let (overridden, over_log) = resolve_with_config(
            cli_override.serve,
            Some(parse_serve_config(SAMPLE_SERVE_TOML, dir.path()).expect("cfg")),
            &cli_override.logging,
        )
        .expect("override resolves");
        assert_eq!(overridden.name.as_str(), "clibox");
        assert_eq!(overridden.account.load().expect("creds").api_token, "cli-token-value");
        assert_eq!(overridden.expose.http, Vec::<crate::expose::HttpRoute>::new());
        assert_eq!(overridden.expose.http_strip.len(), 1);
        assert_eq!(overridden.expose.tcp.len(), 1);
        assert_eq!(overridden.expose.tcp[0].name.as_str(), "redis");
        assert!(!overridden.expose.e2e);
        assert_eq!(overridden.expose.e2e_key_file, Some(key_path));
        assert_eq!(overridden.auth.allow_email.len(), 1);
        assert_eq!(overridden.auth.allow_email[0], "admin@example.com".parse().expect("rule"));
        assert_eq!(overridden.transport, EdgeTransport { protocol: ProtocolMode::Http2, ip_version: IpVersion::V4 });
        assert_eq!(over_log.log.as_deref(), Some("trace"));
        assert_eq!(over_log.file_log.as_deref(), Some("warn"));
        assert_eq!(over_log.log_retain, Some(3));
        assert_eq!(
            overridden.health.health_addr.as_ref().map(crate::origin::OriginAddr::socket_address).as_deref(),
            Some("127.0.0.1:29999")
        );
        assert_eq!(overridden.health.health_file, Some(override_health_file));
    }

    #[test]
    fn resolve_handles_e2e_override_and_rejects_incomplete_configs() {
        use crate::config::parse_serve_config;
        use clap::Parser;

        #[derive(Parser)]
        struct FullCli {
            #[command(flatten)]
            logging: LoggingArgs,
            #[command(flatten)]
            serve: ServeArgs,
        }

        let dir = tempfile::tempdir().expect("dir");
        let key_cfg = "name = \"k\"\naccount_id = \"0123456789abcdef0123456789abcdef\"\napi_token_file = \"tok\"\ne2e_key_file = \"e2e.pem\"\n[tcp]\npg = 5432\n";
        let cli_e2e = FullCli::try_parse_from(["serve", "--e2e"]).expect("parse");
        let (e2e_resolved, _) = resolve_with_config(
            cli_e2e.serve,
            Some(parse_serve_config(key_cfg, dir.path()).expect("cfg")),
            &cli_e2e.logging,
        )
        .expect("e2e override");
        assert!(e2e_resolved.expose.e2e);
        assert!(e2e_resolved.expose.e2e_key_file.is_none());

        for incomplete in [
            "account_id = \"0123456789abcdef0123456789abcdef\"\napi_token_file = \"t\"\n[[http]]\norigin = 80",
            "name = \"a\"\napi_token_file = \"t\"\n[[http]]\norigin = 80",
            "name = \"a\"\naccount_id = \"0123456789abcdef0123456789abcdef\"\n[[http]]\norigin = 80",
            "name = \"a\"\naccount_id = \"0123456789abcdef0123456789abcdef\"\napi_token_file = \"t\"\n",
        ] {
            let empty_cli = FullCli::try_parse_from(["serve"]).expect("parse");
            assert!(
                resolve_with_config(
                    empty_cli.serve,
                    Some(parse_serve_config(incomplete, dir.path()).expect("cfg")),
                    &empty_cli.logging
                )
                .is_err()
            );
        }
    }
}
