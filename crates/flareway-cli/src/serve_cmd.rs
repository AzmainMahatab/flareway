use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::{Args, ValueEnum};
use flareway::health::{HealthPhase, HealthSnapshot};
use flareway::{CredentialStore, Error, RelayBackend, RelayCheckpoint, RelayTunnelBuilder, TunnelHandle, ZoneHostname};
use flareway_auth::carrier::AccessPolicy;
use flareway_auth::noise::NoisePrivateKey;
use flareway_relay::api::Credentials;
use flareway_relay::worker::WorkerName;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

// Why: 1 s polling propagates local revocations promptly across all OSes without platform watcher quirks.
const POLICY_POLL_INTERVAL: Duration = Duration::from_secs(1);

use crate::account::{AccountArgs, ServeAccountArgs};
use crate::auth_options::{AuthArgs, AuthConfig, PasswordArgs};
use crate::config::{self, RelayConfigSection, ServeConfig};
use crate::expose::ExposeArgs;
use crate::health::{HealthArgs, HealthMeta, HealthReporter};
use crate::logging::LoggingArgs;
use crate::state::StateStore;
use crate::transport::{EdgeTransport, TransportArgs};
use crate::{http_client, platform, session};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackendArg {
    /// `vpc` if the account token allows it and no email login is configured, otherwise `relay`. Where the network blocks
    /// port 7844, `do-relay` until the next start.
    #[default]
    Auto,
    /// A permanent tunnel of the account, reached through Workers VPC. The token also needs Cloudflare Tunnel: Edit and
    /// Connectivity Directory: Admin.
    Vpc,
    /// A quick tunnel at trycloudflare.com, replaced whenever it expires. Workers Scripts: Edit is enough.
    Relay,
    /// A permanent tunnel at `--hostname`, a name in a domain of your own, without a Worker. The token needs Cloudflare
    /// Tunnel: Edit, and Zone: Read and DNS: Edit for that domain.
    Zone,
    /// No tunnel: a Durable Object of the Worker passes everything on over port 443, for networks that block port 7844.
    /// Email login does not work, and SSH and TCP clients need flareway. Workers Scripts: Edit is enough.
    DoRelay,
}

/// Combines the command line with the configuration file; a hostname alone asks for the `zone` backend.
fn resolve_backend(
    backend: Option<BackendArg>,
    hostname: Option<ZoneHostname>,
    config: RelayConfigSection,
) -> anyhow::Result<RelayBackend> {
    let implied = |hostname: &Option<ZoneHostname>| hostname.as_ref().map(|_| BackendArg::Zone);
    let chosen = backend.or_else(|| implied(&hostname)).or(config.backend).or_else(|| implied(&config.hostname));
    let chosen = chosen.unwrap_or_default();
    anyhow::ensure!(hostname.is_none() || chosen == BackendArg::Zone, "--hostname needs --backend zone");
    Ok(match chosen {
        BackendArg::Auto => RelayBackend::Auto,
        BackendArg::Vpc => RelayBackend::Vpc,
        BackendArg::Relay => RelayBackend::Relay,
        BackendArg::DoRelay => RelayBackend::DurableObject,
        BackendArg::Zone => {
            RelayBackend::Zone(hostname.or(config.hostname).context("the zone backend needs --hostname")?)
        }
    })
}

#[derive(Args, Default)]
pub struct ServeArgs {
    /// Path to a TOML configuration file supplying `serve` options (CLI flags and env vars take precedence).
    #[arg(short = 'c', long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Override the state root directory (used by background service definitions).
    #[arg(long, hide = true, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// Name of the tunnel and its relay Worker; the fixed URL becomes `https://NAME.<account-subdomain>.workers.dev`,
    /// except with `--hostname`.
    #[arg(long)]
    name: Option<WorkerName>,
    /// How the fixed URL reaches this connector.
    #[arg(long, value_enum)]
    backend: Option<BackendArg>,
    /// Serve at this name in a domain of your own, such as app.example.com. Implies `--backend zone`.
    #[arg(long, value_name = "FQDN")]
    hostname: Option<ZoneHostname>,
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
    backend: RelayBackend,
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
    let backend = resolve_backend(args.backend, args.hostname, cfg.relay)?;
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

    let password = args.auth.password;
    let auth = AuthArgs {
        password: PasswordArgs {
            auth_password_file: password.auth_password_file.or(cfg.auth.password_file),
            auth_basic: password.auth_basic || cfg.auth.basic,
            login_lifetime: password.login_lifetime.or(cfg.auth.login_lifetime),
        },
        auth_passkey_file: args.auth.auth_passkey_file.or(cfg.auth.passkey_file),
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

    Ok((ResolvedServe { name, backend, expose, account, auth, transport, health, state_dir: args.state_dir }, logging))
}

pub async fn run(args: ResolvedServe) -> anyhow::Result<()> {
    session::until_interrupt(|shutdown| run_with_shutdown(args, shutdown)).await
}

pub async fn run_with_shutdown(args: ResolvedServe, shutdown: CancellationToken) -> anyhow::Result<()> {
    args.expose.validate()?;
    args.health.validate()?;
    let e2e_key = args.expose.e2e_key_file.as_deref().map(crate::auth_options::read_noise_private_key).transpose()?;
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
    let outcome: anyhow::Result<()> = async {
        let store = SavedCheckpoint(Arc::new(store));
        let builder = relay_tunnel(args.account.load()?, args.name, &args.expose, &auth, e2e_key, store)
            .backend(args.backend)
            .transport(args.transport)
            .http_client(http_client()?)
            .health_handle(reporter.handle().clone());
        let tunnel = match builder.start(shutdown).await {
            Ok(tunnel) => tunnel,
            Err(Error::Cancelled) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        serve_until_stopped(tunnel, &args.expose, &auth).await
    }
    .await;
    reporter.finish().await;
    outcome
}

/// The tunnel that `serve` runs for the given options, before its transport is chosen.
fn relay_tunnel(
    credentials: Credentials,
    name: WorkerName,
    expose: &ExposeArgs,
    auth: &AuthConfig,
    e2e_key: Option<NoisePrivateKey>,
    store: SavedCheckpoint,
) -> RelayTunnelBuilder {
    let builder = RelayTunnelBuilder::with_worker_name(credentials, name)
        .routes(expose.route_set())
        .auth(auth.relay.clone())
        .credential_store(store);
    match e2e_key {
        Some(key) => builder.e2e_key(key),
        None if expose.e2e => builder.e2e_ephemeral(),
        None => builder,
    }
}

/// Announces a live tunnel and applies changes of the policy file until the tunnel stops.
async fn serve_until_stopped(tunnel: TunnelHandle, expose: &ExposeArgs, auth: &AuthConfig) -> anyhow::Result<()> {
    let lines = match expose.announcement(tunnel.url(), auth.announcement_secrets(), tunnel.e2e_public_key()) {
        Ok(lines) => lines,
        Err(err) => {
            tunnel.shutdown().await.context("stopping the tunnel after its announcement failed")?;
            return Err(err);
        }
    };
    let announcing = announce(tunnel.subscribe_health(), || {
        for line in &lines {
            // Why: URL and SSH announcements are the command's data output, separate from diagnostics.
            println!("{line}");
        }
    });
    let watching = async {
        if let (Some(path), Some(initial)) = (&auth.access_policy_path, &auth.relay.access_policy) {
            let tunnel = &tunnel;
            watch_access_policy(path, POLICY_POLL_INTERVAL, initial.clone(), |policy| async move {
                tunnel.update_access_policy(&policy).await
            })
            .await;
        }
    };
    tokio::select! {
        biased;
        () = tunnel.stopping() => {}
        ((), ()) = async { tokio::join!(announcing, watching) } => {}
    }
    Ok(tunnel.wait().await?)
}

/// Calls `print` now and after every replacement of a lost tunnel.
async fn announce(mut health: watch::Receiver<HealthSnapshot>, print: impl Fn()) {
    const PUBLISHED: &[HealthPhase] = &[HealthPhase::Ready, HealthPhase::Degraded];
    loop {
        print();
        // Why: a tunnel handed out as live may still report `Publishing`, and a lost connection alone reports
        // `Degraded`; only a replacement goes from published back to publishing.
        for reached in [PUBLISHED, &[HealthPhase::Publishing], PUBLISHED] {
            if health.wait_for(|snapshot| reached.contains(&snapshot.phase)).await.is_err() {
                return;
            }
        }
    }
}

/// The locked state file as the tunnel's checkpoint store.
struct SavedCheckpoint(Arc<StateStore>);

impl CredentialStore for SavedCheckpoint {
    fn load(&self) -> flareway::Result<Option<RelayCheckpoint>> {
        self.0.load().map_err(|err| state_error(&err))
    }

    fn save(&self, checkpoint: &RelayCheckpoint) -> flareway::Result<()> {
        self.0.save(checkpoint).map_err(|err| state_error(&err))
    }
}

fn state_error(err: &anyhow::Error) -> Error {
    Error::StateStore(format!("{err:#}"))
}

/// Polls the policy file and passes every changed, readable policy to `update` until the tunnel has stopped.
async fn watch_access_policy<F, Fut>(path: &Path, interval: Duration, initial: AccessPolicy, mut update: F)
where
    F: FnMut(AccessPolicy) -> Fut,
    Fut: Future<Output = flareway::Result<()>>,
{
    // `None` while the Worker may be behind the connector, so that every poll retries.
    let mut applied = Some(initial);
    loop {
        tokio::time::sleep(interval).await;
        let candidate = match crate::auth_options::read_access_policy(path) {
            Ok(policy) => policy,
            Err(err) => {
                warn!(%err, path = %path.display(), "ignoring invalid access policy update; keeping active policy");
                continue;
            }
        };
        if applied.as_ref() == Some(&candidate) {
            continue;
        }
        match update(candidate.clone()).await {
            Ok(()) => {
                info!(path = %path.display(), "applied updated carrier access policy to the connector and relay Worker");
                applied = Some(candidate);
            }
            Err(Error::TunnelStopped) => return,
            Err(err @ Error::PolicyRedeploy { .. }) => {
                warn!(%err, path = %path.display(), "relay Worker deploy failed after policy reload; will retry");
                applied = None;
            }
            Err(err) => {
                warn!(%err, path = %path.display(), "ignoring access policy update that cannot be applied; keeping active policy");
            }
        }
    }
}

#[cfg(test)]
mod live_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::HealthHandle;
    use flareway::BackendTunnel;
    use flareway_auth::Secret;
    use flareway_auth::carrier::CarrierSigningKey;
    use flareway_edge::credentials::TunnelCredentials;
    use flareway_edge::quick::{AuthMode, QuickTunnel};
    use flareway_edge::tunnel::{ConnectionProtocol, TunnelEvent};
    use std::cell::Cell;
    use tokio::sync::mpsc;
    use uuid::Uuid;

    #[tokio::test(start_paused = true)]
    async fn policy_watcher_skips_unchanged_and_broken_files_and_retries_until_the_worker_is_updated() {
        // Why: the clock is paused, so many polls pass at once and a longer wait means no poll reports anything.
        const POLLS: Duration = Duration::from_secs(10);

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("access.json");
        let mut initial = AccessPolicy::empty();
        initial.add_issuer(CarrierSigningKey::generate().expect("issuer").public_key()).expect("issuer");
        let write = |policy: &AccessPolicy| {
            std::fs::write(&path, serde_json::to_vec_pretty(policy).expect("json")).expect("write");
        };
        write(&initial);

        let (sent, mut updated) = mpsc::unbounded_channel::<(AccessPolicy, _)>();
        let watching = watch_access_policy(&path, Duration::from_secs(1), initial.clone(), |policy| {
            let (reply, outcome) = tokio::sync::oneshot::channel();
            sent.send((policy, reply)).expect("test runs");
            async move { outcome.await.expect("test replies") }
        });
        let scenario = async {
            assert!(tokio::time::timeout(POLLS, updated.recv()).await.is_err(), "unchanged file");
            std::fs::write(&path, b"{broken json").expect("broken");
            assert!(tokio::time::timeout(POLLS, updated.recv()).await.is_err(), "broken file");

            let mut revoked = initial.clone();
            revoked.revoke_sub("alice".parse().expect("sub")).expect("revoke");
            write(&revoked);
            let refused = Error::PolicyRedeploy { source: Box::new(Error::InvalidConfig("transient".into())) };
            for outcome in [Err(refused), Ok(())] {
                let (policy, reply) = updated.recv().await.expect("watcher runs");
                assert_eq!(policy, revoked);
                reply.send(outcome).expect("watcher waits");
            }
            assert!(tokio::time::timeout(POLLS, updated.recv()).await.is_err(), "already applied");

            write(&initial);
            let (policy, reply) = updated.recv().await.expect("watcher runs");
            assert_eq!(policy, initial);
            reply.send(Err(Error::TunnelStopped)).expect("watcher waits");
        };
        tokio::join!(watching, scenario);
    }

    #[tokio::test(start_paused = true)]
    async fn announces_once_per_published_tunnel() {
        // Why: the clock is paused, so this elapses only once the announcer has nothing left to do.
        const SETTLED: Duration = Duration::from_secs(1);

        let connected = TunnelEvent::Connected {
            conn_index: 0,
            location: "test".into(),
            edge: "127.0.0.1:7844".parse().expect("edge"),
            protocol: ConnectionProtocol::Quic,
        };
        let lost = TunnelEvent::Disconnected { conn_index: 0, error: "lost".into(), retry_in: SETTLED };
        let health = HealthHandle::detached(HealthMeta::serve("box", EdgeTransport::default()));
        let printed = Cell::new(0);
        let scenario = async {
            // The handle is returned while the first publication is still being recorded.
            health.on_tunnel_event(&connected);
            tokio::time::sleep(SETTLED).await;
            assert_eq!(printed.get(), 1);
            for event in [&lost, &connected] {
                health.mark_published();
                health.on_tunnel_event(event);
                tokio::time::sleep(SETTLED).await;
                assert_eq!(printed.get(), 1, "reconnecting the same tunnel announces nothing");
            }
            health.reset_for_reconnect();
            health.on_tunnel_event(&connected);
            tokio::time::sleep(SETTLED).await;
            assert_eq!(printed.get(), 1, "a replacement is announced only once it is published");
            health.mark_published();
            tokio::time::sleep(SETTLED).await;
            assert_eq!(printed.get(), 2);
        };
        health.on_tunnel_event(&connected);
        tokio::select! {
            () = announce(health.subscribe(), || printed.set(printed.get() + 1)) => panic!("announcer ended"),
            () = scenario => {}
        }
    }

    #[test]
    fn checkpoints_keep_every_field_in_the_state_file() {
        let dir = tempfile::tempdir().expect("dir");
        let open = || {
            let name = "box".parse().expect("name");
            SavedCheckpoint(Arc::new(StateStore::open(dir.path(), Uuid::from_u128(2), &name).expect("store")))
        };
        let store = open();
        assert!(store.load().expect("load").is_none());
        let secret = Secret::random().expect("secret");
        let key = NoisePrivateKey::generate().expect("key");
        let tunnel = BackendTunnel::Quick(QuickTunnel {
            hostname: "box.trycloudflare.com".into(),
            auth_mode: AuthMode::Otp,
            credentials: TunnelCredentials {
                account_tag: "test".into(),
                tunnel_id: Uuid::from_u128(1),
                secret: vec![1],
            },
        });
        store
            .save(&RelayCheckpoint {
                tunnel: tunnel.clone(),
                relay_secret: Some(secret.clone()),
                deployed_fingerprint: Some("fingerprint".into()),
                zone_hostname: Some("app.example.com".parse().expect("hostname")),
                e2e_key: Some(key.clone()),
            })
            .expect("save");
        drop(store);
        let saved = open().load().expect("load").expect("saved");
        assert_eq!(saved.tunnel, tunnel);
        assert!(saved.relay_secret.is_some_and(|saved| saved.matches(secret.expose())));
        assert_eq!(saved.deployed_fingerprint.as_deref(), Some("fingerprint"));
        assert_eq!(saved.zone_hostname.map(|name| name.to_string()).as_deref(), Some("app.example.com"));
        assert_eq!(saved.e2e_key.map(|saved| saved.public_key()), Some(key.public_key()));

        std::fs::write(
            dir.path().join("tunnels").join(Uuid::from_u128(2).simple().to_string()).join("box.json"),
            b"{broken",
        )
        .expect("write");
        assert!(matches!(open().load(), Err(Error::StateStore(_))), "a corrupt file must not look like a new tunnel");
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
    fn a_hostname_selects_the_zone_backend_and_the_command_line_wins() {
        let host = |name: &str| Some(name.parse::<ZoneHostname>().expect("hostname"));
        let at = |name: &str| RelayBackend::Zone(name.parse().expect("hostname"));
        let config = |backend, hostname| RelayConfigSection { backend, hostname };
        for (backend, hostname, config, expected) in [
            (None, None, config(None, None), RelayBackend::Auto),
            (None, host("a.example.com"), config(None, None), at("a.example.com")),
            (None, host("a.example.com"), config(Some(BackendArg::Vpc), None), at("a.example.com")),
            (None, None, config(None, host("b.example.com")), at("b.example.com")),
            (None, host("a.example.com"), config(Some(BackendArg::Zone), host("b.example.com")), at("a.example.com")),
            (Some(BackendArg::Relay), None, config(None, host("b.example.com")), RelayBackend::Relay),
            (Some(BackendArg::DoRelay), None, config(None, None), RelayBackend::DurableObject),
        ] {
            assert_eq!(resolve_backend(backend, hostname, config).expect("resolves"), expected);
        }
        assert!(resolve_backend(Some(BackendArg::Vpc), host("a.example.com"), config(None, None)).is_err());
        assert!(resolve_backend(Some(BackendArg::Zone), None, config(None, None)).is_err());
    }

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
