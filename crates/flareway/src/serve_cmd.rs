use anyhow::Context;
use clap::Args;
use flareway_edge::EdgeError;
use flareway_edge::quick::{self, AuthMode, QuickTunnel};
use flareway_relay::api::{ApiError, CloudflareApi};
use flareway_relay::worker::{Relay, RelaySettings, WorkerName, relay_url};
use http::Uri;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::account::AccountArgs;
use crate::auth_options::{AuthArgs, AuthConfig};
use crate::expose::ExposeArgs;
use crate::ready::{Lookup, READY_DEADLINE, wait_until_ready};
use crate::session::SessionError;
use crate::state::{ServeState, StateStore};
use crate::{http_client, platform, retry, session};

#[derive(Args)]
pub struct ServeArgs {
    /// Relay Worker name; the fixed URL becomes `https://NAME.<account-subdomain>.workers.dev`.
    #[arg(long)]
    name: WorkerName,
    #[command(flatten)]
    expose: ExposeArgs,
    #[command(flatten)]
    account: AccountArgs,
    #[command(flatten)]
    auth: AuthArgs,
    #[command(flatten)]
    transport: crate::transport::TransportArgs,
}

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    session::until_interrupt(|shutdown| run_command(args, shutdown)).await
}

async fn run_command(args: ServeArgs, shutdown: CancellationToken) -> anyhow::Result<()> {
    let auth = AuthConfig::load(args.auth)?;
    let store = StateStore::open(&platform::state_root()?, args.account.account_id, &args.name)?;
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
    let runtime = Runtime {
        store,
        http,
        relay,
        name: args.name,
        expose: args.expose,
        public_url,
        auth,
        protocol: args.transport.protocol.into(),
    };
    supervise(&runtime, shutdown).await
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
        let state = ServeState { quick, deployed_hostname: None, relay_secret: None, deployed_fingerprint: None };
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
    protocol: flareway_edge::tunnel::ProtocolMode,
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
        if self.auth.prepare(state).map_err(SessionError::Setup)? {
            self.store.save(state).map_err(SessionError::Setup)?;
        }
        let ingress = self.auth.ingress(self.expose.ingress(), state, &self.public_url).map_err(SessionError::Setup)?;
        session::run(state.quick.credentials.clone(), ingress, self.protocol, shutdown, || self.publish(state)).await
    }
}

impl Runtime {
    async fn publish(&self, state: &mut ServeState) -> anyhow::Result<()> {
        let settings =
            RelaySettings { relay_secret: state.relay_secret.clone(), ssh_secret: self.auth.ssh_secret.clone() };
        ensure_relay_target(
            state,
            &settings.fingerprint(),
            |target| async move {
                retry::transient("deploying the relay Worker", ApiError::is_transient, || {
                    self.relay.deploy(&self.name, &target, &settings)
                })
                .await
                .context("deploying the relay Worker")?;
                info!(worker = %self.name, %target, "relay Worker deployed");
                Ok(())
            },
            |state| self.store.save(state),
        )
        .await?;
        let relay_host = self.public_url.host().context("relay URL has no hostname")?;
        wait_until_ready(relay_host, &Lookup::System, READY_DEADLINE).await?;
        for line in self.expose.announcement(&self.public_url, self.auth.ssh_secret.is_some())? {
            // Why: URL and SSH announcements are the command's data output, separate from diagnostics.
            println!("{line}");
        }
        Ok(())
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

#[cfg(test)]
mod live_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use flareway_edge::EdgeError;
    use flareway_edge::credentials::TunnelCredentials;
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
                    source: EdgeError::Registration {
                        cause: "Tunnel not found".into(),
                        retry_after: None,
                        should_retry: false,
                    },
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
}
