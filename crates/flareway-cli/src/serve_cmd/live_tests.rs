//! Opt-in account tests, driven by `tools/live_relay.py` with real local HTTP and SSH services.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, ensure};
use clap::Parser;
use flareway::ready::{READY_DEADLINE, wait_until_ready};
use flareway::{BackendTunnel, Lookup, OwnershipCheck};
use flareway_edge::quick::AuthMode;
use flareway_relay::api::{API_BASE, CloudflareApi};
use flareway_relay::worker::{Relay, WORKER_TAG, relay_url};
use http::Uri;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tokio::time::{sleep, timeout, timeout_at};
use uuid::Uuid;

use super::*;
use crate::account::parse_account;

// Why: includes the production 120 s readiness deadline plus API setup and registration time.
const STARTUP_DEADLINE: Duration = Duration::from_mins(3);
// Why: the edge drains for up to 30 s; allow another 15 s for closure and scheduling.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(45);
// Why: matches the production readiness polling cadence.
const POLL_INTERVAL: Duration = Duration::from_secs(2);
// Why: the local controller checks SSH and SFTP with a 60 s protocol deadline.
const REQUEST_DEADLINE: Duration = Duration::from_secs(65);
const HTTP_MARKER: &str = "flareway-recovery-http";
// Why: matches the controller's human-assisted login budget, below the pending-login lifetime.
const BROWSER_DEADLINE: Duration = Duration::from_mins(8);

#[derive(Deserialize)]
struct Envelope<T> {
    success: bool,
    result: Option<T>,
    errors: Vec<ApiMessage>,
}

#[derive(Debug, Deserialize)]
struct ApiMessage {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct Deployments {
    deployments: Vec<Deployment>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Deployment {
    id: String,
    versions: Vec<Version>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Version {
    version_id: String,
}

#[derive(Deserialize)]
struct Settings {
    bindings: Vec<Binding>,
}

#[derive(Deserialize)]
#[serde(tag = "type")]
enum Binding {
    #[serde(rename = "plain_text")]
    PlainText { name: String, text: String },
    #[serde(rename = "secret_text")]
    SecretText { name: String },
    #[serde(rename = "vpc_network")]
    VpcNetwork { name: String, tunnel_id: Uuid },
    #[serde(other)]
    Other,
}

struct Inspector {
    http: reqwest::Client,
    credentials: Credentials,
}

impl Inspector {
    fn relay(&self) -> Relay {
        Relay::new(CloudflareApi::new(self.http.clone(), self.credentials.clone()))
    }

    async fn set_tags(&self, name: &WorkerName, tags: &[&str]) -> anyhow::Result<()> {
        let response = self
            .http
            .patch(format!(
                "{API_BASE}/accounts/{}/workers/scripts/{name}/script-settings",
                self.credentials.account_id
            ))
            .bearer_auth(&self.credentials.api_token)
            .json(&serde_json::json!({"tags": tags}))
            .send()
            .await?;
        let status = response.status();
        let envelope: Envelope<serde::de::IgnoredAny> = response.json().await?;
        ensure!(
            status.is_success() && envelope.success,
            "changing test Worker tags failed: {status}, {:?}",
            envelope.errors
        );
        Ok(())
    }
    async fn get<T: DeserializeOwned>(&self, path: &str) -> anyhow::Result<T> {
        let response = self
            .http
            .get(format!("{API_BASE}/accounts/{}/{path}", self.credentials.account_id))
            .bearer_auth(&self.credentials.api_token)
            .send()
            .await?;
        let status = response.status();
        let envelope: Envelope<T> = response.json().await.context("Cloudflare inspection response")?;
        let errors =
            envelope.errors.iter().map(|error| format!("{} ({})", error.message, error.code)).collect::<Vec<_>>();
        ensure!(status.is_success() && envelope.success, "Cloudflare inspection failed: {status}, {errors:?}");
        envelope.result.context("Cloudflare inspection omitted its result")
    }

    async fn exists(&self, name: &WorkerName) -> anyhow::Result<bool> {
        let response = self
            .http
            .get(format!("{API_BASE}/accounts/{}/workers/workers/{name}", self.credentials.account_id))
            .bearer_auth(&self.credentials.api_token)
            .send()
            .await?;
        let status = response.status();
        let envelope: Envelope<serde::de::IgnoredAny> = response.json().await.context("Cloudflare Worker lookup")?;
        if status == reqwest::StatusCode::NOT_FOUND
            && !envelope.success
            && envelope.errors.iter().any(|e| e.code == 10007)
        {
            return Ok(false);
        }
        let errors =
            envelope.errors.iter().map(|error| format!("{} ({})", error.message, error.code)).collect::<Vec<_>>();
        ensure!(status.is_success() && envelope.success, "Cloudflare inspection failed: {status}, {errors:?}");
        Ok(true)
    }

    async fn deployments(&self, name: &WorkerName) -> anyhow::Result<Deployments> {
        self.get(&format!("workers/scripts/{name}/deployments")).await
    }

    async fn check_target(&self, name: &WorkerName, state: &RelayCheckpoint) -> anyhow::Result<()> {
        let settings: Settings = self.get(&format!("workers/scripts/{name}/settings")).await?;
        let points_there = settings.bindings.iter().any(|binding| match (binding, &state.tunnel) {
            (Binding::PlainText { name, text }, BackendTunnel::Quick(quick)) => {
                name == "TARGET" && *text == quick.url()
            }
            (Binding::VpcNetwork { name, tunnel_id }, BackendTunnel::Named(credentials)) => {
                name == "TUNNEL" && *tunnel_id == credentials.tunnel_id
            }
            _ => false,
        });
        ensure!(points_there, "the Worker does not point at the persisted tunnel");
        Ok(())
    }

    async fn check_secret_bindings(&self, name: &WorkerName, protected: bool) -> anyhow::Result<()> {
        let settings: Settings = self.get(&format!("workers/scripts/{name}/settings")).await?;
        for expected in ["RELAY_SECRET", "TCP_SECRET"] {
            let present = settings
                .bindings
                .iter()
                .any(|binding| matches!(binding, Binding::SecretText { name } if name == expected));
            ensure!(present == protected, "unexpected encrypted binding presence: {expected}");
        }
        Ok(())
    }
}

#[tokio::test]
#[ignore = "needs account credentials; creates and deletes one flareway-test- Worker; run tools/live_relay.py"]
async fn live_relay_reuses_state_and_recovers() -> anyhow::Result<()> {
    run_fixture(false).await
}

#[tokio::test]
#[ignore = "needs account credentials; run tools/live_relay.py --auth; deletes the exact disposable Worker"]
async fn live_relay_authentication() -> anyhow::Result<()> {
    run_fixture(true).await
}

async fn run_fixture(authentication: bool) -> anyhow::Result<()> {
    let account = parse_account(&std::env::var("CLOUDFLARE_ACCOUNT_ID")?)?;
    let token = std::env::var("CLOUDFLARE_API_TOKEN")?;
    let name: WorkerName = format!("flareway-test-{}", Uuid::new_v4().simple()).parse()?;
    let logs = std::env::var("FLAREWAY_LOG_DIR")?;
    let cli =
        crate::Cli::try_parse_from(["flareway", "--log-dir", &logs, "serve", "--name", name.as_str(), "--http", "1"])?;
    crate::logging::init(&cli.logging, "live-relay", "info", false)?;
    let request_deadline = if std::env::var_os("FLAREWAY_LIVE_BROWSER").is_some() {
        BROWSER_DEADLINE + REQUEST_DEADLINE
    } else {
        REQUEST_DEADLINE
    };
    let http =
        reqwest::Client::builder().timeout(request_deadline).redirect(reqwest::redirect::Policy::none()).build()?;
    let credentials = Credentials { account_id: account.simple().to_string(), api_token: token };
    let inspector = Inspector { http: http.clone(), credentials: credentials.clone() };
    let subdomain = inspector.relay().account_subdomain().await?;
    let url: Uri = relay_url(&name, &subdomain).parse()?;
    let root = tempfile::tempdir()?;
    ensure!(!inspector.exists(&name).await?, "generated test Worker already exists");
    info!(worker = %name, %url, "starting disposable relay recovery test");

    let result = async {
        if authentication {
            exercise_auth(root.path(), account, &name, &url, &http, &inspector).await?;
        } else {
            exercise(root.path(), account, &name, &url, &http, &inspector).await?;
        }
        verify_cleanup(root.path(), account, &name, &inspector).await
    }
    .await;
    // Why: capture test failures before cleanup; only the exact newly generated Worker can be deleted.
    let cleanup = async {
        if inspector.exists(&name).await? {
            // Why: a failed ownership-refusal check may leave this exact disposable fixture temporarily untagged.
            inspector.set_tags(&name, &[WORKER_TAG]).await?;
            flareway::cleanup_worker(http.clone(), credentials, &name, OwnershipCheck::RequireTag).await?;
        }
        ensure!(!inspector.exists(&name).await?, "test Worker remains after deletion");
        info!(worker = %name, "test Worker deletion verified");
        anyhow::Ok(())
    }
    .await;
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(test), Err(cleanup)) => anyhow::bail!("live test failed: {test:#}; cleanup also failed: {cleanup:#}"),
    }
}

async fn cleanup_process(
    root: &Path,
    name: &WorkerName,
    token_file: Option<&Path>,
) -> anyhow::Result<std::process::Output> {
    let mut command =
        tokio::process::Command::new(std::env::var_os("FLAREWAY_LIVE_BINARY").context("live binary path missing")?);
    command.kill_on_drop(true).env("FLAREWAY_STATE_DIR", root).args(["cleanup", "--name", name.as_str()]);
    if let Some(path) = token_file {
        command.env_remove("CLOUDFLARE_API_TOKEN").arg("--api-token-file").arg(path);
    }
    timeout(REQUEST_DEADLINE, command.output()).await.context("cleanup CLI deadline")?.context("cleanup CLI process")
}

async fn verify_cleanup(root: &Path, account: Uuid, name: &WorkerName, inspector: &Inspector) -> anyhow::Result<()> {
    let mut token_file = tempfile::NamedTempFile::new()?;
    crate::platform::PrivateFiles::resolve()?.protect(token_file.path())?;
    token_file.write_all(inspector.credentials.api_token.as_bytes())?;
    token_file.as_file().sync_all()?;
    let listed = flareway::list_workers(inspector.http.clone(), inspector.credentials.clone()).await?;
    ensure!(
        listed.iter().any(|w| &w.name == name && w.created_on.is_some() && w.modified_on.is_some()),
        "list_workers did not return the tagged test Worker with timestamps"
    );
    inspector.set_tags(name, &[]).await?;
    let listed_untagged = flareway::list_workers(inspector.http.clone(), inspector.credentials.clone()).await?;
    ensure!(!listed_untagged.iter().any(|w| &w.name == name), "list_workers returned an untagged test Worker");
    let refused = cleanup_process(root, name, Some(token_file.path())).await?;
    ensure!(
        !refused.status.success() && String::from_utf8(refused.stderr)?.contains("not tagged as owned by flareway"),
        "cleanup did not refuse the untagged test Worker"
    );
    ensure!(inspector.exists(name).await?, "ownership refusal removed the Worker");
    {
        let store = StateStore::open(root, account, name)?;
        ensure!(store.load()?.is_some(), "ownership refusal removed tunnel state");
    }
    inspector.set_tags(name, &[WORKER_TAG]).await?;
    for _ in 0..2 {
        let output = cleanup_process(root, name, Some(token_file.path())).await?;
        ensure!(output.status.success(), "cleanup failed: {}", String::from_utf8(output.stderr)?);
    }
    ensure!(!inspector.exists(name).await?, "cleanup left the Worker deployed");
    ensure!(inspector.relay().find_tunnel(name).await?.is_none(), "cleanup left the permanent tunnel");
    let listed_after = flareway::list_workers(inspector.http.clone(), inspector.credentials.clone()).await?;
    ensure!(!listed_after.iter().any(|w| &w.name == name), "list_workers still returned the deleted test Worker");
    let store = StateStore::open(root, account, name)?;
    ensure!(store.load()?.is_none(), "cleanup left saved credentials");
    info!(worker = %name, "cleanup CLI verified listing, ownership refusal, token-file authentication, deletion and repeated deletion");
    Ok(())
}

async fn exercise(
    root: &Path,
    account: Uuid,
    name: &WorkerName,
    url: &Uri,
    http: &reqwest::Client,
    inspector: &Inspector,
) -> anyhow::Result<()> {
    let initial = run_lifetime(root, account, name, url, http, inspector, "initial", None).await?;
    inspector.check_target(name, &initial).await?;
    let before = inspector.deployments(name).await?;
    ensure!(before.deployments.len() == 1, "initial start should create exactly one deployment");

    let reused = run_lifetime(root, account, name, url, http, inspector, "reuse", None).await?;
    ensure!(reused.tunnel == initial.tunnel, "restart changed the tunnel");
    let after = inspector.deployments(name).await?;
    ensure!(after.deployments == before.deployments, "saved restart uploaded or deployed the Worker");
    info!(tunnel = %reused.tunnel, "saved restart reused credentials without a Worker deployment");

    {
        let store = StateStore::open(root, account, name)?;
        let mut injected = store.load()?.context("saved state missing before refusal injection")?;
        // Intention: obtain a real permanent edge refusal without waiting for a naturally expired quick tunnel.
        match &mut injected.tunnel {
            BackendTunnel::Quick(quick) => {
                quick.credentials.tunnel_id = Uuid::new_v4();
                store.save(&injected)?;
            }
            BackendTunnel::Named(credentials) => {
                inspector.relay().delete_tunnel(credentials.tunnel_id).await?;
            }
        }
    }
    let recovered = run_lifetime(root, account, name, url, http, inspector, "recovery", Some(&initial.tunnel)).await?;
    ensure!(recovered.tunnel != initial.tunnel, "recovery reused the tunnel");
    inspector.check_target(name, &recovered).await?;
    let final_deployments = inspector.deployments(name).await?;
    ensure!(final_deployments.deployments.len() == 2, "recovery should create exactly one replacement deployment");
    ensure!(final_deployments.deployments[0] != before.deployments[0], "recovery did not change active deployment");
    info!(tunnel = %recovered.tunnel, %url, "refused credentials replaced and fixed URL re-pointed");
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "the live fixture shares the exact same account, Worker, URL and services across lifetimes"
)]
async fn run_lifetime(
    root: &Path,
    account: Uuid,
    name: &WorkerName,
    url: &Uri,
    http: &reqwest::Client,
    inspector: &Inspector,
    phase: &str,
    previous: Option<&BackendTunnel>,
) -> anyhow::Result<RelayCheckpoint> {
    let expose = ExposeArgs {
        http: vec![std::env::var("FLAREWAY_LIVE_HTTP")?.parse()?],
        ssh: Some(std::env::var("FLAREWAY_LIVE_SSH")?.parse()?),
        ..ExposeArgs::default()
    };
    let auth = AuthConfig::load(auth_args(phase)?, &expose)?;
    let transport = crate::transport::EdgeTransport {
        protocol: match std::env::var("FLAREWAY_LIVE_PROTOCOL").as_deref() {
            Ok("auto") | Err(std::env::VarError::NotPresent) => flareway_edge::tunnel::ProtocolMode::Auto,
            Ok("quic") => flareway_edge::tunnel::ProtocolMode::Quic,
            Ok("http2") => flareway_edge::tunnel::ProtocolMode::Http2,
            _ => anyhow::bail!("FLAREWAY_LIVE_PROTOCOL must be auto, quic or http2"),
        },
        ip_version: flareway_edge::discovery::IpVersion::Auto,
    };
    let store = Arc::new(StateStore::open(root, account, name)?);
    let shutdown = CancellationToken::new();
    let _cancel_on_exit = shutdown.clone().drop_guard();
    let credentials = inspector.credentials.clone();
    let starting = relay_tunnel(credentials, name.clone(), &expose, &auth, None, SavedCheckpoint(Arc::clone(&store)))
        .backend(live_backend()?)
        .transport(transport)
        .http_client(http.clone())
        .start(shutdown);
    let deadline = if phase == "otp" && std::env::var_os("FLAREWAY_LIVE_BROWSER").is_some() {
        STARTUP_DEADLINE + BROWSER_DEADLINE
    } else {
        STARTUP_DEADLINE
    };
    let deadline = tokio::time::Instant::now() + deadline;
    let tunnel = timeout_at(deadline, starting).await.context("tunnel start exceeded startup deadline")??;
    ensure!(tunnel.url() == url, "tunnel serves another URL than its relay");
    let checks = timeout_at(deadline, async {
        check_services(&store, http, url, phase, previous).await?;
        if phase == "initial" {
            let output = cleanup_process(root, name, None).await?;
            ensure!(
                !output.status.success() && String::from_utf8(output.stderr)?.contains("locking the tunnel state"),
                "cleanup did not refuse the live connector"
            );
            ensure!(store.load()?.is_some(), "active cleanup removed state");
            info!("cleanup refused the active connector");
        }
        anyhow::Ok(())
    });
    let outcome = tokio::select! {
        biased;
        () = tunnel.stopping() => {
            tunnel.wait().await?;
            anyhow::bail!("connector stopped before {phase} checks finished");
        }
        result = checks => result.context("live service checks exceeded startup deadline").and_then(|outcome| outcome),
    };
    timeout(SHUTDOWN_DEADLINE, tunnel.shutdown()).await.context("connector exceeded shutdown deadline")??;
    outcome?;
    let state = store.load()?.context("no persisted state after a successful session")?;
    info!(phase, "HTTP, SSH, SFTP and graceful session completion verified");
    Ok(state)
}

fn live_backend() -> anyhow::Result<RelayBackend> {
    match std::env::var("FLAREWAY_LIVE_BACKEND").as_deref() {
        Ok("auto") | Err(std::env::VarError::NotPresent) => Ok(RelayBackend::Auto),
        Ok("vpc") => Ok(RelayBackend::Vpc),
        Ok("relay") => Ok(RelayBackend::Relay),
        _ => anyhow::bail!("FLAREWAY_LIVE_BACKEND must be auto, vpc or relay"),
    }
}

async fn exercise_auth(
    root: &Path,
    account: Uuid,
    name: &WorkerName,
    url: &Uri,
    http: &reqwest::Client,
    inspector: &Inspector,
) -> anyhow::Result<()> {
    let public = run_lifetime(root, account, name, url, http, inspector, "initial", None).await?;
    let secret = run_lifetime(root, account, name, url, http, inspector, "secret", None).await?;
    ensure!(secret.tunnel == public.tunnel, "SSH protection changed the tunnel");
    ensure!(secret.relay_secret.is_some(), "SSH protection omitted relay provenance");
    ensure!(secret.deployed_fingerprint != public.deployed_fingerprint, "SSH settings did not redeploy");
    inspector.check_secret_bindings(name, true).await?;
    let otp = run_lifetime(root, account, name, url, http, inspector, "otp", Some(&secret.tunnel)).await?;
    ensure!(
        matches!(&otp.tunnel, BackendTunnel::Quick(quick) if quick.auth_mode == AuthMode::Otp),
        "OTP was not requested from the broker API"
    );
    ensure!(otp.tunnel != public.tunnel, "broker mode reused a public tunnel");
    inspector.check_target(name, &otp).await?;
    let public_again =
        run_lifetime(root, account, name, url, http, inspector, "public-again", Some(&otp.tunnel)).await?;
    ensure!(
        !matches!(&public_again.tunnel, BackendTunnel::Quick(quick) if quick.auth_mode == AuthMode::Otp),
        "disabling OTP retained broker mode"
    );
    ensure!(public_again.tunnel != otp.tunnel, "disabling OTP reused protected credentials");
    ensure!(public_again.relay_secret.is_none(), "disabling protection retained relay proof");
    inspector.check_target(name, &public_again).await?;
    inspector.check_secret_bindings(name, false).await?;
    let deployments = inspector.deployments(name).await?;
    ensure!(deployments.deployments.len() == 4, "auth changes should create one deployment each");
    info!("public, SSH-protected, OTP-protected and restored public sessions verified on the same relay URL");
    Ok(())
}

fn auth_args(phase: &str) -> anyhow::Result<AuthArgs> {
    match phase {
        "initial" | "reuse" | "recovery" | "public-again" => Ok(AuthArgs::default()),
        "secret" => Ok(AuthArgs {
            allow_email: vec![],
            allow_tcp_email: vec![],
            tcp_secret_file: Some(std::env::var("FLAREWAY_LIVE_SECRET_FILE")?.into()),
            ssh_secret_file: None,
            access_policy: None,
        }),
        "otp" => Ok(AuthArgs {
            allow_email: vec![std::env::var("FLAREWAY_LIVE_EMAIL")?.parse()?],
            allow_tcp_email: vec![],
            tcp_secret_file: Some(std::env::var("FLAREWAY_LIVE_SECRET_FILE")?.into()),
            ssh_secret_file: None,
            access_policy: None,
        }),
        _ => anyhow::bail!("unknown live-test phase"),
    }
}

async fn check_services(
    store: &StateStore,
    http: &reqwest::Client,
    url: &Uri,
    phase: &str,
    previous: Option<&BackendTunnel>,
) -> anyhow::Result<()> {
    loop {
        let checkpoint_ready =
            store.load()?.is_some_and(|state| state.is_deployed() && previous != Some(&state.tunnel));
        if checkpoint_ready {
            let response = http.get(url.to_string()).send().await?;
            let status = response.status();
            let offline = response.headers().get("x-flareway-offline-reason").cloned();
            let body = response.text().await?;
            if (phase == "otp" && status == http::StatusCode::FOUND) || (status.is_success() && body == HTTP_MARKER) {
                break;
            }
            warn!(phase, %status, ?offline, "relay has not reached the HTTP origin yet");
        }
        sleep(POLL_INTERVAL).await;
    }
    let host = url.host().context("relay URL has no hostname")?;
    wait_until_ready(host, Lookup::System, READY_DEADLINE).await?;
    if matches!(phase, "secret" | "otp") {
        let state = store.load()?.context("protected state missing")?;
        // Why only a quick tunnel: a permanent one has no URL of its own.
        if let BackendTunnel::Quick(quick) = &state.tunnel {
            let direct = http.get(quick.url()).send().await?;
            ensure!(direct.status() == http::StatusCode::FORBIDDEN, "direct quick URL bypassed protection");
        }
    }
    let controller = std::env::var("FLAREWAY_LIVE_CONTROLLER")?.parse::<reqwest::Url>()?;
    ensure!(controller.scheme() == "http" && controller.host_str() == Some("127.0.0.1"), "controller must be local");
    let response =
        http.post(controller).json(&serde_json::json!({ "url": url.to_string(), "phase": phase })).send().await?;
    let status = response.status();
    let body = response.text().await?;
    ensure!(status.is_success() && body == "ok", "{phase} protocol checks failed: {status}, {body}");
    Ok(())
}
