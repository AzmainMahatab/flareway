//! CLI and platform adapters for `flareway service install|uninstall` (systemd, launchd, Windows SCM and Task Scheduler).

use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};
use clap::{Args, Subcommand};
use flareway_relay::worker::WorkerName;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use tracing::info;

use crate::config;
use crate::platform;
use crate::serve_cmd;
use crate::service::ServiceSpec;

#[derive(Args)]
pub struct ServiceArgs {
    #[command(subcommand)]
    command: ServiceCommand,
}

#[derive(Subcommand)]
enum ServiceCommand {
    /// Register and start a background `flareway serve` service from a TOML configuration file.
    Install(InstallArgs),
    /// Stop and remove a registered flareway background service (idempotent).
    Uninstall(UninstallArgs),
    /// Internal Windows Service Control Manager entrypoint.
    #[command(hide = true)]
    Run(RunArgs),
}

#[derive(Args)]
pub(crate) struct InstallArgs {
    /// Path to a TOML configuration file (`name`, `account_id`, `api_token_file`, and at least one route).
    #[arg(short = 'c', long, value_name = "PATH")]
    config: PathBuf,
    /// Override the service instance name (defaults to `name` in the configuration file).
    #[arg(long)]
    name: Option<WorkerName>,
    /// Executable path to register (defaults to this flareway executable's canonical path).
    #[arg(long, value_name = "PATH")]
    program: Option<PathBuf>,
    /// On Windows, install a non-admin Task Scheduler logon task instead of a Windows SCM service (default on Linux/macOS).
    #[arg(long)]
    user: bool,
    /// Install and enable the service without starting it immediately.
    #[arg(long)]
    no_start: bool,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct UninstallTarget {
    /// Service instance name to remove.
    #[arg(long)]
    name: Option<WorkerName>,
    /// Read the service instance name from this TOML configuration file.
    #[arg(short = 'c', long, value_name = "PATH")]
    config: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct UninstallArgs {
    #[command(flatten)]
    target: UninstallTarget,
    /// On Windows, remove a non-admin `--user` Task Scheduler task instead of a Windows SCM service.
    #[arg(long)]
    user: bool,
}

#[derive(Args)]
pub(crate) struct RunArgs {
    #[arg(long)]
    service_name: String,
    #[arg(short = 'c', long, value_name = "PATH")]
    config: PathBuf,
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,
}

pub(crate) enum ServiceAction {
    ScmRun(RunArgs),
    Manage(ManageCommand),
}

pub(crate) enum ManageCommand {
    Install(InstallArgs),
    Uninstall(UninstallArgs),
}

impl ServiceArgs {
    #[must_use]
    pub(crate) fn into_action(self) -> ServiceAction {
        match self.command {
            ServiceCommand::Run(args) => ServiceAction::ScmRun(args),
            ServiceCommand::Install(args) => ServiceAction::Manage(ManageCommand::Install(args)),
            ServiceCommand::Uninstall(args) => ServiceAction::Manage(ManageCommand::Uninstall(args)),
        }
    }
}

/// Runs `flareway service run` (Windows SCM dispatcher); must be invoked before default CLI logging init.
#[cfg_attr(
    not(windows),
    expect(clippy::unused_async, reason = "Windows awaits spawn_blocking around the blocking SCM dispatcher")
)]
pub(crate) async fn run_scm(run_args: RunArgs) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(move || windows_scm::dispatch(run_args))
            .await
            .context("joining Windows SCM service dispatcher")?
    }
    #[cfg(not(windows))]
    {
        let _ = run_args;
        anyhow::bail!("`flareway service run` is only supported under the Windows Service Control Manager")
    }
}

/// Runs `flareway service install` or `flareway service uninstall`.
pub(crate) fn run(command: ManageCommand) -> anyhow::Result<()> {
    match command {
        ManageCommand::Install(install) => run_install(install),
        ManageCommand::Uninstall(uninstall) => run_uninstall(&uninstall),
    }
}

fn run_install(args: InstallArgs) -> anyhow::Result<()> {
    let config_canonical = canonical_regular_file(&args.config, "configuration file")?;
    let config_name = serve_cmd::validate_service_config(&config_canonical)?;
    let name = args.name.unwrap_or(config_name);

    let program_raw = match args.program {
        Some(path) => path,
        None => std::env::current_exe().context("locating the current flareway executable")?,
    };
    let program_canonical = canonical_regular_file(&program_raw, "flareway executable")?;

    let state_dir = resolve_install_state_dir(args.user)?;
    let spec = ServiceSpec {
        name,
        program: platform::native_path_text(&program_canonical)?,
        config: platform::native_path_text(&config_canonical)?,
        state_dir,
    };
    spec.validate()?;

    install_platform(&spec, args.user, args.no_start)
}

fn run_uninstall(args: &UninstallArgs) -> anyhow::Result<()> {
    let name = resolve_uninstall_name(&args.target)?;
    uninstall_platform(&name, args.user)
}

fn canonical_regular_file(path: &Path, label: &str) -> anyhow::Result<PathBuf> {
    let canonical = path.canonicalize().with_context(|| format!("resolving {label} {}", path.display()))?;
    ensure!(canonical.is_file(), "{label} {} must be a regular file", canonical.display());
    Ok(canonical)
}

fn resolve_uninstall_name(target: &UninstallTarget) -> anyhow::Result<WorkerName> {
    if let Some(name) = &target.name {
        return Ok(name.clone());
    }
    let config_path = target.config.as_deref().context("provide --name or --config")?;
    let cfg = config::load_serve_config(config_path)?;
    cfg.name.with_context(|| format!("configuration file {} has no top-level name; pass --name", config_path.display()))
}

fn resolve_install_state_dir(user_mode: bool) -> anyhow::Result<Option<String>> {
    // Why: on Windows SCM (LocalSystem), always pass the installing user's state directory so `flareway status`
    // sees the running service and R12's SYSTEM-inclusive ACL protects its state files. On user-level services,
    // pass FLAREWAY_STATE_DIR only when explicitly customized.
    let must_embed = cfg!(windows) && !user_mode;
    if !must_embed && std::env::var_os("FLAREWAY_STATE_DIR").is_none() {
        return Ok(None);
    }
    let root = platform::state_root()?;
    let abs = std::path::absolute(&root).with_context(|| format!("resolving state directory {}", root.display()))?;
    Ok(Some(platform::native_path_text(&abs)?))
}

#[cfg(target_os = "linux")]
fn install_platform(spec: &ServiceSpec, _user: bool, no_start: bool) -> anyhow::Result<()> {
    let unit_dir = platform::systemd_user_unit_dir()?;
    let unit_name = crate::service::systemd_unit_name(&spec.name);
    let unit_path = unit_dir.join(&unit_name);
    let unit_text = crate::service::render_systemd_unit(spec)?;

    platform::write_atomic(&unit_path, unit_text.as_bytes(), false)
        .with_context(|| format!("writing systemd user unit {}", unit_path.display()))?;
    run_checked("systemctl", &["--user", "daemon-reload"], "reloading systemd user daemon")?;
    run_checked("systemctl", &["--user", "enable", &unit_name], "enabling systemd user unit")?;
    if !no_start {
        run_checked("systemctl", &["--user", "restart", &unit_name], "starting systemd user unit")?;
    }
    info!(service = %unit_name, path = %unit_path.display(), started = !no_start, "systemd user service installed");
    Ok(())
}

#[cfg(target_os = "linux")]
fn uninstall_platform(name: &WorkerName, _user: bool) -> anyhow::Result<()> {
    let unit_dir = platform::systemd_user_unit_dir()?;
    let unit_name = crate::service::systemd_unit_name(name);
    let unit_path = unit_dir.join(&unit_name);
    if !unit_path.exists() {
        info!(service = %unit_name, "systemd user service is already absent");
        return Ok(());
    }
    let _ = run_checked("systemctl", &["--user", "disable", "--now", &unit_name], "stopping systemd user unit");
    remove_file_if_exists(&unit_path, "removing systemd user unit")?;
    run_checked("systemctl", &["--user", "daemon-reload"], "reloading systemd user daemon")?;
    info!(service = %unit_name, "systemd user service uninstalled");
    Ok(())
}

#[cfg(target_os = "macos")]
fn install_platform(spec: &ServiceSpec, _user: bool, no_start: bool) -> anyhow::Result<()> {
    let agents_dir = platform::launchd_agents_dir()?;
    let label = crate::service::launchd_label(&spec.name);
    let plist_path = agents_dir.join(crate::service::launchd_plist_name(&spec.name));
    let plist_text = crate::service::render_launchd_plist(spec)?;
    let domain = macos_gui_domain()?;
    let target = format!("{domain}/{label}");

    let _ = run_checked("launchctl", &["bootout", &target], "unloading existing launchd agent");
    platform::write_atomic(&plist_path, plist_text.as_bytes(), true)
        .with_context(|| format!("writing launchd agent plist {}", plist_path.display()))?;
    if !no_start {
        let plist_str = platform::native_path_text(&plist_path)?;
        run_checked("launchctl", &["bootstrap", &domain, &plist_str], "loading launchd agent")?;
    }
    info!(label = %label, path = %plist_path.display(), started = !no_start, "launchd agent installed");
    Ok(())
}

#[cfg(target_os = "macos")]
fn uninstall_platform(name: &WorkerName, _user: bool) -> anyhow::Result<()> {
    let agents_dir = platform::launchd_agents_dir()?;
    let label = crate::service::launchd_label(name);
    let plist_path = agents_dir.join(crate::service::launchd_plist_name(name));
    if !plist_path.exists() {
        info!(label = %label, "launchd agent is already absent");
        return Ok(());
    }
    let domain = macos_gui_domain()?;
    let target = format!("{domain}/{label}");
    let _ = run_checked("launchctl", &["bootout", &target], "unloading launchd agent");
    remove_file_if_exists(&plist_path, "removing launchd agent plist")?;
    info!(label = %label, "launchd agent uninstalled");
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_gui_domain() -> anyhow::Result<String> {
    let output = std::process::Command::new("id").arg("-u").output().context("reading current user ID with `id -u`")?;
    ensure!(output.status.success(), "`id -u` failed with status {}", output.status);
    let uid = String::from_utf8(output.stdout).context("`id -u` returned non-UTF-8 output")?;
    let uid = uid.trim();
    ensure!(!uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()), "unexpected UID {uid:?} from `id -u`");
    Ok(format!("gui/{uid}"))
}

#[cfg(windows)]
fn install_platform(spec: &ServiceSpec, user: bool, no_start: bool) -> anyhow::Result<()> {
    if user { windows_task::install(spec, no_start) } else { windows_scm::install(spec, no_start) }
}

#[cfg(windows)]
fn uninstall_platform(name: &WorkerName, user: bool) -> anyhow::Result<()> {
    if user { windows_task::uninstall(name) } else { windows_scm::uninstall(name) }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn install_platform(_spec: &ServiceSpec, _user: bool, _no_start: bool) -> anyhow::Result<()> {
    anyhow::bail!("background service installation is supported on Linux (systemd), macOS (launchd) and Windows")
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn uninstall_platform(_name: &WorkerName, _user: bool) -> anyhow::Result<()> {
    anyhow::bail!("background service removal is supported on Linux (systemd), macOS (launchd) and Windows")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn remove_file_if_exists(path: &Path, action: &str) -> anyhow::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("{action} {}", path.display())),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn run_checked(program: &str, args: &[&str], action: &str) -> anyhow::Result<()> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("running `{program}` while {action}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
        anyhow::bail!("{action} failed ({program} exited {}): {detail}", output.status);
    }
    Ok(())
}

#[cfg(windows)]
mod windows_task {
    use std::io::Write;
    use std::process::Command;

    use anyhow::{Context, ensure};
    use flareway_relay::worker::WorkerName;
    use tracing::info;

    use crate::service::{ServiceSpec, encode_utf16le_bom, render_windows_task_xml, windows_task_name};

    use super::run_checked;

    pub fn install(spec: &ServiceSpec, no_start: bool) -> anyhow::Result<()> {
        let task_name = windows_task_name(&spec.name);
        let user_id = current_windows_user()?;
        let xml = render_windows_task_xml(spec, &user_id)?;
        let xml_bytes = encode_utf16le_bom(&xml);
        let mut temp = tempfile::Builder::new()
            .prefix("flareway-task-")
            .suffix(".xml")
            .tempfile()
            .context("creating temporary Task Scheduler XML file")?;
        temp.write_all(&xml_bytes).context("writing temporary Task Scheduler XML")?;
        temp.as_file().sync_all().context("syncing temporary Task Scheduler XML")?;
        // Why: close the write handle before invoking `schtasks.exe` so Windows does not reject reading the open temp file.
        let temp_path = temp.into_temp_path();
        let xml_path = crate::platform::native_path_text(&temp_path)?;

        run_checked(
            "schtasks.exe",
            &["/Create", "/TN", &task_name, "/XML", &xml_path, "/F"],
            "creating scheduled task",
        )?;
        if !no_start {
            run_checked("schtasks.exe", &["/Run", "/TN", &task_name], "starting scheduled task")?;
        }
        info!(task = %task_name, started = !no_start, "Windows user scheduled task installed");
        Ok(())
    }

    pub fn uninstall(name: &WorkerName) -> anyhow::Result<()> {
        let task_name = windows_task_name(name);
        if !task_exists(&task_name)? {
            info!(task = %task_name, "Windows user scheduled task is already absent");
            return Ok(());
        }
        // Why: `/End` returns non-zero if the task is already Ready/stopped; proceed to delete regardless.
        let _ = Command::new("schtasks.exe").args(["/End", "/TN", &task_name]).output();
        run_checked("schtasks.exe", &["/Delete", "/TN", &task_name, "/F"], "deleting scheduled task")?;
        info!(task = %task_name, "Windows user scheduled task uninstalled");
        Ok(())
    }

    fn current_windows_user() -> anyhow::Result<String> {
        let output =
            Command::new("whoami.exe").output().context("reading current Windows user identity with whoami.exe")?;
        ensure!(output.status.success(), "whoami.exe failed with status {}", output.status);
        let user = String::from_utf8(output.stdout).context("whoami.exe returned non-UTF-8 output")?;
        let trimmed = user.trim();
        ensure!(!trimmed.is_empty(), "whoami.exe returned an empty user identity");
        Ok(trimmed.to_owned())
    }

    fn task_exists(task_name: &str) -> anyhow::Result<bool> {
        let output = Command::new("schtasks.exe")
            .args(["/Query", "/TN", task_name])
            .output()
            .context("querying Windows Task Scheduler with schtasks.exe")?;
        Ok(output.status.success())
    }
}

#[cfg(windows)]
mod windows_scm {
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use anyhow::Context;
    use flareway_relay::worker::WorkerName;
    use tokio_util::sync::CancellationToken;
    use tracing::{error, info};
    use windows_service::define_windows_service;
    use windows_service::service::{
        Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
        ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
        ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_dispatcher;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    use crate::logging;
    use crate::serve_cmd;
    use crate::service::{
        SERVICE_RESTART_DELAY, SERVICE_STOP_TIMEOUT, ServiceSpec, windows_scm_display_name, windows_scm_launch_args,
        windows_scm_service_name,
    };

    use super::RunArgs;

    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
    const ERROR_SERVICE_EXISTS: i32 = 1073;
    const FAILURE_RESET_PERIOD: Duration = Duration::from_hours(24);
    const STOP_POLL_INTERVAL: Duration = Duration::from_millis(250);

    struct ScmRunContext {
        service_name: String,
        config: PathBuf,
        state_dir: Option<PathBuf>,
    }

    static SCM_CONTEXT: OnceLock<ScmRunContext> = OnceLock::new();

    define_windows_service!(ffi_service_main, scm_service_main);

    pub fn install(spec: &ServiceSpec, no_start: bool) -> anyhow::Result<()> {
        let service_name = windows_scm_service_name(&spec.name);
        let manager = open_manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
        let service_info = ServiceInfo {
            name: OsString::from(&service_name),
            display_name: OsString::from(windows_scm_display_name(&spec.name)),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: PathBuf::from(&spec.program),
            launch_arguments: windows_scm_launch_args(spec),
            dependencies: Vec::new(),
            account_name: None,
            account_password: None,
        };
        let access =
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS;

        let service = match manager.create_service(&service_info, access) {
            Ok(created) => created,
            Err(err) if is_win32_error(&err, ERROR_SERVICE_EXISTS) => {
                let existing = manager
                    .open_service(&service_name, access)
                    .with_context(|| format!("opening existing Windows service {service_name}"))?;
                stop_and_wait(&existing, &service_name)?;
                existing
                    .change_config(&service_info)
                    .with_context(|| format!("updating Windows service {service_name}"))?;
                existing
            }
            Err(err) => {
                return Err(err).with_context(|| format!("creating Windows service {service_name}"));
            }
        };

        configure_recovery(&service, &service_name)?;
        if !no_start {
            service
                .start(&[] as &[&std::ffi::OsStr])
                .with_context(|| format!("starting Windows service {service_name}"))?;
        }
        info!(service = %service_name, started = !no_start, "Windows service installed");
        Ok(())
    }

    pub fn uninstall(name: &WorkerName) -> anyhow::Result<()> {
        let service_name = windows_scm_service_name(name);
        let manager = open_manager(ServiceManagerAccess::CONNECT)?;
        let access = ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE;
        let service = match manager.open_service(&service_name, access) {
            Ok(service) => service,
            Err(err) if is_win32_error(&err, ERROR_SERVICE_DOES_NOT_EXIST) => {
                info!(service = %service_name, "Windows service is already absent");
                return Ok(());
            }
            Err(err) => {
                return Err(err).with_context(|| format!("opening Windows service {service_name}"));
            }
        };
        stop_and_wait(&service, &service_name)?;
        service.delete().with_context(|| format!("deleting Windows service {service_name}"))?;
        info!(service = %service_name, "Windows service uninstalled");
        Ok(())
    }

    pub fn dispatch(args: RunArgs) -> anyhow::Result<()> {
        let service_name = args.service_name.clone();
        let ctx = ScmRunContext { service_name: args.service_name, config: args.config, state_dir: args.state_dir };
        SCM_CONTEXT.set(ctx).map_err(|_| anyhow::anyhow!("Windows SCM service context was already initialized"))?;
        service_dispatcher::start(&service_name, ffi_service_main)
            .with_context(|| format!("starting Windows SCM dispatcher for {service_name}"))
    }

    fn scm_service_main(_arguments: Vec<OsString>) {
        let Some(ctx) = SCM_CONTEXT.get() else {
            return;
        };
        if let Err(err) = run_scm_service(ctx) {
            error!("{err:#}");
        }
    }

    fn run_scm_service(ctx: &ScmRunContext) -> anyhow::Result<()> {
        let shutdown = CancellationToken::new();
        let handler_shutdown = shutdown.clone();
        let status_handle = service_control_handler::register(&ctx.service_name, move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                handler_shutdown.cancel();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })
        .context("registering Windows SCM control handler")?;

        let set_status =
            |state: ServiceState, controls: ServiceControlAccept, exit_code: ServiceExitCode, wait_hint| {
                let _ = status_handle.set_service_status(ServiceStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state: state,
                    controls_accepted: controls,
                    exit_code,
                    checkpoint: 0,
                    wait_hint,
                    process_id: None,
                });
            };

        set_status(
            ServiceState::StartPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::NO_ERROR,
            Duration::from_secs(15),
        );

        let init = (|| -> anyhow::Result<_> {
            let (resolved, effective_logging) = serve_cmd::resolve_config_file(&ctx.config, ctx.state_dir.clone())?;
            logging::init_with_state_dir(&effective_logging, resolved.state_dir(), "serve", "info", true)?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("building Tokio runtime for Windows service")?;
            Ok((resolved, runtime))
        })();

        let (resolved, runtime) = match init {
            Ok(pair) => pair,
            Err(err) => {
                set_status(
                    ServiceState::Stopped,
                    ServiceControlAccept::empty(),
                    ServiceExitCode::ServiceSpecific(1),
                    Duration::ZERO,
                );
                return Err(err);
            }
        };

        set_status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            ServiceExitCode::NO_ERROR,
            Duration::ZERO,
        );

        let outcome = runtime.block_on(serve_cmd::run_with_shutdown(resolved, shutdown));
        set_status(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::NO_ERROR,
            SERVICE_STOP_TIMEOUT,
        );
        drop(runtime);

        match outcome {
            Ok(()) => {
                set_status(
                    ServiceState::Stopped,
                    ServiceControlAccept::empty(),
                    ServiceExitCode::NO_ERROR,
                    Duration::ZERO,
                );
                Ok(())
            }
            Err(err) => {
                error!("{err:#}");
                set_status(
                    ServiceState::Stopped,
                    ServiceControlAccept::empty(),
                    ServiceExitCode::ServiceSpecific(1),
                    Duration::ZERO,
                );
                Err(err)
            }
        }
    }

    fn open_manager(access: ServiceManagerAccess) -> anyhow::Result<ServiceManager> {
        ServiceManager::local_computer(None::<&str>, access).map_err(|err| {
            if is_win32_error(&err, ERROR_ACCESS_DENIED) {
                anyhow::anyhow!(
                    "opening Windows Service Control Manager failed (access denied); re-run from an elevated Administrator terminal or pass --user to install a non-admin Scheduled Task"
                )
            } else {
                anyhow::Error::new(err).context("opening Windows Service Control Manager")
            }
        })
    }

    fn configure_recovery(service: &Service, service_name: &str) -> anyhow::Result<()> {
        let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: SERVICE_RESTART_DELAY };
        service
            .update_failure_actions(ServiceFailureActions {
                reset_period: ServiceFailureResetPeriod::After(FAILURE_RESET_PERIOD),
                reboot_msg: None,
                command: None,
                actions: Some(vec![restart.clone(), restart.clone(), restart]),
            })
            .with_context(|| format!("configuring failure recovery for Windows service {service_name}"))?;
        // Why: ensure non-zero service exits (not only hard crashes) trigger SCM restart recovery.
        service
            .set_failure_actions_on_non_crash_failures(true)
            .with_context(|| format!("enabling non-crash failure recovery for Windows service {service_name}"))?;
        Ok(())
    }

    fn stop_and_wait(service: &Service, service_name: &str) -> anyhow::Result<()> {
        let status =
            service.query_status().with_context(|| format!("querying status of Windows service {service_name}"))?;
        if status.current_state == ServiceState::Stopped {
            return Ok(());
        }
        if status.current_state != ServiceState::StopPending {
            service.stop().with_context(|| format!("stopping Windows service {service_name}"))?;
        }
        let deadline = Instant::now() + SERVICE_STOP_TIMEOUT;
        while Instant::now() < deadline {
            let current = service
                .query_status()
                .with_context(|| format!("polling stop status of Windows service {service_name}"))?;
            if current.current_state == ServiceState::Stopped {
                return Ok(());
            }
            std::thread::sleep(STOP_POLL_INTERVAL);
        }
        anyhow::bail!("Windows service {service_name} did not stop within {}s", SERVICE_STOP_TIMEOUT.as_secs())
    }

    fn is_win32_error(err: &windows_service::Error, code: i32) -> bool {
        matches!(err, windows_service::Error::Winapi(io_err) if io_err.raw_os_error() == Some(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_service_config_requiring_token_file_and_extracts_uninstall_name() {
        let dir = tempfile::tempdir().expect("dir");
        let token_path = dir.path().join("cf-token");
        std::fs::write(&token_path, "valid-token-value\n").expect("write token");

        let valid_cfg = dir.path().join("valid.toml");
        std::fs::write(
            &valid_cfg,
            "name = \"mybox\"\naccount_id = \"0123456789abcdef0123456789abcdef\"\napi_token_file = \"./cf-token\"\n[[http]]\norigin = 8080\n",
        )
        .expect("write valid cfg");
        let name = serve_cmd::validate_service_config(&valid_cfg).expect("valid config");
        assert_eq!(name.as_str(), "mybox");

        let from_cfg =
            resolve_uninstall_name(&UninstallTarget { name: None, config: Some(valid_cfg) }).expect("name from cfg");
        assert_eq!(from_cfg.as_str(), "mybox");
        let from_flag =
            resolve_uninstall_name(&UninstallTarget { name: Some("override".parse().expect("name")), config: None })
                .expect("name from flag");
        assert_eq!(from_flag.as_str(), "override");

        let no_token_file = dir.path().join("no-token-file.toml");
        std::fs::write(
            &no_token_file,
            "name = \"mybox\"\naccount_id = \"0123456789abcdef0123456789abcdef\"\n[[http]]\norigin = 8080\n",
        )
        .expect("write");
        assert!(serve_cmd::validate_service_config(&no_token_file).is_err());

        let missing_token = dir.path().join("missing-token.toml");
        std::fs::write(
            &missing_token,
            "name = \"mybox\"\naccount_id = \"0123456789abcdef0123456789abcdef\"\napi_token_file = \"./absent\"\n[[http]]\norigin = 8080\n",
        )
        .expect("write");
        assert!(serve_cmd::validate_service_config(&missing_token).is_err());

        let unnamed = dir.path().join("unnamed.toml");
        std::fs::write(&unnamed, "account_id = \"0123456789abcdef0123456789abcdef\"\n[[http]]\norigin = 8080\n")
            .expect("write");
        assert!(resolve_uninstall_name(&UninstallTarget { name: None, config: Some(unnamed) }).is_err());
    }
}
