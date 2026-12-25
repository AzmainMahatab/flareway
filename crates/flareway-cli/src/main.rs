mod account;
mod auth_cmd;
mod auth_options;
mod cleanup_cmd;
mod cli_login;
mod config;
mod expose;
mod forward_cmd;
mod generate;
mod health;
mod keygen_cmd;
mod logging;
mod login_cmd;
mod passkey_cmd;
mod passkey_file;
mod platform;
mod policy_cmd;
mod proxy_cmd;
mod quick_cmd;
mod serve_cmd;
mod service;
mod service_cmd;
mod session;
mod ssh_cmd;
mod ssh_config;
mod state;
mod status_cmd;
mod token_cache;
mod token_cmd;
mod transport;

pub(crate) use flareway::{origin, target};

use std::process::ExitCode;

use anyhow::Context as _;
use clap::{CommandFactory, Parser, Subcommand};

/// SSH and dev HTTP over HTTPS on Cloudflare, with no domain and no cloudflared binary.
#[derive(Parser)]
#[command(name = "flareway", version, about)]
struct Cli {
    #[command(flatten)]
    logging: logging::LoggingArgs,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(flatten)]
    Run(Box<RunCommand>),
    #[command(flatten)]
    Print(generate::PrintCommand),
}

#[derive(Subcommand)]
enum RunCommand {
    /// Expose local services on a fixed `https://NAME.<account>.workers.dev` URL (needs a free Cloudflare account).
    Serve(Box<serve_cmd::ServeArgs>),
    /// Expose local services on a temporary, random trycloudflare.com URL (no account needed).
    Quick(quick_cmd::QuickArgs),
    /// Carry stdin/stdout over HTTPS to a flareway SSH endpoint (use as an SSH `ProxyCommand`).
    Proxy(proxy_cmd::ProxyArgs),
    /// Forward a local TCP port to a flareway TCP route over HTTPS.
    Forward(forward_cmd::ForwardArgs),
    /// Add or remove SSH aliases backed by a flareway carrier.
    Ssh(ssh_cmd::SshArgs),
    /// Prepare password accounts, and invite, list and revoke passkeys.
    Auth(auth_cmd::AuthCommandArgs),
    /// Generate an Ed25519 signing/client key file or inspect its public key.
    Keygen(keygen_cmd::KeygenArgs),
    /// Mint scoped capability tokens for SSH and TCP carrier routes.
    Token(token_cmd::TokenArgs),
    /// Manage declarative `--access-policy` JSON files, authorized keys and revocations.
    Policy(policy_cmd::PolicyArgs),
    /// Sign in to a protected tunnel in a browser and cache a short-lived carrier token.
    Login(login_cmd::LoginArgs),
    /// Remove cached login tokens from local state.
    Logout(login_cmd::LogoutArgs),
    /// Delete an exactly named flareway-owned Worker and its saved tunnel state.
    Cleanup(cleanup_cmd::CleanupArgs),
    /// List the tunnels saved on this machine and whether a connector is running, without network access.
    Status(status_cmd::StatusArgs),
    /// Install or remove a background `flareway serve` service (systemd user unit, launchd agent, or Windows).
    Service(service_cmd::ServiceArgs),
}

fn main() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(command) => block_on(run(*command, &cli.logging))?,
        Command::Print(command) => {
            // Why: generated text is the program's data output on stdout and needs no state directory or log sinks;
            // a failure here happens without a logger, so the runtime reports it on stderr.
            command.print(Cli::command(), &mut std::io::stdout().lock())?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Runs `work` to its end and leaves behind what still blocks a thread.
///
/// Why: dropping the runtime would wait for a pending read of standard input. An `ssh` that runs `flareway proxy` keeps
/// that open until the proxy exits, so both would wait forever.
fn block_on<T>(work: impl Future<Output = T>) -> anyhow::Result<T> {
    let runtime = tokio::runtime::Runtime::new().context("starting the async runtime")?;
    let outcome = runtime.block_on(work);
    runtime.shutdown_background();
    Ok(outcome)
}

async fn run(command: RunCommand, logging: &logging::LoggingArgs) -> anyhow::Result<ExitCode> {
    let command = match command {
        RunCommand::Serve(args) => {
            // Why: read serve's config once before initializing logging so [logging] applies to startup diagnostics.
            let (resolved, effective_logging) = serve_cmd::resolve(*args, logging)?;
            logging::init_with_state_dir(&effective_logging, resolved.state_dir(), "serve", "info", true)?;
            if let Err(err) = serve_cmd::run(resolved).await {
                tracing::error!("{err:#}");
                return Ok(ExitCode::FAILURE);
            }
            return Ok(ExitCode::SUCCESS);
        }
        RunCommand::Service(args) => match args.into_action() {
            service_cmd::ServiceAction::ScmRun(run_args) => {
                if let Err(err) = service_cmd::run_scm(run_args).await {
                    eprintln!("error: {err:#}");
                    return Ok(ExitCode::FAILURE);
                }
                return Ok(ExitCode::SUCCESS);
            }
            service_cmd::ServiceAction::Manage(manage) => StandardCommand::Service(manage),
        },
        RunCommand::Quick(args) => StandardCommand::Quick(args),
        RunCommand::Proxy(args) => StandardCommand::Proxy(args),
        RunCommand::Forward(args) => StandardCommand::Forward(args),
        RunCommand::Ssh(args) => StandardCommand::Ssh(args),
        RunCommand::Auth(args) => StandardCommand::Auth(args),
        RunCommand::Keygen(args) => StandardCommand::Keygen(args),
        RunCommand::Token(args) => StandardCommand::Token(args),
        RunCommand::Policy(args) => StandardCommand::Policy(args),
        RunCommand::Login(args) => StandardCommand::Login(args),
        RunCommand::Logout(args) => StandardCommand::Logout(args),
        RunCommand::Cleanup(args) => StandardCommand::Cleanup(args),
        RunCommand::Status(args) => StandardCommand::Status(args),
    };

    // Why: ssh shows a ProxyCommand's stderr in the user's terminal; its console defaults to warnings only.
    let (name, default_filter, audit) = command.logging_profile();
    // Why: initialization failures are raised before a logger exists, so the runtime reports them to stderr.
    logging::init(logging, name, default_filter, audit)?;
    let result = match command {
        StandardCommand::Quick(args) => quick_cmd::run(args).await,
        StandardCommand::Proxy(args) => proxy_cmd::run(args).await,
        StandardCommand::Forward(args) => forward_cmd::run(args).await,
        StandardCommand::Ssh(args) => ssh_cmd::run(args),
        StandardCommand::Auth(args) => auth_cmd::run(args),
        StandardCommand::Keygen(args) => keygen_cmd::run(&args),
        StandardCommand::Token(args) => token_cmd::run(args),
        StandardCommand::Policy(args) => policy_cmd::run(args),
        StandardCommand::Login(args) => login_cmd::run_login(args).await,
        StandardCommand::Logout(args) => login_cmd::run_logout(&args),
        StandardCommand::Cleanup(args) => cleanup_cmd::run(args).await,
        StandardCommand::Status(args) => status_cmd::run(&args),
        StandardCommand::Service(args) => service_cmd::run(args),
    };
    if let Err(err) = result {
        tracing::error!("{err:#}");
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

enum StandardCommand {
    Quick(quick_cmd::QuickArgs),
    Proxy(proxy_cmd::ProxyArgs),
    Forward(forward_cmd::ForwardArgs),
    Ssh(ssh_cmd::SshArgs),
    Auth(auth_cmd::AuthCommandArgs),
    Keygen(keygen_cmd::KeygenArgs),
    Token(token_cmd::TokenArgs),
    Policy(policy_cmd::PolicyArgs),
    Login(login_cmd::LoginArgs),
    Logout(login_cmd::LogoutArgs),
    Cleanup(cleanup_cmd::CleanupArgs),
    Status(status_cmd::StatusArgs),
    Service(service_cmd::ManageCommand),
}

impl StandardCommand {
    const fn logging_profile(&self) -> (&'static str, &'static str, bool) {
        match self {
            Self::Quick(_) => ("quick", "info", true),
            Self::Proxy(_) => ("proxy", "warn", false),
            Self::Forward(_) => ("forward", "info", false),
            Self::Ssh(_) => ("ssh", "info", false),
            Self::Auth(_) => ("auth", "warn", false),
            Self::Keygen(_) => ("keygen", "warn", false),
            Self::Token(_) => ("token", "warn", false),
            Self::Policy(_) => ("policy", "warn", false),
            Self::Login(_) => ("login", "info", false),
            Self::Logout(_) => ("logout", "warn", false),
            Self::Cleanup(_) => ("cleanup", "info", false),
            Self::Status(_) => ("status", "warn", false),
            Self::Service(_) => ("service", "info", false),
        }
    }
}

/// The HTTP client for Cloudflare's APIs, identifying flareway.
pub fn http_client() -> anyhow::Result<reqwest::Client> {
    Ok(flareway::default_http_client()?)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::block_on;

    #[test]
    fn a_finished_command_does_not_wait_for_a_read_that_never_returns() {
        let (_open_input, input) = mpsc::channel::<()>();
        let (ended, end) = mpsc::channel();
        std::thread::spawn(move || {
            let outcome = block_on(async {
                let (started, reading) = tokio::sync::oneshot::channel();
                drop(tokio::task::spawn_blocking(move || {
                    started.send(()).expect("the command waits for the read to start");
                    input.recv()
                }));
                reading.await.expect("the read starts");
                "done"
            });
            ended.send(outcome.expect("runtime")).expect("the test waits");
        });
        // Why: nothing here takes time; the limit only turns a hang into a failure.
        assert_eq!(end.recv_timeout(Duration::from_secs(10)), Ok("done"));
    }
}
