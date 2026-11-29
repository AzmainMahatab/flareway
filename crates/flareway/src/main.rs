mod account;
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
mod origin;
mod platform;
mod policy_cmd;
mod proxy_cmd;
mod quick_cmd;
mod ready;
mod retry;
mod serve_cmd;
mod service;
mod service_cmd;
mod session;
mod ssh_cmd;
mod ssh_config;
mod state;
mod status_cmd;
mod target;
mod token_cache;
mod token_cmd;
mod transport;

use clap::{CommandFactory, Parser, Subcommand};
use std::process::ExitCode;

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
    /// Generate an Ed25519 signing/client key file or inspect its public key.
    Keygen(keygen_cmd::KeygenArgs),
    /// Mint scoped capability tokens for SSH and TCP carrier routes.
    Token(token_cmd::TokenArgs),
    /// Manage declarative `--access-policy` JSON files, authorized keys and revocations.
    Policy(policy_cmd::PolicyArgs),
    /// Sign in with Cloudflare Email OTP in a browser and cache a short-lived carrier token.
    Login(login_cmd::LoginArgs),
    /// Remove cached Cloudflare Email OTP carrier tokens from local state.
    Logout(login_cmd::LogoutArgs),
    /// Delete an exactly named flareway-owned Worker and its saved tunnel state.
    Cleanup(cleanup_cmd::CleanupArgs),
    /// List the tunnels saved on this machine and whether a connector is running, without network access.
    Status(status_cmd::StatusArgs),
    /// Install or remove a background `flareway serve` service (systemd user unit, launchd agent, or Windows).
    Service(service_cmd::ServiceArgs),
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(command) => Ok(run(*command, &cli.logging).await?),
        Command::Print(command) => {
            // Why: generated text is the program's data output on stdout and needs no state directory or log sinks;
            // a failure here happens without a logger, so the runtime reports it on stderr.
            command.print(Cli::command(), &mut std::io::stdout().lock())?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn run(command: RunCommand, logging: &logging::LoggingArgs) -> anyhow::Result<ExitCode> {
    if let RunCommand::Serve(args) = command {
        // Why: read serve's config once before initializing logging so [logging] applies to startup diagnostics.
        let (resolved, effective_logging) = serve_cmd::resolve(*args, logging)?;
        logging::init_with_state_dir(&effective_logging, resolved.state_dir(), "serve", "info", true)?;
        if let Err(err) = serve_cmd::run(resolved).await {
            tracing::error!("{err:#}");
            return Ok(ExitCode::FAILURE);
        }
        return Ok(ExitCode::SUCCESS);
    }
    if let RunCommand::Service(args) = &command
        && args.is_scm_run()
    {
        let RunCommand::Service(args) = command else {
            unreachable!("invariant: matched Service above");
        };
        if let Err(err) = service_cmd::run_scm(args).await {
            eprintln!("error: {err:#}");
            return Ok(ExitCode::FAILURE);
        }
        return Ok(ExitCode::SUCCESS);
    }

    // Why: ssh shows a ProxyCommand's stderr in the user's terminal; its console defaults to warnings only.
    let (name, default_filter, audit) = match &command {
        RunCommand::Serve(_) => unreachable!("invariant: serve initializes after config resolution"),
        RunCommand::Quick(_) => ("quick", "info", true),
        RunCommand::Proxy(_) => ("proxy", "warn", false),
        RunCommand::Forward(_) => ("forward", "info", false),
        RunCommand::Ssh(_) => ("ssh", "info", false),
        RunCommand::Keygen(_) => ("keygen", "warn", false),
        RunCommand::Token(_) => ("token", "warn", false),
        RunCommand::Policy(_) => ("policy", "warn", false),
        RunCommand::Login(_) => ("login", "info", false),
        RunCommand::Logout(_) => ("logout", "warn", false),
        RunCommand::Cleanup(_) => ("cleanup", "info", false),
        RunCommand::Status(_) => ("status", "warn", false),
        RunCommand::Service(_) => ("service", "info", false),
    };
    // Why: initialization failures are raised before a logger exists, so the runtime reports them to stderr.
    logging::init(logging, name, default_filter, audit)?;
    let result = match command {
        RunCommand::Serve(_) => unreachable!("invariant: serve runs above"),
        RunCommand::Quick(args) => quick_cmd::run(args).await,
        RunCommand::Proxy(args) => proxy_cmd::run(args).await,
        RunCommand::Forward(args) => forward_cmd::run(args).await,
        RunCommand::Ssh(args) => ssh_cmd::run(args),
        RunCommand::Keygen(args) => keygen_cmd::run(&args),
        RunCommand::Token(args) => token_cmd::run(args),
        RunCommand::Policy(args) => policy_cmd::run(args),
        RunCommand::Login(args) => login_cmd::run_login(args).await,
        RunCommand::Logout(args) => login_cmd::run_logout(&args),
        RunCommand::Cleanup(args) => cleanup_cmd::run(args).await,
        RunCommand::Status(args) => status_cmd::run(&args),
        RunCommand::Service(args) => service_cmd::run(args),
    };
    if let Err(err) = result {
        tracing::error!("{err:#}");
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

// Why: Cloudflare's API and quick-tunnel calls answered within a few seconds in live runs, and the largest request is
// the few-kilobyte relay script; 30 s bounds a stalled connection so the transient-failure retry can act on it.
const API_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The HTTP client for Cloudflare's APIs, identifying flareway.
pub fn http_client() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("flareway/", env!("CARGO_PKG_VERSION")))
        .timeout(API_REQUEST_TIMEOUT)
        .build()?)
}
