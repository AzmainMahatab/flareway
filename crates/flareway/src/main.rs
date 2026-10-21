mod account;
mod auth_options;
mod cleanup_cmd;
mod expose;
mod logging;
mod origin;
mod platform;
mod proxy_cmd;
mod quick_cmd;
mod ready;
mod retry;
mod serve_cmd;
mod session;
mod ssh_cmd;
mod ssh_config;
mod state;
mod target;
mod transport;

use clap::{Parser, Subcommand};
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
    /// Expose local services on a fixed `https://NAME.<account>.workers.dev` URL (needs a free Cloudflare account).
    Serve(serve_cmd::ServeArgs),
    /// Expose local services on a temporary, random trycloudflare.com URL (no account needed).
    Quick(quick_cmd::QuickArgs),
    /// Carry stdin/stdout over HTTPS to a flareway SSH endpoint (use as an SSH `ProxyCommand`).
    Proxy(proxy_cmd::ProxyArgs),
    /// Add or remove SSH aliases backed by a flareway carrier.
    Ssh(ssh_cmd::SshArgs),
    /// Delete an exactly named flareway-owned Worker and its saved tunnel state.
    Cleanup(cleanup_cmd::CleanupArgs),
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();
    // Why: ssh shows a ProxyCommand's stderr in the user's terminal; its console defaults to warnings only.
    let (command, default_filter) = match &cli.command {
        Command::Serve(_) => ("serve", "info"),
        Command::Quick(_) => ("quick", "info"),
        Command::Proxy(_) => ("proxy", "warn"),
        Command::Ssh(_) => ("ssh", "info"),
        Command::Cleanup(_) => ("cleanup", "info"),
    };
    // Why: initialization failures are raised before a logger exists, so the runtime reports them to stderr.
    logging::init(&cli.logging, command, default_filter)?;
    let result = match cli.command {
        Command::Serve(args) => serve_cmd::run(args).await,
        Command::Quick(args) => quick_cmd::run(args).await,
        Command::Proxy(args) => proxy_cmd::run(args).await,
        Command::Ssh(args) => ssh_cmd::run(args),
        Command::Cleanup(args) => cleanup_cmd::run(args).await,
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
