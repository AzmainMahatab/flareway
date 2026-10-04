use crate::target::CarrierTarget;
use anyhow::Context;
use clap::Args;
use flareway_edge::carrier;
use std::path::PathBuf;

#[derive(Args)]
pub struct ProxyArgs {
    /// Public hostname (SSH path implied) or full https:// carrier URL; in ~/.ssh/config use `%h`.
    target: CarrierTarget,
    /// File containing the relay's SSH shared secret.
    #[arg(long, value_name = "PATH")]
    ssh_secret_file: Option<PathBuf>,
}

/// Bridges stdin/stdout to the carrier WebSocket, for use as an SSH `ProxyCommand`.
pub async fn run(args: ProxyArgs) -> anyhow::Result<()> {
    let url = args.target.0;
    let secret = args.ssh_secret_file.as_deref().map(crate::auth_options::read_secret).transpose()?;
    let socket = carrier::connect(&url, secret.as_ref()).await.with_context(|| format!("connecting to {url}"))?;
    // Why: stdout carries the program's SSH data stream; diagnostics use the logger.
    carrier::pipe(socket, tokio::io::stdin(), tokio::io::stdout()).await.context("carrier session")
}
