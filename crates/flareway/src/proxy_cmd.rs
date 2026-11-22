use anyhow::Context;
use clap::Args;
use flareway_edge::carrier;

use crate::auth_options::CarrierAuthArgs;
use crate::target::CarrierTarget;

#[derive(Args)]
pub struct ProxyArgs {
    /// Public hostname (SSH path implied) or full https:// carrier URL; in ~/.ssh/config use `%h`.
    target: CarrierTarget,
    #[command(flatten)]
    auth: CarrierAuthArgs,
}

/// Bridges stdin/stdout to the carrier WebSocket, for use as an SSH `ProxyCommand`.
pub async fn run(args: ProxyArgs) -> anyhow::Result<()> {
    let url = args.target.0;
    let auth = args.auth.load()?;
    let socket = carrier::connect(&url, &auth).await.with_context(|| format!("connecting to {url}"))?;
    // Why: stdout carries the program's SSH data stream; diagnostics use the logger.
    carrier::pipe(socket, tokio::io::stdin(), tokio::io::stdout()).await.context("carrier session")
}
