use crate::target::CarrierTarget;
use anyhow::Context;
use clap::Args;
use flareway_edge::carrier;

#[derive(Args)]
pub struct ProxyArgs {
    /// Public hostname (SSH path implied) or full https:// carrier URL; in ~/.ssh/config use `%h`.
    target: CarrierTarget,
}

/// Bridges stdin/stdout to the carrier WebSocket, for use as an SSH `ProxyCommand`.
pub async fn run(args: ProxyArgs) -> anyhow::Result<()> {
    let url = args.target.0;
    let socket = carrier::connect(&url).await.with_context(|| format!("connecting to {url}"))?;
    // Why: stdout carries the program's SSH data stream; diagnostics use the logger.
    carrier::pipe(socket, tokio::io::stdin(), tokio::io::stdout()).await.context("carrier session")
}
