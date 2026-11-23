use anyhow::Context;
use clap::Args;
use flareway_edge::carrier::{self, CarrierAuth, CarrierClient};

use crate::auth_options::CarrierAuthArgs;
use crate::cli_login::CarrierAuthProvider;
use crate::session;
use crate::target::CarrierTarget;

#[derive(Args)]
pub struct ProxyArgs {
    /// Public hostname (SSH path implied) or full https:// carrier URL; in ~/.ssh/config use `%h`.
    target: CarrierTarget,
    #[command(flatten)]
    auth: CarrierAuthArgs,
    /// Print the login URL instead of automatically opening a browser (`--login` only).
    #[arg(long, requires = "login")]
    no_browser: bool,
}

/// Bridges stdin/stdout to the carrier WebSocket, for use as an SSH `ProxyCommand`.
pub async fn run(args: ProxyArgs) -> anyhow::Result<()> {
    let url = args.target.0;
    let mode = args.auth.resolve()?;
    let provider = CarrierAuthProvider::from_state_dir(&url, mode, !args.no_browser)?;
    let client = CarrierClient::new(CarrierAuth::None);
    // Why: only cancel interactive login waits via Ctrl-C; active SSH piping owns terminal signals and stdin EOF.
    let socket = session::until_interrupt(|shutdown| provider.connect_carrier(&client, &url, shutdown)).await?;
    // Why: stdout carries the program's SSH data stream; diagnostics use the logger.
    carrier::pipe(socket, tokio::io::stdin(), tokio::io::stdout()).await.context("carrier session")
}
