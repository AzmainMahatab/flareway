mod origin;
mod quick_cmd;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

/// SSH and dev HTTP over HTTPS on Cloudflare, with no domain and no cloudflared binary.
#[derive(Parser)]
#[command(name = "flareway", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Expose local services on a temporary, random trycloudflare.com URL.
    Quick(quick_cmd::QuickArgs),
}

/// Path on the public hostname that carries SSH as TCP-over-WebSocket; everything else goes to the HTTP origin.
pub const SSH_PATH: &str = "/.flareway/ssh";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_logging();
    match Cli::parse().command {
        Command::Quick(args) => quick_cmd::run(args).await,
    }
}

fn init_logging() {
    // Why: `FLAREWAY_LOG` takes the usual `tracing` directives, e.g. `flareway_edge=debug`.
    let filter = EnvFilter::try_from_env("FLAREWAY_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
}
