mod origin;
mod proxy_cmd;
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
    /// Carry stdin/stdout over HTTPS to a flareway SSH endpoint (use as an SSH `ProxyCommand`).
    Proxy(proxy_cmd::ProxyArgs),
}

/// Path on the public hostname that carries SSH as TCP-over-WebSocket; everything else goes to the HTTP origin.
pub const SSH_PATH: &str = "/.flareway/ssh";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Quick(args) => {
            init_logging("info");
            quick_cmd::run(args).await
        }
        Command::Proxy(args) => {
            // Why: ssh shows a ProxyCommand's stderr in the user's terminal; only problems belong there.
            init_logging("warn");
            proxy_cmd::run(args).await
        }
    }
}

fn init_logging(default: &str) {
    // Why: `FLAREWAY_LOG` takes the usual `tracing` directives, e.g. `flareway_edge=debug`.
    let filter = EnvFilter::try_from_env("FLAREWAY_LOG").unwrap_or_else(|_| EnvFilter::new(default));
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
}
