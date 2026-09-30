use anyhow::Context;
use clap::Args;
use flareway_edge::ingress::{Ingress, PathPrefix};
use flareway_edge::quick::{self, QuickTunnel};
use flareway_edge::service::{HttpOrigin, Service, TcpOrigin};
use flareway_edge::tunnel::{self, TunnelConfig, TunnelEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::SSH_PATH;
use crate::origin::OriginAddr;

#[derive(Args)]
#[group(required = true, multiple = true)]
pub struct QuickArgs {
    /// Local HTTP server to expose, as a port or host:port.
    #[arg(long, value_name = "ADDR")]
    http: Option<OriginAddr>,
    /// Local SSH server to expose, as a port or host:port.
    #[arg(long, value_name = "ADDR")]
    ssh: Option<OriginAddr>,
}

pub async fn run(args: QuickArgs) -> anyhow::Result<()> {
    let ingress = build_ingress(&args);
    let http = reqwest::Client::builder().user_agent(concat!("flareway/", env!("CARGO_PKG_VERSION"))).build()?;
    let quick = quick::provision(&http).await.context("provisioning a quick tunnel")?;
    info!(hostname = %quick.hostname, "quick tunnel provisioned");

    let shutdown = CancellationToken::new();
    spawn_interrupt_handler(shutdown.clone());
    let (events_tx, events) = mpsc::unbounded_channel();
    let config = TunnelConfig::new(quick.credentials.clone(), ingress);
    let tunnel = tokio::spawn(tunnel::run(config, events_tx, shutdown));
    report(events, &quick, &args).await;
    tunnel.await.context("tunnel task")?.context("tunnel stopped")
}

fn build_ingress(args: &QuickArgs) -> Ingress {
    let mut ingress = Ingress::default();
    if let Some(ssh) = &args.ssh {
        let prefix = PathPrefix::new(SSH_PATH).expect("invariant: SSH_PATH is a valid prefix");
        ingress = ingress.route(prefix, Service::TcpOverWebSocket(TcpOrigin::new(ssh.socket_address())));
    }
    if let Some(http) = &args.http {
        ingress = ingress.fallback(Service::Http(HttpOrigin::new(http.authority().clone())));
    }
    ingress
}

fn spawn_interrupt_handler(shutdown: CancellationToken) {
    tokio::spawn(async move {
        match tokio::signal::ctrl_c().await {
            Ok(()) => info!("interrupted; unregistering the tunnel"),
            Err(err) => warn!(%err, "cannot listen for Ctrl-C; stopping"),
        }
        shutdown.cancel();
    });
}

async fn report(mut events: mpsc::UnboundedReceiver<TunnelEvent>, quick: &QuickTunnel, args: &QuickArgs) {
    let mut announced = false;
    while let Some(event) = events.recv().await {
        if announced || !matches!(event, TunnelEvent::Connected { .. }) {
            continue;
        }
        announced = true;
        let url = quick.url();
        if args.http.is_some() {
            println!("HTTP: {url}");
        }
        if args.ssh.is_some() {
            println!("SSH:  {url}{SSH_PATH}");
        }
    }
}
