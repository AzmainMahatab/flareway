//! Running a tunnel from the command line: Ctrl-C handling, event logging, and a one-shot "publish" step that
//! runs once the first connection registers (readiness checks, relay deployment, printing the URL).

use anyhow::Context;
use flareway_edge::credentials::TunnelCredentials;
use flareway_edge::ingress::Ingress;
use flareway_edge::tunnel::{self, TunnelConfig, TunnelEvent};
use futures_util::future::OptionFuture;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Runs the tunnel until Ctrl-C or a fatal error; `publish` starts after the first registration, and its failure
/// stops the tunnel.
pub async fn run<F, Fut>(credentials: TunnelCredentials, ingress: Ingress, publish: F) -> anyhow::Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let shutdown = CancellationToken::new();
    spawn_interrupt_handler(shutdown.clone());
    let (events_tx, mut events) = mpsc::unbounded_channel();
    let tunnel = tokio::spawn(tunnel::run(TunnelConfig::new(credentials, ingress), events_tx, shutdown.clone()));

    let mut publish = Some(publish);
    let mut publishing: Option<JoinHandle<anyhow::Result<()>>> = None;
    let mut publish_error = None;
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Some(TunnelEvent::Connected { .. }) => {
                    if let Some(start) = publish.take() {
                        publishing = Some(tokio::spawn(start()));
                    }
                }
                Some(TunnelEvent::Disconnected { .. }) => {}
                None => break,
            },
            Some(outcome) = OptionFuture::from(publishing.as_mut()) => {
                publishing = None;
                if let Err(err) = outcome.context("publish task")? {
                    warn!("{err:#}");
                    publish_error = Some(err);
                    shutdown.cancel();
                }
            }
        }
    }
    tunnel.await.context("tunnel task")?.context("tunnel stopped")?;
    publish_error.map_or(Ok(()), Err)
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
