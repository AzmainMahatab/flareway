//! A command owns its interrupt listener; each tunnel lifetime owns its publish future.

use anyhow::Context;
use flareway_edge::EdgeError;
use flareway_edge::credentials::TunnelCredentials;
use flareway_edge::ingress::Ingress;
use flareway_edge::tunnel::{self, TunnelConfig, TunnelEvent};
use futures_util::future::OptionFuture;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::transport::EdgeTransport;

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("setting up the tunnel failed: {0:#}")]
    Setup(anyhow::Error),
    #[error("tunnel stopped: {source}")]
    Tunnel { source: EdgeError, connected: bool },
    #[error("publishing the tunnel failed: {0:#}")]
    Publish(anyhow::Error),
}

pub async fn until_interrupt<T, F, Fut>(work: F) -> anyhow::Result<T>
where
    F: FnOnce(CancellationToken) -> Fut,
    Fut: Future<Output = anyhow::Result<T>>,
{
    let shutdown = CancellationToken::new();
    let running = work(shutdown.clone());
    tokio::pin!(running);
    tokio::select! {
        result = &mut running => result,
        signal = tokio::signal::ctrl_c() => {
            shutdown.cancel();
            info!("interrupted; unregistering the tunnel");
            let result = running.await;
            signal.context("listening for Ctrl-C")?;
            result
        }
    }
}

/// Cancels setup IO immediately when the command stops; tunnel draining is handled separately by `run`.
pub async fn unless_cancelled<T>(
    shutdown: &CancellationToken,
    work: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<Option<T>> {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => Ok(None),
        result = work => result.map(Some),
    }
}

pub async fn run<F, Fut>(
    credentials: TunnelCredentials,
    ingress: Ingress,
    transport: EdgeTransport,
    shutdown: CancellationToken,
    publish: F,
) -> Result<(), SessionError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let (events_tx, events) = mpsc::unbounded_channel();
    let stop = shutdown.child_token();
    let mut config = TunnelConfig::new(credentials, ingress);
    config.protocol = transport.protocol;
    config.ip_version = transport.ip_version;
    let tunnel = tunnel::run(config, events_tx, stop.clone());
    drive(tunnel, events, stop, publish).await
}

async fn drive<F, Fut>(
    tunnel: impl Future<Output = Result<(), EdgeError>>,
    mut events: mpsc::UnboundedReceiver<TunnelEvent>,
    shutdown: CancellationToken,
    publish: F,
) -> Result<(), SessionError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    tokio::pin!(tunnel);
    let mut publish = Some(publish);
    let mut publishing = None;
    let mut publish_error = None;
    let mut connected = false;
    let mut events_open = true;
    let mut stopping = false;
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled(), if !stopping => {
                stopping = true;
                publish = None;
                publishing = None;
            }
            result = &mut tunnel => {
                if let Some(err) = publish_error {
                    return Err(SessionError::Publish(err));
                }
                return result.map_err(|source| SessionError::Tunnel { source, connected });
            }
            event = events.recv(), if events_open => match event {
                Some(TunnelEvent::Connected { .. }) => {
                    connected = true;
                    if let Some(start) = publish.take() {
                        publishing = Some(Box::pin(start()));
                    }
                }
                Some(TunnelEvent::Disconnected { .. } | TunnelEvent::Unregistered { .. }) => {}
                Some(TunnelEvent::Stopping) => {
                    publish = None;
                    publishing = None;
                }
                None => events_open = false,
            },
            Some(outcome) = OptionFuture::from(publishing.as_mut()) => {
                publishing = None;
                if let Err(err) = outcome {
                    publish_error = Some(err);
                    shutdown.cancel();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn connected() -> TunnelEvent {
        TunnelEvent::Connected {
            conn_index: 0,
            location: "test".into(),
            edge: "127.0.0.1:7844".parse().expect("edge"),
            protocol: flareway_edge::tunnel::Protocol::Quic,
        }
    }

    #[tokio::test]
    async fn publishes_once_and_cancels_pending_publish_when_the_tunnel_ends() {
        let (tx, rx) = mpsc::unbounded_channel();
        tx.send(connected()).expect("event");
        tx.send(connected()).expect("event");
        let started = Cell::new(0);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let tunnel = async {
            done_rx.await.expect("publish started");
            Ok(())
        };
        drive(tunnel, rx, CancellationToken::new(), || async {
            started.set(started.get() + 1);
            done_tx.send(()).expect("finish tunnel");
            std::future::pending::<anyhow::Result<()>>().await
        })
        .await
        .expect("clean stop");
        assert_eq!(started.get(), 1);
    }

    #[tokio::test]
    async fn a_publish_failure_cancels_and_waits_for_the_tunnel() {
        let (tx, rx) = mpsc::unbounded_channel();
        tx.send(connected()).expect("event");
        let shutdown = CancellationToken::new();
        let stopped = Cell::new(false);
        let tunnel = async {
            shutdown.cancelled().await;
            stopped.set(true);
            Ok(())
        };
        let outcome = drive(tunnel, rx, shutdown.clone(), || async { anyhow::bail!("deploy refused") }).await;
        assert!(matches!(outcome, Err(SessionError::Publish(_))));
        assert!(stopped.get());
    }

    #[tokio::test]
    async fn cancellation_before_registration_never_publishes() {
        let (tx, rx) = mpsc::unbounded_channel();
        tx.send(connected()).expect("event");
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        drive(async { Ok(()) }, rx, shutdown, || async { panic!("must not publish") }).await.expect("stopped");
    }

    #[tokio::test(start_paused = true)]
    async fn fatal_shutdown_cancels_publishing_before_connection_drain_finishes() {
        let (tx, rx) = mpsc::unbounded_channel();
        tx.send(connected()).expect("event");
        let shutdown = CancellationToken::new();
        let publisher_gone = CancellationToken::new();
        let tunnel = async {
            publisher_gone.cancelled().await;
            Err(EdgeError::Registration { cause: "Tunnel not found".into(), retry_after: None, should_retry: false })
        };
        let outcome = drive(tunnel, rx, shutdown, || async {
            let _publish_guard = publisher_gone.clone().drop_guard();
            tx.send(TunnelEvent::Stopping).expect("event");
            std::future::pending::<anyhow::Result<()>>().await
        });
        // Why: publishing must stop before the connection's 30 s drain limit; the paused clock makes failure deterministic.
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(30), outcome)
            .await
            .expect("publisher cancelled before drain completes");
        assert!(matches!(outcome, Err(SessionError::Tunnel { connected: true, .. })));
    }
}
