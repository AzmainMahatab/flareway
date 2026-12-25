//! Tunnel session driver: coordinates the edge supervisor, publish future, health tracker, and cancellation.

use flareway_edge::EdgeError;
use flareway_edge::object_relay::{self, ObjectRelayConfig};
use flareway_edge::tunnel::{self, TunnelConfig, TunnelEvent};
use futures_util::future::OptionFuture;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::Error;
use crate::health::HealthHandle;

/// Outcome error of a single tunnel session attempt.
#[derive(Debug, thiserror::Error)]
pub enum SessionError<E = Error> {
    #[error("setting up the tunnel failed: {0}")]
    Setup(E),
    #[error("tunnel stopped: {source}")]
    Tunnel { source: EdgeError, connected: bool },
    #[error("publishing the tunnel failed: {0}")]
    Publish(E),
}

impl From<SessionError<Self>> for Error {
    fn from(value: SessionError<Self>) -> Self {
        match value {
            SessionError::Setup(err) | SessionError::Publish(err) => err,
            SessionError::Tunnel { source, .. } => Self::Edge(source),
        }
    }
}

/// Cancels setup IO immediately when `shutdown` fires; tunnel draining is handled separately by [`run`].
pub async fn unless_cancelled<T, E>(
    shutdown: &CancellationToken,
    work: impl Future<Output = Result<T, E>>,
) -> Result<Option<T>, E> {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => Ok(None),
        result = work => result.map(Some),
    }
}

/// Runs one tunnel lifetime against Cloudflare's edge, invoking `publish` once after the first connection registers.
pub async fn run<E, F, Fut>(
    config: TunnelConfig,
    health: &HealthHandle,
    shutdown: CancellationToken,
    publish: F,
) -> Result<(), SessionError<E>>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(), E>>,
{
    let (events_tx, events) = mpsc::unbounded_channel();
    let stop = shutdown.child_token();
    health.mark_connecting();
    let tunnel = tunnel::run(config, events_tx, stop.clone());
    drive(tunnel, events, health, stop, publish).await
}

/// Runs one connector of a Durable Object relay like [`run`]; the relay has to be deployed already.
pub async fn run_object_relay<E, F, Fut>(
    config: ObjectRelayConfig,
    health: &HealthHandle,
    shutdown: CancellationToken,
    publish: F,
) -> Result<(), SessionError<E>>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(), E>>,
{
    let (events_tx, events) = mpsc::unbounded_channel();
    let stop = shutdown.child_token();
    health.mark_connecting();
    let connector = object_relay::run(config, events_tx, stop.clone());
    drive(connector, events, health, stop, publish).await
}

/// Pure session driver separating tunnel supervision from edge I/O for deterministic testing.
pub async fn drive<E, F, Fut>(
    tunnel: impl Future<Output = Result<(), EdgeError>>,
    mut events: mpsc::UnboundedReceiver<TunnelEvent>,
    health: &HealthHandle,
    shutdown: CancellationToken,
    publish: F,
) -> Result<(), SessionError<E>>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(), E>>,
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
                health.mark_stopping();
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
                Some(ref tunnel_event) => {
                    health.on_tunnel_event(tunnel_event);
                    match tunnel_event {
                        TunnelEvent::Connected { .. } => {
                            connected = true;
                            if let Some(start) = publish.take() {
                                publishing = Some(Box::pin(start()));
                            }
                        }
                        TunnelEvent::Disconnected { .. } | TunnelEvent::Unregistered { .. } => {}
                        TunnelEvent::Stopping => {
                            publish = None;
                            publishing = None;
                        }
                    }
                }
                None => events_open = false,
            },
            Some(outcome) = OptionFuture::from(publishing.as_mut()) => {
                publishing = None;
                match outcome {
                    Ok(()) => health.mark_published(),
                    Err(err) => {
                        publish_error = Some(err);
                        shutdown.cancel();
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::{HealthMeta, HealthPhase};
    use crate::transport::EdgeTransport;
    use flareway_edge::ProtocolError;
    use std::cell::Cell;

    fn test_health() -> HealthHandle {
        HealthHandle::detached(HealthMeta::quick(EdgeTransport::default()))
    }

    fn connected() -> TunnelEvent {
        TunnelEvent::Connected {
            conn_index: 0,
            location: "test".into(),
            edge: "127.0.0.1:7844".parse().expect("edge"),
            protocol: flareway_edge::tunnel::ConnectionProtocol::Quic,
        }
    }

    #[tokio::test]
    async fn publishes_once_and_cancels_pending_publish_when_the_tunnel_ends() {
        let health = test_health();
        let (tx, rx) = mpsc::unbounded_channel();
        tx.send(connected()).expect("event");
        tx.send(connected()).expect("event");
        let started = Cell::new(0);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let tunnel = async {
            done_rx.await.expect("publish started");
            Ok(())
        };
        drive(tunnel, rx, &health, CancellationToken::new(), || async {
            started.set(started.get() + 1);
            done_tx.send(()).expect("finish tunnel");
            std::future::pending::<Result<(), Error>>().await
        })
        .await
        .expect("clean stop");
        assert_eq!(started.get(), 1);
    }

    #[tokio::test]
    async fn a_publish_failure_cancels_and_waits_for_the_tunnel() {
        let health = test_health();
        let (tx, rx) = mpsc::unbounded_channel();
        tx.send(connected()).expect("event");
        let shutdown = CancellationToken::new();
        let stopped = Cell::new(false);
        let tunnel = async {
            shutdown.cancelled().await;
            stopped.set(true);
            Ok(())
        };
        let outcome = drive(tunnel, rx, &health, shutdown.clone(), || async {
            Err(Error::InvalidConfig("deploy refused".into()))
        })
        .await;
        assert!(matches!(outcome, Err(SessionError::Publish(_))));
        assert!(stopped.get());
        assert_eq!(health.snapshot().phase, HealthPhase::Stopping);
        assert!(!health.snapshot().ready);
    }

    #[tokio::test]
    async fn cancellation_before_registration_never_publishes() {
        let health = test_health();
        let (tx, rx) = mpsc::unbounded_channel();
        tx.send(connected()).expect("event");
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        drive::<Error, _, _>(async { Ok(()) }, rx, &health, shutdown, || async { panic!("must not publish") })
            .await
            .expect("stopped");
        assert_eq!(health.snapshot().phase, HealthPhase::Stopping);
    }

    #[tokio::test(start_paused = true)]
    async fn fatal_shutdown_cancels_publishing_before_connection_drain_finishes() {
        let health = test_health();
        let (tx, rx) = mpsc::unbounded_channel();
        tx.send(connected()).expect("event");
        let shutdown = CancellationToken::new();
        let publisher_gone = CancellationToken::new();
        let tunnel = async {
            publisher_gone.cancelled().await;
            Err(EdgeError::from(ProtocolError::Registration {
                cause: "Tunnel not found".into(),
                retry_after: None,
                should_retry: false,
            }))
        };
        let outcome = drive(tunnel, rx, &health, shutdown, || async {
            let _publish_guard = publisher_gone.clone().drop_guard();
            tx.send(TunnelEvent::Stopping).expect("event");
            std::future::pending::<Result<(), Error>>().await
        });
        // Why: publishing must stop before the connection's 30 s drain limit; the paused clock makes failure deterministic.
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(30), outcome)
            .await
            .expect("publisher cancelled before drain completes");
        assert!(matches!(outcome, Err(SessionError::Tunnel { connected: true, .. })));
    }

    #[tokio::test]
    async fn transitions_health_snapshot_from_connecting_to_publishing_and_ready() {
        let health = test_health();
        health.mark_connecting();
        assert_eq!(health.snapshot().phase, HealthPhase::Connecting);
        let (tx, rx) = mpsc::unbounded_channel();
        tx.send(connected()).expect("event");
        let (pub_done_tx, pub_done_rx) = tokio::sync::oneshot::channel();
        let (end_tx, end_rx) = tokio::sync::oneshot::channel();
        let check_health = health.clone();
        let tunnel = async {
            let _ = end_rx.await;
            Ok(())
        };
        let driver = tokio::spawn(async move {
            drive::<Error, _, _>(tunnel, rx, &health, CancellationToken::new(), move || {
                let check_health = check_health;
                async move {
                    assert_eq!(check_health.snapshot().phase, HealthPhase::Publishing);
                    let _ = pub_done_tx.send(());
                    Ok(())
                }
            })
            .await
            .expect("done");
            health.snapshot()
        });
        pub_done_rx.await.expect("published");
        tokio::task::yield_now().await;
        let _ = end_tx.send(());
        let final_snap = driver.await.expect("driver");
        assert_eq!(final_snap.phase, HealthPhase::Ready);
        assert!(final_snap.ready);
    }
}
