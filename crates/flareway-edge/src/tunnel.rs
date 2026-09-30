//! Keeps a tunnel's high-availability connections up (`cloudflared` `supervisor/`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::EdgeError;
use crate::connection::{Connector, Dial};
use crate::credentials::TunnelCredentials;
use crate::discovery::{EdgeAddresses, IpVersion, discover};
use crate::ingress::Ingress;
use crate::registration::ClientIdentity;
use crate::tls::edge_client_config;

// Why: cloudflared keeps four connections spread over the two edge regions.
pub const DEFAULT_HA_CONNECTIONS: u8 = 4;
// Why: cloudflared's reconnect backoff starts at 1 s and doubles over 5 retries (32 s ceiling).
const BACKOFF_BASE: Duration = Duration::from_secs(1);
const BACKOFF_MAX_DOUBLINGS: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelEvent {
    Connected { conn_index: u8, location: String, edge: SocketAddr },
    Disconnected { conn_index: u8, error: String, retry_in: Duration },
}

#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub credentials: TunnelCredentials,
    pub ingress: Ingress,
    pub ha_connections: u8,
    pub ip_version: IpVersion,
}

impl TunnelConfig {
    #[must_use]
    pub fn new(credentials: TunnelCredentials, ingress: Ingress) -> Self {
        Self { credentials, ingress, ha_connections: DEFAULT_HA_CONNECTIONS, ip_version: IpVersion::V4 }
    }
}

/// Runs the tunnel until `shutdown` is cancelled (then unregisters gracefully) or the edge refuses the credentials
/// permanently, which is returned as the error.
pub async fn run(
    config: TunnelConfig,
    events: mpsc::UnboundedSender<TunnelEvent>,
    shutdown: CancellationToken,
) -> Result<(), EdgeError> {
    let edges = Arc::new(discover(config.ip_version).await?);
    let connector = Arc::new(Connector {
        tls: edge_client_config(),
        credentials: Arc::new(config.credentials),
        identity: Arc::new(ClientIdentity::for_this_process()),
        ingress: Arc::new(config.ingress),
    });
    let stop = shutdown.child_token();
    let mut connections = JoinSet::new();
    for conn_index in 0..config.ha_connections {
        let keeper = Keeper {
            connector: Arc::clone(&connector),
            edges: Arc::clone(&edges),
            conn_index,
            events: events.clone(),
            stop: stop.clone(),
        };
        connections.spawn(keeper.run());
    }
    let mut fatal = None;
    while let Some(joined) = connections.join_next().await {
        let outcome = match joined {
            Ok(outcome) => outcome,
            Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
            Err(err) => unreachable!("invariant: connection tasks are never aborted: {err}"),
        };
        if let Err(err) = outcome
            && fatal.is_none()
        {
            stop.cancel();
            fatal = Some(err);
        }
    }
    fatal.map_or(Ok(()), Err)
}

struct Keeper {
    connector: Arc<Connector>,
    edges: Arc<EdgeAddresses>,
    conn_index: u8,
    events: mpsc::UnboundedSender<TunnelEvent>,
    stop: CancellationToken,
}

impl Keeper {
    async fn run(self) -> Result<(), EdgeError> {
        let mut failures: u32 = 0;
        let mut attempt: u32 = 0;
        loop {
            let dial = Dial {
                conn_index: self.conn_index,
                edge: self.edges.pick(self.conn_index, attempt),
                previous_attempts: u8::try_from(failures).unwrap_or(u8::MAX),
            };
            let end = self.connector.run(&dial, &self.events, &self.stop).await;
            if self.stop.is_cancelled() {
                return Ok(());
            }
            let err = match end.result {
                Ok(()) => EdgeError::EdgeClosed("the connection was replaced"),
                Err(err) if !err.is_retryable() => return Err(err),
                Err(err) => err,
            };
            if end.registered {
                failures = 0;
            }
            failures += 1;
            attempt = attempt.wrapping_add(1);
            let retry_in = retry_delay(&err, failures);
            warn!(conn_index = self.conn_index, edge = %dial.edge, %err, ?retry_in, "tunnel connection lost");
            let _ = self.events.send(TunnelEvent::Disconnected {
                conn_index: self.conn_index,
                error: err.to_string(),
                retry_in,
            });
            tokio::select! {
                () = tokio::time::sleep(retry_in) => {}
                () = self.stop.cancelled() => return Ok(()),
            }
        }
    }
}

fn retry_delay(err: &EdgeError, failures: u32) -> Duration {
    if let EdgeError::Registration { retry_after: Some(hint), .. } = err {
        return *hint;
    }
    BACKOFF_BASE * 2u32.pow(failures.saturating_sub(1).min(BACKOFF_MAX_DOUBLINGS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backs_off_exponentially_up_to_the_ceiling() {
        let io = EdgeError::Timeout("test");
        let delays: Vec<u64> = (1..=8).map(|f| retry_delay(&io, f).as_secs()).collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 32, 32, 32]);
    }

    #[test]
    fn honours_the_edge_retry_hint() {
        let refusal = EdgeError::Registration {
            cause: "busy".into(),
            retry_after: Some(Duration::from_secs(9)),
            should_retry: true,
        };
        assert_eq!(retry_delay(&refusal, 1), Duration::from_secs(9));
    }
}
