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
    Unregistered { conn_index: u8 },
    Stopping,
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
    if config.ha_connections == 0 {
        return Err(EdgeError::InvalidConfig("at least one HA connection is required"));
    }
    let edges = tokio::select! {
        biased;
        () = shutdown.cancelled() => return Ok(()),
        found = discover(config.ip_version) => found?,
    };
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
            addresses: AddressCycle::new(edges.clone(), conn_index),
            ip_version: config.ip_version,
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
            let _ = events.send(TunnelEvent::Stopping);
            fatal = Some(err);
        }
    }
    fatal.map_or(Ok(()), Err)
}

struct Keeper {
    connector: Arc<Connector>,
    addresses: AddressCycle,
    ip_version: IpVersion,
    conn_index: u8,
    events: mpsc::UnboundedSender<TunnelEvent>,
    stop: CancellationToken,
}

impl Keeper {
    async fn run(mut self) -> Result<(), EdgeError> {
        let mut failures: u32 = 0;
        loop {
            if self.stop.is_cancelled() {
                return Ok(());
            }
            if self.addresses.exhausted() {
                let refreshed = tokio::select! {
                    biased;
                    () = self.stop.cancelled() => return Ok(()),
                    result = self.addresses.refresh(discover(self.ip_version)) => result,
                };
                if let Err(err) = refreshed {
                    failures = failures.saturating_add(1);
                    self.wait_to_retry(&err, failures).await;
                    continue;
                }
            }
            let dial = Dial {
                conn_index: self.conn_index,
                edge: self.addresses.current(),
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
            failures = failures.saturating_add(1);
            self.addresses.failed(end.registered);
            self.wait_to_retry(&err, failures).await;
        }
    }

    async fn wait_to_retry(&self, err: &EdgeError, failures: u32) {
        let retry_in = retry_delay(err, failures);
        warn!(conn_index = self.conn_index, %err, ?retry_in, "tunnel connection unavailable");
        let _ = self.events.send(TunnelEvent::Disconnected {
            conn_index: self.conn_index,
            error: err.to_string(),
            retry_in,
        });
        tokio::select! {
            () = tokio::time::sleep(retry_in) => {}
            () = self.stop.cancelled() => {}
        }
    }
}

/// Each keeper owns its address snapshot; healthy connections never block or restart for another keeper's DNS.
struct AddressCycle {
    edges: EdgeAddresses,
    conn_index: u8,
    attempt: u32,
    failed_addresses: usize,
}

impl AddressCycle {
    fn new(edges: EdgeAddresses, conn_index: u8) -> Self {
        Self { edges, conn_index, attempt: 0, failed_addresses: 0 }
    }

    fn current(&self) -> SocketAddr {
        self.edges.pick(self.conn_index, self.attempt)
    }

    fn exhausted(&self) -> bool {
        self.failed_addresses >= self.edges.address_count(self.conn_index)
    }

    fn failed(&mut self, registered: bool) {
        // Why: a registered connection proves this address cycle works; only consecutive failed registrations exhaust it.
        self.failed_addresses = if registered { 0 } else { self.failed_addresses.saturating_add(1) };
        self.attempt = self.attempt.wrapping_add(1);
    }

    async fn refresh(
        &mut self,
        discovery: impl Future<Output = Result<EdgeAddresses, EdgeError>>,
    ) -> Result<(), EdgeError> {
        self.edges = discovery.await?;
        self.attempt = 0;
        self.failed_addresses = 0;
        Ok(())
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

    fn edges(octets: &[u8]) -> EdgeAddresses {
        EdgeAddresses::new(vec![crate::discovery::Region {
            name: "test".into(),
            addrs: octets.iter().map(|octet| SocketAddr::from(([127, 0, 0, *octet], 7844))).collect(),
        }])
        .expect("addresses")
    }

    #[tokio::test]
    async fn rediscovers_after_every_assigned_address_failed_and_uses_the_new_addresses() {
        let mut cycle = AddressCycle::new(edges(&[1, 2]), 0);
        cycle.failed(false);
        assert!(!cycle.exhausted());
        assert_eq!(cycle.current(), "127.0.0.2:7844".parse().expect("address"));
        cycle.failed(false);
        assert!(cycle.exhausted());
        cycle.refresh(async { Ok(edges(&[3, 4])) }).await.expect("rediscovered");
        assert_eq!(cycle.current(), "127.0.0.3:7844".parse().expect("address"));
        assert!(!cycle.exhausted());
    }

    #[tokio::test]
    async fn failed_rediscovery_remains_exhausted_and_surfaces_the_error() {
        let mut cycle = AddressCycle::new(edges(&[1]), 0);
        cycle.failed(false);
        let outcome = cycle.refresh(async { Err(EdgeError::NoEdgeAddresses) }).await;
        assert!(matches!(outcome, Err(EdgeError::NoEdgeAddresses)));
        assert!(cycle.exhausted());
        assert_eq!(cycle.current(), "127.0.0.1:7844".parse().expect("address"));
    }

    #[test]
    fn successful_registration_restarts_the_address_failure_cycle() {
        let mut cycle = AddressCycle::new(edges(&[1, 2]), 0);
        cycle.failed(false);
        cycle.failed(true);
        cycle.failed(false);
        assert!(!cycle.exhausted());
        cycle.failed(false);
        assert!(cycle.exhausted());
    }

    #[tokio::test]
    async fn an_already_cancelled_tunnel_exits_cleanly() {
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let (events, _) = mpsc::unbounded_channel();
        let config = TunnelConfig::new(
            TunnelCredentials { account_tag: "test".into(), tunnel_id: uuid::Uuid::from_u128(1), secret: vec![1] },
            Ingress::default().fallback(crate::service::Service::Status(http::StatusCode::NO_CONTENT)),
        );
        run(config, events, shutdown).await.expect("cancelled cleanly");
    }

    #[tokio::test]
    async fn rejects_zero_connections_before_discovery() {
        let (events, _) = mpsc::unbounded_channel();
        let mut config = TunnelConfig::new(
            TunnelCredentials { account_tag: "test".into(), tunnel_id: uuid::Uuid::from_u128(1), secret: vec![1] },
            Ingress::default(),
        );
        config.ha_connections = 0;
        assert!(matches!(run(config, events, CancellationToken::new()).await, Err(EdgeError::InvalidConfig(_))));
    }
}
