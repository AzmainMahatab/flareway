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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Http2,
    Quic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProtocolMode {
    #[default]
    Auto,
    Http2,
    Quic,
}

impl ProtocolMode {
    fn initial(self) -> Protocol {
        match self {
            Self::Http2 => Protocol::Http2,
            Self::Auto | Self::Quic => Protocol::Quic,
        }
    }
}

// Why: cloudflared's reconnect backoff starts at 1 s and doubles over 5 retries (32 s ceiling); like its
// `cloudflare/backoff` strategy, the actual wait is drawn uniformly below that ceiling (full jitter).
const BACKOFF_BASE: Duration = Duration::from_secs(1);
const BACKOFF_MAX_DOUBLINGS: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelEvent {
    Connected { conn_index: u8, location: String, edge: SocketAddr, protocol: Protocol },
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
    pub protocol: ProtocolMode,
}

impl TunnelConfig {
    #[must_use]
    pub fn new(credentials: TunnelCredentials, ingress: Ingress) -> Self {
        Self {
            credentials,
            ingress,
            ha_connections: DEFAULT_HA_CONNECTIONS,
            ip_version: IpVersion::V4,
            protocol: ProtocolMode::Auto,
        }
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
    let protocol = config.protocol.initial();
    let connector = Arc::new(Connector {
        tls: edge_client_config(protocol),
        protocol,
        credentials: Arc::new(config.credentials),
        identity: Arc::new(ClientIdentity::for_this_process(protocol)),
        ingress: Arc::new(config.ingress),
    });
    let fallback = (config.protocol == ProtocolMode::Auto).then(|| {
        let mut identity = (*connector.identity).clone();
        identity.protocol = Protocol::Http2;
        Arc::new(Connector {
            tls: edge_client_config(Protocol::Http2),
            protocol: Protocol::Http2,
            credentials: Arc::clone(&connector.credentials),
            identity: Arc::new(identity),
            ingress: Arc::clone(&connector.ingress),
        })
    });
    let stop = shutdown.child_token();
    let mut connections = JoinSet::new();
    for conn_index in 0..config.ha_connections {
        let keeper = Keeper {
            connector: Arc::clone(&connector),
            fallback: fallback.clone(),
            addresses: AddressCycle::undiscovered(conn_index),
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
    fallback: Option<Arc<Connector>>,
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
            if should_fallback(&err)
                && let Some(fallback) = self.fallback.take()
            {
                warn!(conn_index = self.conn_index, %err, "QUIC unavailable; switching this connection to HTTP/2");
                self.connector = fallback;
                // Why: retry the same edge over TCP before changing addresses; the UDP path may be blocked.
                continue;
            }
            if end.registered {
                failures = 0;
            }
            failures = failures.saturating_add(1);
            self.addresses.failed(end.registered);
            self.wait_to_retry(&err, failures).await;
        }
    }

    async fn wait_to_retry(&self, err: &EdgeError, failures: u32) {
        let retry_in = retry_delay(err, failures, fastrand::f64());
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

fn should_fallback(error: &EdgeError) -> bool {
    matches!(
        error,
        EdgeError::Io(_)
            | EdgeError::QuicConnection(_)
            | EdgeError::QuicConnect(_)
            | EdgeError::Timeout(_)
            | EdgeError::EdgeClosed(_)
    )
}

/// Each keeper owns its address snapshot; healthy connections never block or restart for another keeper's DNS.
struct AddressCycle {
    // Why: a keeper starts without a snapshot so startup discovery failures take the same backoff-and-retry path as
    // later rediscovery, instead of ending the tunnel because the network was not up yet.
    edges: Option<EdgeAddresses>,
    conn_index: u8,
    attempt: u32,
    failed_addresses: usize,
}

impl AddressCycle {
    fn undiscovered(conn_index: u8) -> Self {
        Self { edges: None, conn_index, attempt: 0, failed_addresses: 0 }
    }

    #[cfg(test)]
    fn new(edges: EdgeAddresses, conn_index: u8) -> Self {
        Self { edges: Some(edges), ..Self::undiscovered(conn_index) }
    }

    /// # Panics
    /// If called before a successful [`Self::refresh`]; the keeper refreshes whenever [`Self::exhausted`] holds.
    fn current(&self) -> SocketAddr {
        self.edges
            .as_ref()
            .expect("invariant: exhausted cycles are refreshed before dialing")
            .pick(self.conn_index, self.attempt)
    }

    fn exhausted(&self) -> bool {
        self.edges.as_ref().is_none_or(|edges| self.failed_addresses >= edges.address_count(self.conn_index))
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
        self.edges = Some(discovery.await?);
        self.attempt = 0;
        self.failed_addresses = 0;
        Ok(())
    }
}

/// The wait before the next dial: the edge's own hint when it gives one, otherwise `draw` (in `[0, 1)`) of the
/// exponential ceiling, so connections and connectors that failed together do not reconnect in lockstep.
fn retry_delay(err: &EdgeError, failures: u32, draw: f64) -> Duration {
    if let EdgeError::Registration { retry_after: Some(hint), .. } = err {
        return *hint;
    }
    backoff_ceiling(failures).mul_f64(draw)
}

fn backoff_ceiling(failures: u32) -> Duration {
    BACKOFF_BASE * 2u32.pow(failures.saturating_sub(1).min(BACKOFF_MAX_DOUBLINGS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_starts_with_quic_and_registration_refusals_never_trigger_fallback() {
        assert_eq!(ProtocolMode::default().initial(), Protocol::Quic);
        assert_eq!(ProtocolMode::Quic.initial(), Protocol::Quic);
        assert_eq!(ProtocolMode::Http2.initial(), Protocol::Http2);
        for should_retry in [true, false] {
            assert!(!should_fallback(&EdgeError::Registration {
                cause: "Unauthorized: Tunnel not found".into(),
                retry_after: None,
                should_retry
            }));
        }
        assert!(should_fallback(&EdgeError::Timeout("the edge QUIC handshake")));
        assert!(should_fallback(&EdgeError::Io(std::io::Error::new(
            std::io::ErrorKind::NetworkUnreachable,
            "UDP route"
        ))));
    }

    #[tokio::test]
    #[ignore = "uses real Cloudflare quick tunnel; injects an incompatible QUIC ALPN to verify HTTP/2 fallback"]
    async fn live_auto_fallback_after_quic_handshake_rejection() {
        let deadline = Duration::from_secs(120);
        let http = reqwest::Client::builder().timeout(deadline).build().expect("HTTP client");
        let quick = crate::quick::provision(&http, crate::quick::AuthMode::Public).await.expect("quick tunnel");
        let edges = discover(IpVersion::V4).await.expect("edge discovery");
        let credentials = Arc::new(quick.credentials);
        let ingress = Arc::new(Ingress::default());
        let identity = ClientIdentity::for_this_process(Protocol::Quic);
        let mut h2_identity = identity.clone();
        h2_identity.protocol = Protocol::Http2;
        let mut tls = (*edge_client_config(Protocol::Quic)).clone();
        tls.alpn_protocols = vec![b"flareway-test-incompatible".to_vec()];
        let connector = Arc::new(Connector {
            tls: Arc::new(tls),
            protocol: Protocol::Quic,
            credentials: Arc::clone(&credentials),
            identity: Arc::new(identity),
            ingress: Arc::clone(&ingress),
        });
        let fallback = Arc::new(Connector {
            tls: edge_client_config(Protocol::Http2),
            protocol: Protocol::Http2,
            credentials,
            identity: Arc::new(h2_identity),
            ingress,
        });
        let stop = CancellationToken::new();
        let _cancel_on_exit = stop.clone().drop_guard();
        let (tx, mut events) = mpsc::unbounded_channel();
        let keeper = Keeper {
            connector,
            fallback: Some(fallback),
            addresses: AddressCycle::new(edges, 0),
            ip_version: IpVersion::V4,
            conn_index: 0,
            events: tx,
            stop: stop.clone(),
        };
        let running = keeper.run();
        tokio::pin!(running);
        let connected = tokio::time::timeout(deadline, async {
            loop {
                tokio::select! {
                    result = &mut running => panic!("connector ended before fallback registration: {result:?}"),
                    event = events.recv() => {
                        if let Some(TunnelEvent::Connected { protocol, .. }) = event { break protocol }
                    }
                }
            }
        })
        .await
        .expect("fallback deadline");
        assert_eq!(connected, Protocol::Http2);
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(45), running)
            .await
            .expect("shutdown deadline")
            .expect("clean shutdown");
        let mut unregistered = false;
        while let Ok(event) = events.try_recv() {
            unregistered |= matches!(event, TunnelEvent::Unregistered { .. });
        }
        assert!(unregistered);
    }

    #[test]
    fn backs_off_exponentially_up_to_the_ceiling_with_full_jitter() {
        let ceilings: Vec<u64> = (1..=8).map(|f| backoff_ceiling(f).as_secs()).collect();
        assert_eq!(ceilings, [1, 2, 4, 8, 16, 32, 32, 32]);
        let io = EdgeError::Timeout("test");
        assert_eq!(retry_delay(&io, 3, 0.0), Duration::ZERO);
        assert_eq!(retry_delay(&io, 3, 0.5), Duration::from_secs(2));
        assert_eq!(retry_delay(&io, 9, 0.25), Duration::from_secs(8));
        let mut draws = fastrand::Rng::with_seed(7);
        for failures in 1..=8 {
            assert!(retry_delay(&io, failures, draws.f64()) < backoff_ceiling(failures));
        }
    }

    #[test]
    fn honours_the_edge_retry_hint() {
        let refusal = EdgeError::Registration {
            cause: "busy".into(),
            retry_after: Some(Duration::from_secs(9)),
            should_retry: true,
        };
        assert_eq!(retry_delay(&refusal, 1, 0.0), Duration::from_secs(9));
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
    async fn startup_discovery_failure_is_retried_like_rediscovery() {
        let mut cycle = AddressCycle::undiscovered(1);
        assert!(cycle.exhausted());
        assert!(cycle.refresh(async { Err(EdgeError::NoEdgeAddresses) }).await.is_err());
        assert!(cycle.exhausted());
        cycle.refresh(async { Ok(edges(&[5, 6])) }).await.expect("network came up");
        assert!(!cycle.exhausted());
        assert_eq!(cycle.current(), "127.0.0.6:7844".parse().expect("address"));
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
