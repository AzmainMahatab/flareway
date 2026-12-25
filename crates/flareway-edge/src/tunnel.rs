//! Keeps a tunnel's high-availability connections up (`cloudflared` `supervisor/`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use flareway_protocol::ProtocolError;
use flareway_protocol::credentials::TunnelCredentials;

use crate::EdgeError;
use crate::connection::{Connector, Dial, identity_of_this_process};
use crate::discovery::{EdgeAddresses, EdgeEndpoint, IpFamily, IpVersion, discover};
use crate::ingress::Ingress;
use crate::tls::edge_client_config;

// Why: cloudflared keeps four connections spread over the two edge regions.
pub const DEFAULT_HA_CONNECTIONS: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Http2,
    Quic,
}

/// What an established connection to Cloudflare speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionProtocol {
    Http2,
    Quic,
    /// To a Durable Object, over port 443.
    WebSocket,
}

impl From<Protocol> for ConnectionProtocol {
    fn from(value: Protocol) -> Self {
        match value {
            Protocol::Http2 => Self::Http2,
            Protocol::Quic => Self::Quic,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProtocolMode {
    #[default]
    Auto,
    Http2,
    Quic,
}

impl ProtocolMode {
    /// Every protocol that a connection may end up with.
    pub(crate) const fn allowed(self) -> &'static [Protocol] {
        match self {
            Self::Auto => &[Protocol::Quic, Protocol::Http2],
            Self::Http2 => &[Protocol::Http2],
            Self::Quic => &[Protocol::Quic],
        }
    }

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
    Connected { conn_index: u8, location: String, edge: SocketAddr, protocol: ConnectionProtocol },
    Disconnected { conn_index: u8, error: String, retry_in: Duration },
    Unregistered { conn_index: u8 },
    Stopping,
}

#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub credentials: TunnelCredentials,
    pub ingress: Ingress,
    /// The tunnel's public hostname, which names it in audit events.
    pub hostname: Arc<str>,
    pub ha_connections: u8,
    pub ip_version: IpVersion,
    pub protocol: ProtocolMode,
    /// The edge to dial; `None` discovers Cloudflare's.
    pub edge: Option<EdgeEndpoint>,
}

impl TunnelConfig {
    #[must_use]
    pub fn new(credentials: TunnelCredentials, ingress: Ingress, hostname: impl Into<Arc<str>>) -> Self {
        Self {
            credentials,
            ingress,
            hostname: hostname.into(),
            ha_connections: DEFAULT_HA_CONNECTIONS,
            ip_version: IpVersion::Auto,
            protocol: ProtocolMode::Auto,
            edge: None,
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
    let extra_roots = config.edge.as_ref().map_or(&[][..], |edge| &edge.extra_roots);
    let active_quic = Arc::new(AtomicUsize::new(0));
    let connector = Arc::new(Connector {
        tls: edge_client_config(protocol, extra_roots)?,
        protocol,
        credentials: Arc::new(config.credentials),
        identity: Arc::new(identity_of_this_process()),
        ingress: Arc::new(config.ingress),
        hostname: config.hostname,
        active_quic: Arc::clone(&active_quic),
    });
    let fallback = if config.protocol == ProtocolMode::Auto {
        Some(Arc::new(Connector {
            tls: edge_client_config(Protocol::Http2, extra_roots)?,
            protocol: Protocol::Http2,
            credentials: Arc::clone(&connector.credentials),
            identity: Arc::clone(&connector.identity),
            ingress: Arc::clone(&connector.ingress),
            hostname: Arc::clone(&connector.hostname),
            active_quic: Arc::clone(&active_quic),
        }))
    } else {
        None
    };
    let fixed_edge = config.edge.map(|edge| edge.addresses);
    let stop = shutdown.child_token();
    let mut connections = JoinSet::new();
    for conn_index in 0..config.ha_connections {
        let keeper = Keeper {
            connector: Arc::clone(&connector),
            fallback: fallback.clone(),
            active_quic: Arc::clone(&active_quic),
            quic_endpoint: crate::quic_connection::EndpointSlot::default(),
            policy: DialPolicy::undiscovered(conn_index, config.protocol),
            ip_version: config.ip_version,
            fixed_edge: fixed_edge.clone(),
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
    active_quic: Arc<AtomicUsize>,
    quic_endpoint: crate::quic_connection::EndpointSlot,
    policy: DialPolicy,
    ip_version: IpVersion,
    fixed_edge: Option<EdgeAddresses>,
    conn_index: u8,
    events: mpsc::UnboundedSender<TunnelEvent>,
    stop: CancellationToken,
}

impl Keeper {
    async fn run(mut self) -> Result<(), EdgeError> {
        loop {
            if self.stop.is_cancelled() {
                return Ok(());
            }
            if self.policy.exhausted() {
                let discovered = tokio::select! {
                    biased;
                    () = self.stop.cancelled() => return Ok(()),
                    result = self.find_edge() => result,
                };
                match discovered {
                    Ok(edges) => self.policy.apply_discovery(edges),
                    Err(err) => {
                        let failures = self.policy.record_discovery_failure();
                        self.wait_to_retry(&err, failures).await;
                        continue;
                    }
                }
            }
            let dial = Dial {
                conn_index: self.conn_index,
                edge: self.policy.current(),
                previous_attempts: self.policy.previous_attempts(),
            };
            let end = self.connector.run(&dial, &mut self.quic_endpoint, &self.events, &self.stop).await;
            if self.stop.is_cancelled() {
                return Ok(());
            }
            let err = match end.result {
                Ok(()) => ProtocolError::EdgeClosed("the connection was replaced").into(),
                Err(err) if !err.is_retryable() => return Err(err),
                Err(err) => err,
            };
            let other_quic_active = self.active_quic.load(Ordering::Acquire) > 0;
            match self.policy.on_connection_end(end.registered, &err, other_quic_active) {
                NextAction::SwitchFamily { from, to } => {
                    info!(
                        conn_index = self.conn_index,
                        ?from,
                        ?to,
                        %err,
                        "edge IP family unavailable; trying alternate family"
                    );
                }
                NextAction::SwitchToHttp2 => {
                    warn!(conn_index = self.conn_index, %err, "QUIC unavailable; switching this connection to HTTP/2");
                    self.quic_endpoint.clear();
                    self.connector =
                        self.fallback.take().expect("invariant: SwitchToHttp2 only fires when fallback exists");
                    // Why: retry the same edge over TCP before changing addresses; the UDP path may be blocked.
                }
                NextAction::WaitRetry { failures } => self.wait_to_retry(&err, failures).await,
            }
        }
    }

    async fn find_edge(&self) -> Result<EdgeAddresses, EdgeError> {
        match &self.fixed_edge {
            Some(addresses) => Ok(addresses.clone()),
            None => discover(self.ip_version).await,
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
            | EdgeError::Protocol(ProtocolError::Io(_) | ProtocolError::EdgeClosed(_))
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FallbackStage {
    TryAlternateFamily,
    AlternateFamilyTried,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextAction {
    SwitchFamily { from: IpFamily, to: IpFamily },
    SwitchToHttp2,
    WaitRetry { failures: u32 },
}

/// Coordinates per-connection IP family fallback, QUIC-to-HTTP/2 fallback, backoff count and rediscovery.
struct DialPolicy {
    addresses: AddressCycle,
    has_protocol_fallback: bool,
    stage: FallbackStage,
    failures: u32,
}

impl DialPolicy {
    fn undiscovered(conn_index: u8, protocol_mode: ProtocolMode) -> Self {
        Self {
            addresses: AddressCycle::undiscovered(conn_index),
            has_protocol_fallback: protocol_mode == ProtocolMode::Auto,
            stage: FallbackStage::TryAlternateFamily,
            failures: 0,
        }
    }

    #[cfg(test)]
    fn with_edges(edges: EdgeAddresses, conn_index: u8, protocol_mode: ProtocolMode) -> Self {
        let mut policy = Self::undiscovered(conn_index, protocol_mode);
        policy.apply_discovery(edges);
        policy
    }

    fn current(&self) -> SocketAddr {
        self.addresses.current()
    }

    fn exhausted(&self) -> bool {
        self.addresses.exhausted()
    }

    fn previous_attempts(&self) -> u8 {
        u8::try_from(self.failures).unwrap_or(u8::MAX)
    }

    fn apply_discovery(&mut self, edges: EdgeAddresses) {
        self.addresses.apply(edges);
        self.stage = FallbackStage::TryAlternateFamily;
    }

    fn record_discovery_failure(&mut self) -> u32 {
        self.failures = self.failures.saturating_add(1);
        self.failures
    }

    fn on_connection_end(&mut self, registered: bool, err: &EdgeError, other_quic_active: bool) -> NextAction {
        if registered {
            // Why: once a connection has registered, keep its working family on reconnect until a fresh dial fails.
            self.failures = 1;
            self.stage = FallbackStage::TryAlternateFamily;
            self.addresses.failed_same_family(true);
            return NextAction::WaitRetry { failures: self.failures };
        }
        if should_fallback(err) {
            if self.stage == FallbackStage::TryAlternateFamily
                && let Some((from, to)) = self.addresses.switch_family()
            {
                self.stage = FallbackStage::AlternateFamilyTried;
                return NextAction::SwitchFamily { from, to };
            }
            // Why: when sibling HA connections are currently active on QUIC, keep this keeper on QUIC and rotate
            // edge addresses rather than permanently downgrading one connection on a single-IP glitch.
            if self.has_protocol_fallback && !other_quic_active {
                self.has_protocol_fallback = false;
                self.addresses.reset_for_protocol_fallback();
                self.stage = FallbackStage::TryAlternateFamily;
                return NextAction::SwitchToHttp2;
            }
            self.failures = self.failures.saturating_add(1);
            self.addresses.failed_transport();
            return NextAction::WaitRetry { failures: self.failures };
        }
        self.failures = self.failures.saturating_add(1);
        self.addresses.failed_same_family(false);
        NextAction::WaitRetry { failures: self.failures }
    }
}

/// Each keeper owns its address snapshot; healthy connections never block or restart for another keeper's DNS.
struct AddressCycle {
    // Why: a keeper starts without a snapshot so startup discovery failures take the same backoff-and-retry path as
    // later rediscovery, instead of ending the tunnel because the network was not up yet.
    edges: Option<EdgeAddresses>,
    conn_index: u8,
    active_family: IpFamily,
    v6_attempt: u32,
    v4_attempt: u32,
    failed_addresses: usize,
    failed_in_family: usize,
}

impl AddressCycle {
    fn undiscovered(conn_index: u8) -> Self {
        Self {
            edges: None,
            conn_index,
            active_family: IpFamily::V6,
            v6_attempt: 0,
            v4_attempt: 0,
            failed_addresses: 0,
            failed_in_family: 0,
        }
    }

    #[cfg(test)]
    fn new(edges: EdgeAddresses, conn_index: u8) -> Self {
        let mut cycle = Self::undiscovered(conn_index);
        cycle.apply(edges);
        cycle
    }

    fn attempt(&self, family: IpFamily) -> u32 {
        match family {
            IpFamily::V6 => self.v6_attempt,
            IpFamily::V4 => self.v4_attempt,
        }
    }

    fn advance_attempt(&mut self, family: IpFamily) {
        match family {
            IpFamily::V6 => self.v6_attempt = self.v6_attempt.wrapping_add(1),
            IpFamily::V4 => self.v4_attempt = self.v4_attempt.wrapping_add(1),
        }
    }

    /// # Panics
    /// If called before a successful [`Self::apply`]; the keeper refreshes whenever [`Self::exhausted`] holds.
    fn current(&self) -> SocketAddr {
        let edges = self.edges.as_ref().expect("invariant: exhausted cycles are refreshed before dialing");
        edges
            .pick_family(self.conn_index, self.active_family, self.attempt(self.active_family))
            .expect("invariant: active family always has at least one address in the current snapshot")
    }

    fn exhausted(&self) -> bool {
        self.edges.as_ref().is_none_or(|edges| self.failed_addresses >= edges.address_count(self.conn_index))
    }

    fn has_alternate_family(&self) -> bool {
        self.edges.as_ref().is_some_and(|edges| edges.has_family(self.conn_index, self.active_family.other()))
    }

    fn apply(&mut self, edges: EdgeAddresses) {
        self.active_family = edges.preferred_family(self.conn_index);
        self.edges = Some(edges);
        self.v6_attempt = 0;
        self.v4_attempt = 0;
        self.failed_addresses = 0;
        self.failed_in_family = 0;
    }

    fn switch_family(&mut self) -> Option<(IpFamily, IpFamily)> {
        if !self.has_alternate_family() {
            return None;
        }
        let old = self.active_family;
        let new = old.other();
        self.advance_attempt(old);
        self.failed_addresses = self.failed_addresses.saturating_add(1);
        self.failed_in_family = 0;
        self.active_family = new;
        Some((old, new))
    }

    fn reset_for_protocol_fallback(&mut self) {
        // Why: TCP retries the active family's current edge address first, without triggering premature rediscovery.
        self.failed_addresses = 0;
        self.failed_in_family = 0;
    }

    fn failed_transport(&mut self) {
        self.advance_attempt(self.active_family);
        self.failed_addresses = self.failed_addresses.saturating_add(1);
        self.failed_in_family = 0;
        if self.has_alternate_family() {
            self.active_family = self.active_family.other();
        }
    }

    fn failed_same_family(&mut self, registered: bool) {
        self.advance_attempt(self.active_family);
        if registered {
            // Why: a registered connection proves this address cycle works; only consecutive failed registrations exhaust it.
            self.failed_addresses = 0;
            self.failed_in_family = 0;
            return;
        }
        self.failed_addresses = self.failed_addresses.saturating_add(1);
        self.failed_in_family = self.failed_in_family.saturating_add(1);
        let family_len =
            self.edges.as_ref().map_or(0, |edges| edges.family_address_count(self.conn_index, self.active_family));
        if self.failed_in_family >= family_len && self.has_alternate_family() {
            self.active_family = self.active_family.other();
            self.failed_in_family = 0;
        }
    }

    #[cfg(test)]
    async fn refresh(
        &mut self,
        discovery: impl Future<Output = Result<EdgeAddresses, EdgeError>>,
    ) -> Result<(), EdgeError> {
        self.apply(discovery.await?);
        Ok(())
    }
}

/// The wait before the next dial: the edge's own hint when it gives one, otherwise `draw` (in `[0, 1)`) of the
/// exponential ceiling, so connections and connectors that failed together do not reconnect in lockstep.
fn retry_delay(err: &EdgeError, failures: u32, draw: f64) -> Duration {
    if let EdgeError::Protocol(ProtocolError::Registration { retry_after: Some(hint), .. }) = err {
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
            assert!(!should_fallback(&EdgeError::from(ProtocolError::Registration {
                cause: "Unauthorized: Tunnel not found".into(),
                retry_after: None,
                should_retry
            })));
        }
        assert!(!should_fallback(&ProtocolError::DuplicateConnection.into()));
        assert!(should_fallback(&EdgeError::Timeout("the edge QUIC handshake")));
        assert!(should_fallback(&EdgeError::Io(std::io::Error::new(
            std::io::ErrorKind::NetworkUnreachable,
            "UDP route"
        ))));
    }

    async fn assert_live_fallback_to_http2(
        edges: EdgeAddresses,
        connector: Arc<Connector>,
        fallback: Arc<Connector>,
        deadline: Duration,
    ) -> String {
        let stop = CancellationToken::new();
        let _cancel_on_exit = stop.clone().drop_guard();
        let (tx, mut events) = mpsc::unbounded_channel();
        let keeper = Keeper {
            connector,
            fallback: Some(fallback),
            active_quic: Arc::new(AtomicUsize::new(0)),
            quic_endpoint: crate::quic_connection::EndpointSlot::default(),
            policy: DialPolicy::with_edges(edges, 0, ProtocolMode::Auto),
            ip_version: IpVersion::V4,
            fixed_edge: None,
            conn_index: 0,
            events: tx,
            stop: stop.clone(),
        };
        let running = keeper.run();
        tokio::pin!(running);
        let (connected, location) = tokio::time::timeout(deadline, async {
            loop {
                tokio::select! {
                    result = &mut running => panic!("connector ended before fallback registration: {result:?}"),
                    event = events.recv() => {
                        if let Some(TunnelEvent::Connected { protocol, location, .. }) = event {
                            break (protocol, location);
                        }
                    }
                }
            }
        })
        .await
        .expect("fallback deadline");
        assert_eq!(connected, ConnectionProtocol::Http2);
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
        location
    }

    #[tokio::test]
    #[ignore = "uses real Cloudflare quick tunnel; injects an incompatible QUIC ALPN to verify HTTP/2 fallback"]
    async fn live_auto_fallback_after_quic_handshake_rejection() {
        let deadline = Duration::from_mins(2);
        let http = flareway_auth::http_client_builder().expect("TLS").timeout(deadline).build().expect("HTTP client");
        let quick = crate::quick::provision(&http, crate::quick::QUICK_TUNNEL_API, crate::quick::AuthMode::Public)
            .await
            .expect("quick tunnel");
        let edges = discover(IpVersion::V4).await.expect("edge discovery");
        let credentials = Arc::new(quick.credentials);
        let ingress = Arc::new(Ingress::default());
        let identity = Arc::new(identity_of_this_process());
        let mut tls = (*edge_client_config(Protocol::Quic, &[]).expect("TLS")).clone();
        tls.alpn_protocols = vec![b"flareway-test-incompatible".to_vec()];
        let active_quic = Arc::new(AtomicUsize::new(0));
        let connector = Arc::new(Connector {
            tls: Arc::new(tls),
            protocol: Protocol::Quic,
            credentials: Arc::clone(&credentials),
            identity: Arc::clone(&identity),
            ingress: Arc::clone(&ingress),
            hostname: "test".into(),
            active_quic: Arc::clone(&active_quic),
        });
        let fallback = Arc::new(Connector {
            tls: edge_client_config(Protocol::Http2, &[]).expect("TLS"),
            protocol: Protocol::Http2,
            credentials,
            identity,
            ingress,
            hostname: "test".into(),
            active_quic,
        });
        let _location = assert_live_fallback_to_http2(edges, connector, fallback, deadline).await;
    }

    async fn bind_udp_drop_tcp_relay_pair() -> (tokio::net::UdpSocket, tokio::net::TcpListener, SocketAddr) {
        for _ in 0..32 {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind UDP blackhole");
            let addr = udp.local_addr().expect("UDP local addr");
            if let Ok(tcp) = tokio::net::TcpListener::bind(addr).await {
                return (udp, tcp, addr);
            }
        }
        panic!("could not bind matching loopback UDP and TCP port");
    }

    #[tokio::test]
    #[ignore = "uses real Cloudflare quick tunnel; silently drops all UDP packets to verify HTTP/2 fallback"]
    async fn live_auto_fallback_after_udp_packet_drop() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Instant;

        let deadline = Duration::from_mins(2);
        let http = flareway_auth::http_client_builder().expect("TLS").timeout(deadline).build().expect("HTTP client");
        let quick = crate::quick::provision(&http, crate::quick::QUICK_TUNNEL_API, crate::quick::AuthMode::Public)
            .await
            .expect("quick tunnel");
        let discovered = discover(IpVersion::V4).await.expect("edge discovery");
        let real_edge = discovered.pick_family(0, IpFamily::V4, 0).expect("IPv4 edge address");

        let (udp_blackhole, tcp_listener, proxy_addr) = bind_udp_drop_tcp_relay_pair().await;
        let relay_stop = CancellationToken::new();
        let _relay_guard = relay_stop.clone().drop_guard();
        let dropped_packets = Arc::new(AtomicUsize::new(0));

        // Why: receive and silently discard every QUIC Initial UDP datagram (no ICMP or TLS alert)
        // to reproduce a firewall dropping UDP 7844, while forwarding TCP on the same address to the real edge.
        let udp_stop = relay_stop.clone();
        let udp_counter = Arc::clone(&dropped_packets);
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                tokio::select! {
                    () = udp_stop.cancelled() => break,
                    received = udp_blackhole.recv_from(&mut buf) => {
                        if let Ok((len, _)) = received && len >= 1200 {
                            udp_counter.fetch_add(1, Ordering::Release);
                        }
                    }
                }
            }
        });

        let tcp_stop = relay_stop.clone();
        let tcp_task = tokio::spawn(async move {
            let mut relays = JoinSet::new();
            loop {
                tokio::select! {
                    () = tcp_stop.cancelled() => break,
                    accepted = tcp_listener.accept() => {
                        let Ok((mut inbound, _)) = accepted else { break };
                        relays.spawn(async move {
                            if let Ok(mut outbound) = tokio::net::TcpStream::connect(real_edge).await {
                                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                            }
                        });
                    }
                }
            }
            relays.abort_all();
            while relays.join_next().await.is_some() {}
        });

        let proxy_edges = EdgeAddresses::new(vec![crate::discovery::Region {
            name: "udp-drop-relay".into(),
            addrs: vec![proxy_addr],
        }])
        .expect("proxy edges");
        let credentials = Arc::new(quick.credentials);
        let ingress = Arc::new(Ingress::default());
        let identity = Arc::new(identity_of_this_process());
        let active_quic = Arc::new(AtomicUsize::new(0));
        let connector = Arc::new(Connector {
            tls: edge_client_config(Protocol::Quic, &[]).expect("TLS"),
            protocol: Protocol::Quic,
            credentials: Arc::clone(&credentials),
            identity: Arc::clone(&identity),
            ingress: Arc::clone(&ingress),
            hostname: "test".into(),
            active_quic: Arc::clone(&active_quic),
        });
        let fallback = Arc::new(Connector {
            tls: edge_client_config(Protocol::Http2, &[]).expect("TLS"),
            protocol: Protocol::Http2,
            credentials,
            identity,
            ingress,
            hostname: "test".into(),
            active_quic,
        });

        let started = Instant::now();
        let location = assert_live_fallback_to_http2(proxy_edges, connector, fallback, deadline).await;
        let elapsed = started.elapsed();

        relay_stop.cancel();
        udp_task.await.expect("udp task joined");
        tcp_task.await.expect("tcp task joined");

        let dropped = dropped_packets.load(Ordering::Acquire);
        assert!(dropped >= 1, "expected at least one dropped QUIC Initial packet, got {dropped}");
        assert!(
            elapsed >= Duration::from_secs(4),
            "expected silent UDP timeout before HTTP/2 fallback, elapsed={elapsed:?}"
        );
        if let Ok(report_path) = std::env::var("FLAREWAY_UDP_DROP_REPORT") {
            let report = serde_json::json!({
                "dropped_udp_packets": dropped,
                "fallback_elapsed_ms": elapsed.as_millis(),
                "location": location,
                "real_edge": real_edge.to_string(),
            });
            std::fs::write(&report_path, serde_json::to_string_pretty(&report).expect("json"))
                .expect("write UDP drop report");
        }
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
        let refusal = EdgeError::from(ProtocolError::Registration {
            cause: "busy".into(),
            retry_after: Some(Duration::from_secs(9)),
            should_retry: true,
        });
        assert_eq!(retry_delay(&refusal, 1, 0.0), Duration::from_secs(9));
    }

    fn edges(octets: &[u8]) -> EdgeAddresses {
        EdgeAddresses::new(vec![crate::discovery::Region {
            name: "test".into(),
            addrs: octets.iter().map(|octet| SocketAddr::from(([127, 0, 0, *octet], 7844))).collect(),
        }])
        .expect("addresses")
    }

    fn dual_edges(v6_tails: &[u16], v4_octets: &[u8]) -> EdgeAddresses {
        let mut addrs: Vec<SocketAddr> = v6_tails
            .iter()
            .map(|tail| {
                SocketAddr::new(
                    std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, *tail)),
                    7844,
                )
            })
            .collect();
        addrs.extend(v4_octets.iter().map(|octet| SocketAddr::from(([198, 41, 192, *octet], 7844))));
        EdgeAddresses::new(vec![crate::discovery::Region { name: "test".into(), addrs }]).expect("dual-stack")
    }

    fn unreachable() -> EdgeError {
        EdgeError::Io(std::io::Error::new(std::io::ErrorKind::NetworkUnreachable, "no route"))
    }

    #[tokio::test]
    async fn rediscovers_after_every_assigned_address_failed_and_uses_the_new_addresses() {
        let mut cycle = AddressCycle::new(edges(&[1, 2]), 0);
        cycle.failed_same_family(false);
        assert!(!cycle.exhausted());
        assert_eq!(cycle.current(), "127.0.0.2:7844".parse().expect("address"));
        cycle.failed_same_family(false);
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
        cycle.failed_same_family(false);
        let outcome = cycle.refresh(async { Err(EdgeError::NoEdgeAddresses) }).await;
        assert!(matches!(outcome, Err(EdgeError::NoEdgeAddresses)));
        assert!(cycle.exhausted());
        assert_eq!(cycle.current(), "127.0.0.1:7844".parse().expect("address"));
    }

    #[test]
    fn successful_registration_restarts_the_address_failure_cycle() {
        let mut cycle = AddressCycle::new(edges(&[1, 2]), 0);
        cycle.failed_same_family(false);
        cycle.failed_same_family(true);
        cycle.failed_same_family(false);
        assert!(!cycle.exhausted());
        cycle.failed_same_family(false);
        assert!(cycle.exhausted());
    }

    #[test]
    fn dual_stack_ipv4_only_host_switches_to_ipv4_without_losing_quic_or_bouncing_back() {
        let mut policy = DialPolicy::with_edges(dual_edges(&[1, 2], &[10, 20]), 0, ProtocolMode::Auto);
        assert_eq!(policy.current(), "[2606:4700::1]:7844".parse().expect("v6_0"));

        assert_eq!(
            policy.on_connection_end(false, &unreachable(), false),
            NextAction::SwitchFamily { from: IpFamily::V6, to: IpFamily::V4 }
        );
        assert_eq!(policy.current(), "198.41.192.10:7844".parse().expect("v4_0"));
        assert!(!policy.exhausted());

        // After IPv4 registers, a later disconnect reconnects on IPv4 rather than retrying unreachable IPv6.
        assert_eq!(
            policy.on_connection_end(true, &EdgeError::Timeout("idle"), false),
            NextAction::WaitRetry { failures: 1 }
        );
        assert_eq!(policy.current(), "198.41.192.20:7844".parse().expect("v4_1"));
    }

    #[test]
    fn dual_stack_ipv4_host_with_blocked_udp_switches_family_then_falls_back_to_http2_on_ipv4() {
        let mut policy = DialPolicy::with_edges(dual_edges(&[1], &[10]), 0, ProtocolMode::Auto);
        assert_eq!(
            policy.on_connection_end(false, &unreachable(), false),
            NextAction::SwitchFamily { from: IpFamily::V6, to: IpFamily::V4 }
        );
        assert_eq!(policy.current(), "198.41.192.10:7844".parse().expect("v4_0"));

        assert_eq!(
            policy.on_connection_end(false, &EdgeError::Timeout("QUIC blocked"), false),
            NextAction::SwitchToHttp2
        );
        assert_eq!(policy.current(), "198.41.192.10:7844".parse().expect("same v4 edge over TCP"));
    }

    #[test]
    fn dual_stack_ipv6_only_host_with_blocked_udp_reaches_ipv6_http2_without_premature_rediscovery() {
        let mut policy = DialPolicy::with_edges(dual_edges(&[1], &[10]), 0, ProtocolMode::Auto);
        assert_eq!(policy.current(), "[2606:4700::1]:7844".parse().expect("v6_0"));

        assert_eq!(
            policy.on_connection_end(false, &EdgeError::Timeout("QUIC blocked"), false),
            NextAction::SwitchFamily { from: IpFamily::V6, to: IpFamily::V4 }
        );
        assert_eq!(policy.current(), "198.41.192.10:7844".parse().expect("v4_0"));
        assert!(!policy.exhausted());

        assert_eq!(policy.on_connection_end(false, &unreachable(), false), NextAction::SwitchToHttp2);
        assert_eq!(policy.current(), "198.41.192.10:7844".parse().expect("v4_0"));
        assert!(!policy.exhausted());

        assert_eq!(
            policy.on_connection_end(false, &unreachable(), false),
            NextAction::SwitchFamily { from: IpFamily::V4, to: IpFamily::V6 }
        );
        assert_eq!(policy.current(), "[2606:4700::1]:7844".parse().expect("v6_0 over HTTP/2"));
        assert!(!policy.exhausted());
    }

    #[test]
    fn single_family_auto_switches_directly_to_http2_on_first_transport_error() {
        let mut policy = DialPolicy::with_edges(edges(&[1, 2]), 0, ProtocolMode::Auto);
        assert_eq!(
            policy.on_connection_end(false, &EdgeError::Timeout("QUIC blocked"), false),
            NextAction::SwitchToHttp2
        );
        assert_eq!(policy.current(), "127.0.0.1:7844".parse().expect("same address"));
    }

    #[test]
    fn active_quic_sibling_prevents_single_connection_downgrade_until_all_quic_drop() {
        let mut policy = DialPolicy::with_edges(edges(&[1, 2]), 0, ProtocolMode::Auto);
        // While another HA connection is active on QUIC, a single-edge timeout rotates IP on QUIC instead of downgrading.
        assert_eq!(
            policy.on_connection_end(false, &EdgeError::Timeout("transient edge drop"), true),
            NextAction::WaitRetry { failures: 1 }
        );
        assert_eq!(policy.current(), "127.0.0.2:7844".parse().expect("rotated on QUIC"));

        // Once no sibling is active on QUIC (e.g. network roamed behind a UDP firewall), HTTP/2 fallback fires.
        assert_eq!(
            policy.on_connection_end(false, &EdgeError::Timeout("UDP blocked"), false),
            NextAction::SwitchToHttp2
        );
        assert_eq!(policy.current(), "127.0.0.2:7844".parse().expect("same edge over HTTP/2"));
    }

    #[test]
    fn network_roam_after_registration_switches_to_alternate_family_on_pre_registration_failure() {
        let mut policy = DialPolicy::with_edges(dual_edges(&[1, 2], &[10, 20]), 0, ProtocolMode::Quic);
        assert_eq!(
            policy.on_connection_end(false, &unreachable(), false),
            NextAction::SwitchFamily { from: IpFamily::V6, to: IpFamily::V4 }
        );
        assert_eq!(
            policy.on_connection_end(true, &EdgeError::Timeout("dropped"), false),
            NextAction::WaitRetry { failures: 1 }
        );
        assert_eq!(policy.current(), "198.41.192.20:7844".parse().expect("v4_1"));

        // Host roamed off IPv4: pre-registration dial fails and switches straight back to IPv6.
        assert_eq!(
            policy.on_connection_end(false, &unreachable(), false),
            NextAction::SwitchFamily { from: IpFamily::V4, to: IpFamily::V6 }
        );
        assert_eq!(policy.current(), "[2606:4700::2]:7844".parse().expect("v6_1"));
    }

    #[test]
    fn non_transport_errors_never_switch_protocol_and_rotate_across_families_after_exhausting_one() {
        let mut policy = DialPolicy::with_edges(dual_edges(&[1, 2], &[10]), 0, ProtocolMode::Auto);
        assert_eq!(
            policy.on_connection_end(false, &ProtocolError::DuplicateConnection.into(), false),
            NextAction::WaitRetry { failures: 1 }
        );
        assert_eq!(policy.current(), "[2606:4700::2]:7844".parse().expect("v6_1"));
        let refusal = EdgeError::from(ProtocolError::Registration {
            cause: "busy".into(),
            retry_after: None,
            should_retry: true,
        });
        assert_eq!(policy.on_connection_end(false, &refusal, false), NextAction::WaitRetry { failures: 2 });
        assert_eq!(policy.current(), "198.41.192.10:7844".parse().expect("v4_0 after v6 exhausted"));
        assert!(!policy.exhausted());
        assert_eq!(policy.on_connection_end(false, &refusal, false), NextAction::WaitRetry { failures: 3 });
        assert!(policy.exhausted());
    }

    #[test]
    fn all_addresses_failing_advances_backoff_alternates_families_and_exhausts_without_spinning() {
        let mut policy = DialPolicy::with_edges(dual_edges(&[1], &[10]), 0, ProtocolMode::Quic);
        assert_eq!(
            policy.on_connection_end(false, &unreachable(), false),
            NextAction::SwitchFamily { from: IpFamily::V6, to: IpFamily::V4 }
        );
        assert!(!policy.exhausted());
        assert_eq!(policy.on_connection_end(false, &unreachable(), false), NextAction::WaitRetry { failures: 1 });
        assert!(policy.exhausted());
    }

    #[tokio::test]
    async fn an_already_cancelled_tunnel_exits_cleanly() {
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let (events, _) = mpsc::unbounded_channel();
        let config = TunnelConfig::new(
            TunnelCredentials { account_tag: "test".into(), tunnel_id: uuid::Uuid::from_u128(1), secret: vec![1] },
            Ingress::default().fallback(crate::service::Service::Status(http::StatusCode::NO_CONTENT)),
            "test",
        );
        run(config, events, shutdown).await.expect("cancelled cleanly");
    }

    #[tokio::test]
    async fn rejects_zero_connections_before_discovery() {
        let (events, _) = mpsc::unbounded_channel();
        let mut config = TunnelConfig::new(
            TunnelCredentials { account_tag: "test".into(), tunnel_id: uuid::Uuid::from_u128(1), secret: vec![1] },
            Ingress::default(),
            "test",
        );
        config.ha_connections = 0;
        assert!(matches!(run(config, events, CancellationToken::new()).await, Err(EdgeError::InvalidConfig(_))));
    }
}
