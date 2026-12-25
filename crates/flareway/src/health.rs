//! Pure, deterministic tunnel health state machine and reactive watch handle.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use flareway_edge::discovery::IpVersion;
use flareway_edge::tunnel::{ConnectionProtocol, DEFAULT_HA_CONNECTIONS, ProtocolMode, TunnelEvent};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::transport::EdgeTransport;

const HEALTH_SNAPSHOT_VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthMode {
    Serve,
    Quick,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthPhase {
    Starting,
    Connecting,
    Publishing,
    Ready,
    Degraded,
    Stopping,
    Stopped,
}

impl HealthPhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Connecting => "connecting",
            Self::Publishing => "publishing",
            Self::Ready => "ready",
            Self::Degraded => "degraded",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Connecting,
    Connected,
    Disconnected,
    Unregistered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveProtocol {
    Quic,
    Http2,
    #[serde(rename = "websocket")]
    WebSocket,
}

impl From<ConnectionProtocol> for ActiveProtocol {
    fn from(value: ConnectionProtocol) -> Self {
        match value {
            ConnectionProtocol::Quic => Self::Quic,
            ConnectionProtocol::Http2 => Self::Http2,
            ConnectionProtocol::WebSocket => Self::WebSocket,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolSummary {
    Quic,
    Http2,
    #[serde(rename = "websocket")]
    WebSocket,
    Mixed,
}

impl From<ActiveProtocol> for ProtocolSummary {
    fn from(value: ActiveProtocol) -> Self {
        match value {
            ActiveProtocol::Quic => Self::Quic,
            ActiveProtocol::Http2 => Self::Http2,
            ActiveProtocol::WebSocket => Self::WebSocket,
        }
    }
}

impl ProtocolSummary {
    /// The protocol that all of `active` share, if there are any.
    fn of(mut active: impl Iterator<Item = ActiveProtocol>) -> Option<Self> {
        let first = active.next()?;
        Some(if active.all(|protocol| protocol == first) { first.into() } else { Self::Mixed })
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quic => "quic",
            Self::Http2 => "http2",
            Self::WebSocket => "websocket",
            Self::Mixed => "mixed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionStatus {
    pub index: u8,
    pub state: ConnectionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<ActiveProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_in_ms: Option<u64>,
}

impl ConnectionStatus {
    const fn connecting(index: u8) -> Self {
        Self {
            index,
            state: ConnectionState::Connecting,
            protocol: None,
            location: None,
            edge: None,
            last_error: None,
            retry_in_ms: None,
        }
    }

    fn reset_connecting(&mut self) {
        self.state = ConnectionState::Connecting;
        self.protocol = None;
        self.location = None;
        self.edge = None;
        self.last_error = None;
        self.retry_in_ms = None;
    }

    fn clear_active(&mut self) {
        self.protocol = None;
        self.location = None;
        self.edge = None;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthSnapshot {
    pub version: u8,
    pub pid: u32,
    pub mode: HealthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    pub ready: bool,
    pub phase: HealthPhase,
    pub configured_protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<ProtocolSummary>,
    pub configured_ip_version: String,
    pub expected_connections: u8,
    pub connected_connections: u8,
    pub connections: Vec<ConnectionStatus>,
    pub started_at_unix: u64,
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone)]
pub struct HealthMeta {
    pub mode: HealthMode,
    pub name: Option<String>,
    pub public_url: Option<String>,
    pub transport: EdgeTransport,
    pub expected_connections: u8,
}

impl HealthMeta {
    #[must_use]
    pub fn serve(name: impl Into<String>, transport: EdgeTransport) -> Self {
        Self {
            mode: HealthMode::Serve,
            name: Some(name.into()),
            public_url: None,
            transport,
            expected_connections: DEFAULT_HA_CONNECTIONS,
        }
    }

    #[must_use]
    pub const fn quick(transport: EdgeTransport) -> Self {
        Self {
            mode: HealthMode::Quick,
            name: None,
            public_url: None,
            transport,
            expected_connections: DEFAULT_HA_CONNECTIONS,
        }
    }
}

const fn configured_protocol_name(mode: ProtocolMode) -> &'static str {
    match mode {
        ProtocolMode::Auto => "auto",
        ProtocolMode::Quic => "quic",
        ProtocolMode::Http2 => "http2",
    }
}

const fn configured_ip_version_name(version: IpVersion) -> &'static str {
    match version {
        IpVersion::Auto => "auto",
        IpVersion::V4 => "4",
        IpVersion::V6 => "6",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrackerStage {
    Starting,
    Connecting,
    Published,
    Stopping,
    Stopped,
}

/// Pure, deterministic health state machine independent of sockets or filesystem writes.
pub struct HealthTracker {
    stage: TrackerStage,
    snapshot: HealthSnapshot,
}

impl HealthTracker {
    #[must_use]
    pub fn new(meta: HealthMeta, now_unix: u64) -> Self {
        let connections = (0..meta.expected_connections).map(ConnectionStatus::connecting).collect();
        let snapshot = HealthSnapshot {
            version: HEALTH_SNAPSHOT_VERSION,
            pid: std::process::id(),
            mode: meta.mode,
            name: meta.name,
            public_url: meta.public_url,
            ready: false,
            phase: HealthPhase::Starting,
            configured_protocol: configured_protocol_name(meta.transport.protocol).to_owned(),
            protocol: None,
            configured_ip_version: configured_ip_version_name(meta.transport.ip_version).to_owned(),
            expected_connections: meta.expected_connections,
            connected_connections: 0,
            connections,
            started_at_unix: now_unix,
            updated_at_unix: now_unix,
        };
        let mut tracker = Self { stage: TrackerStage::Starting, snapshot };
        tracker.recompute(now_unix);
        tracker
    }

    #[must_use]
    pub const fn snapshot(&self) -> &HealthSnapshot {
        &self.snapshot
    }

    pub fn set_public_url(&mut self, url: String, now_unix: u64) {
        self.snapshot.public_url = Some(url);
        self.recompute(now_unix);
    }

    /// Sets how many connections the tunnel keeps when all is well.
    pub fn expect_connections(&mut self, count: u8, now_unix: u64) {
        self.snapshot.expected_connections = count;
        self.snapshot.connections.retain(|conn| conn.index < count);
        for index in 0..count {
            self.ensure_slot(index);
        }
        self.recompute(now_unix);
    }

    pub fn mark_connecting(&mut self, now_unix: u64) {
        if self.stage == TrackerStage::Starting {
            self.stage = TrackerStage::Connecting;
        }
        self.recompute(now_unix);
    }

    pub fn reset_for_reconnect(&mut self, now_unix: u64) {
        if !matches!(self.stage, TrackerStage::Stopping | TrackerStage::Stopped) {
            self.stage = TrackerStage::Connecting;
            for conn in &mut self.snapshot.connections {
                conn.reset_connecting();
            }
        }
        self.recompute(now_unix);
    }

    pub fn on_tunnel_event(&mut self, event: &TunnelEvent, now_unix: u64) {
        match event {
            TunnelEvent::Connected { conn_index, location, edge, protocol } => {
                if self.stage == TrackerStage::Starting {
                    self.stage = TrackerStage::Connecting;
                }
                let slot = self.ensure_slot(*conn_index);
                slot.state = ConnectionState::Connected;
                slot.protocol = Some((*protocol).into());
                slot.location = Some(location.clone());
                slot.edge = Some(edge.to_string());
                slot.last_error = None;
                slot.retry_in_ms = None;
            }
            TunnelEvent::Disconnected { conn_index, error, retry_in } => {
                let slot = self.ensure_slot(*conn_index);
                slot.state = ConnectionState::Disconnected;
                slot.clear_active();
                slot.last_error = Some(error.clone());
                slot.retry_in_ms = Some(u64::try_from(retry_in.as_millis()).unwrap_or(u64::MAX));
            }
            TunnelEvent::Unregistered { conn_index } => {
                let slot = self.ensure_slot(*conn_index);
                slot.state = ConnectionState::Unregistered;
                slot.clear_active();
                slot.last_error = None;
                slot.retry_in_ms = None;
            }
            TunnelEvent::Stopping => {
                if self.stage != TrackerStage::Stopped {
                    self.stage = TrackerStage::Stopping;
                }
            }
        }
        self.recompute(now_unix);
    }

    pub fn mark_published(&mut self, now_unix: u64) {
        if matches!(self.stage, TrackerStage::Starting | TrackerStage::Connecting) {
            self.stage = TrackerStage::Published;
        }
        self.recompute(now_unix);
    }

    pub fn mark_stopping(&mut self, now_unix: u64) {
        if self.stage != TrackerStage::Stopped {
            self.stage = TrackerStage::Stopping;
        }
        self.recompute(now_unix);
    }

    pub fn mark_stopped(&mut self, now_unix: u64) {
        self.stage = TrackerStage::Stopped;
        for conn in &mut self.snapshot.connections {
            if conn.state == ConnectionState::Connected {
                conn.state = ConnectionState::Unregistered;
            }
            conn.clear_active();
        }
        self.recompute(now_unix);
    }

    fn ensure_slot(&mut self, conn_index: u8) -> &mut ConnectionStatus {
        if let Some(pos) = self.snapshot.connections.iter().position(|c| c.index == conn_index) {
            return &mut self.snapshot.connections[pos];
        }
        self.snapshot.connections.push(ConnectionStatus::connecting(conn_index));
        self.snapshot.connections.sort_by_key(|c| c.index);
        let pos = self
            .snapshot
            .connections
            .iter()
            .position(|c| c.index == conn_index)
            .expect("invariant: newly inserted connection slot exists");
        &mut self.snapshot.connections[pos]
    }

    fn recompute(&mut self, now_unix: u64) {
        let connected = || self.snapshot.connections.iter().filter(|conn| conn.state == ConnectionState::Connected);
        let protocol = ProtocolSummary::of(connected().filter_map(|conn| conn.protocol));
        let count = u8::try_from(connected().count()).unwrap_or(u8::MAX);
        self.snapshot.connected_connections = count;
        self.snapshot.protocol = protocol;
        let (phase, ready) = match self.stage {
            TrackerStage::Stopped => (HealthPhase::Stopped, false),
            TrackerStage::Stopping => (HealthPhase::Stopping, false),
            TrackerStage::Published => {
                if self.snapshot.connected_connections > 0 {
                    (HealthPhase::Ready, true)
                } else {
                    (HealthPhase::Degraded, false)
                }
            }
            TrackerStage::Starting | TrackerStage::Connecting => {
                if self.snapshot.connected_connections > 0 {
                    (HealthPhase::Publishing, false)
                } else if self.stage == TrackerStage::Connecting {
                    (HealthPhase::Connecting, false)
                } else {
                    (HealthPhase::Starting, false)
                }
            }
        };
        self.snapshot.phase = phase;
        self.snapshot.ready = ready;
        self.snapshot.updated_at_unix = now_unix;
    }
}

/// Cloneable thread-safe handle updating [`HealthSnapshot`]s and waking subscribers.
#[derive(Clone)]
pub struct HealthHandle {
    tracker: Arc<Mutex<HealthTracker>>,
    watch: watch::Sender<HealthSnapshot>,
}

impl HealthHandle {
    #[must_use]
    pub fn detached(meta: HealthMeta) -> Self {
        let tracker = HealthTracker::new(meta, unix_now());
        let initial = tracker.snapshot().clone();
        let (watch, _) = watch::channel(initial);
        Self { tracker: Arc::new(Mutex::new(tracker)), watch }
    }

    #[must_use]
    pub fn snapshot(&self) -> HealthSnapshot {
        self.watch.borrow().clone()
    }

    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<HealthSnapshot> {
        self.watch.subscribe()
    }

    pub fn set_public_url(&self, url: String) {
        self.mutate(|tracker, now| tracker.set_public_url(url, now));
    }

    pub fn expect_connections(&self, count: u8) {
        self.mutate(|tracker, now| tracker.expect_connections(count, now));
    }

    pub fn mark_connecting(&self) {
        self.mutate(HealthTracker::mark_connecting);
    }

    pub fn reset_for_reconnect(&self) {
        self.mutate(HealthTracker::reset_for_reconnect);
    }

    pub fn on_tunnel_event(&self, event: &TunnelEvent) {
        self.mutate(|tracker, now| tracker.on_tunnel_event(event, now));
    }

    pub fn mark_published(&self) {
        self.mutate(HealthTracker::mark_published);
    }

    pub fn mark_stopping(&self) {
        self.mutate(HealthTracker::mark_stopping);
    }

    pub fn mark_stopped(&self) {
        self.mutate(HealthTracker::mark_stopped);
    }

    fn mutate(&self, update: impl FnOnce(&mut HealthTracker, u64)) {
        let snapshot = {
            let mut guard = self.tracker.lock().expect("invariant: health tracker lock never panics");
            update(&mut guard, unix_now());
            guard.snapshot().clone()
        };
        let _ = self.watch.send_replace(snapshot);
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}
