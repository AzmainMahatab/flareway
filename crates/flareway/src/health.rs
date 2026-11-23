//! Local HTTP health/readiness endpoints and atomic JSON snapshot reporting.

#[cfg(test)]
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use bytes::Bytes;
use clap::Args;
use flareway_edge::discovery::IpVersion;
use flareway_edge::tunnel::{DEFAULT_HA_CONNECTIONS, Protocol, ProtocolMode, TunnelEvent};
use flareway_relay::worker::WorkerName;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::origin::OriginAddr;
use crate::platform;
use crate::transport::EdgeTransport;

const HEALTH_SNAPSHOT_VERSION: u8 = 1;
const MAX_HEALTH_FILE_BYTES: usize = 64 * 1024;
// Why: bounds concurrent local status/readiness scrapers without rejecting normal monitoring bursts.
const MAX_HEALTH_HTTP_CONNS: usize = 32;
// Why: local loopback health checks respond in microseconds; 5 s drops stalled clients cleanly.
const HEALTH_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const HEALTH_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

#[derive(Args, Default, Clone)]
pub struct HealthArgs {
    /// Serve local JSON health and readiness endpoints on this address (port binds 127.0.0.1, or host:port).
    #[arg(long, value_name = "ADDR")]
    pub health_addr: Option<OriginAddr>,
    /// Atomically write JSON health snapshots to this file on every state change.
    #[arg(long, value_name = "PATH")]
    pub health_file: Option<PathBuf>,
}

impl HealthArgs {
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(path) = &self.health_file {
            anyhow::ensure!(!path.as_os_str().is_empty(), "--health-file must not be empty");
        }
        Ok(())
    }
}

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
}

impl From<Protocol> for ActiveProtocol {
    fn from(value: Protocol) -> Self {
        match value {
            Protocol::Quic => Self::Quic,
            Protocol::Http2 => Self::Http2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolSummary {
    Quic,
    Http2,
    Mixed,
}

impl ProtocolSummary {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quic => "quic",
            Self::Http2 => "http2",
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
    fn connecting(index: u8) -> Self {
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
    pub fn serve(name: &WorkerName, transport: EdgeTransport) -> Self {
        Self {
            mode: HealthMode::Serve,
            name: Some(name.as_str().to_owned()),
            public_url: None,
            transport,
            expected_connections: DEFAULT_HA_CONNECTIONS,
        }
    }

    #[must_use]
    pub fn quick(transport: EdgeTransport) -> Self {
        Self {
            mode: HealthMode::Quick,
            name: None,
            public_url: None,
            transport,
            expected_connections: DEFAULT_HA_CONNECTIONS,
        }
    }
}

fn configured_protocol_name(mode: ProtocolMode) -> &'static str {
    match mode {
        ProtocolMode::Auto => "auto",
        ProtocolMode::Quic => "quic",
        ProtocolMode::Http2 => "http2",
    }
}

fn configured_ip_version_name(version: IpVersion) -> &'static str {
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
    pub fn snapshot(&self) -> &HealthSnapshot {
        &self.snapshot
    }

    pub fn set_public_url(&mut self, url: String, now_unix: u64) {
        self.snapshot.public_url = Some(url);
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
        let mut connected = 0usize;
        let mut has_quic = false;
        let mut has_http2 = false;
        for conn in &self.snapshot.connections {
            if conn.state == ConnectionState::Connected {
                connected += 1;
                match conn.protocol {
                    Some(ActiveProtocol::Quic) => has_quic = true,
                    Some(ActiveProtocol::Http2) => has_http2 = true,
                    None => {}
                }
            }
        }
        self.snapshot.connected_connections = u8::try_from(connected).unwrap_or(u8::MAX);
        self.snapshot.protocol = match (has_quic, has_http2) {
            (false, false) => None,
            (true, false) => Some(ProtocolSummary::Quic),
            (false, true) => Some(ProtocolSummary::Http2),
            (true, true) => Some(ProtocolSummary::Mixed),
        };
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

/// Cloneable thread-safe handle updating health snapshots and waking reporters.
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

#[derive(Clone)]
struct FileTargets {
    health_file: Option<PathBuf>,
    state_health_path: Option<PathBuf>,
}

impl FileTargets {
    fn any(&self) -> bool {
        self.health_file.is_some() || self.state_health_path.is_some()
    }
}

/// Manages optional local HTTP health endpoints and atomic JSON snapshot files.
pub struct HealthReporter {
    handle: HealthHandle,
    http_stop: CancellationToken,
    http_task: Option<tokio::task::JoinHandle<()>>,
    writer_stop: Option<CancellationToken>,
    writer_task: Option<tokio::task::JoinHandle<()>>,
    file_targets: FileTargets,
    #[cfg(test)]
    http_addr: Option<SocketAddr>,
}

impl HealthReporter {
    pub async fn start(
        meta: HealthMeta,
        args: &HealthArgs,
        state_health_path: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        args.validate()?;
        let handle = HealthHandle::detached(meta);
        let targets = FileTargets { health_file: args.health_file.clone(), state_health_path };
        if targets.any() {
            let initial = handle.snapshot();
            write_targets_strict(&targets, &initial).await?;
        }

        let http_stop = CancellationToken::new();
        let (http_addr, http_task) = if let Some(addr) = &args.health_addr {
            let listener = TcpListener::bind(addr.socket_address())
                .await
                .with_context(|| format!("binding health listener on {}", addr.socket_address()))?;
            let local_addr = listener.local_addr().context("reading bound health listener address")?;
            if !local_addr.ip().is_loopback() {
                warn!(addr = %local_addr, "health endpoint is listening on a non-loopback address");
            }
            info!(addr = %local_addr, "health endpoint listening");
            let rx = handle.subscribe();
            let stop = http_stop.clone();
            let task = tokio::spawn(serve_health_http(listener, rx, stop));
            (Some(local_addr), Some(task))
        } else {
            (None, None)
        };
        #[cfg(not(test))]
        let _ = http_addr;

        let (writer_stop, writer_task) = if targets.any() {
            let stop = CancellationToken::new();
            let rx = handle.subscribe();
            let task = tokio::spawn(run_file_writer(rx, targets.clone(), stop.clone()));
            (Some(stop), Some(task))
        } else {
            (None, None)
        };

        Ok(Self {
            handle,
            http_stop,
            http_task,
            writer_stop,
            writer_task,
            file_targets: targets,
            #[cfg(test)]
            http_addr,
        })
    }

    #[must_use]
    pub fn handle(&self) -> &HealthHandle {
        &self.handle
    }

    #[cfg(test)]
    #[must_use]
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.http_addr
    }

    pub async fn finish(mut self) {
        self.handle.mark_stopped();
        self.http_stop.cancel();
        if let Some(task) = self.http_task.take() {
            let _ = task.await;
        }
        if let Some(stop) = self.writer_stop.take() {
            stop.cancel();
        }
        if let Some(task) = self.writer_task.take() {
            let _ = task.await;
        }
        let explicit_health_file = self.file_targets.health_file.take();
        if let Some(health_file) = &explicit_health_file {
            let final_snapshot = self.handle.snapshot();
            let bytes = serialize_snapshot(&final_snapshot);
            if let Err(err) = write_snapshot_bytes(health_file.clone(), bytes, false).await {
                warn!(%err, path = %health_file.display(), "writing final health snapshot failed");
            }
        }
        if let Some(state_path) = self.file_targets.state_health_path.take()
            && explicit_health_file.as_ref() != Some(&state_path)
            && let Err(err) = tokio::task::spawn_blocking(move || std::fs::remove_file(&state_path))
                .await
                .map_err(anyhow::Error::from)
                .and_then(|res| match res {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err.into()),
                })
        {
            warn!(%err, "removing internal runtime health snapshot failed");
        }
    }
}

/// Reads and parses a bounded health snapshot JSON file; returns `Ok(None)` when absent.
pub fn read_health_snapshot(path: &Path) -> anyhow::Result<Option<HealthSnapshot>> {
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("opening health snapshot {}", path.display())),
    };
    let limit = u64::try_from(MAX_HEALTH_FILE_BYTES + 1).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).with_context(|| format!("reading health snapshot {}", path.display()))?;
    anyhow::ensure!(
        bytes.len() <= MAX_HEALTH_FILE_BYTES,
        "health snapshot {} exceeds maximum size ({MAX_HEALTH_FILE_BYTES} bytes)",
        path.display()
    );
    let snapshot: HealthSnapshot =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing health snapshot {}", path.display()))?;
    Ok(Some(snapshot))
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn serialize_snapshot(snapshot: &HealthSnapshot) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(snapshot).expect("invariant: HealthSnapshot serializes cleanly");
    bytes.push(b'\n');
    bytes
}

async fn write_snapshot_bytes(path: PathBuf, bytes: Vec<u8>, private: bool) -> anyhow::Result<()> {
    tokio::task::spawn_blocking(move || platform::write_atomic(&path, &bytes, private))
        .await
        .context("joining health snapshot writer task")?
}

async fn write_targets_strict(targets: &FileTargets, snapshot: &HealthSnapshot) -> anyhow::Result<()> {
    let bytes = serialize_snapshot(snapshot);
    if let Some(path) = &targets.health_file {
        write_snapshot_bytes(path.clone(), bytes.clone(), false).await?;
    }
    if let Some(path) = &targets.state_health_path {
        write_snapshot_bytes(path.clone(), bytes, true).await?;
    }
    Ok(())
}

async fn run_file_writer(mut rx: watch::Receiver<HealthSnapshot>, targets: FileTargets, stop: CancellationToken) {
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            changed = rx.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        let snapshot = rx.borrow_and_update().clone();
        let bytes = serialize_snapshot(&snapshot);
        if let Some(path) = &targets.health_file
            && let Err(err) = write_snapshot_bytes(path.clone(), bytes.clone(), false).await
        {
            warn!(%err, path = %path.display(), "updating health file failed");
        }
        if let Some(path) = &targets.state_health_path
            && let Err(err) = write_snapshot_bytes(path.clone(), bytes, true).await
        {
            warn!(%err, path = %path.display(), "updating runtime health snapshot failed");
        }
    }
}

async fn serve_health_http(listener: TcpListener, rx: watch::Receiver<HealthSnapshot>, stop: CancellationToken) {
    let permits = Arc::new(Semaphore::new(MAX_HEALTH_HTTP_CONNS));
    let mut connections = JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        let acquired = tokio::select! {
            biased;
            () = stop.cancelled() => break,
            permit = Arc::clone(&permits).acquire_owned() => permit,
        };
        let Ok(permit) = acquired else {
            break;
        };
        let accepted = tokio::select! {
            biased;
            () = stop.cancelled() => {
                drop(permit);
                break;
            }
            res = listener.accept() => res,
        };
        let (stream, _peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                drop(permit);
                debug!(%err, "health listener accept error");
                continue;
            }
        };
        let conn_rx = rx.clone();
        let conn_stop = stop.clone();
        connections.spawn(async move {
            let _permit = permit;
            let service = service_fn(move |req: Request<Incoming>| {
                let snapshot = conn_rx.borrow().clone();
                let resp = build_http_response(req.method(), req.uri().path(), &snapshot);
                std::future::ready(Ok::<_, std::convert::Infallible>(resp))
            });
            let conn = http1::Builder::new()
                .keep_alive(false)
                .timer(TokioTimer::new())
                .header_read_timeout(HEALTH_HTTP_TIMEOUT)
                .max_headers(32)
                .serve_connection(TokioIo::new(stream), service);
            tokio::pin!(conn);
            tokio::select! {
                biased;
                () = conn_stop.cancelled() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(HEALTH_SHUTDOWN_GRACE, &mut conn).await;
                }
                timed = tokio::time::timeout(HEALTH_HTTP_TIMEOUT, &mut conn) => {
                    match timed {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => debug!(%err, "health HTTP connection error"),
                        Err(_) => debug!("health HTTP connection timed out"),
                    }
                }
            }
        });
    }
    while connections.join_next().await.is_some() {}
}

fn build_http_response(method: &Method, path: &str, snapshot: &HealthSnapshot) -> Response<Full<Bytes>> {
    let is_head = *method == Method::HEAD;
    if !is_head && *method != Method::GET {
        return plain_response(StatusCode::METHOD_NOT_ALLOWED, Some("GET, HEAD"), b"Method not allowed.\n", is_head);
    }
    let status = match path {
        "/ready" => {
            if snapshot.ready {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            }
        }
        "/health" | "/" => StatusCode::OK,
        _ => return plain_response(StatusCode::NOT_FOUND, None, b"Not found.\n", is_head),
    };
    let body = serialize_snapshot(snapshot);
    let len = body.len();
    let payload = if is_head { Bytes::new() } else { Bytes::from(body) };
    let mut response = Response::new(Full::new(payload));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&len.to_string()).expect("invariant: integer length is valid header value"),
    );
    response
}

fn plain_response(
    status: StatusCode,
    allow: Option<&'static str>,
    body: &'static [u8],
    is_head: bool,
) -> Response<Full<Bytes>> {
    let payload = if is_head { Bytes::new() } else { Bytes::from_static(body) };
    let mut response = Response::new(Full::new(payload));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&body.len().to_string()).expect("invariant: body length is valid header value"),
    );
    if let Some(allow_value) = allow {
        headers.insert(header::ALLOW, HeaderValue::from_static(allow_value));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn test_meta() -> HealthMeta {
        HealthMeta {
            mode: HealthMode::Serve,
            name: Some("mybox".into()),
            public_url: Some("https://mybox.acct.workers.dev".into()),
            transport: EdgeTransport { protocol: ProtocolMode::Auto, ip_version: IpVersion::Auto },
            expected_connections: 2,
        }
    }

    #[test]
    fn tracker_transitions_through_starting_connecting_publishing_ready_degraded_and_stopped() {
        let mut tracker = HealthTracker::new(test_meta(), 100);
        assert_eq!(tracker.snapshot().version, 1);
        assert_eq!(tracker.snapshot().phase, HealthPhase::Starting);
        assert!(!tracker.snapshot().ready);
        assert_eq!(tracker.snapshot().connected_connections, 0);
        assert_eq!(tracker.snapshot().protocol, None);

        tracker.mark_connecting(101);
        assert_eq!(tracker.snapshot().phase, HealthPhase::Connecting);
        assert!(!tracker.snapshot().ready);

        let edge_v6 = SocketAddr::new("2606:4700::1".parse().expect("v6"), 7844);
        let edge_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 41, 192, 10)), 7844);
        tracker.on_tunnel_event(
            &TunnelEvent::Connected {
                conn_index: 0,
                location: "iad01".into(),
                edge: edge_v6,
                protocol: Protocol::Quic,
            },
            102,
        );
        assert_eq!(tracker.snapshot().phase, HealthPhase::Publishing);
        assert!(!tracker.snapshot().ready);
        assert_eq!(tracker.snapshot().connected_connections, 1);
        assert_eq!(tracker.snapshot().protocol, Some(ProtocolSummary::Quic));

        tracker.mark_published(103);
        assert_eq!(tracker.snapshot().phase, HealthPhase::Ready);
        assert!(tracker.snapshot().ready);

        // Mixed protocol when second connection falls back to HTTP/2.
        tracker.on_tunnel_event(
            &TunnelEvent::Connected {
                conn_index: 1,
                location: "ewr01".into(),
                edge: edge_v4,
                protocol: Protocol::Http2,
            },
            104,
        );
        assert_eq!(tracker.snapshot().connected_connections, 2);
        assert_eq!(tracker.snapshot().protocol, Some(ProtocolSummary::Mixed));

        // Dropping all connections after publish enters Degraded (ready = false).
        tracker.on_tunnel_event(
            &TunnelEvent::Disconnected {
                conn_index: 0,
                error: "timeout".into(),
                retry_in: Duration::from_millis(1250),
            },
            105,
        );
        tracker.on_tunnel_event(&TunnelEvent::Unregistered { conn_index: 1 }, 106);
        assert_eq!(tracker.snapshot().phase, HealthPhase::Degraded);
        assert!(!tracker.snapshot().ready);
        assert_eq!(tracker.snapshot().connected_connections, 0);
        assert_eq!(tracker.snapshot().protocol, None);
        assert_eq!(tracker.snapshot().connections[0].last_error.as_deref(), Some("timeout"));
        assert_eq!(tracker.snapshot().connections[0].retry_in_ms, Some(1250));

        // Resetting for replacement credentials returns to Connecting without stale errors.
        tracker.reset_for_reconnect(107);
        assert_eq!(tracker.snapshot().phase, HealthPhase::Connecting);
        assert!(!tracker.snapshot().ready);
        assert_eq!(tracker.snapshot().connections[0].last_error, None);

        // Shutdown marks Stopping then Stopped.
        tracker.mark_stopping(108);
        assert_eq!(tracker.snapshot().phase, HealthPhase::Stopping);
        assert!(!tracker.snapshot().ready);
        tracker.mark_stopped(109);
        assert_eq!(tracker.snapshot().phase, HealthPhase::Stopped);
        assert!(!tracker.snapshot().ready);
    }

    #[tokio::test]
    async fn http_endpoints_head_methods_and_atomic_file_lifecycle() {
        let dir = tempfile::tempdir().expect("dir");
        let health_file = dir.path().join("health.json");
        let state_health = dir.path().join("state.health.json");
        let args = HealthArgs {
            health_addr: Some("127.0.0.1:0".parse().expect("ephemeral loopback")),
            health_file: Some(health_file.clone()),
        };
        let reporter =
            HealthReporter::start(test_meta(), &args, Some(state_health.clone())).await.expect("reporter starts");
        let addr = reporter.http_addr().expect("bound addr");
        let client = reqwest::Client::new();

        // Initial snapshot written synchronously before HTTP starts; /ready is 503 and /health is 200.
        let initial_disk = read_health_snapshot(&health_file).expect("read").expect("present");
        assert_eq!(initial_disk.phase, HealthPhase::Starting);
        assert!(!initial_disk.ready);
        assert!(state_health.is_file());

        let ready_before = client.get(format!("http://{addr}/ready")).send().await.expect("GET /ready");
        assert_eq!(ready_before.status(), StatusCode::SERVICE_UNAVAILABLE);
        let ready_before_json: HealthSnapshot = ready_before.json().await.expect("json");
        assert!(!ready_before_json.ready);

        let head_before = client.head(format!("http://{addr}/ready")).send().await.expect("HEAD /ready");
        assert_eq!(head_before.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            head_before.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let head_len: usize = head_before
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .expect("HEAD Content-Length");
        assert!(head_len > 0);
        assert!(head_before.bytes().await.expect("bytes").is_empty());

        // Drive Ready state and verify /ready -> 200, / -> 200, HEAD /health -> 200 with Content-Length, 404, 405.
        let handle = reporter.handle();
        handle.on_tunnel_event(&TunnelEvent::Connected {
            conn_index: 0,
            location: "dfw01".into(),
            edge: "198.41.192.10:7844".parse().expect("edge"),
            protocol: Protocol::Quic,
        });
        handle.mark_published();

        let ready_after = client.get(format!("http://{addr}/ready")).send().await.expect("GET /ready");
        assert_eq!(ready_after.status(), StatusCode::OK);
        let ready_json: HealthSnapshot = ready_after.json().await.expect("json");
        assert!(ready_json.ready);
        assert_eq!(ready_json.phase, HealthPhase::Ready);
        assert_eq!(ready_json.connected_connections, 1);
        assert_eq!(ready_json.protocol, Some(ProtocolSummary::Quic));

        let root_resp = client.get(format!("http://{addr}/")).send().await.expect("GET /");
        assert_eq!(root_resp.status(), StatusCode::OK);
        let head_health = client.head(format!("http://{addr}/health")).send().await.expect("HEAD /health");
        assert_eq!(head_health.status(), StatusCode::OK);
        assert!(head_health.headers().contains_key(reqwest::header::CONTENT_LENGTH));
        assert!(head_health.bytes().await.expect("bytes").is_empty());

        let missing = client.get(format!("http://{addr}/metrics")).send().await.expect("GET /metrics");
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let method_err = client.post(format!("http://{addr}/health")).send().await.expect("POST /health");
        assert_eq!(method_err.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(method_err.headers().get(reqwest::header::ALLOW).and_then(|v| v.to_str().ok()), Some("GET, HEAD"));

        // Poll boundedly for background file writer update, then test clean shutdown.
        let mut updated = false;
        for _ in 0..40 {
            if let Some(snap) = read_health_snapshot(&health_file).expect("read")
                && snap.phase == HealthPhase::Ready
            {
                updated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(updated, "health file never updated to Ready");

        reporter.finish().await;
        let final_snap = read_health_snapshot(&health_file).expect("read").expect("final present");
        assert_eq!(final_snap.phase, HealthPhase::Stopped);
        assert!(!final_snap.ready);
        assert!(!state_health.exists(), "internal state health file must be cleaned up");
    }

    #[tokio::test]
    async fn start_fails_fast_when_health_addr_is_in_use_or_file_path_is_empty() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = occupied.local_addr().expect("addr").port();
        let conflict = HealthArgs { health_addr: Some(port.to_string().parse().expect("port")), health_file: None };
        assert!(HealthReporter::start(test_meta(), &conflict, None).await.is_err());

        let empty_file = HealthArgs { health_addr: None, health_file: Some(PathBuf::new()) };
        assert!(HealthReporter::start(test_meta(), &empty_file, None).await.is_err());
    }
}
