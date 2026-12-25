//! The connector's side of a relay that is a Durable Object: everything goes over port 443.
//!
//! Web requests share one WebSocket ([`crate::object_web`]). For SSH and TCP, a control WebSocket announces each new
//! session, and the connector then dials its own end of that session's link. The
//! link carries the client's HTTP/1.1 connection, which the ingress answers as if Cloudflare had delivered it
//! (`docs/adr/022-durable-object-relay.md`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use flareway_auth::{RELAY_SECRET_HEADER, Secret};
use flareway_link::{Dial, DialError, LinkStream};
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use rustls::ClientConfig;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep_until};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use tokio_util::task::JoinMap;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::EdgeError;
use crate::carrier::dial::{Accepted, at_path, open_websocket, public_tls_config};
use crate::carrier::{CarrierError, CarrierSocket, CarrierTransport};
use crate::ingress::Ingress;
use crate::object_web;
use crate::private_http::{self, Eyeball};
use crate::tunnel::{ConnectionProtocol, TunnelEvent};

const CONNECTOR_PATH: &str = "/.flareway/connector";
const WEB_PATH: &str = "/.flareway/connector/web";
/// The relay closes a control socket with this code when another connector has opened one.
const CLOSE_REPLACED: u16 = 4001;
/// Tells the relay which run of a connector dials, so that it knows a second dial of the same one from a takeover.
const CONNECTOR_ID_HEADER: HeaderName = HeaderName::from_static("x-flareway-connector-id");
/// The only connection there is.
const CONTROL_INDEX: u8 = 0;
// Why: a session is 128 random bits in hexadecimal digits.
const SESSION_DIGITS: usize = 32;
// Why: Cloudflare answers a ping without waking the object, so a dead network shows within three missed answers.
pub(crate) const PING_PERIOD: Duration = Duration::from_secs(20);
pub(crate) const SILENCE_LIMIT: Duration = Duration::from_secs(45);
// Why: a healthy dial takes well under a second; ten cover a slow network.
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
// Why: a redeployed Worker accepts a new socket at once, while a lost network should not be dialed in a tight loop.
const FIRST_RETRY: Duration = Duration::from_millis(250);
const MAX_RETRY: Duration = Duration::from_secs(15);
// Why: a deployment reached every data centre within 30 s in live tests, so a refusal that lasts four times as long is
// not a deployment on its way.
const REFUSAL_LIMIT: Duration = Duration::from_mins(2);
// Why: matches the time that the other transports give open sessions to end.
const DRAIN_LIMIT: Duration = Duration::from_secs(30);
// Why: a link's own task tells the client that it ended, which takes one message. A process that exits first would leave
// the client waiting for a connector that never comes back.
const GOODBYE: Duration = Duration::from_secs(1);
// Why: a link can hold 8 MiB while it is stalled, and a route without a credential is open to everyone. SSH and database
// clients of one address stay far below this.
const MAX_SESSIONS: usize = 1000;

#[derive(Debug, Clone)]
pub struct ObjectRelayConfig {
    /// The relay Worker's `https://` address.
    pub url: Uri,
    /// Proves to the Worker that this is its connector.
    pub secret: Secret,
    pub ingress: Ingress,
    /// The public hostname, which names the tunnel in audit events.
    pub hostname: Arc<str>,
    /// Verifies the Worker with this instead of the public web roots.
    pub tls: Option<Arc<ClientConfig>>,
}

/// Serves the relay's sessions until `shutdown` is cancelled, or until another connector takes the address over.
pub async fn run(
    config: ObjectRelayConfig,
    events: mpsc::UnboundedSender<TunnelEvent>,
    shutdown: CancellationToken,
) -> Result<(), EdgeError> {
    let host = HeaderValue::from_str(&config.hostname)
        .map_err(|_| EdgeError::InvalidConfig("the public hostname is not a valid header value"))?;
    let relay = Relay::new(config.url, config.secret, config.tls.unwrap_or_else(public_tls_config));
    let mut sessions = Sessions {
        relay: relay.clone(),
        origin: Origin::new(host, Arc::new(config.ingress), config.hostname, shutdown.clone()),
        serving: JoinMap::new(),
    };
    // Why the result does not matter, here and below: a listener that left is no reason to stop serving.
    let report = |event| drop(events.send(event));
    let mut retry_in = FIRST_RETRY;
    let mut refused_since = None;
    let outcome = loop {
        let dialed = tokio::select! {
            biased;
            () = shutdown.cancelled() => break Ok(()),
            dialed = relay.dial(CONNECTOR_PATH) => dialed,
        };
        let error = match dialed {
            Ok(accepted) => {
                retry_in = FIRST_RETRY;
                refused_since = None;
                report(connected(&accepted.headers, accepted.peer));
                sessions.serve_web();
                match sessions.follow(accepted.socket).await {
                    ControlEnd::Shutdown => break Ok(()),
                    ControlEnd::Replaced => break Err(EdgeError::Replaced),
                    ControlEnd::Lost(reason) => reason,
                }
            }
            Err(err) => {
                match lasting_refusal(&err) {
                    None => refused_since = None,
                    Some(meaning) => {
                        if refused_since.get_or_insert_with(Instant::now).elapsed() >= REFUSAL_LIMIT {
                            break Err(meaning);
                        }
                    }
                }
                err.to_string()
            }
        };
        let wait = jittered(retry_in);
        warn!(%error, ?wait, "the relay connection is gone; dialing again");
        report(TunnelEvent::Disconnected { conn_index: CONTROL_INDEX, error, retry_in: wait });
        retry_in = (retry_in * 2).min(MAX_RETRY);
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break Ok(()),
            () = sessions.reap_for(wait) => {}
        }
    };
    report(TunnelEvent::Stopping);
    if outcome.is_ok() {
        sessions.drain().await;
    }
    report(TunnelEvent::Unregistered { conn_index: CONTROL_INDEX });
    outcome
}

/// Why: many connectors that lost the same relay must not all come back at the same moment.
fn jittered(wait: Duration) -> Duration {
    wait.mul_f64(0.5 + fastrand::f64() / 2.0)
}

/// Keeps the shared connection for web requests open until `shutdown`.
async fn keep_web(relay: Relay, origin: Origin) {
    let shutdown = origin.shutdown.clone();
    let mut retry_in = FIRST_RETRY;
    while !shutdown.is_cancelled() {
        let dialed = tokio::select! {
            () = shutdown.cancelled() => return,
            dialed = relay.dial(WEB_PATH) => dialed,
        };
        // Why only a debug message: the control connection meets the same trouble and reports it.
        match dialed {
            Ok(accepted) => {
                retry_in = FIRST_RETRY;
                let reason = object_web::serve(accepted.socket, origin.clone(), shutdown.clone()).await;
                debug!(reason, "the connection for web requests ended");
            }
            Err(err) => debug!(%err, "the connection for web requests was not opened"),
        }
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(jittered(retry_in)) => {}
        }
        retry_in = (retry_in * 2).min(MAX_RETRY);
    }
}

/// What a refusal means if it does not go away.
fn lasting_refusal(err: &CarrierError) -> Option<EdgeError> {
    match err.refused_with()? {
        // Why: only another connector's deployment changes the secret.
        StatusCode::FORBIDDEN => Some(EdgeError::Replaced),
        StatusCode::NOT_FOUND => Some(EdgeError::RelayGone),
        _ => None,
    }
}

fn connected(headers: &HeaderMap, edge: SocketAddr) -> TunnelEvent {
    // Why: Cloudflare ends the ray ID with the airport code of the data centre that answered.
    let ray = headers.get("cf-ray").and_then(|value| value.to_str().ok());
    let location = ray.and_then(|ray| ray.rsplit_once('-')).map_or("unknown", |(_, colo)| colo).to_lowercase();
    info!(location, "connected to the relay's Durable Object");
    TunnelEvent::Connected { conn_index: CONTROL_INDEX, location, edge, protocol: ConnectionProtocol::WebSocket }
}

/// The Worker as this connector reaches it.
#[derive(Debug, Clone)]
struct Relay {
    url: Uri,
    secret: Secret,
    id: HeaderValue,
    tls: Arc<ClientConfig>,
}

impl Relay {
    fn new(url: Uri, secret: Secret, tls: Arc<ClientConfig>) -> Self {
        let id = HeaderValue::from_str(&Uuid::new_v4().simple().to_string())
            .expect("invariant: hexadecimal digits are a valid header value");
        Self { url, secret, id, tls }
    }

    async fn dial(&self, path: &str) -> Result<Accepted, CarrierError> {
        let url = at_path(&self.url, path)?;
        let mut proof = HeaderValue::from_str(self.secret.expose())
            .map_err(|_| flareway_auth::AuthError::Invalid("the relay secret is not a valid header value"))?;
        proof.set_sensitive(true);
        let headers = HeaderMap::from_iter([
            (HeaderName::from_static(RELAY_SECRET_HEADER), proof),
            (CONNECTOR_ID_HEADER, self.id.clone()),
        ]);
        tokio::time::timeout(DIAL_TIMEOUT, open_websocket(&url, headers, Arc::clone(&self.tls)))
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
    }
}

/// Dials the connector's end of one link.
struct DialSession {
    relay: Relay,
    path: String,
}

impl Dial for DialSession {
    type Transport = CarrierTransport;

    async fn dial(&mut self) -> Result<CarrierSocket, DialError> {
        // Why every failure is worth a retry: just after a deployment, some data centres still run the Worker with the
        // previous secret.
        self.relay
            .dial(&self.path)
            .await
            .map(|accepted| accepted.socket)
            .map_err(|err| DialError::Unreachable(err.into()))
    }
}

/// What the relay says on the control socket.
#[derive(Debug, Deserialize)]
struct Announcement {
    open: String,
    client_ip: Option<String>,
}

enum ControlEnd {
    Shutdown,
    Replaced,
    Lost(String),
}

/// What answers the requests that arrive over the relay.
#[derive(Debug, Clone)]
pub(crate) struct Origin {
    host: HeaderValue,
    ingress: Arc<Ingress>,
    tunnel: Arc<str>,
    shutdown: CancellationToken,
}

impl Origin {
    pub(crate) const fn new(
        host: HeaderValue,
        ingress: Arc<Ingress>,
        tunnel: Arc<str>,
        shutdown: CancellationToken,
    ) -> Self {
        Self { host, ingress, tunnel, shutdown }
    }

    /// Serves the HTTP connection of a client at `address`.
    pub(crate) async fn serve<T>(self, io: T, address: Option<HeaderValue>)
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let eyeball = Eyeball { host: self.host, address };
        private_http::serve_eyeball(io, Some(eyeball), self.ingress, self.tunnel, self.shutdown).await;
    }
}

struct Sessions {
    relay: Relay,
    origin: Origin,
    /// The links being served, by session, and the connection for web requests under its path.
    serving: JoinMap<String, ()>,
}

impl Sessions {
    fn serve_web(&mut self) {
        if !self.serving.contains_key(WEB_PATH) {
            self.serving.spawn(WEB_PATH.to_owned(), keep_web(self.relay.clone(), self.origin.clone()));
        }
    }

    /// Serves the sessions that `control` announces, until it ends.
    async fn follow(&mut self, mut control: CarrierSocket) -> ControlEnd {
        let mut ping = interval_at(Instant::now() + PING_PERIOD, PING_PERIOD);
        ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut heard = Instant::now();
        let shutdown = self.origin.shutdown.clone();
        loop {
            let message = tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    if let Err(err) = control.close(None).await {
                        debug!(%err, "the control socket was already gone");
                    }
                    return ControlEnd::Shutdown;
                }
                Some(ended) = self.serving.join_next(), if !self.serving.is_empty() => {
                    log_end(ended);
                    continue;
                }
                message = control.next() => message,
                () = sleep_until(heard + SILENCE_LIMIT) => {
                    return ControlEnd::Lost("the relay stopped answering".to_owned());
                }
                _ = ping.tick() => match control.send(Message::Ping(Bytes::new())).await {
                    Ok(()) => continue,
                    Err(err) => return ControlEnd::Lost(err.to_string()),
                },
            };
            heard = Instant::now();
            match message {
                Some(Ok(Message::Text(text))) => self.announced(text.as_str()),
                Some(Ok(Message::Close(Some(frame)))) if u16::from(frame.code) == CLOSE_REPLACED => {
                    return ControlEnd::Replaced;
                }
                Some(Ok(Message::Close(_))) | None => {
                    return ControlEnd::Lost("the relay closed the connection".into());
                }
                Some(Ok(_)) => {}
                Some(Err(err)) => return ControlEnd::Lost(err.to_string()),
            }
        }
    }

    fn announced(&mut self, text: &str) {
        let announcement: Announcement = match serde_json::from_str(text) {
            Ok(announcement) => announcement,
            Err(err) => return warn!(%err, "the relay sent an announcement that is not understood"),
        };
        let session = announcement.open;
        if session.len() != SESSION_DIGITS || !session.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return warn!("the relay announced a malformed session");
        }
        // Why: the relay repeats an announcement until it sees this connector's socket.
        if self.serving.contains_key(&session) {
            return;
        }
        if self.serving.len() >= MAX_SESSIONS {
            return warn!(limit = MAX_SESSIONS, "too many sessions; a new one is not served");
        }
        let address = announcement.client_ip.and_then(|address| HeaderValue::try_from(address).ok());
        let dial = DialSession { relay: self.relay.clone(), path: format!("{CONNECTOR_PATH}/{session}") };
        let origin = self.origin.clone();
        self.serving.spawn(session, async move { origin.serve(LinkStream::start(None, dial), address).await });
    }

    /// Waits for `duration` while sessions go on.
    async fn reap_for(&mut self, duration: Duration) {
        let until = Instant::now() + duration;
        loop {
            tokio::select! {
                biased;
                () = sleep_until(until) => return,
                Some(ended) = self.serving.join_next(), if !self.serving.is_empty() => log_end(ended),
            }
        }
    }

    /// Lets open sessions end by themselves for a while, then ends them.
    async fn drain(&mut self) {
        let all_ended = async {
            while let Some(ended) = self.serving.join_next().await {
                log_end(ended);
            }
        };
        if tokio::time::timeout(DRAIN_LIMIT, all_ended).await.is_err() {
            warn!(sessions = self.serving.len(), "ending the sessions that are still open");
            self.serving.shutdown().await;
            tokio::time::sleep(GOODBYE).await;
        }
    }
}

fn log_end((session, outcome): (String, Result<(), tokio::task::JoinError>)) {
    // Why shortened: the full ID opens the connector's end of the link.
    let session = session.get(..8).unwrap_or_default();
    match outcome {
        Err(err) if err.is_panic() => warn!(%err, session, "a relayed session panicked"),
        _ => debug!(session, "a relayed session ended"),
    }
}

#[cfg(test)]
#[path = "object_relay_tests.rs"]
mod tests;
