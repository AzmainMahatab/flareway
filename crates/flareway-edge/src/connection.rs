//! One HTTP/2 connection to the edge (`cloudflared` `connection/http2.go`, `connection/control.go`).
//!
//! The connector dials TLS out, then plays the HTTP/2 *server*: the edge opens every stream. The first stream is the
//! control stream carrying the registration RPC; the rest are eyeball requests and configuration pushes.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use bytes::Bytes;
use h2::RecvStream;
use h2::server::SendResponse;
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::EdgeError;
use crate::credentials::TunnelCredentials;
use crate::h2io::{EdgeBody, duplex};
use crate::ingress::Ingress;
use crate::registration::{self, ClientIdentity, ConnectionDetails, RegistrationRequest};
use crate::request::{StreamKind, classify};
use crate::rpc::RpcConn;
use crate::service::{EdgeRequest, Exchange, respond_with_status};
use crate::tls::http2_server_name;
use crate::transport::{EdgeBody as TransportBody, EdgeResponder};
use crate::tunnel::{Protocol, TunnelEvent};
use tokio::io::{AsyncRead, AsyncWrite};

// Why: cloudflared's edge dial timeout (`edgediscovery/dial.go`).
pub(crate) const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
// Why: bounds the wait for the edge to open the control stream and answer registration. cloudflared uses 5 s per
// RPC; 15 s tolerates slow links, and a stuck registration is retried on the next edge address anyway.
pub(crate) const REGISTRATION_TIMEOUT: Duration = Duration::from_secs(15);
// Why: cloudflared's default `--grace-period`, the time in-flight requests get after unregistering.
pub(crate) const GRACE_PERIOD: Duration = Duration::from_secs(30);
// Why: Go's HTTP/2 server windows, which cloudflared inherits (1 MiB per stream and per connection upload buffer).
const STREAM_WINDOW: u32 = 1 << 20;
const CONNECTION_WINDOW: u32 = 1 << 20;
// Why: configuration pushes are small JSON documents; the cap only stops a runaway body.
const MAX_CONFIGURATION_BYTES: usize = 1 << 20;

/// Everything shared by all connections of one tunnel.
pub(crate) struct Connector {
    pub tls: Arc<ClientConfig>,
    pub protocol: Protocol,
    pub credentials: Arc<TunnelCredentials>,
    pub identity: Arc<ClientIdentity>,
    pub ingress: Arc<Ingress>,
    pub active_quic: Arc<AtomicUsize>,
}

pub(crate) struct Dial {
    pub conn_index: u8,
    pub edge: SocketAddr,
    pub previous_attempts: u8,
}

impl Dial {
    /// Logs a successful registration and reports it to the tunnel's event observer.
    pub fn announce(
        &self,
        details: ConnectionDetails,
        protocol: Protocol,
        events: &mpsc::UnboundedSender<TunnelEvent>,
    ) {
        let location = details.location;
        info!(conn_index = self.conn_index, %location, edge = %self.edge, ?protocol, "registered tunnel connection");
        // Why: the observer is optional; a dropped receiver must not affect the connection.
        let _ =
            events.send(TunnelEvent::Connected { conn_index: self.conn_index, location, edge: self.edge, protocol });
    }
}

pub(crate) struct ConnectionEnd {
    pub registered: bool,
    pub result: Result<(), EdgeError>,
}

pub(crate) type RegistrationOutcome = Result<ConnectionDetails, EdgeError>;

impl Connector {
    pub(crate) async fn run(
        &self,
        dial: &Dial,
        quic_endpoint: &mut crate::quic_connection::EndpointSlot,
        events: &mpsc::UnboundedSender<TunnelEvent>,
        shutdown: &CancellationToken,
    ) -> ConnectionEnd {
        let mut registered = false;
        let result = match self.protocol {
            Protocol::Http2 => self.serve(dial, &mut registered, events, shutdown).await,
            Protocol::Quic => {
                crate::quic_connection::serve(self, dial, quic_endpoint, &mut registered, events, shutdown).await
            }
        };
        ConnectionEnd { registered, result }
    }

    async fn serve(
        &self,
        dial: &Dial,
        registered: &mut bool,
        events: &mpsc::UnboundedSender<TunnelEvent>,
        shutdown: &CancellationToken,
    ) -> Result<(), EdgeError> {
        let transport = tokio::select! {
            biased;
            () = shutdown.cancelled() => return Ok(()),
            result = self.connect(dial) => result?,
        };
        let (mut h2, local_ip) = transport;
        debug!(conn_index = dial.conn_index, edge = %dial.edge, "edge HTTP/2 connection established");

        let (registration_tx, mut registration_rx) = oneshot::channel::<RegistrationOutcome>();
        let mut registration_tx = Some(registration_tx);
        let control_deadline = sleep(REGISTRATION_TIMEOUT);
        tokio::pin!(control_deadline);
        let grace_deadline = sleep(GRACE_PERIOD);
        tokio::pin!(grace_deadline);
        let mut awaiting_registration = true;
        let mut draining = false;
        let mut streams = JoinSet::new();
        let control = ControlParams {
            conn_index: dial.conn_index,
            local_ip,
            previous_attempts: dial.previous_attempts,
            events: events.clone(),
        };

        loop {
            tokio::select! {
                next = h2.accept() => match next {
                    Some(Ok((request, respond))) => {
                        self.dispatch(request, respond, &mut registration_tx, &control, shutdown, &mut streams);
                    }
                    Some(Err(err)) if draining => {
                        debug!(%err, conn_index = dial.conn_index, "edge connection closed while draining");
                        return Ok(());
                    }
                    Some(Err(err)) => return Err(err.into()),
                    None if draining => return Ok(()),
                    None => return Err(EdgeError::EdgeClosed("the tunnel was shut down")),
                },
                outcome = &mut registration_rx, if awaiting_registration => {
                    awaiting_registration = false;
                    let details =
                        outcome.map_err(|_| EdgeError::RpcProtocol("control stream handler vanished".into()))??;
                    *registered = true;
                    dial.announce(details, Protocol::Http2, events);
                }
                () = &mut control_deadline, if registration_tx.is_some() => {
                    return Err(EdgeError::Timeout("the edge to open the control stream"));
                }
                () = shutdown.cancelled(), if !draining => {
                    if !*registered {
                        return Ok(());
                    }
                    draining = true;
                    grace_deadline.as_mut().reset(Instant::now() + GRACE_PERIOD);
                }
                () = &mut grace_deadline, if draining => {
                    warn!(conn_index = dial.conn_index, "edge did not close the connection within the grace period");
                    return Ok(());
                }
                Some(finished) = streams.join_next(), if !streams.is_empty() => {
                    if let Err(err) = finished {
                        warn!(%err, "edge stream task failed");
                    }
                }
            }
        }
    }

    async fn connect(
        &self,
        dial: &Dial,
    ) -> Result<(h2::server::Connection<tokio_rustls::client::TlsStream<TcpStream>, Bytes>, IpAddr), EdgeError> {
        let tcp = timeout(DIAL_TIMEOUT, TcpStream::connect(dial.edge))
            .await
            .map_err(|_| EdgeError::Timeout("the edge TCP connection"))??;
        tcp.set_nodelay(true)?;
        let local_ip = tcp.local_addr()?.ip();
        let tls = TlsConnector::from(Arc::clone(&self.tls));
        let tls = timeout(DIAL_TIMEOUT, tls.connect(http2_server_name(), tcp))
            .await
            .map_err(|_| EdgeError::Timeout("the edge TLS handshake"))??;
        let handshake = h2::server::Builder::new()
            .max_concurrent_streams(u32::MAX)
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .handshake::<_, Bytes>(tls);
        let h2 =
            timeout(DIAL_TIMEOUT, handshake).await.map_err(|_| EdgeError::Timeout("the edge HTTP/2 preface"))??;
        Ok((h2, local_ip))
    }

    fn dispatch(
        &self,
        request: Request<RecvStream>,
        mut respond: SendResponse<Bytes>,
        registration_tx: &mut Option<oneshot::Sender<RegistrationOutcome>>,
        control: &ControlParams,
        shutdown: &CancellationToken,
        streams: &mut JoinSet<()>,
    ) {
        let kind = classify(request.headers());
        debug!(?kind, path = request.uri().path(), "edge opened a stream");
        match kind {
            StreamKind::Control => {
                let Some(tx) = registration_tx.take() else {
                    streams.spawn(respond_with_status(EdgeResponder::Http2(respond), StatusCode::BAD_REQUEST));
                    return;
                };
                let send = match respond.send_response(Response::new(()), false) {
                    Ok(send) => send,
                    Err(err) => return drop(tx.send(Err(err.into()))),
                };
                let stream = duplex(request.into_body(), send);
                let task = ControlTask {
                    credentials: Arc::clone(&self.credentials),
                    identity: Arc::clone(&self.identity),
                    params: control.clone(),
                };
                let shutdown = shutdown.clone();
                streams.spawn(async move {
                    if let Err(err) = task.run(stream, tx, shutdown).await {
                        debug!(%err, "control stream ended");
                    }
                });
            }
            StreamKind::ConfigurationUpdate => {
                streams.spawn(acknowledge_configuration(request, respond));
            }
            StreamKind::WebSocket | StreamKind::Http => {
                let exchange = if kind == StreamKind::WebSocket { Exchange::WebSocket } else { Exchange::Http };
                let ingress = Arc::clone(&self.ingress);
                streams.spawn(async move {
                    let service = ingress.resolve(request.uri().path());
                    service
                        .serve(EdgeRequest {
                            exchange,
                            request: request.map(TransportBody::http2),
                            respond: EdgeResponder::Http2(respond),
                        })
                        .await;
                });
            }
            // Why: WARP private-network routing is not offered by this connector.
            StreamKind::Tcp => {
                streams.spawn(respond_with_status(EdgeResponder::Http2(respond), StatusCode::BAD_GATEWAY));
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct ControlParams {
    pub conn_index: u8,
    pub local_ip: IpAddr,
    pub previous_attempts: u8,
    pub events: mpsc::UnboundedSender<TunnelEvent>,
}

pub(crate) struct ControlTask {
    pub credentials: Arc<TunnelCredentials>,
    pub identity: Arc<ClientIdentity>,
    pub params: ControlParams,
}

impl ControlTask {
    pub(crate) async fn run<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        stream: S,
        registered: oneshot::Sender<RegistrationOutcome>,
        shutdown: CancellationToken,
    ) -> Result<(), EdgeError> {
        let mut rpc = RpcConn::new(stream);
        let request = RegistrationRequest {
            credentials: &self.credentials,
            conn_index: self.params.conn_index,
            identity: &self.identity,
            origin_local_ip: self.params.local_ip,
            previous_attempts: self.params.previous_attempts,
        };
        let registration = async {
            let registrar = rpc.bootstrap().await?;
            let details = registration::register(&mut rpc, registrar, &request).await?;
            Ok::<_, EdgeError>((registrar, details))
        };
        let outcome =
            timeout(REGISTRATION_TIMEOUT, registration).await.unwrap_or(Err(EdgeError::Timeout("registration")));
        let registrar = match outcome {
            Ok((registrar, details)) => {
                let _ = registered.send(Ok(details));
                registrar
            }
            Err(err) => {
                let _ = registered.send(Err(err));
                return Ok(());
            }
        };
        rpc.serve_until(shutdown.cancelled()).await?;
        match timeout(GRACE_PERIOD, registration::unregister(&mut rpc, registrar)).await {
            // Why: the edge answers unregister with GOAWAY and may close the stream before the RPC return arrives.
            Ok(Ok(()) | Err(EdgeError::EdgeClosed(_))) => {
                info!(conn_index = self.params.conn_index, "unregistered tunnel connection");
                let _ = self.params.events.send(TunnelEvent::Unregistered { conn_index: self.params.conn_index });
            }
            Ok(Err(err)) => warn!(?err, conn_index = self.params.conn_index, "unregister failed"),
            Err(_) => warn!(conn_index = self.params.conn_index, "unregister timed out"),
        }
        Ok(())
    }
}

/// A remote configuration push (`update-configuration`); body `{version, config}`.
#[derive(Deserialize)]
struct ConfigurationUpdate {
    version: i32,
    config: Box<serde_json::value::RawValue>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigurationAck {
    last_applied_version: i32,
    err: Option<String>,
}

/// Acknowledges a configuration push without applying it: ingress is always defined locally by this connector.
async fn acknowledge_configuration(request: Request<RecvStream>, mut respond: SendResponse<Bytes>) {
    let body = match Limited::new(EdgeBody::new(request.into_body()), MAX_CONFIGURATION_BYTES).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(err) => {
            warn!(%err, "could not read a configuration push");
            return respond_with_status(EdgeResponder::Http2(respond), StatusCode::BAD_REQUEST).await;
        }
    };
    let update: ConfigurationUpdate = match serde_json::from_slice(&body) {
        Ok(update) => update,
        Err(err) => {
            warn!(%err, "malformed configuration push");
            return respond_with_status(EdgeResponder::Http2(respond), StatusCode::BAD_REQUEST).await;
        }
    };
    debug!(version = update.version, config = %update.config, "edge pushed a remote configuration; local ingress stays authoritative");
    let ack = serde_json::to_vec(&ConfigurationAck { last_applied_version: update.version, err: None })
        .expect("invariant: the acknowledgement is plain serializable data");
    let mut head = Response::new(());
    head.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let result = respond.send_response(head, false).and_then(|mut send| send.send_data(Bytes::from(ack), true));
    if let Err(err) = result {
        debug!(%err, "edge left before the configuration acknowledgement");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acknowledgement_matches_cloudflared_json() {
        let ack = ConfigurationAck { last_applied_version: 7, err: None };
        assert_eq!(serde_json::to_string(&ack).expect("serializable"), r#"{"lastAppliedVersion":7,"err":null}"#);
    }

    #[test]
    fn parses_a_configuration_push() {
        let update: ConfigurationUpdate =
            serde_json::from_str(r#"{"version":3,"config":{"ingress":[{"service":"http_status:404"}]}}"#)
                .expect("valid");
        assert_eq!(update.version, 3);
        assert!(update.config.get().contains("ingress"));
    }

    #[tokio::test]
    async fn shutdown_cancels_an_in_progress_tls_handshake() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let edge = listener.local_addr().expect("address");
        let connector = Connector {
            tls: crate::tls::edge_client_config(Protocol::Http2),
            protocol: Protocol::Http2,
            credentials: Arc::new(TunnelCredentials {
                account_tag: "test".into(),
                tunnel_id: uuid::Uuid::from_u128(1),
                secret: vec![1],
            }),
            identity: Arc::new(ClientIdentity::for_this_process()),
            ingress: Arc::new(Ingress::default()),
            active_quic: Arc::new(AtomicUsize::new(0)),
        };
        let shutdown = CancellationToken::new();
        let (events, _) = mpsc::unbounded_channel();
        let dial = Dial { conn_index: 0, edge, previous_attempts: 0 };
        let mut quic_endpoint = crate::quic_connection::EndpointSlot::default();
        let running = connector.run(&dial, &mut quic_endpoint, &events, &shutdown);
        tokio::pin!(running);
        let (mut tcp, _) = tokio::select! {
            accepted = listener.accept() => accepted.expect("connector connected"),
            end = &mut running => panic!("connection ended before cancellation: {:?}", end.result),
        };
        let mut first_byte = [0];
        tokio::select! {
            read = tokio::io::AsyncReadExt::read_exact(&mut tcp, &mut first_byte) => { read.expect("TLS handshake started"); }
            end = &mut running => panic!("TLS ended before cancellation: {:?}", end.result),
        }
        shutdown.cancel();
        // Why: shutdown must complete before the configured dial timeout can rescue an uncancelled handshake.
        let end = timeout(DIAL_TIMEOUT / 2, running).await.expect("cancelled before dial timeout");
        assert!(!end.registered);
        end.result.expect("clean cancellation");
    }
}
