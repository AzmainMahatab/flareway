//! One connection to the edge over HTTP/2: dialing, registration, dispatch and drain (`cloudflared`
//! `connection/http2.go`, `connection/control.go`). What the streams mean is [`flareway_protocol::http2`]'s.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use flareway_protocol::ProtocolError;
use flareway_protocol::credentials::TunnelCredentials;
use flareway_protocol::http2::{EdgeStream, Http2Connection};
use flareway_protocol::registration::{ClientIdentity, ConnectionDetails, Registrar, RegistrationRequest};
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::EdgeError;
use crate::ingress::Ingress;
use crate::private_http;
use crate::service::EdgeRequest;
use crate::tls::http2_server_name;
use crate::transport::{EdgeBody, EdgeResponder};
use crate::tunnel::{Protocol, TunnelEvent};

// Why: cloudflared's edge dial timeout (`edgediscovery/dial.go`).
pub(crate) const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
// Why: bounds the wait for the edge to open the control stream and answer registration. cloudflared uses 5 s per
// RPC; 15 s tolerates slow links, and a stuck registration is retried on the next edge address anyway.
pub(crate) const REGISTRATION_TIMEOUT: Duration = Duration::from_secs(15);
// Why: cloudflared's default `--grace-period`, the time in-flight requests get after unregistering.
pub(crate) const GRACE_PERIOD: Duration = Duration::from_secs(30);
/// One identity per process, shared by all its connections.
pub(crate) fn identity_of_this_process() -> ClientIdentity {
    ClientIdentity::new(Uuid::new_v4(), format!("{}_{}", std::env::consts::OS, std::env::consts::ARCH))
}

/// Everything shared by all connections of one tunnel.
pub(crate) struct Connector {
    pub tls: Arc<ClientConfig>,
    pub protocol: Protocol,
    pub credentials: Arc<TunnelCredentials>,
    pub identity: Arc<ClientIdentity>,
    pub ingress: Arc<Ingress>,
    pub hostname: Arc<str>,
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
        let _ = events.send(TunnelEvent::Connected {
            conn_index: self.conn_index,
            location,
            edge: self.edge,
            protocol: protocol.into(),
        });
    }
}

pub(crate) struct ConnectionEnd {
    pub registered: bool,
    pub result: Result<(), EdgeError>,
}

/// Connects to `edge` and returns the connection with this machine's address on it.
pub(crate) async fn connect_http2(
    tls: &Arc<ClientConfig>,
    edge: SocketAddr,
) -> Result<(Http2Connection<TlsStream<TcpStream>>, IpAddr), EdgeError> {
    let tcp = timeout(DIAL_TIMEOUT, TcpStream::connect(edge))
        .await
        .map_err(|_| EdgeError::Timeout("the edge TCP connection"))??;
    tcp.set_nodelay(true)?;
    let local_ip = tcp.local_addr()?.ip();
    let tls = timeout(DIAL_TIMEOUT, TlsConnector::from(Arc::clone(tls)).connect(http2_server_name(), tcp))
        .await
        .map_err(|_| EdgeError::Timeout("the edge TLS handshake"))??;
    let h2 = timeout(DIAL_TIMEOUT, Http2Connection::handshake(tls))
        .await
        .map_err(|_| EdgeError::Timeout("the edge HTTP/2 preface"))??;
    Ok((h2, local_ip))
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
            result = connect_http2(&self.tls, dial.edge) => result?,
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
                    Some(Ok(stream)) => self.dispatch(stream, &mut registration_tx, &control, shutdown, &mut streams),
                    Some(Err(err)) if draining => {
                        debug!(%err, conn_index = dial.conn_index, "edge connection closed while draining");
                        return Ok(());
                    }
                    Some(Err(err)) => return Err(err.into()),
                    None if draining => return Ok(()),
                    None => return Err(ProtocolError::EdgeClosed("the tunnel was shut down").into()),
                },
                outcome = &mut registration_rx, if awaiting_registration => {
                    awaiting_registration = false;
                    let details =
                        outcome.map_err(|_| ProtocolError::RpcProtocol("control stream handler vanished".into()))??;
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

    fn dispatch(
        &self,
        stream: EdgeStream,
        registration_tx: &mut Option<oneshot::Sender<RegistrationOutcome>>,
        control: &ControlParams,
        shutdown: &CancellationToken,
        streams: &mut JoinSet<()>,
    ) {
        match stream {
            EdgeStream::Control(stream) => {
                let registered = registration_tx.take().expect("invariant: the session yields one control stream");
                let task = ControlTask {
                    credentials: Arc::clone(&self.credentials),
                    identity: Arc::clone(&self.identity),
                    params: control.clone(),
                };
                let shutdown = shutdown.clone();
                streams.spawn(async move {
                    if let Err(err) = task.run(stream, registered, shutdown).await {
                        debug!(%err, "control stream ended");
                    }
                });
            }
            EdgeStream::Configuration(push) => {
                streams.spawn(push.acknowledge());
            }
            EdgeStream::Tcp(stream) => {
                let ingress = Arc::clone(&self.ingress);
                let tunnel = Arc::clone(&self.hostname);
                streams.spawn(private_http::serve(stream, ingress, tunnel, shutdown.clone()));
            }
            EdgeStream::Request(asked) => {
                let ingress = Arc::clone(&self.ingress);
                let tunnel = Arc::clone(&self.hostname);
                streams.spawn(async move {
                    let request = EdgeRequest {
                        exchange: asked.exchange,
                        request: asked.request.map(EdgeBody::http2),
                        respond: EdgeResponder::Http2(asked.respond),
                        tunnel,
                    };
                    ingress.resolve(request.request.uri().path()).serve(request).await;
                });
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
        let request = RegistrationRequest {
            credentials: &self.credentials,
            conn_index: self.params.conn_index,
            identity: &self.identity,
            origin_local_ip: self.params.local_ip,
            previous_attempts: self.params.previous_attempts,
        };
        let mut registrar = match timeout(REGISTRATION_TIMEOUT, Registrar::register(stream, &request)).await {
            Ok(Ok(registrar)) => {
                let _ = registered.send(Ok(registrar.details().clone()));
                registrar
            }
            Ok(Err(err)) => {
                let _ = registered.send(Err(err.into()));
                return Ok(());
            }
            Err(_) => {
                let _ = registered.send(Err(EdgeError::Timeout("registration")));
                return Ok(());
            }
        };
        registrar.serve_until(shutdown.cancelled()).await?;
        match timeout(GRACE_PERIOD, registrar.unregister()).await {
            Ok(Ok(())) => {
                info!(conn_index = self.params.conn_index, "unregistered tunnel connection");
                let _ = self.params.events.send(TunnelEvent::Unregistered { conn_index: self.params.conn_index });
            }
            Ok(Err(err)) => warn!(?err, conn_index = self.params.conn_index, "unregister failed"),
            Err(_) => warn!(conn_index = self.params.conn_index, "unregister timed out"),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_cancels_an_in_progress_tls_handshake() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let edge = listener.local_addr().expect("address");
        let connector = Connector {
            tls: crate::tls::edge_client_config(Protocol::Http2, &[]).expect("TLS"),
            protocol: Protocol::Http2,
            credentials: Arc::new(TunnelCredentials {
                account_tag: "test".into(),
                tunnel_id: uuid::Uuid::from_u128(1),
                secret: vec![1],
            }),
            identity: Arc::new(identity_of_this_process()),
            ingress: Arc::new(Ingress::default()),
            hostname: "test".into(),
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
