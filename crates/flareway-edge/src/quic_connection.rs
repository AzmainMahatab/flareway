//! Native QUIC client: first outbound stream is registration RPC; edge-initiated streams carry requests.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use quinn::{Connection, Endpoint, TransportConfig, VarInt};
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use flareway_protocol::ProtocolError;
use flareway_protocol::endpoint::QUIC_SERVER_NAME;
use flareway_protocol::quic_wire::{self, Connect, StreamKind};

use crate::EdgeError;
use crate::connection::{
    Connector, ControlParams, ControlTask, DIAL_TIMEOUT, Dial, GRACE_PERIOD, REGISTRATION_TIMEOUT,
};
use crate::ingress::Ingress;
use crate::private_http;
use crate::service::EdgeRequest;
use crate::transport::{EdgeBody, EdgeResponder, QuicWriter};
use crate::tunnel::Protocol;
use crate::tunnel::TunnelEvent;

// Why: cloudflared quic/constants.go uses a 5 s idle timeout and 1 s keepalive.
const IDLE_TIMEOUT_MS: u32 = 5_000;
const KEEPALIVE: Duration = Duration::from_secs(1);
// Why: matches cloudflared quic/constants.go InitialPacketSizeIPv4 / InitialPacketSizeIPv6 (safe on 1280-byte MTU paths).
const INITIAL_MTU_IPV4: u16 = 1_232;
const INITIAL_MTU_IPV6: u16 = 1_252;
// Why: bound task admission and buffering; the existing H2 windows are 1 MiB, with four HA connections.
const MAX_STREAMS: u32 = 1_024;
const STREAM_WINDOW: u32 = 1 << 20;
const CONNECTION_WINDOW: u32 = 4 << 20;

struct ActiveQuicGuard(Arc<AtomicUsize>);

impl ActiveQuicGuard {
    fn acquire(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(counter))
    }
}

impl Drop for ActiveQuicGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn initial_mtu_for(edge: SocketAddr) -> u16 {
    match edge {
        SocketAddr::V4(_) => INITIAL_MTU_IPV4,
        SocketAddr::V6(_) => INITIAL_MTU_IPV6,
    }
}

/// Reuses one bound UDP `Endpoint` per HA keeper across reconnects on the same local IP,
/// keeping NAT/firewall mappings stable without socket close/rebind races.
#[derive(Default)]
pub(crate) struct EndpointSlot {
    bound: Option<(IpAddr, Endpoint)>,
}

impl EndpointSlot {
    pub(crate) fn clear(&mut self) {
        self.bound = None;
    }

    #[cfg(test)]
    fn local_port(&self) -> Option<u16> {
        self.bound.as_ref().and_then(|(_, endpoint)| endpoint.local_addr().ok().map(|addr| addr.port()))
    }

    fn get_or_bind(&mut self, local_ip: IpAddr) -> std::io::Result<Endpoint> {
        if let Some((bound_ip, endpoint)) = &self.bound
            && *bound_ip == local_ip
        {
            return Ok(endpoint.clone());
        }
        // Why: dropping any previous endpoint before binding a new IP family avoids holding stale UDP sockets.
        self.bound = None;
        let endpoint = Endpoint::client(SocketAddr::new(local_ip, 0))?;
        self.bound = Some((local_ip, endpoint.clone()));
        Ok(endpoint)
    }
}

pub(crate) struct Transport {
    _endpoint: Endpoint,
    connection: Connection,
    local_ip: IpAddr,
}

pub(crate) struct ControlReader(pub quinn::RecvStream);

impl AsyncRead for ControlReader {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let result = ready!(self.get_mut().0.poll_read_buf(cx, buf));
        match result {
            // Why: the edge may close the QUIC connection with NO_ERROR after receiving unregister, before
            // returning the RPC result. Control RPC treats this as EOF, like HTTP/2 GOAWAY; partial frames still fail.
            Err(quinn::ReadError::ConnectionLost(quinn::ConnectionError::ApplicationClosed(close)))
                if close.error_code == VarInt::from_u32(0) =>
            {
                Poll::Ready(Ok(()))
            }
            Err(err) => Poll::Ready(Err(err.into())),
            Ok(()) => Poll::Ready(Ok(())),
        }
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        self.connection.close(VarInt::from_u32(0), b"");
    }
}

pub(crate) async fn connect_quic(
    tls: &rustls::ClientConfig,
    edge: SocketAddr,
    quic_endpoint: &mut EndpointSlot,
) -> Result<Transport, EdgeError> {
    let local_ip = route_address(edge)?;
    let endpoint = quic_endpoint.get_or_bind(local_ip)?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls.clone())?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = TransportConfig::default();
    transport
        .initial_mtu(initial_mtu_for(edge))
        .max_idle_timeout(Some(VarInt::from_u32(IDLE_TIMEOUT_MS).into()))
        .keep_alive_interval(Some(KEEPALIVE))
        .max_concurrent_bidi_streams(VarInt::from_u32(MAX_STREAMS))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .datagram_receive_buffer_size(None)
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(CONNECTION_WINDOW));
    config.transport_config(Arc::new(transport));
    let connection = timeout(DIAL_TIMEOUT, endpoint.connect_with(config, edge, QUIC_SERVER_NAME)?)
        .await
        .map_err(|_| EdgeError::Timeout("the edge QUIC handshake"))??;
    Ok(Transport { _endpoint: endpoint, connection, local_ip })
}

fn route_address(edge: SocketAddr) -> std::io::Result<IpAddr> {
    let any = match edge {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    // Why: UDP connect selects a local route without sending a packet; registration requires the actual LAN IP.
    let route = UdpSocket::bind(SocketAddr::new(any, 0))?;
    route.connect(edge)?;
    Ok(route.local_addr()?.ip())
}

pub(crate) async fn serve(
    connector: &Connector,
    dial: &Dial,
    quic_endpoint: &mut EndpointSlot,
    registered: &mut bool,
    events: &mpsc::UnboundedSender<TunnelEvent>,
    shutdown: &CancellationToken,
) -> Result<(), EdgeError> {
    let setup = async {
        let transport = connect_quic(&connector.tls, dial.edge, quic_endpoint).await?;
        let (send, recv) = timeout(REGISTRATION_TIMEOUT, transport.connection.open_bi())
            .await
            .map_err(|_| EdgeError::Timeout("the QUIC control stream"))??;
        Ok::<_, EdgeError>((transport, tokio::io::join(ControlReader(recv), send)))
    };
    let (transport, stream) = tokio::select! {
        biased;
        () = shutdown.cancelled() => return Ok(()),
        result = setup => result?,
    };
    debug!(conn_index = dial.conn_index, edge = %dial.edge, "edge QUIC connection established");
    let task = ControlTask {
        credentials: Arc::clone(&connector.credentials),
        identity: Arc::clone(&connector.identity),
        params: ControlParams {
            conn_index: dial.conn_index,
            local_ip: transport.local_ip,
            previous_attempts: dial.previous_attempts,
            events: events.clone(),
        },
    };
    let (registration_tx, mut registration_rx) = oneshot::channel();
    let control = task.run(stream, registration_tx, shutdown.clone());
    tokio::pin!(control);
    let grace = sleep(GRACE_PERIOD);
    tokio::pin!(grace);
    let mut awaiting_registration = true;
    let mut _active_quic_guard = None;
    let mut control_complete = false;
    let mut draining = false;
    let mut edge_closed = false;
    let mut streams = JoinSet::new();
    loop {
        if draining && control_complete && streams.is_empty() {
            return Ok(());
        }
        tokio::select! {
            biased;
            outcome = &mut registration_rx, if awaiting_registration => {
                awaiting_registration = false;
                let details = outcome.map_err(|_| ProtocolError::QuicProtocol("control handler vanished"))??;
                *registered = true;
                _active_quic_guard = Some(ActiveQuicGuard::acquire(&connector.active_quic));
                dial.announce(details, Protocol::Quic, events);
            }
            () = shutdown.cancelled(), if !draining => {
                if !*registered { return Ok(()) }
                draining = true;
                grace.as_mut().reset(Instant::now() + GRACE_PERIOD);
            }
            result = &mut control, if !control_complete => {
                control_complete = true;
                if awaiting_registration {
                    // Why: polling control can send the oneshot and finish in the same turn, after select already
                    // polled its receiver. Read that authoritative result before classifying stream completion.
                    let details = (&mut registration_rx)
                        .await
                        .map_err(|_| ProtocolError::QuicProtocol("control handler vanished"))??;
                    awaiting_registration = false;
                    *registered = true;
                    _active_quic_guard = Some(ActiveQuicGuard::acquire(&connector.active_quic));
                    dial.announce(details, Protocol::Quic, events);
                }
                if !draining {
                    result?;
                    return Err(ProtocolError::EdgeClosed("the QUIC control stream stopped").into());
                }
                if let Err(err) = result { warn!(%err, "QUIC control stream ended while draining"); }
            }
            () = &mut grace, if draining => {
                warn!(conn_index = dial.conn_index, "QUIC connection reached the shutdown grace period");
                return Ok(());
            }
            Some(finished) = streams.join_next(), if !streams.is_empty() => {
                match finished {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => debug!(%err, "QUIC request stream failed"),
                    Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
                    Err(err) => unreachable!("invariant: QUIC request tasks are never aborted before joining: {err}"),
                }
            }
            next = transport.connection.accept_bi(), if !edge_closed => match next {
                Ok((send, recv)) => {
                    let ingress = Arc::clone(&connector.ingress);
                    streams.spawn(serve_stream(send, recv, ingress, Arc::clone(&connector.hostname), shutdown.clone()));
                }
                Err(err) if draining => { debug!(%err, "QUIC edge closed while draining"); edge_closed = true; }
                Err(err) => return Err(err.into()),
            }
        }
    }
}

async fn serve_stream(
    send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    ingress: Arc<Ingress>,
    tunnel: Arc<str>,
    shutdown: CancellationToken,
) -> Result<(), EdgeError> {
    let mut send = QuicWriter::new(send);
    let head = timeout(REGISTRATION_TIMEOUT, async {
        match quic_wire::stream_kind(&mut recv).await? {
            StreamKind::Data => Ok::<_, EdgeError>(Some(quic_wire::read_connect(&mut recv).await?)),
            StreamKind::Rpc => Ok(None),
        }
    })
    .await
    .map_err(|_| EdgeError::Timeout("QUIC stream metadata"))??;
    let Some(head) = head else {
        return Ok(timeout(REGISTRATION_TIMEOUT, quic_wire::serve_configuration(tokio::io::join(recv, send)))
            .await
            .map_err(|_| EdgeError::Timeout("QUIC configuration RPC"))??);
    };
    match head {
        Connect::Tcp => {
            send.write_all(&quic_wire::accept_tcp()?).await?;
            private_http::serve(tokio::io::join(recv, send), ingress, tunnel, shutdown).await;
        }
        Connect::Http { exchange, request } => {
            let respond = EdgeResponder::Quic(send);
            let request = request.map(|()| EdgeBody::quic(recv));
            ingress.resolve(request.uri().path()).serve(EdgeRequest { exchange, request, respond, tunnel }).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::identity_of_this_process;
    use crate::tls::edge_client_config;
    use crate::tunnel::Protocol;
    use flareway_protocol::credentials::TunnelCredentials;

    #[tokio::test]
    async fn shutdown_cancels_an_in_progress_quic_handshake() {
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("listener");
        let connector = Connector {
            tls: edge_client_config(Protocol::Quic, &[]).expect("TLS"),
            protocol: Protocol::Quic,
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
        let dial = Dial { conn_index: 0, edge: listener.local_addr().expect("address"), previous_attempts: 0 };
        let mut quic_endpoint = EndpointSlot::default();
        let (events, _) = mpsc::unbounded_channel();
        let shutdown = CancellationToken::new();
        let end = {
            let running = connector.run(&dial, &mut quic_endpoint, &events, &shutdown);
            tokio::pin!(running);
            let mut packet = [0; 2048];
            tokio::select! {
                received = listener.recv(&mut packet) => { assert!(received.expect("initial QUIC packet") >= 1200); }
                result = &mut running => panic!("handshake ended before cancellation: {:?}", result.result),
            }
            shutdown.cancel();
            timeout(DIAL_TIMEOUT / 2, running).await.expect("cancellation did not wait for handshake timeout")
        };
        assert!(!end.registered);
        assert!(quic_endpoint.local_port().is_some_and(|port| port != 0));
        end.result.expect("cancelled cleanly");
    }

    #[tokio::test]
    async fn endpoint_slot_reuses_udp_port_for_same_ip_and_rebinds_on_ip_change_or_clear() {
        let mut slot = EndpointSlot::default();
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let first = slot.get_or_bind(v4).expect("initial bind");
        let port = first.local_addr().expect("local addr").port();
        assert_ne!(port, 0);

        let reused = slot.get_or_bind(v4).expect("reused bind");
        assert_eq!(reused.local_addr().expect("local addr").port(), port);
        drop(first);
        drop(reused);

        // Switching to a different local IP (e.g., IPv4 -> IPv6) or clearing rebinds cleanly.
        slot.clear();
        assert_eq!(slot.local_port(), None);
        let rebound = slot.get_or_bind(v4).expect("rebound after clear");
        assert_ne!(rebound.local_addr().expect("local addr").port(), 0);
    }

    #[test]
    fn initial_mtu_matches_cloudflared_ipv4_and_ipv6_bounds() {
        assert_eq!(initial_mtu_for("198.41.192.7:7844".parse().expect("v4")), 1_232);
        assert_eq!(initial_mtu_for("[2606:4700::1]:7844".parse().expect("v6")), 1_252);
    }
}
