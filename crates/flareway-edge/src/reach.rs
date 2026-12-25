//! Whether this network lets a connector through to Cloudflare's tunnel edge at all.

use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::CertificateDer;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tracing::debug;

use crate::EdgeError;
use crate::connection::connect_http2;
use crate::discovery::{EdgeAddresses, EdgeEndpoint, IpFamily, IpVersion, discover};
use crate::quic_connection::{EndpointSlot, connect_quic};
use crate::tls::edge_client_config;
use crate::tunnel::{Protocol, ProtocolMode};

// Why: a handshake takes well under a second, and TCP repeats a lost first packet after 1 s and 3 s. A firewall that
// drops packets costs this long at every start.
const ANSWER_DEADLINE: Duration = Duration::from_secs(5);

/// Whether any edge address completes a handshake over a protocol and address family that a tunnel may use.
///
/// Everything is tried at once and the first success decides, so this takes one handshake on an open network. An edge
/// that cannot be discovered does not answer either. `edge` replaces Cloudflare's, as in [`TunnelConfig`](crate::tunnel::TunnelConfig).
pub async fn edge_answers(
    protocol: ProtocolMode,
    ip_version: IpVersion,
    edge: Option<&EdgeEndpoint>,
) -> Result<bool, EdgeError> {
    let addresses = match edge {
        Some(edge) => edge.addresses.clone(),
        None => match discover(ip_version).await {
            Ok(addresses) => addresses,
            Err(err) => {
                debug!(%err, "the edge cannot be discovered");
                return Ok(false);
            }
        },
    };
    let extra_roots = edge.map_or(&[][..], |edge| &edge.extra_roots);
    let mut handshakes = handshakes(protocol, &addresses, extra_roots)?;
    let first_success = async {
        while let Some(handshake) = handshakes.join_next().await {
            match handshake {
                Ok(Ok(())) => return true,
                Ok(Err(err)) => debug!(%err, "an edge address does not answer"),
                Err(err) => std::panic::resume_unwind(err.into_panic()),
            }
        }
        false
    };
    Ok(timeout(ANSWER_DEADLINE, first_success).await.unwrap_or(false))
}

/// Starts one handshake for each protocol with the first address of each region and family.
fn handshakes(
    protocol: ProtocolMode,
    addresses: &EdgeAddresses,
    extra_roots: &[CertificateDer<'static>],
) -> Result<JoinSet<Result<(), EdgeError>>, EdgeError> {
    let mut handshakes = JoinSet::new();
    for protocol in protocol.allowed() {
        let tls = edge_client_config(*protocol, extra_roots)?;
        for region in (0..).take(addresses.regions().len()) {
            for family in [IpFamily::V6, IpFamily::V4] {
                let Some(edge) = addresses.pick_family(region, family, 0) else { continue };
                let tls = Arc::clone(&tls);
                match protocol {
                    Protocol::Http2 => handshakes.spawn(async move { connect_http2(&tls, edge).await.map(drop) }),
                    Protocol::Quic => handshakes
                        .spawn(async move { connect_quic(&tls, edge, &mut EndpointSlot::default()).await.map(drop) }),
                };
            }
        }
    }
    Ok(handshakes)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use flareway_protocol::endpoint::{HTTP2_SERVER_NAME, QUIC_SERVER_NAME};
    use rustls_pki_types::PrivatePkcs8KeyDer;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, UdpSocket};
    use tokio_rustls::TlsAcceptor;
    use tokio_util::task::AbortOnDropHandle;

    use super::*;
    use crate::discovery::Region;

    fn at(addrs: Vec<SocketAddr>) -> EdgeEndpoint {
        let region = Region { name: "loopback".into(), addrs };
        EdgeEndpoint { addresses: EdgeAddresses::new(vec![region]).expect("addresses"), extra_roots: Vec::new() }
    }

    fn server_tls(edge: &mut EdgeEndpoint) -> rustls::ServerConfig {
        let names = vec![HTTP2_SERVER_NAME.to_owned(), QUIC_SERVER_NAME.to_owned()];
        let certified = rcgen::generate_simple_self_signed(names).expect("certificate");
        edge.extra_roots.push(certified.cert.der().clone());
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key.into())
            .expect("server certificate")
    }

    async fn answers(protocol: ProtocolMode, edge: &EdgeEndpoint) -> bool {
        edge_answers(protocol, IpVersion::Auto, Some(edge)).await.expect("valid setup")
    }

    #[tokio::test]
    async fn one_working_protocol_is_enough() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let mut tcp_only = at(vec![listener.local_addr().expect("address")]);
        let acceptor = TlsAcceptor::from(Arc::new(server_tls(&mut tcp_only)));
        let _server = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut open = Vec::new();
            loop {
                let (tcp, _) = listener.accept().await.expect("accept");
                let mut tls = acceptor.accept(tcp).await.expect("the connector trusts the extra root");
                // The edge is the HTTP/2 client: it opens with the preface and an empty SETTINGS frame. The connector may
                // be gone already.
                let _ = tls.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0").await;
                open.push(tls);
            }
        }));
        assert!(answers(ProtocolMode::Http2, &tcp_only).await);
        assert!(answers(ProtocolMode::Auto, &tcp_only).await);

        let mut udp_only = at(vec!["127.0.0.1:9".parse().expect("address")]);
        let mut tls = server_tls(&mut udp_only);
        tls.alpn_protocols = vec![flareway_protocol::endpoint::QUIC_ALPN.to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("QUIC TLS");
        let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().expect("address")).expect("bind");
        udp_only.addresses = at(vec![endpoint.local_addr().expect("address")]).addresses;
        let _server = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut open = Vec::new();
            while let Some(incoming) = endpoint.accept().await {
                open.push(incoming.await);
            }
        }));
        assert!(answers(ProtocolMode::Quic, &udp_only).await);
        assert!(answers(ProtocolMode::Auto, &udp_only).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_port_that_stays_silent_or_belongs_to_someone_else_is_no_answer() {
        // Accepts TCP but says nothing, on both transports, as some firewalls do.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let _silent = UdpSocket::bind(address).await.expect("bind");
        assert!(!answers(ProtocolMode::Auto, &at(vec![address])).await);

        // A proxy that answers with its own certificate.
        let mut intercepted = at(vec![address]);
        let acceptor = TlsAcceptor::from(Arc::new(server_tls(&mut intercepted)));
        intercepted.extra_roots.clear();
        let _proxy = AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.expect("accept");
                assert!(acceptor.accept(tcp).await.is_err(), "the connector must refuse this certificate");
            }
        }));
        assert!(!answers(ProtocolMode::Http2, &intercepted).await);
    }
}
