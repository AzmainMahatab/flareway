//! Carrier clients against a loopback TLS relay whose certificate only a private test CA vouches for.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use flareway::auth::carrier::CarrierRoute;
use flareway::auth::noise::{E2E_SUBPROTOCOL, NoisePrivateKey};
use flareway::edge::carrier::{CarrierError, handshake_e2e_server};
use flareway::edge::tls::crypto_provider;
use flareway::{CarrierDialer, CarrierStream, Error, TcpForwarderBuilder};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::PrivateKeyDer;
use rustls::{CertificateError, ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_util::sync::CancellationToken;

const DEADLINE: Duration = Duration::from_secs(10);

async fn within<F: Future>(step: F) -> F::Output {
    tokio::time::timeout(DEADLINE, step).await.expect("step finishes before its deadline")
}

/// A relay on loopback that serves one carrier session, answering `ping` with `pong`.
struct Relay {
    addr: SocketAddr,
    trusts_test_ca: Arc<ClientConfig>,
    session: JoinHandle<io::Result<()>>,
}

impl Relay {
    async fn start(e2e_key: Option<NoisePrivateKey>) -> Self {
        let mut ca = CertificateParams::new(Vec::new()).expect("CA parameters");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().expect("CA key")).expect("CA");
        let key = KeyPair::generate().expect("server key");
        let cert = CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .expect("server parameters")
            .signed_by(&key, &ca)
            .expect("server certificate");

        let server = ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).expect("PKCS#8 key"),
            )
            .expect("server TLS");
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).expect("test root");
        let client = ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let session = tokio::spawn(serve_one(listener, TlsAcceptor::from(Arc::new(server)), e2e_key));
        Self { addr, trusts_test_ca: Arc::new(client), session }
    }

    fn url(&self) -> String {
        format!("https://{}/.flareway/tcp/pg", self.addr)
    }
}

async fn serve_one(listener: TcpListener, tls: TlsAcceptor, e2e_key: Option<NoisePrivateKey>) -> io::Result<()> {
    let (tcp, _) = listener.accept().await?;
    let tls = tls.accept(tcp).await?;
    let encrypted = e2e_key.is_some();
    // Why: tungstenite fixes the callback's signature.
    #[allow(clippy::result_large_err, clippy::unnecessary_wraps)]
    let negotiate = |_: &Request, mut response: Response| -> Result<Response, ErrorResponse> {
        if encrypted {
            let protocol = E2E_SUBPROTOCOL.parse().expect("header value");
            response.headers_mut().insert("sec-websocket-protocol", protocol);
        }
        Ok(response)
    };
    let mut socket = tokio_tungstenite::accept_hdr_async(tls, negotiate).await.map_err(io::Error::other)?;
    let never = CancellationToken::new();
    let mut stream = match e2e_key {
        Some(key) => {
            let route = CarrierRoute::Tcp("pg".into());
            let transport =
                handshake_e2e_server(&mut socket, &key, &route, never.clone()).await.map_err(io::Error::other)?;
            CarrierStream::encrypted(socket, transport, never)
        }
        None => CarrierStream::plain(socket, never),
    };
    let mut request = [0; 4];
    stream.read_exact(&mut request).await?;
    assert_eq!(&request, b"ping");
    stream.write_all(b"pong").await?;
    assert_eq!(stream.read(&mut request).await?, 0, "the client closes the session");
    Ok(())
}

async fn ping_then_close(mut stream: impl AsyncRead + AsyncWrite + Unpin) {
    within(async {
        stream.write_all(b"ping").await.expect("write");
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await.expect("read");
        assert_eq!(&reply, b"pong");
        stream.shutdown().await.expect("close");
    })
    .await;
}

#[tokio::test]
async fn dialer_accepts_a_relay_vouched_for_by_the_supplied_roots() {
    for e2e_key in [None, Some(NoisePrivateKey::generate().expect("key"))] {
        let relay = Relay::start(e2e_key.clone()).await;
        let mut dialer =
            CarrierDialer::parse(&relay.url()).expect("target").tls_config(Arc::clone(&relay.trusts_test_ca));
        if let Some(key) = &e2e_key {
            dialer = dialer.e2e_pubkey(key.public_key());
        }
        let connection = within(Box::pin(dialer.connect(CancellationToken::new()))).await.expect("trusted relay");
        assert_eq!(connection.is_encrypted(), e2e_key.is_some());
        ping_then_close(connection.into_io(CancellationToken::new())).await;
        within(relay.session).await.expect("relay task").expect("relay session");
    }
}

#[tokio::test]
async fn forwarder_accepts_a_relay_vouched_for_by_the_supplied_roots() {
    let relay = Relay::start(None).await;
    let forwarder = TcpForwarderBuilder::parse(&relay.url())
        .expect("target")
        .tls_config(Arc::clone(&relay.trusts_test_ca))
        .start(CancellationToken::new())
        .await
        .expect("forwarder");
    ping_then_close(TcpStream::connect(forwarder.local_addr()).await.expect("local connection")).await;
    within(relay.session).await.expect("relay task").expect("relay session");
    within(forwarder.shutdown()).await.expect("clean shutdown");
}

#[tokio::test]
async fn dialer_rejects_a_relay_outside_the_default_roots() {
    let relay = Relay::start(None).await;
    let dialer = CarrierDialer::parse(&relay.url()).expect("target");
    let Err(Error::Carrier(CarrierError::Io(err))) = within(Box::pin(dialer.connect(CancellationToken::new()))).await
    else {
        panic!("an unknown issuer must fail the TLS handshake");
    };
    let tls = err.get_ref().and_then(|cause| cause.downcast_ref::<rustls::Error>());
    assert!(matches!(tls, Some(rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer))), "{err:?}");
    assert!(within(relay.session).await.expect("relay task").is_err());
}
