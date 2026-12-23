use std::sync::Arc;

use http::{HeaderMap, StatusCode};
use http_body_util::BodyExt;
use quinn::{Connection, Endpoint, VarInt};
use rustls_pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

struct Pair {
    client: Connection,
    server: Connection,
    _client_endpoint: Endpoint,
    _server_endpoint: Endpoint,
}

impl Drop for Pair {
    fn drop(&mut self) {
        self.client.close(VarInt::from_u32(0), b"");
        self.server.close(VarInt::from_u32(0), b"");
    }
}

async fn pair() -> Pair {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("certificate");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into())
        .expect("server certificate");
    tls.alpn_protocols = vec![flareway_protocol::endpoint::QUIC_ALPN.to_vec()];
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("server crypto"),
    ));
    let server_endpoint =
        Endpoint::server(server_config, "127.0.0.1:0".parse().expect("bind address")).expect("server");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).expect("root");
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![flareway_protocol::endpoint::QUIC_ALPN.to_vec()];
    let config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("client crypto"),
    ));
    let mut client_endpoint = Endpoint::client("127.0.0.1:0".parse().expect("bind address")).expect("client");
    client_endpoint.set_default_client_config(config);
    let client = client_endpoint.connect(server_endpoint.local_addr().expect("address"), "localhost").expect("connect");
    let server = async { server_endpoint.accept().await.expect("incoming").await.expect("server handshake") };
    let (client, server) = tokio::join!(client, server);
    Pair {
        client: client.expect("client handshake"),
        server,
        _client_endpoint: client_endpoint,
        _server_endpoint: server_endpoint,
    }
}

#[tokio::test]
async fn request_fin_preserves_the_response_direction() {
    let pair = pair().await;
    let (mut send, mut recv) = pair.client.open_bi().await.expect("stream");
    AsyncWriteExt::write_all(&mut send, b"request body").await.expect("request");
    send.shutdown().await.expect("request FIN");
    let (send, recv_body) = pair.server.accept_bi().await.expect("accepted");
    let mut body = EdgeBody::quic(recv_body);
    let collected = (&mut body).collect().await.expect("request body").to_bytes();
    assert_eq!(collected, "request body");
    assert!(body.frame().await.is_none(), "request EOF stays settled");
    assert!(http_body::Body::is_end_stream(&body));
    let mut response =
        EdgeResponder::quic(send).send_origin(StatusCode::OK, &HeaderMap::new(), false).await.expect("head");
    response.send_bytes(Bytes::from_static(b"response body")).await.expect("body");
    response.shutdown().await.expect("response FIN");
    let mut bytes = Vec::new();
    AsyncReadExt::read_to_end(&mut recv, &mut bytes).await.expect("response");
    assert!(bytes.ends_with(b"response body"));
    assert_eq!(&bytes[..6], &quic_wire::DATA_SIGNATURE);
}

#[tokio::test]
async fn dropping_unconsumed_request_body_keeps_response_writable() {
    let pair = pair().await;
    let (mut send, mut recv) = pair.client.open_bi().await.expect("stream");
    AsyncWriteExt::write_all(&mut send, b"unconsumed").await.expect("request");
    let (response, request) = pair.server.accept_bi().await.expect("accepted");
    drop(EdgeBody::quic(request));
    EdgeResponder::quic(response).send_status(StatusCode::FORBIDDEN).await.expect("response after read cancellation");
    let mut bytes = Vec::new();
    AsyncReadExt::read_to_end(&mut recv, &mut bytes).await.expect("response");
    let message = capnp::serialize::read_message(&bytes[8..], capnp::message::ReaderOptions::new()).expect("metadata");
    let root: flareway_proto::quic_metadata_protocol_capnp::connect_response::Reader<'_> =
        message.get_root().expect("response");
    assert_eq!(root.get_metadata().expect("metadata").get(0).get_val().expect("status").to_str().expect("text"), "403");
}

#[tokio::test]
async fn only_normal_connection_closure_becomes_control_eof() {
    for (code, clean) in [(0, true), (7, false)] {
        let pair = pair().await;
        let (mut send, recv) = pair.client.open_bi().await.expect("stream");
        AsyncWriteExt::write_all(&mut send, b"rpc").await.expect("request");
        let (response, _request) = pair.server.accept_bi().await.expect("accepted");
        let mut reader = crate::quic_connection::ControlReader(recv);
        pair.server.close(VarInt::from_u32(code), b"shutdown");
        let mut byte = [0];
        let outcome = reader.read(&mut byte).await;
        assert_eq!(outcome.is_ok(), clean);
        if clean {
            assert_eq!(outcome.expect("EOF"), 0);
        }
        drop(response);
    }
}

#[tokio::test]
async fn incomplete_response_resets_instead_of_signaling_successful_eof() {
    let pair = pair().await;
    let (mut send, mut recv) = pair.client.open_bi().await.expect("stream");
    AsyncWriteExt::write_all(&mut send, b"request").await.expect("request");
    let (response, _request) = pair.server.accept_bi().await.expect("accepted");
    let mut response =
        EdgeResponder::quic(response).send_origin(StatusCode::OK, &HeaderMap::new(), false).await.expect("head");
    response.send_bytes(Bytes::from_static(b"incomplete")).await.expect("partial body");
    drop(response);
    let mut bytes = Vec::new();
    let outcome = AsyncReadExt::read_to_end(&mut recv, &mut bytes).await;
    assert!(outcome.is_err(), "an aborted body cannot be reported as a complete response");
}
