use h2::SendStream;
use h2::client::{ResponseFuture, SendRequest};
use http::HeaderName;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::*;
use crate::request::{INTERNAL_TCP_PROXY_SRC, INTERNAL_UPGRADE};

#[test]
fn acknowledgement_matches_cloudflared_json() {
    let ack = ConfigurationAck { last_applied_version: 7, err: None };
    assert_eq!(serde_json::to_string(&ack).expect("serializable"), r#"{"lastAppliedVersion":7,"err":null}"#);
}

#[test]
fn parses_a_configuration_push() {
    let update: ConfigurationUpdate =
        serde_json::from_str(r#"{"version":3,"config":{"ingress":[{"service":"http_status:404"}]}}"#).expect("valid");
    assert_eq!(update.version, 3);
    assert!(update.config.get().contains("ingress"));
}

/// The edge's side of an in-memory connection: the HTTP/2 client.
struct Edge {
    requests: SendRequest<Bytes>,
}

impl Edge {
    fn open(&mut self, name: &'static str, value: &'static str, body: &'static [u8]) -> ResponseFuture {
        let mut request = Request::new(());
        *request.uri_mut() = "https://a.trycloudflare.com/page".parse().expect("address");
        request.headers_mut().insert(HeaderName::from_static(name), HeaderValue::from_static(value));
        let (response, mut send) = self.requests.send_request(request, false).expect("stream");
        send.send_data(Bytes::from_static(body), true).expect("body");
        response
    }

    /// A request whose body is still coming.
    fn open_streaming(&mut self) -> (ResponseFuture, SendStream<Bytes>) {
        let request = Request::post("https://a.trycloudflare.com/upload").body(()).expect("request");
        self.requests.send_request(request, false).expect("stream")
    }
}

async fn connect() -> (Http2Connection<DuplexStream>, Edge) {
    let (near, far) = tokio::io::duplex(64 * 1024);
    let (connector, edge) = tokio::join!(Http2Connection::handshake(near), h2::client::handshake(far));
    let (requests, driver) = edge.expect("edge handshake");
    tokio::spawn(driver);
    (connector.expect("connector handshake"), Edge { requests })
}

#[tokio::test]
async fn hands_out_each_kind_of_stream_and_refuses_a_second_control_stream() {
    let (mut connector, mut edge) = connect().await;
    let control = edge.open(INTERNAL_UPGRADE, "control-stream", b"");
    let second_control = edge.open(INTERNAL_UPGRADE, "control-stream", b"");
    let private_network = edge.open(INTERNAL_TCP_PROXY_SRC, "warp", b"ping");
    let _socket = edge.open(INTERNAL_UPGRADE, "websocket", b"");

    assert!(!connector.control_opened());
    assert!(matches!(connector.accept().await, Some(Ok(EdgeStream::Control(_)))));
    assert!(connector.control_opened());
    let Some(Ok(EdgeStream::Tcp(mut flow))) = connector.accept().await else { panic!("a TCP flow") };
    let Some(Ok(EdgeStream::Request(asked))) = connector.accept().await else { panic!("an eyeball request") };
    assert_eq!(asked.exchange, Exchange::WebSocket);
    assert_eq!(asked.request.uri().path(), "/page");

    tokio::spawn(async move { while connector.accept().await.is_some() {} });
    assert_eq!(control.await.expect("answer").status(), StatusCode::OK);
    assert_eq!(second_control.await.expect("answer").status(), StatusCode::BAD_REQUEST);
    let accepted = private_network.await.expect("answer");
    assert_eq!(accepted.status(), StatusCode::OK);
    let mut received = String::new();
    flow.read_to_string(&mut received).await.expect("the flow's bytes");
    assert_eq!(received, "ping");
    flow.write_all(b"pong").await.expect("reply");
    flow.shutdown().await.expect("end of the flow");
    let reply = EdgeBody::new(accepted.into_body()).collect().await.expect("body").to_bytes();
    assert_eq!(&reply[..], b"pong");
}

#[tokio::test]
async fn an_abandoned_request_leaves_the_connection_working() {
    let (mut connector, mut edge) = connect().await;
    let (abandoned, mut late) = edge.open_streaming();
    let Some(Ok(EdgeStream::Request(asked))) = connector.accept().await else { panic!("an eyeball request") };
    drop(asked);
    let next = edge.open(INTERNAL_TCP_PROXY_SRC, "warp", b"");
    tokio::spawn(async move { while connector.accept().await.is_some() {} });
    assert!(abandoned.await.is_err(), "the abandoned request is reset");
    // Why the result does not matter: the reset may have closed the stream here already.
    let _ = late.send_data(Bytes::from_static(b"late"), true);
    assert_eq!(next.await.expect("answer").status(), StatusCode::OK);
    let after = edge.open(INTERNAL_TCP_PROXY_SRC, "warp", b"");
    assert_eq!(after.await.expect("answer").status(), StatusCode::OK);
}

#[tokio::test]
async fn acknowledges_a_push_and_refuses_a_malformed_one() {
    let (mut connector, mut edge) = connect().await;
    let good = edge.open(INTERNAL_UPGRADE, "update-configuration", br#"{"version":3,"config":{}}"#);
    let bad = edge.open(INTERNAL_UPGRADE, "update-configuration", b"not json");
    tokio::spawn(async move {
        while let Some(Ok(stream)) = connector.accept().await {
            let EdgeStream::Configuration(push) = stream else { panic!("a configuration push") };
            tokio::spawn(push.acknowledge());
        }
    });
    let answer = good.await.expect("answer");
    let body = EdgeBody::new(answer.into_body()).collect().await.expect("body").to_bytes();
    assert_eq!(&body[..], br#"{"lastAppliedVersion":3,"err":null}"#);
    assert_eq!(bad.await.expect("answer").status(), StatusCode::BAD_REQUEST);
}
