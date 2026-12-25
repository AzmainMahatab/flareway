use std::time::Duration;

use flareway_auth::carrier::CarrierRoute;
use futures_util::SinkExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use super::*;
use crate::ingress::PathPrefix;
use crate::service::{HttpOrigin, SSH_PATH, Service, TcpOrigin};

// Why: every step below is in-process or loopback and takes milliseconds; the limit only turns a hang into a failure.
const STEP: Duration = Duration::from_secs(10);

#[test]
fn a_client_cannot_name_its_own_address_or_host() {
    let claimed = || {
        HeaderMap::from_iter([
            (FORWARDED_HOST, HeaderValue::from_static("evil.example")),
            (CONNECTING_IP, HeaderValue::from_static("192.0.2.1")),
            (HeaderName::from_static(CLIENT_IP_HEADER), HeaderValue::from_static("192.0.2.1")),
        ])
    };
    let host = HeaderValue::from_static("box.example");
    let mut headers = claimed();
    Eyeball { host: host.clone(), address: Some(HeaderValue::from_static("203.0.113.7")) }.stamp(&mut headers);
    assert_eq!(headers[FORWARDED_HOST], "box.example");
    assert_eq!(headers[CONNECTING_IP], "203.0.113.7");
    assert_eq!(headers[CLIENT_IP_HEADER], "203.0.113.7");

    let mut headers = claimed();
    Eyeball { host, address: None }.stamp(&mut headers);
    assert!(!headers.contains_key(CONNECTING_IP) && !headers.contains_key(CLIENT_IP_HEADER));
}

struct Peer {
    stream: DuplexStream,
    serving: JoinHandle<()>,
    shutdown: CancellationToken,
}

fn connect(ingress: Ingress) -> Peer {
    let (stream, far) = tokio::io::duplex(64 * 1024);
    let shutdown = CancellationToken::new();
    let serving = tokio::spawn(serve(far, Arc::new(ingress), "relay.example".into(), shutdown.clone()));
    Peer { stream, serving, shutdown }
}

impl Peer {
    async fn send(&mut self, text: &str) {
        self.stream.write_all(text.as_bytes()).await.expect("request");
    }

    /// Reads until `end` has arrived.
    async fn read_until(&mut self, end: &str) -> String {
        let mut seen = Vec::new();
        while !seen.ends_with(end.as_bytes()) {
            let byte = timeout(STEP, self.stream.read_u8()).await.expect("answer in time").expect("open stream");
            seen.push(byte);
        }
        String::from_utf8(seen).expect("text")
    }

    async fn read_to_end(&mut self) -> String {
        let mut seen = String::new();
        timeout(STEP, self.stream.read_to_string(&mut seen)).await.expect("end in time").expect("readable");
        seen
    }

    async fn ended(self) {
        timeout(STEP, self.serving).await.expect("serving ends").expect("no panic");
    }
}

async fn origin() -> (TcpListener, Ingress) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let authority = listener.local_addr().expect("address").to_string().parse().expect("authority");
    let root = PathPrefix::new("/").expect("prefix");
    (listener, Ingress::default().route(root, Service::Http(HttpOrigin::new(authority))))
}

async fn accept_request(listener: &TcpListener) -> (TcpStream, String) {
    let (mut stream, _) = timeout(STEP, listener.accept()).await.expect("dial in time").expect("dialed");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(timeout(STEP, stream.read_u8()).await.expect("head in time").expect("request head"));
    }
    (stream, String::from_utf8(head).expect("text"))
}

#[tokio::test]
async fn origins_see_the_public_host_and_their_events_arrive_as_they_are_sent() {
    let (listener, ingress) = origin().await;
    let mut peer = connect(ingress);
    peer.send("GET /feed?a=%2F HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-Host: box.alice.workers.dev\r\n\r\n").await;
    let (mut origin, head) = accept_request(&listener).await;
    assert!(head.starts_with("GET /feed?a=%2F HTTP/1.1\r\n"), "{head}");
    assert!(head.to_lowercase().contains("\r\nhost: box.alice.workers.dev\r\n"), "{head}");

    let chunked = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
    origin.write_all(chunked).await.expect("head");
    origin.write_all(b"5\r\nfirst\r\n").await.expect("event");
    let answer = peer.read_until("first\r\n").await;
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    assert!(answer.contains("x-flareway-connector: 1\r\n"), "{answer}");
    origin.write_all(b"6\r\nsecond\r\n0\r\n\r\n").await.expect("event and end");
    assert!(peer.read_until("0\r\n\r\n").await.contains("second"));
}

#[tokio::test]
async fn one_stream_carries_consecutive_requests_with_bodies() {
    let (listener, ingress) = origin().await;
    let mut peer = connect(ingress);
    for body in ["one", "two"] {
        peer.send(&format!("POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\n\r\n{body}")).await;
        let (mut origin, _) = accept_request(&listener).await;
        let mut received = [0; 3];
        origin.read_exact(&mut received).await.expect("body");
        assert_eq!(received, body.as_bytes());
        let reply = format!("HTTP/1.1 201 Created\r\nConnection: close\r\nContent-Length: 3\r\n\r\n{body}");
        origin.write_all(reply.as_bytes()).await.expect("reply");
        let answer = peer.read_until(body).await;
        assert!(answer.starts_with("HTTP/1.1 201 Created\r\n"), "{answer}");
        assert!(!answer.to_lowercase().contains("connection: close"), "{answer}");
    }
}

#[tokio::test]
async fn a_cut_origin_response_does_not_look_complete() {
    let (listener, ingress) = origin().await;
    let mut peer = connect(ingress);
    peer.send("GET / HTTP/1.1\r\nHost: a.example\r\n\r\n").await;
    let (mut origin, _) = accept_request(&listener).await;
    origin.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n").await.expect("part");
    assert!(peer.read_until("part\r\n").await.starts_with("HTTP/1.1 200 OK\r\n"));
    drop(origin);
    assert_eq!(peer.read_to_end().await, "", "the terminating chunk is missing");
}

#[tokio::test]
async fn a_leaving_eyeball_ends_an_exchange_whose_origin_is_silent() {
    let (listener, ingress) = origin().await;
    let mut peer = connect(ingress);
    peer.send("GET / HTTP/1.1\r\nHost: a.example\r\n\r\n").await;
    let (_silent, _) = accept_request(&listener).await;
    let Peer { stream, serving, shutdown: _shutdown } = peer;
    drop(stream);
    timeout(STEP, serving).await.expect("serving ends").expect("no panic");
}

#[tokio::test]
async fn shutdown_ends_an_idle_stream() {
    let peer = connect(Ingress::default());
    peer.shutdown.cancel();
    peer.ended().await;
}

#[tokio::test]
async fn requests_without_a_usable_host_are_refused() {
    let mut peer = connect(Ingress::default());
    peer.send("GET / HTTP/1.1\r\n\r\n").await;
    assert!(peer.read_until("\r\n").await.starts_with("HTTP/1.1 400 "));
}

#[tokio::test]
async fn websocket_carriers_reach_their_tcp_origin_and_deliver_its_last_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let address = listener.local_addr().expect("address").to_string();
    let ssh = Service::TcpOverWebSocket(TcpOrigin::new(address, CarrierRoute::Ssh));
    let peer = connect(Ingress::default().route(PathPrefix::new(SSH_PATH).expect("prefix"), ssh));
    let echo_once = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("dialed");
        let mut asked = [0; 4];
        tcp.read_exact(&mut asked).await.expect("ping");
        tcp.write_all(b"pong").await.expect("pong");
        asked
    });
    let request = format!("ws://a.example{SSH_PATH}").into_client_request().expect("request");
    let connecting = tokio_tungstenite::client_async(request, peer.stream);
    let (mut socket, response) = timeout(STEP, connecting).await.expect("in time").expect("upgraded");
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    socket.send(Message::binary(&b"ping"[..])).await.expect("sent");
    let answer = timeout(STEP, socket.next()).await.expect("in time").expect("open").expect("message");
    assert_eq!(answer.into_data(), "pong");
    assert_eq!(&echo_once.await.expect("origin"), b"ping");
    while let Some(Ok(_)) = timeout(STEP, socket.next()).await.expect("the origin's end closes the socket") {}
    drop(socket);
    timeout(STEP, peer.serving).await.expect("serving ends").expect("no panic");
}

#[tokio::test]
async fn a_refused_websocket_gets_the_services_plain_answer() {
    let refusing = Ingress::default().fallback(Service::Status(StatusCode::FORBIDDEN));
    let mut peer = connect(refusing);
    peer.send("GET / HTTP/1.1\r\nHost: a.example\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n")
        .await;
    assert!(peer.read_until("\r\n\r\n").await.starts_with("HTTP/1.1 403 Forbidden\r\n"));
}

#[tokio::test(start_paused = true)]
async fn a_client_that_sends_no_request_is_dropped_and_a_worker_may_stay_idle() {
    let eyeball = Eyeball { host: HeaderValue::from_static("relay.example"), address: None };
    for (eyeball, stays) in [(Some(eyeball), false), (None, true)] {
        let (_silent, far) = tokio::io::duplex(1024);
        let serving = serve_eyeball(far, eyeball, Arc::default(), "relay.example".into(), CancellationToken::new());
        assert_eq!(timeout(Duration::from_mins(5), serving).await.is_err(), stays);
    }
}
