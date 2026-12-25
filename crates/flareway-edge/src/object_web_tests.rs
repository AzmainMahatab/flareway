//! The connector answers a hub that this file plays, from origins on loopback.

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::task::AbortOnDropHandle;

use super::*;
use crate::ingress::{Ingress, PathPrefix};
use crate::service::{HttpOrigin, Service};

// Why: every step below is in-process or loopback and takes milliseconds; the limit only turns a hang into a failure.
const STEP: Duration = Duration::from_secs(10);

struct Hub {
    socket: WebSocketStream<DuplexStream>,
    shutdown: CancellationToken,
    serving: AbortOnDropHandle<String>,
}

impl Hub {
    async fn new(ingress: Ingress) -> Self {
        let (near, far) = tokio::io::duplex(4 * WINDOW);
        let socket = WebSocketStream::from_raw_socket(near, Role::Server, None).await;
        let connector = WebSocketStream::from_raw_socket(far, Role::Client, None).await;
        let shutdown = CancellationToken::new();
        let host = HeaderValue::from_static("box.example");
        let origin = Origin::new(host, Arc::new(ingress), "box.example".into(), shutdown.clone());
        let serving = AbortOnDropHandle::new(tokio::spawn(serve(connector, origin, shutdown.clone())));
        Self { socket, shutdown, serving }
    }

    async fn send(&mut self, kind: Kind, number: u64, payload: impl Into<Bytes>) {
        let packet = Packet { kind, number, payload: payload.into() };
        self.socket.send(packet.into_message()).await.expect("sent");
    }

    async fn ask(&mut self, number: u64, asked: serde_json::Value) {
        self.send(Kind::Head, number, asked.to_string()).await;
    }

    async fn next(&mut self) -> Packet {
        loop {
            let message = timeout(STEP, self.socket.next()).await.expect("in time").expect("open").expect("message");
            if let Message::Binary(bytes) = message {
                return Packet::parse(bytes).expect("a packet");
            }
        }
    }

    async fn expect(&mut self, kind: Kind, number: u64) -> Bytes {
        let packet = self.next().await;
        assert_eq!((packet.kind, packet.number), (kind, number), "{:?}", packet.payload);
        packet.payload
    }

    /// The answer's status and headers.
    async fn answered(&mut self, number: u64) -> (u64, Vec<(String, String)>) {
        let head: serde_json::Value = serde_json::from_slice(&self.expect(Kind::Head, number).await).expect("JSON");
        let headers = serde_json::from_value(head["headers"].clone()).expect("pairs");
        (head["status"].as_u64().expect("status"), headers)
    }
}

fn get(path: &str) -> serde_json::Value {
    json!({ "method": "GET", "path": path, "headers": [], "body": false, "websocket": false })
}

async fn origin() -> (TcpListener, Ingress) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let authority = listener.local_addr().expect("address").to_string().parse().expect("authority");
    let root = PathPrefix::new("/").expect("prefix");
    (listener, Ingress::default().route(root, Service::Http(HttpOrigin::new(authority))))
}

async fn accept(listener: &TcpListener) -> TcpStream {
    timeout(STEP, listener.accept()).await.expect("dial in time").expect("dialed").0
}

async fn accept_request(listener: &TcpListener) -> (TcpStream, String) {
    let mut stream = accept(listener).await;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(timeout(STEP, stream.read_u8()).await.expect("head in time").expect("request head"));
    }
    (stream, String::from_utf8(head).expect("text").to_lowercase())
}

#[tokio::test]
async fn an_upload_and_its_answer_cross_as_numbered_packets() {
    let (listener, ingress) = origin().await;
    let mut hub = Hub::new(ingress).await;
    let headers = json!([
        ["content-length", "4"],
        ["x-forwarded-host", "forged.example"],
        ["x-flareway-client-ip", "203.0.113.7"],
        ["x-name", "caf\u{e9}"],
    ]);
    hub.ask(7, json!({ "method": "POST", "path": "/a?b=%2F", "headers": headers, "body": true, "websocket": false }))
        .await;
    hub.send(Kind::Data, 7, "pi").await;
    hub.send(Kind::Data, 7, "ng").await;
    hub.send(Kind::End, 7, "").await;

    let mut origin = accept(&listener).await;
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\nping") {
        request.push(timeout(STEP, origin.read_u8()).await.expect("in time").expect("request"));
    }
    let request: String = latin1(&request).to_lowercase();
    assert!(request.starts_with("post /a?b=%2f http/1.1\r\n"), "{request}");
    assert!(request.contains("\r\nhost: box.example\r\n"), "{request}");
    assert!(request.contains("\r\ncf-connecting-ip: 203.0.113.7\r\n"), "{request}");
    assert!(request.contains("\r\nx-name: caf\u{e9}\r\n"), "{request}");
    let answer = b"HTTP/1.1 201 Created\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 4\r\n\r\npong";
    origin.write_all(answer).await.expect("answer");

    let (status, headers) = hub.answered(7).await;
    assert_eq!(status, 201);
    let cookies: Vec<_> = headers.iter().filter(|(name, _)| name == "set-cookie").map(|(_, value)| value).collect();
    assert_eq!(cookies, ["a=1", "b=2"]);
    assert_eq!(hub.expect(Kind::End, 7).await, "pong");
}

#[tokio::test]
async fn a_download_stops_at_a_full_window_while_other_requests_go_on() {
    let (listener, ingress) = origin().await;
    let mut hub = Hub::new(ingress).await;
    hub.ask(1, get("/big")).await;
    let (mut big, _) = accept_request(&listener).await;
    let sending = tokio::spawn(async move {
        big.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", 2 * WINDOW).as_bytes()).await?;
        big.write_all(&vec![7; 2 * WINDOW]).await
    });
    assert_eq!(hub.answered(1).await.0, 200);
    let mut received = 0;
    // Why: chunks are up to 64 KiB, so the window counts as full once the largest might not fit.
    while received <= WINDOW - CHUNK {
        received += hub.expect(Kind::Data, 1).await.len();
    }

    hub.ask(2, get("/small")).await;
    let (mut small, _) = accept_request(&listener).await;
    small.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.expect("answer");
    loop {
        let packet = hub.next().await;
        match packet.number {
            1 => received += packet.payload.len(),
            _ if packet.kind == Kind::End => break,
            _ => {}
        }
    }
    assert!(received <= WINDOW, "{received} bytes without a confirmation");

    loop {
        let credit = u32::try_from(received).expect("small").to_be_bytes();
        hub.send(Kind::Credit, 1, credit.to_vec()).await;
        let packet = hub.next().await;
        assert!(packet.payload.iter().all(|byte| *byte == 7));
        received = packet.payload.len();
        if packet.kind == Kind::End {
            break;
        }
    }
    sending.await.expect("no panic").expect("all taken");
}

#[tokio::test]
async fn an_answer_moves_on_when_stalled_ones_hold_the_whole_budget() {
    let budget = Arc::new(Semaphore::new(0));
    let flow = Flow::new(Arc::clone(&budget));
    for _ in 0..3 {
        timeout(STEP, flow.take(CHUNK)).await.expect("in time").expect("its own room");
        flow.confirm(CHUNK);
    }
    drop(flow);
    assert_eq!(budget.available_permits(), 0);

    budget.add_permits(CHUNK);
    let flow = Flow::new(Arc::clone(&budget));
    flow.take(CHUNK).await.expect("its own room");
    flow.take(CHUNK).await.expect("the budget");
    assert_eq!(budget.available_permits(), 0);
    flow.confirm(1);
    assert_eq!(budget.available_permits(), 1);
    drop(flow);
    assert_eq!(budget.available_permits(), CHUNK);
}

#[tokio::test(start_paused = true)]
async fn a_slow_browser_is_waited_for_and_a_stalled_one_is_not() {
    let flow = Flow::new(Arc::new(Semaphore::new(BUDGET)));
    for _ in 0..WINDOW / CHUNK {
        flow.take(CHUNK).await.expect("room");
    }
    let start = Instant::now();
    let confirming = async {
        for _ in 0..4 {
            tokio::time::sleep(STALL_LIMIT / 2).await;
            flow.confirm(1);
        }
    };
    let (settled, ()) = tokio::join!(flow.settled(), confirming);
    assert_eq!(settled.expect_err("the rest never arrives").kind(), io::ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), STALL_LIMIT * 3);
}

#[tokio::test]
async fn a_quiet_upload_is_confirmed_and_its_end_is_acknowledged() {
    let (listener, ingress) = origin().await;
    let mut hub = Hub::new(ingress).await;
    hub.ask(1, json!({ "method": "POST", "path": "/", "headers": [], "body": true, "websocket": false })).await;
    hub.send(Kind::Data, 1, "part").await;
    let _origin = accept_request(&listener).await;
    assert_eq!(hub.expect(Kind::Credit, 1).await.as_ref(), 4_u32.to_be_bytes());
    // The hub frees the memory of an upload once this has come back, also when the exchange has ended here.
    for number in [1, 99] {
        hub.send(Kind::Reset, number, vec![1]).await;
        assert_eq!(hub.expect(Kind::Reset, number).await.as_ref(), [1]);
    }
}

type OriginSocket = WebSocketStream<TcpStream>;

/// Opens a browser's WebSocket and returns the origin's end of it.
async fn live(hub: &mut Hub, listener: &TcpListener, number: u64) -> (OriginSocket, Vec<(String, String)>) {
    let headers = json!([["upgrade", "websocket"], ["sec-websocket-extensions", "permessage-deflate"]]);
    hub.ask(number, json!({ "method": "GET", "path": "/", "body": false, "websocket": true, "headers": headers }))
        .await;
    let origin = accept(listener).await;
    let origin = timeout(STEP, tokio_tungstenite::accept_async(origin)).await.expect("in time").expect("upgrade");
    let (status, headers) = hub.answered(number).await;
    assert_eq!(status, 101);
    (origin, headers)
}

async fn hear(origin: &mut OriginSocket) -> Message {
    timeout(STEP, origin.next()).await.expect("in time").expect("open").expect("message")
}

#[tokio::test]
async fn an_origin_that_reads_only_after_its_own_message_is_taken_blocks_nothing() {
    let (listener, ingress) = origin().await;
    let mut hub = Hub::new(ingress).await;
    let (mut origin, _) = live(&mut hub, &listener, 1).await;
    // Larger than what the connections in between hold.
    let large = vec![7; 12 * WINDOW];
    hub.send(Kind::Binary, 1, large.clone()).await;
    let sent = Message::binary(large.clone());
    let origin = tokio::spawn(async move {
        origin.send(sent).await.expect("taken");
        hear(&mut origin).await
    });
    assert_eq!(hub.expect(Kind::Binary, 1).await.len(), large.len());
    assert_eq!(origin.await.expect("no panic").len(), large.len());
}

#[tokio::test]
async fn a_websocket_that_asks_too_much_ends_alone() {
    let (listener, ingress) = origin().await;
    let mut hub = Hub::new(ingress).await;
    let (mut other, _) = live(&mut hub, &listener, 1).await;
    let (mut origin, _) = live(&mut hub, &listener, 2).await;
    let sending = tokio::spawn(async move { origin.send(Message::binary(vec![0; MAX_MESSAGE + 1])).await });
    let close = hub.expect(Kind::Close, 2).await;
    assert_eq!(close_frame(&close).expect("a code").code, 1009.into());
    // Why the result does not matter: the connector stops reading before the message ends.
    let _ = sending.await.expect("no panic");

    let (_stuck, _) = live(&mut hub, &listener, 3).await;
    for _ in 0..6 {
        hub.send(Kind::Binary, 3, vec![0; 15 * WINDOW]).await;
    }
    hub.expect(Kind::Reset, 3).await;

    hub.send(Kind::Text, 1, "still here").await;
    assert_eq!(hear(&mut other).await, Message::text("still here"));
    // 1006: the browser's connection was lost, which is not a code that can be passed on.
    hub.send(Kind::Close, 1, vec![0x03, 0xee]).await;
    assert_eq!(hear(&mut other).await, Message::Close(None));
}

#[tokio::test]
async fn a_websocket_carries_messages_and_closes_both_ways() {
    let (listener, ingress) = origin().await;
    let mut hub = Hub::new(ingress).await;
    for number in [1, 2] {
        let (mut origin, headers) = live(&mut hub, &listener, number).await;
        assert!(!headers.iter().any(|(name, _)| name.starts_with("sec-websocket-")), "{headers:?}");

        hub.send(Kind::Text, number, "h\u{e9}llo").await;
        hub.send(Kind::Binary, number, vec![0, 255]).await;
        for expected in [Message::text("h\u{e9}llo"), Message::binary(vec![0, 255])] {
            assert_eq!(hear(&mut origin).await, expected);
        }
        origin.send(Message::text("w\u{f6}rld")).await.expect("sent");
        assert_eq!(hub.expect(Kind::Text, number).await, "w\u{f6}rld");

        // 4001 and "bye"; the first round closes at the origin, the second at the browser.
        let close = b"\x0f\xa1bye".to_vec();
        if number == 1 {
            let frame = CloseFrame { code: 4001.into(), reason: "bye".into() };
            origin.close(Some(frame)).await.expect("closed");
            assert_eq!(hub.expect(Kind::Close, number).await, close);
        } else {
            hub.send(Kind::Close, number, close).await;
            let heard = hear(&mut origin).await;
            let Message::Close(Some(frame)) = heard else { panic!("{heard:?}") };
            assert_eq!((u16::from(frame.code), frame.reason.as_str()), (4001, "bye"));
        }
    }
}

#[tokio::test]
async fn a_reset_ends_the_origins_exchange_and_a_cut_answer_resets_the_browsers() {
    let (listener, ingress) = origin().await;
    let mut hub = Hub::new(ingress).await;
    hub.ask(1, get("/")).await;
    let (mut silent, _) = accept_request(&listener).await;
    hub.send(Kind::Reset, 1, "").await;
    assert_eq!(timeout(STEP, silent.read(&mut [0])).await.expect("in time").expect("a clean end"), 0);

    hub.ask(2, get("/")).await;
    let (mut origin, _) = accept_request(&listener).await;
    origin.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\npart").await.expect("part");
    assert_eq!(hub.answered(2).await.0, 200);
    assert_eq!(hub.expect(Kind::Data, 2).await, "part");
    drop(origin);
    hub.expect(Kind::Reset, 2).await;
}

#[tokio::test]
async fn a_reset_reaches_an_origin_that_never_reads_the_upload() {
    let (listener, ingress) = origin().await;
    let mut hub = Hub::new(ingress).await;
    hub.ask(1, json!({ "method": "PUT", "path": "/", "headers": [], "body": true, "websocket": false })).await;
    let (mut origin, _) = accept_request(&listener).await;
    origin.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n").await.expect("answer");
    assert_eq!(hub.answered(1).await.0, 200);
    // More than the connection to the origin holds, so that the connector waits to write.
    for _ in 0..16 {
        hub.send(Kind::Data, 1, vec![0; WINDOW]).await;
    }
    hub.send(Kind::Reset, 1, vec![1]).await;
    let refused = async {
        while origin.write_all(b".").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(STEP, refused).await.expect("the origin's connection closes");
}

#[tokio::test]
async fn unusable_messages_are_skipped_and_unusable_requests_refused() {
    let mut hub = Hub::new(Ingress::default().fallback(Service::Status(StatusCode::NO_CONTENT))).await;
    hub.socket.send(Message::binary(vec![9; 20])).await.expect("sent");
    hub.socket.send(Message::binary(vec![1])).await.expect("sent");
    hub.send(Kind::Head, 1, "not JSON").await;
    hub.send(Kind::Data, 5, "for nobody").await;
    let bad = json!({ "method": "GET", "path": "/", "headers": [["bad name", ""]], "body": false, "websocket": false });
    hub.ask(2, bad).await;
    assert_eq!(hub.answered(2).await.0, 400);
    hub.expect(Kind::End, 2).await;
    hub.ask(3, get("/")).await;
    assert_eq!(hub.answered(3).await.0, 204);
    hub.expect(Kind::End, 3).await;
}

#[tokio::test]
async fn a_shutdown_lets_the_exchange_in_progress_finish() {
    let (listener, ingress) = origin().await;
    let mut hub = Hub::new(ingress).await;
    hub.ask(1, get("/")).await;
    let (mut origin, _) = accept_request(&listener).await;
    hub.shutdown.cancel();
    origin.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone").await.expect("answer");
    assert_eq!(hub.answered(1).await.0, 200);
    assert_eq!(hub.expect(Kind::End, 1).await, "done");
    hub.send(Kind::Credit, 1, 4_u32.to_be_bytes().to_vec()).await;
    timeout(STEP, hub.serving).await.expect("in time").expect("no panic");
}
