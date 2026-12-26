//! A quick tunnel served end to end on loopback, the way an embedding app can test its own server.
//!
//! The edge here answers only what the connector asks for. It shows that the library uses the servers it is given, not
//! that Cloudflare behaves like this.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::panic::Location;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use capnp::message::{Builder, Reader, ReaderOptions};
use capnp::serialize::OwnedSegments;
use flareway::edge::discovery::{EdgeAddresses, EdgeEndpoint, Region};
use flareway::edge::tls::crypto_provider;
use flareway::edge::tunnel::ProtocolMode;
use flareway::{CloudflareEndpoints, EdgeTransport, HealthHandle, HealthMeta, HealthPhase};
use flareway_proto::rpc_capnp::message;
use flareway_proto::tunnelrpc_capnp::registration_server;
use flareway_protocol::endpoint::HTTP2_SERVER_NAME;
use flareway_protocol::request::INTERNAL_UPGRADE;
use h2::client::SendRequest;
use h2::{RecvStream, SendStream};
use http::{Request, StatusCode};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc};
use tokio::time::error::Elapsed;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

const DEADLINE: Duration = Duration::from_secs(10);
const HOSTNAME: &str = "loopback-test.trycloudflare.com";
const ZONE_HOSTNAME: &str = "app.example.com";

/// Awaits `step`, or fails naming the line that waited.
#[track_caller]
fn within<F: Future>(step: F) -> impl Future<Output = F::Output> {
    let waiting = Location::caller();
    async move {
        match tokio::time::timeout(DEADLINE, step).await {
            Ok(output) => output,
            Err(Elapsed { .. }) => panic!("the step at {waiting} did not finish before its deadline"),
        }
    }
}

/// An edge that registers connections once the test allows it and hands over each registered one.
struct Edge {
    endpoint: EdgeEndpoint,
    admit: Arc<Semaphore>,
    registered: mpsc::UnboundedReceiver<SendRequest<Bytes>>,
    _server: AbortOnDropHandle<()>,
}

impl Edge {
    async fn start() -> Self {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![HTTP2_SERVER_NAME.to_owned()]).expect("certificate");
        let certificate: CertificateDer<'static> = cert.der().clone();
        let tls = ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.clone()],
                PrivateKeyDer::try_from(signing_key.serialize_der()).expect("PKCS#8 key"),
            )
            .expect("server TLS");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let region = Region { name: "loopback".into(), addrs: vec![listener.local_addr().expect("address")] };
        let admit = Arc::new(Semaphore::new(0));
        let (tx, registered) = mpsc::unbounded_channel();
        let server = tokio::spawn(accept(listener, TlsAcceptor::from(Arc::new(tls)), Arc::clone(&admit), tx));
        Self {
            endpoint: EdgeEndpoint {
                addresses: EdgeAddresses::new(vec![region]).expect("an address"),
                extra_roots: vec![certificate],
            },
            admit,
            registered,
            _server: AbortOnDropHandle::new(server),
        }
    }
}

async fn accept(
    listener: TcpListener,
    tls: TlsAcceptor,
    admit: Arc<Semaphore>,
    registered: mpsc::UnboundedSender<SendRequest<Bytes>>,
) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (tcp, _) = listener.accept().await.expect("accept");
        let (tls, admit, registered) = (tls.clone(), Arc::clone(&admit), registered.clone());
        connections.spawn(async move {
            let stream = tls.accept(tcp).await.expect("the connector trusts the extra root");
            let (mut requests, connection) = h2::client::handshake(stream).await.expect("HTTP/2");
            let _connection = AbortOnDropHandle::new(tokio::spawn(connection));
            let control = Request::builder()
                .uri("https://edge.test/")
                .header(INTERNAL_UPGRADE, "control-stream")
                .body(())
                .expect("control request");
            let (response, to_connector) = requests.send_request(control, false).expect("control stream");
            let from_connector = response.await.expect("control stream opened").into_body();
            let control = ControlStream { from_connector, to_connector, buffered: BytesMut::new() };
            control.serve(&admit, || registered.send(requests.clone()).expect("the test runs")).await;
        });
    }
}

/// The registration calls of one connection, as the edge answers them.
struct ControlStream {
    from_connector: RecvStream,
    to_connector: SendStream<Bytes>,
    buffered: BytesMut,
}

/// A question of the connector, with the ID its answer must carry.
enum Question {
    Bootstrap(u32),
    Register(u32),
    Unregister(u32),
}

impl Question {
    /// `None` for messages that want no answer.
    fn read(message: &Reader<OwnedSegments>) -> Option<Self> {
        let root: message::Reader<'_> = message.get_root().expect("message");
        match root.which().expect("a known message") {
            message::Bootstrap(bootstrap) => Some(Self::Bootstrap(bootstrap.expect("bootstrap").get_question_id())),
            message::Call(call) => {
                let call = call.expect("call");
                let id = call.get_question_id();
                Some(if call.get_method_id() == 0 { Self::Register(id) } else { Self::Unregister(id) })
            }
            _ => None,
        }
    }

    fn answer(&self) -> Bytes {
        let mut message = Builder::new_default();
        let mut answer = message.init_root::<message::Builder<'_>>().init_return();
        match *self {
            Self::Bootstrap(id) => {
                answer.set_answer_id(id);
                answer.init_results().init_cap_table(1).get(0).set_sender_hosted(0);
            }
            Self::Register(id) => {
                answer.set_answer_id(id);
                let results: registration_server::register_connection_results::Builder<'_> =
                    answer.init_results().init_content().init_as();
                let mut details = results.init_result().init_result().init_connection_details();
                details.set_uuid(&[7; 16]);
                details.set_location_name("loopback");
            }
            Self::Unregister(id) => {
                answer.set_answer_id(id);
                answer.init_results();
            }
        }
        capnp::serialize::write_message_to_words(&message).into()
    }
}

impl ControlStream {
    /// Returns, so that the connection is closed, when the connector unregisters. Cloudflare's edge does the same.
    async fn serve(mut self, admit: &Semaphore, on_registered: impl Fn()) {
        while let Some(question) = self.next().await {
            let registers = matches!(question, Question::Register(_));
            if registers {
                admit.acquire().await.expect("open").forget();
            }
            self.to_connector.send_data(question.answer(), false).expect("the connector reads its control stream");
            if registers {
                on_registered();
            }
            if matches!(question, Question::Unregister(_)) {
                return;
            }
        }
    }

    async fn next(&mut self) -> Option<Question> {
        loop {
            while let Some(message) = self.take_message() {
                if let Some(question) = Question::read(&message) {
                    return Some(question);
                }
            }
            let chunk = self.from_connector.data().await?.ok()?;
            self.from_connector.flow_control().release_capacity(chunk.len()).expect("capacity");
            self.buffered.extend_from_slice(&chunk);
        }
    }

    fn take_message(&mut self) -> Option<Reader<OwnedSegments>> {
        let mut unread = &self.buffered[..];
        // An incomplete message is a decoding error until its last byte arrives.
        let message = capnp::serialize::read_message(&mut unread, ReaderOptions::new()).ok()?;
        let used = self.buffered.len() - unread.len();
        drop(self.buffered.split_to(used));
        Some(message)
    }
}

/// Answers one quick-tunnel request and returns the address to ask.
async fn quick_api() -> url::Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.expect("request head"));
        }
        assert!(head.starts_with(b"POST /tunnel HTTP/1.1\r\n"));
        // Closing a socket with unread data resets it, which would discard the answer.
        stream.read_exact(&mut [0; b"{}".len()]).await.expect("an empty JSON object");
        let body = format!(
            r#"{{"success":true,"errors":[],"result":{{"id":"00000000-0000-0000-0000-000000000001","hostname":"{HOSTNAME}","account_tag":"acct","secret":"AQID"}}}}"#
        );
        let reply = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
        stream.write_all(reply.as_bytes()).await.expect("reply");
    });
    format!("http://{address}/tunnel").parse().expect("URL")
}

/// Answers the account API for a tunnel at `app.example.com`, which has neither a tunnel nor a record yet.
#[cfg(feature = "relay")]
async fn account_api() -> url::Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.expect("request head"));
            }
            let head = String::from_utf8(head).expect("ASCII").to_ascii_lowercase();
            let length = head.lines().find_map(|line| line.strip_prefix("content-length: "));
            let length = length.map_or(0, |length| length.parse().expect("length"));
            stream.read_exact(&mut vec![0; length]).await.expect("body");
            let result = if head.starts_with("post /accounts/acct/cfd_tunnel ") {
                r#"{"id":"00000000-0000-0000-0000-000000000001","account_tag":"acct"}"#
            } else if head.starts_with("get /zones?name=example.com&") {
                r#"[{"id":"z1","name":"example.com"}]"#
            } else {
                "[]"
            };
            let body = format!(r#"{{"success":true,"errors":[],"result":{result}}}"#);
            let reply = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            stream.write_all(reply.as_bytes()).await.expect("reply");
            // Why: the side that closes first blocks its port pair for a while. Windows may give the client's next
            // connection the same port, and that connection then hangs.
            let _ = stream.read(&mut [0]).await;
        }
    });
    format!("http://{address}").parse().expect("URL")
}

#[cfg(feature = "relay")]
#[tokio::test]
async fn a_tunnel_in_a_zone_checks_the_shared_secret_without_a_worker() {
    let mut edge = Edge::start().await;
    edge.admit.add_permits(Semaphore::MAX_PERMITS);
    let endpoints = CloudflareEndpoints {
        account_api: Some(account_api().await),
        edge: Some(edge.endpoint.clone()),
        ..CloudflareEndpoints::cloudflare()
    };
    let secret = flareway::auth::Secret::random().expect("secret");
    let credentials = flareway::relay::api::Credentials { account_id: "acct".into(), api_token: "test-token".into() };
    let tunnel = flareway::relay_tunnel(credentials, "box")
        .expect("name")
        .tcp("pg", &silent_origin().await.to_string())
        .expect("origin")
        .backend(flareway::RelayBackend::Zone(ZONE_HOSTNAME.parse().expect("hostname")))
        .tcp_secret(secret.clone())
        .protocol(ProtocolMode::Http2)
        .http_client(flareway::auth::http_client_builder().expect("TLS").no_proxy().build().expect("client"))
        .skip_readiness_check()
        .endpoints(endpoints)
        .start(CancellationToken::new());
    let tunnel = within(tunnel).await.expect("tunnel starts");
    assert_eq!(tunnel.hostname(), ZONE_HOSTNAME);

    let mut requests = within(edge.registered.recv()).await.expect("a registered connection");
    for (presented, expected) in [
        (Some(secret.expose()), StatusCode::OK),
        (Some("another-secret-of-at-least-32-bytes"), StatusCode::FORBIDDEN),
        (None, StatusCode::FORBIDDEN),
    ] {
        let mut session = Request::builder()
            .uri("https://app.example.com/.flareway/tcp/pg")
            .header(INTERNAL_UPGRADE, "websocket")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
        if let Some(presented) = presented {
            session = session.header(flareway::auth::TCP_SECRET_HEADER, presented);
        }
        let (response, _session) = requests.send_request(session.body(()).expect("request"), false).expect("send");
        assert_eq!(within(response).await.expect("response").status(), expected);
    }
    within(tunnel.shutdown()).await.expect("clean shutdown");
}

/// A TCP origin that accepts sessions and holds them open.
async fn silent_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    address
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn events(&self) -> Vec<serde_json::Value> {
        let bytes = self.0.lock().expect("lock").clone();
        String::from_utf8(bytes)
            .expect("UTF-8")
            .lines()
            .map(|line| serde_json::from_str(line).expect("a JSON event"))
            .collect()
    }
}

#[tokio::test]
async fn a_quick_tunnel_serves_on_loopback_and_names_itself_in_health_and_audit_events() {
    let log = Captured::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt().json().with_writer(move || writer.clone()).finish();
    // Why for the whole process: `tracing` asks only the current thread's subscriber when a log statement first runs, so the
    // other test here would switch the audit events off for a subscriber of this thread.
    tracing::subscriber::set_global_default(subscriber).expect("the only subscriber");

    let mut edge = Edge::start().await;
    let endpoints = CloudflareEndpoints {
        quick_api: Some(quick_api().await),
        edge: Some(edge.endpoint.clone()),
        ..CloudflareEndpoints::cloudflare()
    };
    let health = HealthHandle::detached(HealthMeta::quick(EdgeTransport::default()));
    let mut phases = health.subscribe();
    let shutdown = CancellationToken::new();
    let starting = tokio::spawn(
        flareway::quick()
            .tcp("pg", &silent_origin().await.to_string())
            .expect("origin")
            .protocol(ProtocolMode::Http2)
            .http_client(flareway::auth::http_client_builder().expect("TLS").no_proxy().build().expect("client"))
            .skip_readiness_check()
            .endpoints(endpoints)
            .health_handle(health)
            .start(shutdown.clone()),
    );

    // The edge has admitted nothing yet, so `start` cannot have returned.
    let early =
        within(phases.wait_for(|health| health.phase == HealthPhase::Connecting)).await.expect("health").clone();
    assert_eq!(early.public_url.as_deref(), Some("https://loopback-test.trycloudflare.com/"));
    assert!(!starting.is_finished());

    edge.admit.add_permits(Semaphore::MAX_PERMITS);
    let tunnel = within(starting).await.expect("task").expect("tunnel starts");
    assert_eq!(tunnel.hostname(), HOSTNAME);

    let mut requests = within(edge.registered.recv()).await.expect("a registered connection");
    let ready = Request::builder().uri(format!("https://{HOSTNAME}/.flareway/ready")).body(()).expect("request");
    let (response, _) = requests.send_request(ready, true).expect("send");
    assert_eq!(within(response).await.expect("response").status(), StatusCode::NO_CONTENT);

    let session = Request::builder()
        .uri(format!("https://{HOSTNAME}/.flareway/tcp/pg"))
        .header(INTERNAL_UPGRADE, "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(())
        .expect("request");
    let (response, session) = requests.send_request(session, false).expect("send");
    // HTTP/2 has no status 101; the edge expects 200 for an accepted upgrade.
    assert_eq!(within(response).await.expect("response").status(), StatusCode::OK);
    drop(session);
    within(tunnel.shutdown()).await.expect("clean shutdown");

    let events = log.events();
    // The other test here serves a tunnel of its own.
    let audited = events.iter().filter(|event| event["target"] == flareway::AUDIT_TARGET);
    let ours: Vec<_> = audited.filter(|event| event["fields"]["tunnel"] != ZONE_HOSTNAME).collect();
    assert!(!ours.is_empty(), "the carrier session was audited");
    for event in ours {
        assert_eq!(event["fields"]["tunnel"], HOSTNAME, "{event}");
    }
}
