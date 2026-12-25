//! A client and the connector, joined by a relay that follows ADR 022 in the smallest way that lets them meet.

use std::collections::HashMap;
use std::sync::Mutex;

use flareway_auth::LINK_HEADER;
use flareway_auth::carrier::CarrierRoute;
use flareway_auth::noise::{E2E_SUBPROTOCOL, NoisePrivateKey};
use rustls_pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_util::task::AbortOnDropHandle;

use super::*;
use crate::carrier::{CarrierAuth, CarrierStream, dial, handshake_e2e_client};
use crate::ingress::PathPrefix;
use crate::service::{CarrierGuardConfig, Front, GuardedIngress, PublicOrigin, Service, TcpOrigin};

const TIME_LIMIT: Duration = Duration::from_secs(20);
const TCP_PATH: &str = "/.flareway/tcp/echo";
const TICKET: &str = "ticket";
const SESSION: &str = "0123456789abcdef0123456789abcdef";

fn bounded<T>(work: impl Future<Output = T>) -> impl Future<Output = T> {
    let work = Box::pin(work);
    async { tokio::time::timeout(TIME_LIMIT, work).await.expect("within the time limit") }
}

/// The open sockets of the relay, by the path that names them.
#[derive(Default)]
struct Hub {
    sockets: Mutex<HashMap<String, mpsc::UnboundedSender<Message>>>,
    /// Refuses every connector with this status.
    refuse: Mutex<Option<StatusCode>>,
}

const CONTROL: &str = CONNECTOR_PATH;
const CLIENT_END: &str = "client";

fn connector_end() -> String {
    format!("{CONNECTOR_PATH}/{SESSION}")
}

impl Hub {
    fn send(&self, name: &str, message: Message) {
        if let Some(socket) = self.sockets.lock().expect("lock").get(name) {
            // A socket that just closed drops the message, as the real relay does.
            let _ = socket.send(message);
        }
    }

    fn is_open(&self, name: &str) -> bool {
        self.sockets.lock().expect("lock").contains_key(name)
    }

    /// Breaks a connection without a WebSocket close.
    fn cut(&self, name: &str) {
        self.sockets.lock().expect("lock").remove(name);
    }

    fn announce(&self) {
        let open = format!(r#"{{"open":"{SESSION}","client_ip":"203.0.113.7"}}"#);
        self.send(CONTROL, Message::text(open));
    }

    async fn wait_for_connector(&self) {
        while !self.is_open(CONTROL) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn serve(self: Arc<Self>, tcp: TcpStream, tls: TlsAcceptor) {
        let Ok(tls) = tls.accept(tcp).await else { return };
        let mut name = String::new();
        let answer = |request: &Request, mut response: Response| -> Result<Response, ErrorResponse> {
            let refused = *self.refuse.lock().expect("lock");
            let path = request.uri().path();
            if let (Some(status), true) = (refused, path.starts_with(CONNECTOR_PATH)) {
                let mut refusal = ErrorResponse::new(None);
                *refusal.status_mut() = status;
                return Err(refusal);
            }
            let link = request.headers().get(LINK_HEADER).map(|value| value.to_str().expect("text"));
            name = match (path, link) {
                (TCP_PATH, Some("new")) => {
                    response.headers_mut().insert(LINK_HEADER, HeaderValue::from_static(TICKET));
                    if let Some(offered) = request.headers().get(http::header::SEC_WEBSOCKET_PROTOCOL) {
                        response.headers_mut().insert(http::header::SEC_WEBSOCKET_PROTOCOL, offered.clone());
                    }
                    CLIENT_END.to_owned()
                }
                ("/.flareway/link", Some(TICKET)) => CLIENT_END.to_owned(),
                (path, None) if path.starts_with(CONNECTOR_PATH) => {
                    assert!(request.headers().contains_key(RELAY_SECRET_HEADER), "the connector proves itself");
                    assert_eq!(request.headers()[CONNECTOR_ID_HEADER].len(), 32, "the relay's format");
                    path.to_owned()
                }
                other => panic!("unexpected request: {other:?}"),
            };
            Ok(response)
        };
        let Ok(mut socket) = tokio_tungstenite::accept_hdr_async(tls, answer).await else { return };
        let (outgoing, mut messages) = mpsc::unbounded_channel();
        let own = outgoing.clone();
        self.sockets.lock().expect("lock").insert(name.clone(), outgoing);
        let peer = if name == CLIENT_END { connector_end() } else { CLIENT_END.to_owned() };
        if name == CLIENT_END && !self.is_open(&peer) {
            self.announce();
        }
        drop(own);
        loop {
            tokio::select! {
                message = messages.recv() => match message {
                    Some(message) => if socket.send(message).await.is_err() { return },
                    None => return,
                },
                message = socket.next() => match message {
                    Some(Ok(message @ Message::Binary(_))) => self.send(&peer, message),
                    Some(Ok(Message::Close(Some(frame)))) if u16::from(frame.code) == 1000 && name != CONTROL => {
                        self.send(&peer, Message::Close(Some(frame)));
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => return,
                },
            }
        }
    }
}

struct Joined {
    hub: Arc<Hub>,
    url: Uri,
    tls: Arc<ClientConfig>,
    events: mpsc::UnboundedReceiver<TunnelEvent>,
    shutdown: CancellationToken,
    connector: AbortOnDropHandle<Result<(), EdgeError>>,
    _tasks: Vec<AbortOnDropHandle<()>>,
}

/// Starts a relay and a connector whose only route echoes.
async fn join(refuse: Option<StatusCode>, tcp_secret: Option<Secret>, e2e: Option<NoisePrivateKey>) -> Joined {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("certificate");
    let provider = crate::tls::crypto_provider();
    let server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
        )
        .expect("server certificate");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certified.cert.der().clone()).expect("root");
    let tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tls = Arc::new(tls);

    let listener = TcpListener::bind("localhost:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let hub = Arc::new(Hub { refuse: Mutex::new(refuse), ..Hub::default() });
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let relay = {
        let hub = Arc::clone(&hub);
        tokio::spawn(async move {
            let mut sockets = tokio::task::JoinSet::new();
            loop {
                let (tcp, _) = listener.accept().await.expect("accept");
                sockets.spawn(Arc::clone(&hub).serve(tcp, acceptor.clone()));
            }
        })
    };

    let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let mut origin = TcpOrigin::new(echo.local_addr().expect("address").to_string(), CarrierRoute::Tcp("echo".into()));
    if let Some(key) = e2e {
        origin = origin.with_e2e(Arc::new(key));
    }
    let echo = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = echo.accept().await {
            // Why first: a server that speaks before the client is what SSH does.
            tcp.write_all(b"banner").await.expect("banner");
            let (mut read, mut write) = tcp.split();
            // The connector closes the connection once the client is gone.
            let _ = tokio::io::copy(&mut read, &mut write).await;
        }
    });
    let inner = Ingress::default().route(PathPrefix::new(TCP_PATH).expect("path"), Service::TcpOverWebSocket(origin));
    let public = PublicOrigin::new(&Uri::from_static("https://localhost/")).expect("origin");
    let guard = CarrierGuardConfig { sessions: None, ssh_secret: None, tcp_secret };
    let guarded = GuardedIngress::new(inner, Front::Edge, public, None, guard);

    let url: Uri = format!("https://localhost:{port}/").parse().expect("URL");
    let config = ObjectRelayConfig {
        url: url.clone(),
        secret: Secret::random().expect("secret"),
        ingress: Ingress::default().fallback(Service::Guarded(guarded)),
        hostname: "localhost".into(),
        tls: Some(Arc::clone(&tls)),
    };
    let (events_tx, events) = mpsc::unbounded_channel();
    let shutdown = CancellationToken::new();
    let connector = AbortOnDropHandle::new(tokio::spawn(run(config, events_tx, shutdown.clone())));
    let tasks = vec![AbortOnDropHandle::new(relay), AbortOnDropHandle::new(echo)];
    Joined { hub, url: at_path(&url, TCP_PATH).expect("URL"), tls, events, shutdown, connector, _tasks: tasks }
}

impl Joined {
    async fn connect(&self, auth: &CarrierAuth, subprotocol: Option<&str>) -> Result<CarrierSocket, CarrierError> {
        self.hub.wait_for_connector().await;
        dial::connect_with_tls(&self.url, auth, subprotocol, Arc::clone(&self.tls)).await
    }
}

async fn expect_banner(stream: &mut (impl tokio::io::AsyncRead + Unpin)) {
    let mut banner = [0; 6];
    stream.read_exact(&mut banner).await.expect("banner");
    assert_eq!(&banner, b"banner");
}

#[tokio::test]
async fn a_session_goes_on_when_either_end_loses_its_connection() {
    bounded(async {
        let secret = Secret::random().expect("secret");
        let joined = join(None, Some(secret.clone()), None).await;
        let socket = joined.connect(&CarrierAuth::SharedSecret(secret), None).await.expect("connected");
        let mut stream = CarrierStream::plain(socket, CancellationToken::new());
        expect_banner(&mut stream).await;
        for end in [CLIENT_END.to_owned(), connector_end(), CONTROL.to_owned()] {
            joined.hub.cut(&end);
            let sent = end.repeat(10_000).into_bytes();
            let (mut read, mut write) = tokio::io::split(&mut stream);
            let mut received = vec![0; sent.len()];
            let (written, read) = tokio::join!(
                async {
                    write.write_all(&sent).await?;
                    write.flush().await
                },
                read.read_exact(&mut received)
            );
            written.expect("sent");
            read.expect("echoed");
            assert!(received == sent, "the echo differs after {end} was cut");
        }
    })
    .await;
}

#[tokio::test]
async fn the_connector_checks_the_credential_itself() {
    bounded(async {
        let joined = join(None, Some(Secret::random().expect("secret")), None).await;
        let wrong = CarrierAuth::SharedSecret(Secret::random().expect("secret"));
        let refused = joined.connect(&wrong, None).await.map(drop).expect_err("refused");
        assert!(refused.is_auth_rejected(), "{refused}");
    })
    .await;
}

#[tokio::test]
async fn encryption_is_agreed_with_the_connector_and_not_with_the_relay() {
    bounded(async {
        let key = NoisePrivateKey::generate().expect("key");
        let joined = join(None, None, Some(key.clone())).await;
        let mut socket = joined.connect(&CarrierAuth::None, Some(E2E_SUBPROTOCOL)).await.expect("connected");
        let route = CarrierRoute::Tcp("echo".into());
        handshake_e2e_client(&mut socket, &key.public_key(), &route, CancellationToken::new())
            .await
            .expect("the connector holds the key");

        let plain = join(None, None, None).await;
        let refused = plain.connect(&CarrierAuth::None, Some(E2E_SUBPROTOCOL)).await.map(drop);
        assert!(matches!(refused, Err(CarrierError::E2e(_))), "the relay's own answer must not count");
    })
    .await;
}

#[tokio::test]
async fn a_shutdown_ends_the_connector_and_a_takeover_is_an_error() {
    bounded(async {
        let mut stopped = join(None, None, None).await;
        let first = stopped.events.recv().await;
        let protocol = ConnectionProtocol::WebSocket;
        assert!(matches!(first, Some(TunnelEvent::Connected { protocol: found, .. }) if found == protocol));
        stopped.shutdown.cancel();
        stopped.connector.await.expect("task").expect("clean stop");

        let replaced = join(None, None, None).await;
        replaced.hub.wait_for_connector().await;
        let close = CloseFrame { code: CLOSE_REPLACED.into(), reason: "replaced".into() };
        replaced.hub.send(CONTROL, Message::Close(Some(close)));
        assert!(matches!(replaced.connector.await.expect("task"), Err(EdgeError::Replaced)));
    })
    .await;
}

#[test]
fn only_a_wrong_secret_and_a_missing_worker_are_lasting_refusals() {
    let refused = |status: u16| {
        let response = http::Response::builder().status(status).body(None).expect("response");
        let err = CarrierError::WebSocket(tokio_tungstenite::tungstenite::Error::Http(Box::new(response)));
        lasting_refusal(&err)
    };
    assert!(matches!(refused(403), Some(EdgeError::Replaced)));
    assert!(matches!(refused(404), Some(EdgeError::RelayGone)));
    assert!(refused(502).is_none());
    assert!(lasting_refusal(&std::io::Error::other("network down").into()).is_none());
}
