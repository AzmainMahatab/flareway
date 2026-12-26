use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};

use flareway_auth::carrier::{CarrierAuthKind, CarrierIdentity, CarrierSigningKey};
use flareway_edge::ProtocolError;
use flareway_edge::credentials::TunnelCredentials;
use flareway_edge::tunnel::{ConnectionProtocol, TunnelEvent};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::task::AbortOnDropHandle;
use uuid::Uuid;

use super::*;

// Why: everything here is loopback IO that finishes in milliseconds; reaching this means a hang.
const DEADLINE: Duration = Duration::from_secs(20);

/// Awaits `work`, or fails naming the line that waited.
#[track_caller]
fn bounded<T>(work: impl Future<Output = T>) -> impl Future<Output = T> {
    let caller = std::panic::Location::caller();
    async move { tokio::time::timeout(DEADLINE, work).await.unwrap_or_else(|_| panic!("{caller} waited too long")) }
}

/// The bindings of one uploaded Worker version.
struct Upload(Value);

impl Upload {
    fn binding(&self, name: &str) -> Option<&str> {
        self.0["bindings"].as_array()?.iter().find(|b| b["name"] == name)?["text"].as_str()
    }

    /// The ID of the tunnel that the Worker is bound to.
    fn bound_tunnel(&self) -> Option<&str> {
        self.0["bindings"].as_array()?.iter().find(|b| b["type"] == "vpc_network")?["tunnel_id"].as_str()
    }

    fn revoked(&self) -> Vec<String> {
        let policy: Value = serde_json::from_str(self.binding("ACCESS_POLICY").expect("policy")).expect("JSON");
        serde_json::from_value(policy["rs"].clone()).expect("subjects")
    }
}

/// Answers the requests of a relay deployment for the existing Worker `box`.
struct Api {
    relay: Relay,
    uploads: mpsc::UnboundedReceiver<Upload>,
    switches: Arc<ApiSwitches>,
    _server: AbortOnDropHandle<()>,
}

struct ApiSwitches {
    refuse_uploads: AtomicBool,
    /// Refuses Workers VPC as Cloudflare does for a token without its permissions.
    forbid_vpc: AtomicBool,
    /// Refuses Workers bound to a tunnel.
    refuse_tunnel_bindings: AtomicBool,
    account: StdMutex<AccountTunnels>,
    dns: StdMutex<DnsZone>,
    // Why: one permit per upload that may be answered, so a test can act while an upload is in flight.
    answers: Semaphore,
}

/// The permanent tunnels of the account.
#[derive(Default)]
struct AccountTunnels {
    present: Vec<Uuid>,
    created: u128,
}

impl AccountTunnels {
    fn create(&mut self) -> Uuid {
        self.created += 1;
        let id = Uuid::from_u128(self.created);
        self.present.push(id);
        id
    }
}

/// The records of `example.com`, the only zone of the account.
#[derive(Default)]
struct DnsZone {
    records: Vec<Value>,
    requests: usize,
}

impl DnsZone {
    /// Answers a request below `/zones`; `None` for any other.
    fn answer(&mut self, line: &str, body: &str) -> Option<Value> {
        let (method, rest) = line.strip_suffix(" HTTP/1.1")?.split_once(" /zones")?;
        self.requests += 1;
        let body = || serde_json::from_str::<Value>(body).expect("JSON");
        if let Some(query) = rest.strip_prefix("?name=") {
            let name = query.strip_suffix("&account.id=acct&status=active").expect("an active zone of the account");
            let zones: &[Value] =
                if name == "example.com" { &[serde_json::json!({"id": "z1", "name": name})] } else { &[] };
            return Some(zones.into());
        }
        let rest = rest.strip_prefix("/z1/dns_records").expect("a request about records");
        if let Some(name) = rest.strip_prefix("?name=") {
            return Some(self.records.iter().filter(|record| record["name"] == name).cloned().collect());
        }
        if method == "POST" {
            let mut record = body();
            record["id"] = self.requests.to_string().into();
            self.records.push(record);
            return Some(Value::Null);
        }
        let id = rest.strip_prefix('/').expect("a record ID");
        let index = self.records.iter().position(|record| record["id"] == id).expect("a known record");
        match method {
            "DELETE" => drop(self.records.remove(index)),
            "PATCH" => {
                let changes = body();
                self.records[index]["content"] = changes["content"].clone();
            }
            other => panic!("unexpected method {other}"),
        }
        Some(Value::Null)
    }
}

impl Api {
    /// Where each name of the zone leads.
    fn records(&self) -> Vec<(String, String)> {
        let text = |record: &Value, key: &str| record[key].as_str().expect("text").to_owned();
        let dns = self.switches.dns.lock().expect("lock");
        dns.records.iter().map(|record| (text(record, "name"), text(record, "content"))).collect()
    }

    fn dns_requests(&self) -> usize {
        self.switches.dns.lock().expect("lock").requests
    }

    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("address"));
        let http = flareway_auth::http_client_builder().expect("backend").no_proxy().build().expect("client");
        let api = CloudflareApi::with_base(http, credentials(), &base.parse().expect("base"));
        let switches = Arc::new(ApiSwitches {
            refuse_uploads: AtomicBool::new(false),
            forbid_vpc: AtomicBool::new(false),
            refuse_tunnel_bindings: AtomicBool::new(false),
            account: StdMutex::default(),
            dns: StdMutex::default(),
            answers: Semaphore::new(Semaphore::MAX_PERMITS),
        });
        let (seen, uploads) = mpsc::unbounded_channel();
        let server = tokio::spawn(serve_api(listener, Arc::clone(&switches), seen));
        Self { relay: Relay::new(api), uploads, switches, _server: AbortOnDropHandle::new(server) }
    }

    #[track_caller]
    fn upload(&mut self) -> impl Future<Output = Upload> {
        let upload = bounded(self.uploads.recv());
        async { upload.await.expect("server runs") }
    }

    fn assert_no_upload(&mut self) {
        assert!(self.uploads.try_recv().is_err(), "unexpected Worker upload");
    }

    fn hold_uploads(&self) {
        self.switches.answers.forget_permits(Semaphore::MAX_PERMITS);
    }

    fn release_uploads(&self) {
        self.switches.answers.add_permits(Semaphore::MAX_PERMITS);
    }

    fn tunnels(&self) -> Vec<Uuid> {
        self.switches.account.lock().expect("lock").present.clone()
    }

    /// Deletes the account's tunnels and returns the ID of one created in their place.
    fn replace_tunnels(&self) -> Uuid {
        let mut account = self.switches.account.lock().expect("lock");
        account.present.clear();
        account.create()
    }

    fn refuse_uploads(&self, refuse: bool) {
        self.switches.refuse_uploads.store(refuse, Ordering::SeqCst);
    }
}

async fn serve_api(listener: TcpListener, switches: Arc<ApiSwitches>, seen: mpsc::UnboundedSender<Upload>) {
    loop {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let (switches, seen) = (Arc::clone(&switches), seen.clone());
        tokio::spawn(async move {
            // Why kept open: a server that closes first blocks the port pair for a while. Windows may give the client's
            // next connection the same port, and that connection then hangs.
            while let Some((line, body)) = read_request(&mut stream).await {
                let ok = |result: &str| (200, format!(r#"{{"success":true,"errors":[],"result":{result}}}"#));
                let deleted_tunnel = line
                    .strip_prefix("DELETE /accounts/acct/cfd_tunnel/")
                    .and_then(|rest| rest.strip_suffix("?cascade=true HTTP/1.1"))
                    .map(|id| id.parse::<Uuid>().expect("tunnel ID"));
                let dns = switches.dns.lock().expect("lock").answer(&line, &body);
                let (status, reply) = match line.as_str() {
                    _ if dns.is_some() => ok(&dns.expect("checked").to_string()),
                    "GET /accounts/acct/workers/subdomain HTTP/1.1" => ok(r#"{"subdomain":"alice"}"#),
                    "GET /accounts/acct/workers/workers/box HTTP/1.1" => ok(r#"{"name":"box","tags":["flareway"]}"#),
                    "GET /accounts/acct/connectivity/directory/services?per_page=1 HTTP/1.1" => {
                        if switches.forbid_vpc.load(Ordering::SeqCst) {
                            (
                                403,
                                r#"{"success":false,"errors":[{"code":10000,"message":"denied"}],"result":null}"#
                                    .into(),
                            )
                        } else {
                            ok("[]")
                        }
                    }
                    "GET /accounts/acct/cfd_tunnel?name=flareway-box&is_deleted=false HTTP/1.1" => {
                        let account = switches.account.lock().expect("lock");
                        let listed =
                            account.present.iter().map(|id| serde_json::json!({"id": id, "name": "flareway-box"}));
                        ok(&Value::from_iter(listed).to_string())
                    }
                    "POST /accounts/acct/cfd_tunnel HTTP/1.1" => {
                        let asked: Value = serde_json::from_str(&body).expect("JSON");
                        assert_eq!((&asked["name"], &asked["config_src"]), (&"flareway-box".into(), &"local".into()));
                        let id = switches.account.lock().expect("lock").create();
                        let created =
                            serde_json::json!({"id": id, "name": "flareway-box", "account_tag": id.to_string()});
                        ok(&created.to_string())
                    }
                    _ if deleted_tunnel.is_some() => {
                        let mut account = switches.account.lock().expect("lock");
                        let before = account.present.len();
                        account.present.retain(|id| Some(*id) != deleted_tunnel);
                        assert_eq!(account.present.len() + 1, before, "deleted an unknown tunnel");
                        ok("null")
                    }
                    "POST /accounts/acct/workers/scripts/box/versions HTTP/1.1" => {
                        let start = body.find(r#"{"main_module""#).expect("metadata part");
                        let metadata = serde_json::Deserializer::from_str(&body[start..]).into_iter().next();
                        let upload = Upload(metadata.expect("metadata").expect("JSON"));
                        let refused = switches.refuse_uploads.load(Ordering::SeqCst)
                            || (upload.bound_tunnel().is_some()
                                && switches.refuse_tunnel_bindings.load(Ordering::SeqCst));
                        // The test may have ended with an upload still in flight.
                        let _ = seen.send(upload);
                        switches.answers.acquire().await.expect("open").forget();
                        if refused {
                            (400, r#"{"success":false,"errors":[{"code":1,"message":"refused"}],"result":null}"#.into())
                        } else {
                            ok(r#"{"id":"00000000-0000-0000-0000-000000000009"}"#)
                        }
                    }
                    "POST /accounts/acct/workers/scripts/box/deployments HTTP/1.1"
                    | "POST /accounts/acct/workers/scripts/box/subdomain HTTP/1.1" => ok("null"),
                    other => panic!("unexpected request: {other}"),
                };
                let reply = format!("HTTP/1.1 {status} Reply\r\ncontent-length: {}\r\n\r\n{reply}", reply.len());
                // The client may have cancelled its request.
                let _ = stream.write_all(reply.as_bytes()).await;
            }
        });
    }
}

/// The next request line and body, or `None` once the client closed the connection.
async fn read_request(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut head = vec![stream.read_u8().await.ok()?];
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.expect("request head"));
    }
    let head = String::from_utf8(head).expect("ASCII head");
    let length = head
        .lines()
        .filter_map(|line| line.split_once(": "))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, value)| value.parse().expect("length"));
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.expect("body");
    Some((head.lines().next().expect("request line").to_owned(), String::from_utf8(body).expect("text parts")))
}

/// One tunnel lifetime as the edge sees it.
struct EdgeSession {
    /// The name given to [`quick`], which travels in the account tag.
    tunnel: String,
    events: mpsc::UnboundedSender<TunnelEvent>,
    end: oneshot::Sender<EdgeError>,
}

impl EdgeSession {
    fn connect(&self) {
        let connected = TunnelEvent::Connected {
            conn_index: 0,
            location: "test".into(),
            edge: "127.0.0.1:7844".parse().expect("edge"),
            protocol: ConnectionProtocol::Quic,
        };
        self.events.send(connected).expect("session runs");
    }

    fn refuse(self) {
        let refused =
            ProtocolError::Registration { cause: "Tunnel not found".into(), retry_after: None, should_retry: false };
        self.end.send(refused.into()).expect("session runs");
    }

    fn fail_transport(self) {
        self.end.send(EdgeError::Timeout("DNS")).expect("session runs");
    }
}

/// The name of a session with the Worker's own Durable Object.
const OBJECT_RELAY: &str = "durable object";

/// Runs the real session driver over an edge connection the test controls.
struct ScriptedNetwork {
    sessions: mpsc::UnboundedSender<EdgeSession>,
    provisioned: Arc<StdMutex<Vec<AuthMode>>>,
    fresh: StdMutex<VecDeque<&'static str>>,
    blocks_edge: bool,
}

impl TunnelNetwork for ScriptedNetwork {
    fn edge_answers(&self, _transport: EdgeTransport) -> impl Future<Output = Result<bool>> + Send {
        std::future::ready(Ok(!self.blocks_edge))
    }

    fn provision(&self, mode: AuthMode) -> impl Future<Output = Result<QuickTunnel>> + Send {
        self.provisioned.lock().expect("lock").push(mode);
        let name = self.fresh.lock().expect("lock").pop_front().expect("no further tunnel expected");
        std::future::ready(Ok(quick(name, mode)))
    }

    async fn serve<F, Fut>(
        &self,
        connector: Connector,
        health: &HealthHandle,
        stop: CancellationToken,
        publish: F,
    ) -> Result<(), SessionError>
    where
        F: FnOnce() -> Fut + Send,
        Fut: Future<Output = Result<()>> + Send,
    {
        let (events, events_rx) = mpsc::unbounded_channel();
        let (hostname, tunnel) = match connector {
            Connector::Tunnel(config) => (config.hostname, config.credentials.account_tag),
            Connector::ObjectRelay(config) => (config.hostname, OBJECT_RELAY.to_owned()),
        };
        let fixed = &*hostname == "box.alice.workers.dev"
            || hostname.starts_with("app.example.")
            || hostname.ends_with(".example.com");
        assert!(fixed, "audit events name the fixed address, not the tunnel behind it: {hostname}");
        let (end, ended) = oneshot::channel();
        self.sessions.send(EdgeSession { tunnel, events, end }).expect("test runs");
        let stop = stop.child_token();
        let tunnel = async {
            tokio::select! {
                () = stop.cancelled() => Ok(()),
                Ok(err) = ended => Err(err),
            }
        };
        session::drive(tunnel, events_rx, health, stop.clone(), publish).await
    }
}

struct Edge {
    sessions: mpsc::UnboundedReceiver<EdgeSession>,
    provisioned: Arc<StdMutex<Vec<AuthMode>>>,
}

impl Edge {
    fn scripted(fresh: &[&'static str]) -> (ScriptedNetwork, Self) {
        let (tx, sessions) = mpsc::unbounded_channel();
        let provisioned = Arc::default();
        let network = ScriptedNetwork {
            sessions: tx,
            provisioned: Arc::clone(&provisioned),
            fresh: StdMutex::new(fresh.iter().copied().collect()),
            blocks_edge: false,
        };
        (network, Self { sessions, provisioned })
    }

    #[track_caller]
    fn session(&mut self) -> impl Future<Output = EdgeSession> {
        let session = bounded(self.sessions.recv());
        async { session.await.expect("supervisor runs") }
    }

    fn provisioned(&self) -> Vec<AuthMode> {
        self.provisioned.lock().expect("lock").clone()
    }
}

#[derive(Clone, Default)]
struct SharedStore(Arc<MemoryCredentialStore>);

impl CredentialStore for SharedStore {
    fn load(&self) -> Result<Option<RelayCheckpoint>> {
        self.0.load()
    }

    fn save(&self, checkpoint: &RelayCheckpoint) -> Result<()> {
        self.0.save(checkpoint)
    }
}

impl SharedStore {
    fn holding(name: &str) -> Self {
        let store = Self::default();
        let saved = RelayCheckpoint::new(BackendTunnel::Quick(quick(name, AuthMode::Public)));
        store.save(&saved).expect("save");
        store
    }

    fn saved(&self) -> RelayCheckpoint {
        self.load().expect("load").expect("saved checkpoint")
    }
}

fn credentials() -> Credentials {
    Credentials { account_id: "acct".into(), api_token: "test-token".into() }
}

fn quick(name: &str, auth_mode: AuthMode) -> QuickTunnel {
    QuickTunnel {
        hostname: format!("{name}.trycloudflare.com"),
        auth_mode,
        credentials: TunnelCredentials {
            account_tag: name.into(),
            tunnel_id: "00000000-0000-0000-0000-000000000001".parse().expect("id"),
            secret: vec![1],
        },
    }
}

fn builder() -> RelayTunnelBuilder {
    RelayTunnelBuilder::new(credentials(), "box")
        .expect("name")
        .tcp("pg", "5432")
        .expect("route")
        .backend(RelayBackend::Relay)
        .skip_readiness_check()
}

/// Starts a tunnel whose first edge connection is accepted.
async fn start(builder: RelayTunnelBuilder, network: ScriptedNetwork, edge: &mut Edge, api: &Api) -> Running {
    let (tunnel, session) = bounded(async {
        tokio::join!(builder.start_on(network, api.relay.clone(), CancellationToken::new()), async {
            let session = edge.session().await;
            session.connect();
            session
        })
    })
    .await;
    Running { tunnel: tunnel.expect("tunnel is live"), session }
}

struct Running {
    tunnel: TunnelHandle,
    session: EdgeSession,
}

struct Issuer {
    kid: String,
    policy: AccessPolicy,
}

impl Issuer {
    fn new() -> Self {
        let key = CarrierSigningKey::generate().expect("key").public_key();
        let mut policy = AccessPolicy::empty();
        policy.add_issuer(key.clone()).expect("issuer");
        Self { kid: key.key_id(), policy }
    }

    fn revoking(&self, subs: &[&str]) -> AccessPolicy {
        revoking(&self.policy, subs)
    }
}

fn revoking(policy: &AccessPolicy, subs: &[&str]) -> AccessPolicy {
    let mut policy = policy.clone();
    for sub in subs {
        policy.revoke_sub(sub.parse().expect("subject")).expect("revoke");
    }
    policy
}

fn token_identity(sub: &str, kid: &str) -> CarrierIdentity {
    CarrierIdentity {
        sub: Some(sub.parse().expect("subject")),
        auth: CarrierAuthKind::Token,
        jti: Some(format!("jti-of-{}", sub.replace(['@', '.'], "-")).parse().expect("token ID")),
        kid: Some(kid.into()),
        iat: Some(1_000),
    }
}

/// Admits a stream the way the connector's TCP origin does; the returned token cancels its pipe.
fn open_stream(tunnel: &TunnelHandle, sub: &str, kid: &str) -> std::result::Result<Stream, &'static str> {
    let sessions = tunnel.policy.as_ref().expect("relay tunnel").sessions();
    let route = flareway_auth::carrier::CarrierRoute::Tcp("pg".into());
    let (guard, cancelled) = sessions.register_if_permitted(route, token_identity(sub, kid))?;
    Ok(Stream { _open: Box::new(guard), cancelled })
}

struct Stream {
    _open: Box<dyn std::any::Any + Send>,
    cancelled: CancellationToken,
}

#[tokio::test]
async fn an_update_cancels_revoked_streams_before_the_worker_is_redeployed_once() {
    let mut api = Api::start().await;
    let (network, mut edge) = Edge::scripted(&["first"]);
    let issuer = Issuer::new();
    let running = start(builder().access_policy(issuer.policy.clone()), network, &mut edge, &api).await;
    let initial = api.upload().await;
    assert_eq!(initial.binding("TARGET"), Some("https://first.trycloudflare.com"));
    assert_eq!(initial.revoked(), [] as [&str; 0]);
    let alice = open_stream(&running.tunnel, "alice", &issuer.kid).expect("admitted");
    let bob = open_stream(&running.tunnel, "bob", &issuer.kid).expect("admitted");

    running.tunnel.update_access_policy(&issuer.policy).await.expect("unchanged policy");
    api.assert_no_upload();

    api.hold_uploads();
    let revoked = issuer.revoking(&["alice"]);
    let update = running.tunnel.update_access_policy(&revoked);
    let mut update = Box::pin(update);
    let redeploy = tokio::select! {
        _ = &mut update => panic!("finished before the Worker was redeployed"),
        upload = api.upload() => upload,
    };
    assert!(alice.cancelled.is_cancelled());
    assert!(!bob.cancelled.is_cancelled());
    assert!(open_stream(&running.tunnel, "alice", &issuer.kid).is_err());
    assert_eq!(redeploy.revoked(), ["alice"]);
    api.release_uploads();
    bounded(update).await.expect("redeployed");

    running.tunnel.update_access_policy(&revoked).await.expect("already deployed");
    api.assert_no_upload();
    bounded(running.tunnel.shutdown()).await.expect("clean stop");
}

#[tokio::test]
async fn a_failed_redeploy_reports_a_stale_worker_keeps_the_policy_enforced_and_can_be_retried() {
    let mut api = Api::start().await;
    let (network, mut edge) = Edge::scripted(&["first"]);
    let store = SharedStore::default();
    let issuer = Issuer::new();
    let tunnel = builder().access_policy(issuer.policy.clone()).credential_store(store.clone());
    let running = start(tunnel, network, &mut edge, &api).await;
    api.upload().await;
    let deployed = store.saved().deployed_fingerprint.expect("deployed");
    let alice = open_stream(&running.tunnel, "alice", &issuer.kid).expect("admitted");

    api.refuse_uploads(true);
    let revoked = issuer.revoking(&["alice"]);
    let outcome = bounded(running.tunnel.update_access_policy(&revoked)).await;
    assert!(
        matches!(&outcome, Err(Error::PolicyRedeploy { source }) if matches!(**source, Error::Relay(ApiError::Refused { .. }))),
        "{outcome:?}"
    );
    assert!(alice.cancelled.is_cancelled());
    assert!(open_stream(&running.tunnel, "alice", &issuer.kid).is_err());
    assert_eq!(store.saved().deployed_fingerprint.as_ref(), Some(&deployed), "a failed deployment must stay pending");
    api.upload().await;

    api.refuse_uploads(false);
    bounded(running.tunnel.update_access_policy(&revoked)).await.expect("retried");
    assert_eq!(api.upload().await.revoked(), ["alice"]);
    assert_ne!(store.saved().deployed_fingerprint.as_ref(), Some(&deployed));
}

#[tokio::test]
async fn concurrent_updates_never_deploy_an_older_policy_after_a_newer_one() {
    let mut api = Api::start().await;
    let (network, mut edge) = Edge::scripted(&["first"]);
    let issuer = Issuer::new();
    let running = start(builder().access_policy(issuer.policy.clone()), network, &mut edge, &api).await;
    api.upload().await;

    api.hold_uploads();
    let (one, two, three) =
        (issuer.revoking(&["alice"]), issuer.revoking(&["alice", "bob"]), issuer.revoking(&["carol"]));
    let first = running.tunnel.update_access_policy(&one);
    tokio::pin!(first);
    let in_flight = tokio::select! {
        _ = &mut first => panic!("finished before the Worker was redeployed"),
        upload = api.upload() => upload,
    };
    assert_eq!(in_flight.revoked(), ["alice"]);
    // `join!` polls in order, so the policies are applied in this order while the first upload is held.
    let later = async {
        tokio::join!(
            biased;
            running.tunnel.update_access_policy(&two),
            running.tunnel.update_access_policy(&three),
            async { api.release_uploads() },
        )
    };
    let (first, (second, third, ())) = bounded(async { tokio::join!(first, later) }).await;
    first.and(second).and(third).expect("all converged");
    assert_eq!(api.upload().await.revoked(), ["carol"], "the superseded policy is skipped");
    api.assert_no_upload();
}

#[tokio::test]
async fn a_replaced_tunnel_deploys_the_policy_updated_while_it_connects() {
    let mut api = Api::start().await;
    let (network, mut edge) = Edge::scripted(&["first", "second"]);
    let issuer = Issuer::new();
    let running = start(builder().access_policy(issuer.policy.clone()), network, &mut edge, &api).await;
    api.upload().await;

    running.session.refuse();
    let replacement = edge.session().await;
    assert_eq!(replacement.tunnel, "second");
    let revoked = issuer.revoking(&["alice"]);
    let (outcome, ()) = bounded(async {
        tokio::join!(biased; running.tunnel.update_access_policy(&revoked), async { replacement.connect() })
    })
    .await;
    outcome.expect("deployed with the replacement");
    let upload = api.upload().await;
    assert_eq!(upload.binding("TARGET"), Some("https://second.trycloudflare.com"));
    assert_eq!(upload.revoked(), ["alice"]);
    api.assert_no_upload();
    assert!(open_stream(&running.tunnel, "alice", &issuer.kid).is_err());
}

#[tokio::test]
async fn an_update_interrupted_by_a_replacement_completes_on_the_next_tunnel() {
    let mut api = Api::start().await;
    let (network, mut edge) = Edge::scripted(&["first", "second"]);
    let issuer = Issuer::new();
    let running = start(builder().access_policy(issuer.policy.clone()), network, &mut edge, &api).await;
    api.upload().await;

    api.hold_uploads();
    let revoked = issuer.revoking(&["alice"]);
    let update = running.tunnel.update_access_policy(&revoked);
    let interrupt = async {
        api.upload().await;
        running.session.refuse();
        let replacement = edge.session().await;
        api.release_uploads();
        replacement.connect();
        replacement
    };
    let (outcome, _replacement) = bounded(async { tokio::join!(update, interrupt) }).await;
    outcome.expect("deployed with the replacement");
    let upload = api.upload().await;
    assert_eq!(upload.binding("TARGET"), Some("https://second.trycloudflare.com"));
    assert_eq!(upload.revoked(), ["alice"]);
}

#[tokio::test]
async fn updates_fail_once_the_tunnel_stops_even_while_waiting() {
    let mut api = Api::start().await;
    let (network, mut edge) = Edge::scripted(&["first"]);
    let issuer = Issuer::new();
    let running = start(builder().access_policy(issuer.policy.clone()), network, &mut edge, &api).await;
    api.upload().await;

    api.hold_uploads();
    let revoked = issuer.revoking(&["alice"]);
    let (waiting, ()) = bounded(async {
        tokio::join!(running.tunnel.update_access_policy(&revoked), async {
            api.upload().await;
            running.tunnel.cancel();
        })
    })
    .await;
    assert!(matches!(waiting, Err(Error::TunnelStopped)), "{waiting:?}");
    bounded(running.tunnel.stopping()).await;
    let late = bounded(running.tunnel.update_access_policy(&issuer.policy)).await;
    assert!(matches!(late, Err(Error::TunnelStopped)), "{late:?}");
    api.assert_no_upload();
}

#[tokio::test]
async fn an_invalid_policy_changes_nothing() {
    let mut api = Api::start().await;
    let (network, mut edge) = Edge::scripted(&["first"]);
    let issuer = Issuer::new();
    let running = start(builder().access_policy(issuer.policy.clone()), network, &mut edge, &api).await;
    api.upload().await;
    let alice = open_stream(&running.tunnel, "alice", &issuer.kid).expect("admitted");

    let mut unsupported = issuer.revoking(&["alice"]);
    unsupported.version = 2;
    let outcome = bounded(running.tunnel.update_access_policy(&unsupported)).await;
    assert!(matches!(outcome, Err(Error::Auth(_))), "{outcome:?}");
    assert!(!alice.cancelled.is_cancelled());
    api.assert_no_upload();
}

#[tokio::test]
async fn a_tunnel_started_without_a_carrier_policy_refuses_updates() {
    let web_login = RelayTunnelBuilder::new(credentials(), "box")
        .and_then(|b| b.http("/", "8080"))
        .and_then(|b| b.allow_email("*@example.com"))
        .expect("builder")
        .skip_readiness_check();
    for (tunnel, mode) in [(builder(), AuthMode::Public), (web_login, AuthMode::Otp)] {
        let mut api = Api::start().await;
        let (network, mut edge) = Edge::scripted(&["first"]);
        let running = start(tunnel, network, &mut edge, &api).await;
        assert_eq!(edge.provisioned(), [mode]);
        let upload = api.upload().await;
        assert_eq!(upload.binding("RELAY_SECRET").is_some(), mode == AuthMode::Otp);
        assert_eq!(upload.binding("ACCESS_POLICY"), None);
        let outcome = bounded(running.tunnel.update_access_policy(&AccessPolicy::empty())).await;
        assert!(matches!(outcome, Err(Error::AccessPolicyNotEnabled)), "{outcome:?}");
        api.assert_no_upload();
    }
}

#[tokio::test]
async fn carrier_email_login_keeps_its_issuer_across_updates_that_revoke_a_user() {
    let mut api = Api::start().await;
    let (network, mut edge) = Edge::scripted(&["first"]);
    let tunnel = builder().allow_tcp_email("*@example.com").expect("rule");
    let running = start(tunnel, network, &mut edge, &api).await;
    assert_eq!(edge.provisioned(), [AuthMode::Otp]);
    let deployed: Value =
        serde_json::from_str(api.upload().await.binding("ACCESS_POLICY").expect("policy")).expect("JSON");
    let issuers = deployed["i"].as_object().expect("issuers").clone();
    let kid = issuers.keys().next().expect("login token issuer").clone();
    let ops = open_stream(&running.tunnel, "ops@example.com", &kid).expect("admitted");
    let dev = open_stream(&running.tunnel, "dev@example.com", &kid).expect("admitted");

    let revoked = revoking(&AccessPolicy::empty(), &["ops@example.com"]);
    bounded(running.tunnel.update_access_policy(&revoked)).await.expect("redeployed");
    assert!(ops.cancelled.is_cancelled());
    assert!(!dev.cancelled.is_cancelled());
    let redeployed: Value =
        serde_json::from_str(api.upload().await.binding("ACCESS_POLICY").expect("policy")).expect("JSON");
    assert_eq!(redeployed["i"].as_object(), Some(&issuers));
    assert_eq!(redeployed["rs"], serde_json::json!(["ops@example.com"]));
}

#[tokio::test]
async fn a_restart_reuses_the_saved_tunnel_without_deploying() {
    let mut api = Api::start().await;
    let store = SharedStore::holding("saved");
    for expected_uploads in [1, 0] {
        let (network, mut edge) = Edge::scripted(&[]);
        let running = start(builder().credential_store(store.clone()), network, &mut edge, &api).await;
        assert_eq!(running.session.tunnel, "saved");
        assert_eq!(edge.provisioned(), []);
        for _ in 0..expected_uploads {
            assert_eq!(api.upload().await.binding("TARGET"), Some("https://saved.trycloudflare.com"));
        }
        api.assert_no_upload();
        bounded(running.tunnel.shutdown()).await.expect("clean stop");
    }
    assert_eq!(store.saved().tunnel.to_string(), "saved.trycloudflare.com");
    assert!(store.saved().is_deployed());
}

#[tokio::test]
async fn changing_the_broker_mode_replaces_the_saved_tunnel_before_serving() {
    let api = Api::start().await;
    let store = SharedStore::holding("saved");
    let (network, mut edge) = Edge::scripted(&["login"]);
    let tunnel = builder().allow_email("*@example.com").expect("rule").credential_store(store.clone());
    let running = start(tunnel, network, &mut edge, &api).await;
    assert_eq!(edge.provisioned(), [AuthMode::Otp]);
    assert_eq!(running.session.tunnel, "login");
    assert_eq!(store.saved().tunnel, BackendTunnel::Quick(quick("login", AuthMode::Otp)));
}

#[tokio::test]
async fn a_refused_saved_tunnel_is_replaced_once_and_a_refused_fresh_one_stops() {
    let mut api = Api::start().await;
    let store = SharedStore::holding("saved");
    let (network, mut edge) = Edge::scripted(&["fresh"]);
    let starting =
        builder().credential_store(store.clone()).start_on(network, api.relay.clone(), CancellationToken::new());
    let (outcome, ()) = bounded(async {
        tokio::join!(starting, async {
            for expected in ["saved", "fresh"] {
                let session = edge.session().await;
                assert_eq!(session.tunnel, expected);
                session.refuse();
            }
        })
    })
    .await;
    assert!(matches!(outcome.map(drop), Err(Error::Edge(_))));
    assert_eq!(edge.provisioned(), [AuthMode::Public]);
    api.assert_no_upload();
}

#[tokio::test]
async fn a_fresh_tunnel_refused_after_connecting_is_replaced() {
    let mut api = Api::start().await;
    let (network, mut edge) = Edge::scripted(&["first", "second"]);
    let running = start(builder(), network, &mut edge, &api).await;
    api.upload().await;
    running.session.refuse();
    let replacement = edge.session().await;
    replacement.connect();
    assert_eq!(api.upload().await.binding("TARGET"), Some("https://second.trycloudflare.com"));
    bounded(running.tunnel.shutdown()).await.expect("clean stop");
}

#[tokio::test]
async fn deploy_transport_and_store_failures_do_not_provision_replacements() {
    struct BrokenStore;
    impl CredentialStore for BrokenStore {
        fn load(&self) -> Result<Option<RelayCheckpoint>> {
            Err(Error::StateStore("corrupt state".into()))
        }
        fn save(&self, _: &RelayCheckpoint) -> Result<()> {
            panic!("a corrupt store must not be overwritten")
        }
    }

    let api = Api::start().await;
    api.refuse_uploads(true);
    let store = SharedStore::holding("saved");
    let attempt = |session_ends: fn(EdgeSession) -> Option<EdgeSession>| {
        let (network, mut edge) = Edge::scripted(&[]);
        let starting =
            builder().credential_store(store.clone()).start_on(network, api.relay.clone(), CancellationToken::new());
        bounded(async move {
            tokio::join!(starting, async { session_ends(edge.session().await) }).0.map(drop).expect_err("must fail")
        })
    };
    let refused_deploy = attempt(|session| {
        session.connect();
        Some(session)
    })
    .await;
    assert!(matches!(refused_deploy, Error::Relay(ApiError::Refused { .. })), "{refused_deploy:?}");
    assert!(!store.saved().is_deployed(), "a failed deployment must stay pending");
    let unreachable_edge = attempt(|session| {
        session.fail_transport();
        None
    })
    .await;
    assert!(matches!(unreachable_edge, Error::Edge(EdgeError::Timeout(_))), "{unreachable_edge:?}");

    let (network, edge) = Edge::scripted(&[]);
    let starting =
        builder().credential_store(BrokenStore).start_on(network, api.relay.clone(), CancellationToken::new());
    assert!(matches!(bounded(starting).await.map(drop), Err(Error::StateStore(_))));
    assert_eq!(edge.provisioned(), []);
}

#[tokio::test]
async fn a_generated_e2e_key_survives_restarts_and_an_explicit_key_does_not_replace_it() {
    let api = Api::start().await;
    let store = SharedStore::holding("saved");
    let explicit = NoisePrivateKey::generate().expect("key");
    let mut served = Vec::new();
    for tunnel in [builder().e2e_ephemeral(), builder().e2e_key(explicit.clone()), builder().e2e_ephemeral()] {
        let (network, mut edge) = Edge::scripted(&[]);
        let running = start(tunnel.credential_store(store.clone()), network, &mut edge, &api).await;
        served.push(running.tunnel.e2e_public_key().expect("E2E key").clone());
        bounded(running.tunnel.shutdown()).await.expect("clean stop");
    }
    assert_eq!(served[0], served[2]);
    assert_eq!(served[1], explicit.public_key());
    assert_ne!(served[0], served[1]);
}

fn vpc_builder(backend: RelayBackend, store: &SharedStore) -> RelayTunnelBuilder {
    builder().backend(backend).credential_store(store.clone())
}

#[tokio::test]
async fn auto_binds_the_worker_to_a_permanent_tunnel_that_a_restart_reuses_without_deploying() {
    let mut api = Api::start().await;
    // A quick tunnel of an earlier version must not keep the relay on the relay backend.
    let store = SharedStore::holding("saved");
    for expected_uploads in [1, 0] {
        let (network, mut edge) = Edge::scripted(&[]);
        let running = start(vpc_builder(RelayBackend::Auto, &store), network, &mut edge, &api).await;
        let tunnels = api.tunnels();
        assert_eq!(tunnels, [Uuid::from_u128(1)]);
        assert_eq!(running.session.tunnel, tunnels[0].to_string());
        for _ in 0..expected_uploads {
            assert_eq!(api.upload().await.bound_tunnel(), Some(tunnels[0].to_string().as_str()));
        }
        api.assert_no_upload();
        bounded(running.tunnel.shutdown()).await.expect("clean stop");
    }
}

#[tokio::test]
async fn auto_serves_over_https_only_while_the_network_blocks_the_edge() {
    let mut api = Api::start().await;
    let store = SharedStore::default();
    for blocks_edge in [false, true, false] {
        let (network, mut edge) = Edge::scripted(&[]);
        let network = ScriptedNetwork { blocks_edge, ..network };
        let running = start(vpc_builder(RelayBackend::Auto, &store), network, &mut edge, &api).await;
        assert_eq!(running.session.tunnel == OBJECT_RELAY, blocks_edge);
        assert_eq!(api.upload().await.bound_tunnel().is_none(), blocks_edge);
        assert_eq!(running.tunnel.url().host(), Some("box.alice.workers.dev"));
        bounded(running.tunnel.shutdown()).await.expect("clean stop");
    }

    // A chosen backend stays, and email login cannot move.
    let (network, mut edge) = Edge::scripted(&[]);
    let network = ScriptedNetwork { blocks_edge: true, ..network };
    let running = start(vpc_builder(RelayBackend::Vpc, &store), network, &mut edge, &api).await;
    assert_ne!(running.session.tunnel, OBJECT_RELAY);
    let (network, _edge) = Edge::scripted(&[]);
    let network = ScriptedNetwork { blocks_edge: true, ..network };
    let email = vpc_builder(RelayBackend::Auto, &store).allow_tcp_email("*@example.com").expect("rule");
    let refused = bounded(email.start_on(network, api.relay.clone(), CancellationToken::new())).await;
    let refused = refused.map(drop).expect_err("refused").to_string();
    assert!(refused.contains("7844") && refused.contains("password"), "{refused}");
}

#[tokio::test]
async fn a_tunnel_left_behind_without_its_secret_is_replaced() {
    let mut api = Api::start().await;
    let stale = api.replace_tunnels();
    let (network, mut edge) = Edge::scripted(&[]);
    let _running = start(vpc_builder(RelayBackend::Vpc, &SharedStore::default()), network, &mut edge, &api).await;
    let bound = api.upload().await.bound_tunnel().map(str::to_owned);
    assert_eq!(api.tunnels().iter().map(Uuid::to_string).collect::<Vec<_>>(), [bound.expect("bound")]);
    assert!(!api.tunnels().contains(&stale));
}

#[tokio::test]
async fn without_vpc_permission_auto_keeps_the_quick_tunnel_and_vpc_names_what_is_missing() {
    let mut api = Api::start().await;
    api.switches.forbid_vpc.store(true, Ordering::SeqCst);
    let store = SharedStore::holding("saved");
    let (network, _edge) = Edge::scripted(&[]);
    let starting =
        vpc_builder(RelayBackend::Vpc, &store).start_on(network, api.relay.clone(), CancellationToken::new());
    let refused = bounded(starting).await.map(drop).expect_err("refused");
    assert!(matches!(refused, Error::VpcAccess(_)), "{refused:?}");
    assert!(refused.to_string().contains("Connectivity Directory: Admin"), "{refused}");

    let (network, mut edge) = Edge::scripted(&[]);
    let running = start(vpc_builder(RelayBackend::Auto, &store), network, &mut edge, &api).await;
    assert_eq!(running.session.tunnel, "saved");
    assert_eq!(api.upload().await.binding("TARGET"), Some("https://saved.trycloudflare.com"));
    assert_eq!(api.tunnels(), Vec::<Uuid>::new());
}

#[tokio::test]
async fn auto_replaces_a_tunnel_the_worker_cannot_be_bound_to_and_vpc_reports_the_refusal() {
    let mut api = Api::start().await;
    api.switches.refuse_tunnel_bindings.store(true, Ordering::SeqCst);
    let store = SharedStore::default();
    let (network, mut edge) = Edge::scripted(&["quick"]);
    let starting =
        vpc_builder(RelayBackend::Auto, &store).start_on(network, api.relay.clone(), CancellationToken::new());
    let (tunnel, _sessions) = bounded(async {
        tokio::join!(starting, async {
            let named = edge.session().await;
            named.connect();
            assert!(api.upload().await.bound_tunnel().is_some());
            let quick = edge.session().await;
            quick.connect();
            (named, quick)
        })
    })
    .await;
    let _tunnel = tunnel.expect("live on the quick tunnel");
    assert_eq!(api.upload().await.binding("TARGET"), Some("https://quick.trycloudflare.com"));
    assert_eq!(api.tunnels(), Vec::<Uuid>::new(), "the unusable tunnel is deleted");

    let (network, mut edge) = Edge::scripted(&[]);
    let explicit = vpc_builder(RelayBackend::Vpc, &SharedStore::default());
    let starting = explicit.start_on(network, api.relay.clone(), CancellationToken::new());
    let (outcome, _session) = bounded(async {
        tokio::join!(starting, async {
            let session = edge.session().await;
            session.connect();
            session
        })
    })
    .await;
    assert!(matches!(outcome.map(drop), Err(Error::Relay(ApiError::Refused { .. }))));
}

#[tokio::test]
async fn a_deleted_permanent_tunnel_is_recreated_but_one_another_connector_replaced_is_left_alone() {
    let mut api = Api::start().await;
    let (network, mut edge) = Edge::scripted(&[]);
    let running = start(vpc_builder(RelayBackend::Vpc, &SharedStore::default()), network, &mut edge, &api).await;
    api.upload().await;
    let first = api.tunnels()[0];
    api.switches.account.lock().expect("lock").present.clear();
    running.session.refuse();
    let recreated = edge.session().await;
    recreated.connect();
    let current = api.tunnels();
    assert_ne!(current, [first]);
    assert_eq!(api.upload().await.bound_tunnel(), Some(current[0].to_string().as_str()));

    let taken_over = api.replace_tunnels();
    recreated.refuse();
    let outcome = bounded(running.tunnel.wait()).await;
    assert!(matches!(&outcome, Err(Error::TunnelTakenOver { name }) if name == "box"), "{outcome:?}");
    assert_eq!(api.tunnels(), [taken_over]);
}

fn zone(hostname: &str) -> RelayBackend {
    RelayBackend::Zone(hostname.parse().expect("hostname"))
}

fn leads_to(hostname: &str, tunnel: Uuid) -> (String, String) {
    (hostname.to_owned(), format!("{tunnel}.cfargotunnel.com"))
}

#[tokio::test]
async fn the_zone_backend_serves_a_hostname_without_a_worker_and_restarts_without_dns_requests() {
    let mut api = Api::start().await;
    let store = SharedStore::default();
    for restarted in [false, true] {
        let before = api.dns_requests();
        let (network, mut edge) = Edge::scripted(&[]);
        let tunnel = vpc_builder(zone("app.example.com"), &store).tcp_secret(Secret::random().expect("secret"));
        let running = start(tunnel, network, &mut edge, &api).await;
        assert_eq!(running.tunnel.url().to_string(), "https://app.example.com/");
        assert_eq!(api.records(), [leads_to("app.example.com", api.tunnels()[0])]);
        assert_eq!(api.dns_requests() == before, restarted);
        bounded(running.tunnel.shutdown()).await.expect("clean stop");
    }
    api.assert_no_upload();
    assert!(store.saved().relay_secret.is_none(), "there is no Worker to prove itself");
}

#[tokio::test]
async fn changing_the_hostname_or_the_backend_deletes_the_former_record() {
    let mut api = Api::start().await;
    let store = SharedStore::default();
    for (backend, expected) in [
        (zone("old.example.com"), Some("old.example.com")),
        (zone("new.example.com"), Some("new.example.com")),
        (RelayBackend::Vpc, None),
    ] {
        let (network, mut edge) = Edge::scripted(&[]);
        let running = start(vpc_builder(backend, &store), network, &mut edge, &api).await;
        let expected: Vec<_> = expected.map(|hostname| leads_to(hostname, api.tunnels()[0])).into_iter().collect();
        assert_eq!(api.records(), expected);
        bounded(running.tunnel.shutdown()).await.expect("clean stop");
    }
    assert!(api.upload().await.bound_tunnel().is_some());
    assert!(store.saved().zone_hostname.is_none());
}

#[tokio::test]
async fn a_recreated_tunnel_takes_over_its_own_record() {
    let api = Api::start().await;
    let (network, mut edge) = Edge::scripted(&[]);
    let running = start(vpc_builder(zone("app.example.com"), &SharedStore::default()), network, &mut edge, &api).await;
    let first = api.tunnels()[0];
    api.switches.account.lock().expect("lock").present.clear();
    let mut health = running.tunnel.subscribe_health();
    running.session.refuse();
    let recreated = edge.session().await;
    recreated.connect();
    bounded(health.wait_for(|health| health.phase == crate::health::HealthPhase::Ready)).await.expect("health");
    let second = api.tunnels()[0];
    assert_ne!(first, second);
    assert_eq!(api.records(), [leads_to("app.example.com", second)]);
}

#[tokio::test]
async fn a_record_of_someone_else_or_a_foreign_domain_stops_the_zone_backend() {
    let api = Api::start().await;
    let foreign = serde_json::json!({"id": "a1", "type": "A", "name": "app.example.com", "content": "192.0.2.1"});
    api.switches.dns.lock().expect("lock").records.push(foreign);
    for (hostname, expected) in [("app.example.com", "already has a DNS record"), ("app.example.org", "no active zone")]
    {
        let (network, mut edge) = Edge::scripted(&[]);
        let starting = vpc_builder(zone(hostname), &SharedStore::default()).start_on(
            network,
            api.relay.clone(),
            CancellationToken::new(),
        );
        let (outcome, _session) = bounded(async {
            tokio::join!(starting, async {
                let session = edge.session().await;
                session.connect();
                session
            })
        })
        .await;
        let refusal = outcome.map(drop).expect_err("refused").to_string();
        assert!(refusal.contains(expected), "{refusal}");
    }
    assert_eq!(api.records(), [("app.example.com".to_owned(), "192.0.2.1".to_owned())]);
}

#[tokio::test]
async fn the_do_relay_worker_exists_before_the_connector_dials_and_a_restart_reuses_it() {
    let mut api = Api::start().await;
    // A tunnel of another backend must not be served.
    let store = SharedStore::holding("saved");
    for expected_uploads in [1, 0] {
        let (network, mut edge) = Edge::scripted(&[]);
        let starting = vpc_builder(RelayBackend::DurableObject, &store).start_on(
            network,
            api.relay.clone(),
            CancellationToken::new(),
        );
        let (tunnel, _session) = bounded(async {
            tokio::join!(starting, async {
                for _ in 0..expected_uploads {
                    assert!(api.upload().await.binding("RELAY_SECRET").is_some(), "the secret lets the connector in");
                }
                let session = edge.session().await;
                assert_eq!(session.tunnel, OBJECT_RELAY);
                session.connect();
                session
            })
        })
        .await;
        api.assert_no_upload();
        assert_eq!(tunnel.as_ref().expect("live").health().expected_connections, 1);
        bounded(tunnel.expect("live").shutdown()).await.expect("clean stop");
    }
    assert_eq!(api.tunnels(), Vec::<Uuid>::new());
}

#[tokio::test]
async fn a_deleted_do_relay_worker_is_deployed_again_but_a_takeover_stops_the_connector() {
    let mut api = Api::start().await;
    let store = SharedStore::default();
    let (network, mut edge) = Edge::scripted(&[]);
    let running = start(vpc_builder(RelayBackend::DurableObject, &store), network, &mut edge, &api).await;
    api.upload().await;
    running.session.end.send(EdgeError::RelayGone).expect("session runs");
    let again = edge.session().await;
    api.upload().await;
    again.connect();
    again.end.send(EdgeError::Replaced).expect("session runs");
    let outcome = bounded(running.tunnel.wait()).await;
    assert!(matches!(&outcome, Err(Error::TunnelTakenOver { name }) if name == "box"), "{outcome:?}");
    api.assert_no_upload();
}

#[tokio::test]
async fn only_quick_tunnels_offer_email_login() {
    for backend in [RelayBackend::Vpc, zone("app.example.com"), RelayBackend::DurableObject] {
        let tunnel = builder().backend(backend).allow_tcp_email("*@example.com").expect("rule");
        let outcome = bounded(tunnel.start(CancellationToken::new())).await;
        assert!(matches!(outcome.map(drop), Err(Error::InvalidConfig(_))));
    }
}

#[tokio::test]
async fn the_builder_rejects_invalid_names_rules_and_protections_without_a_route() {
    assert!(RelayTunnelBuilder::new(credentials(), "INVALID_NAME").is_err());
    assert!(builder().allow_email("not an address").is_err());
    assert!(builder().allow_tcp_email("*@").is_err());
    let web = || RelayTunnelBuilder::new(credentials(), "box").expect("name").http("/", "8080").expect("route");
    for refused in [
        web().tcp_secret(Secret::random().expect("secret")),
        web().ssh_secret(Secret::random().expect("secret")),
        web().access_policy(AccessPolicy::empty()),
        web().allow_tcp_email("ops@example.com").expect("rule"),
        web().e2e_ephemeral(),
    ] {
        // Validation precedes every request: these credentials would be refused with another error.
        let outcome = bounded(refused.start(CancellationToken::new())).await;
        assert!(matches!(outcome.map(drop), Err(Error::InvalidConfig(_))));
    }
}
