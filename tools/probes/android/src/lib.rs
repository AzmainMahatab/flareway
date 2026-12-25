//! Serves a quick and a fixed tunnel and signs in by email, inside an Android app that never gives the library a
//! `Context`. `run.py` beside it builds and installs the app, writes its `config.json` and follows `events.jsonl`.

use std::ffi::{CStr, c_void};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, ensure};
use flareway::auth::carrier::CarrierScope;
use flareway::origin::{parse_host_header, parse_prefixed_http_route};
use flareway::relay::api::Credentials;
use flareway::{BrowserLogin, Error, LoginError, OwnershipCheck, RelayBackend, TunnelHandle, WorkerName};
use ndk_sys::ANativeActivity;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::{Layer, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

// Why: the controller checks a tunnel within seconds; the limit only ends a run whose controller has gone.
const CONTROLLER_DEADLINE: Duration = Duration::from_mins(5);
// Why: leaves a person time to receive and type the emailed code, below the connector's ten-minute login lifetime.
const LOGIN_TIMEOUT: Duration = Duration::from_mins(8);
const ECHO: &[u8] = b"through the signed-in carrier";

#[derive(Deserialize)]
struct Config {
    account_id: String,
    api_token: String,
    worker: String,
    mail_rule: String,
}

/// The entry point the system calls on the app's main thread.
///
/// # Safety
/// `activity` is the live activity the system passes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ANativeActivity_onCreate(activity: *mut ANativeActivity, _state: *mut c_void, _size: usize) {
    // SAFETY: the system passes a valid activity whose data path is a NUL-terminated string.
    let files = unsafe { CStr::from_ptr((*activity).internalDataPath) };
    let files = PathBuf::from(files.to_str().expect("a UTF-8 data path"));
    std::thread::spawn(move || run(&files));
}

fn run(files: &Path) {
    let events = Events(Mutex::new(append(&files.join("events.jsonl"))));
    let trace = files.join("trace.log");
    // Why debug: the connector logs why it refused a sign-in only there.
    let levels = Targets::new().with_default(LevelFilter::INFO).with_target("flareway", LevelFilter::DEBUG);
    let log = tracing_subscriber::fmt::layer().with_ansi(false).with_writer(move || append(&trace));
    tracing_subscriber::registry().with(log.with_filter(levels)).init();
    let panics = files.join("events.jsonl");
    std::panic::set_hook(Box::new(move |panic| {
        let _ = writeln!(append(&panics), "{}", json!({"event": "panic", "message": panic.to_string()}));
    }));
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let outcome = runtime.block_on(probe(files, &events));
    match outcome {
        Ok(()) => events.say(&json!({"event": "finished"})),
        Err(err) => events.say(&json!({"event": "failed", "error": format!("{err:#}")})),
    }
}

fn append(path: &Path) -> File {
    OpenOptions::new().create(true).append(true).open(path).expect("the app's own files are writable")
}

struct Events(Mutex<File>);

impl Events {
    fn say(&self, event: &Value) {
        writeln!(self.0.lock().expect("lock"), "{event}").expect("the app's own files are writable");
    }
}

async fn probe(files: &Path, events: &Events) -> anyhow::Result<()> {
    let config: Config = serde_json::from_slice(&std::fs::read(files.join("config.json"))?)?;
    std::fs::remove_file(files.join("config.json"))?;
    // At once, because an app may run several servers.
    let (quick, relay) = tokio::join!(serve_quick(files, events), serve_and_delete_relay(files, events, config));
    quick.context("quick tunnel")?;
    relay
}

async fn serve_and_delete_relay(files: &Path, events: &Events, config: Config) -> anyhow::Result<()> {
    let credentials = Credentials { account_id: config.account_id, api_token: config.api_token };
    let served = async {
        serve_vpc(files, events, &credentials, &config.worker).await.context("vpc backend")?;
        serve_relay(files, events, &credentials, &config.worker, &config.mail_rule).await.context("relay backend")
    }
    .await;
    let name: WorkerName = config.worker.parse()?;
    let cleanup =
        flareway::cleanup_worker(flareway::default_http_client()?, credentials, &name, OwnershipCheck::RequireTag)
            .await
            .context("deleting the Worker")?;
    events.say(&json!({"event": "cleaned", "outcome": format!("{cleanup:?}")}));
    served.context("relay tunnel")
}

async fn serve_quick(files: &Path, events: &Events) -> anyhow::Result<()> {
    let origin = http_origin().await?;
    // An HTTPS origin with a public certificate, to verify it without the platform's trust store.
    let https = parse_prefixed_http_route("/https", "https://example.com", true)?
        .with_host_header(parse_host_header("example.com")?);
    let tunnel =
        flareway::quick().http("/", &origin.to_string())?.http_route(https).start(CancellationToken::new()).await?;
    events.say(&json!({"event": "quick_ready", "url": tunnel.url().to_string()}));
    until_released(files, "quick-checked", tunnel).await
}

/// Serves the fixed URL through a permanent tunnel, whose Worker the email login then moves to a quick one.
async fn serve_vpc(files: &Path, events: &Events, credentials: &Credentials, worker: &str) -> anyhow::Result<()> {
    let tunnel = flareway::relay_tunnel(credentials.clone(), worker)?
        .backend(RelayBackend::Vpc)
        .http("/", &http_origin().await?.to_string())?
        .start(CancellationToken::new())
        .await?;
    events.say(&json!({"event": "vpc_ready", "url": tunnel.url().to_string()}));
    until_released(files, "vpc-checked", tunnel).await
}

async fn serve_relay(
    files: &Path,
    events: &Events,
    credentials: &Credentials,
    worker: &str,
    mail_rule: &str,
) -> anyhow::Result<()> {
    let tunnel = flareway::relay_tunnel(credentials.clone(), worker)?
        .http("/", &http_origin().await?.to_string())?
        .tcp("echo", &echo_origin().await?.to_string())?
        .allow_tcp_email(mail_rule)?
        .start(CancellationToken::new())
        .await?;
    let url = tunnel.url().to_string();
    events.say(&json!({"event": "relay_ready", "url": url}));
    sign_in(events, &url).await.context("email login")?;
    until_released(files, "relay-checked", tunnel).await
}

async fn sign_in(events: &Events, relay: &str) -> anyhow::Result<()> {
    // `launch` outlives this borrow of `events`, so the address travels through a channel.
    let (opened, address) = std::sync::mpsc::channel();
    let login = BrowserLogin::new(&relay.parse()?, move |url| {
        let _ = opened.send(url.to_string());
    })?
    .timeout(LOGIN_TIMEOUT);
    let signing_in = tokio::spawn(async move { login.sign_in(&CarrierScope::All, CancellationToken::new()).await });
    let address = tokio::task::spawn_blocking(move || address.recv()).await??;
    events.say(&json!({"event": "login_url", "url": address}));
    let token = match signing_in.await? {
        Ok(token) => token,
        // The controller answers with an invented code unless a person signs in; the relay must then refuse it.
        Err(Error::Login(LoginError::Refused(status))) => {
            events.say(&json!({"event": "login_refused", "status": status.as_u16()}));
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };
    let shutdown = CancellationToken::new();
    let mut stream = flareway::carrier(&format!("{relay}.flareway/tcp/echo"))?
        .token(token.token)
        .connect(shutdown.clone())
        .await?
        .into_io(shutdown);
    stream.write_all(ECHO).await?;
    let mut echoed = vec![0; ECHO.len()];
    stream.read_exact(&mut echoed).await?;
    ensure!(echoed == ECHO, "the carrier changed the bytes");
    events.say(&json!({"event": "login_used"}));
    Ok(())
}

/// Serves until the controller creates `signal` in the app's files.
async fn until_released(files: &Path, signal: &str, tunnel: TunnelHandle) -> anyhow::Result<()> {
    let signal = files.join(signal);
    let released = async {
        while !signal.exists() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    let waited = tokio::time::timeout(CONTROLLER_DEADLINE, released).await;
    tunnel.shutdown().await?;
    waited.context("the controller never released the tunnel")
}

async fn http_origin() -> anyhow::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await?);
                }
                let body = "served from Android";
                let answer =
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                stream.write_all(answer.as_bytes()).await
            });
        }
    });
    Ok(address)
}

async fn echo_origin() -> anyhow::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                tokio::io::copy(&mut read, &mut write).await
            });
        }
    });
    Ok(address)
}
