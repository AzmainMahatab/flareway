//! Opt-in tests against real account-free Cloudflare quick tunnels.

use std::collections::BTreeSet;
use std::time::Duration;

use flareway_edge::credentials::TunnelCredentials;
use flareway_edge::ingress::Ingress;
use flareway_edge::quick;
use flareway_edge::tunnel::{self, DEFAULT_HA_CONNECTIONS, TunnelConfig, TunnelEvent};
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;

// Why: matches the CLI readiness deadline, allowing real network discovery and all four registrations.
const STARTUP_DEADLINE: Duration = Duration::from_secs(120);
// Why: unregister and drain take up to 30 s; another 15 s allows edge closure and task scheduling on a slow link.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(45);

#[tokio::test]
#[ignore = "uses real Cloudflare quick-tunnel API and edge, without an account"]
async fn live_graceful_shutdown_and_credential_reuse() {
    let http = reqwest::Client::builder().timeout(STARTUP_DEADLINE).build().expect("HTTP client");
    let quick = quick::provision(&http, quick::AuthMode::Public).await.expect("provisioned quick tunnel");
    run_lifetime(quick.credentials.clone()).await;
    run_lifetime(quick.credentials).await;
}

async fn run_lifetime(credentials: TunnelCredentials) {
    let shutdown = CancellationToken::new();
    let _cancel_on_exit = shutdown.clone().drop_guard();
    let (tx, mut events) = mpsc::unbounded_channel();
    let running = tunnel::run(TunnelConfig::new(credentials, Ingress::default()), tx, shutdown.clone());
    tokio::pin!(running);
    let mut connected = BTreeSet::new();
    let mut unregistered = BTreeSet::new();
    let mut stopping = false;
    let mut deadline = Instant::now() + STARTUP_DEADLINE;
    let result = loop {
        tokio::select! {
            biased;
            result = &mut running => break result,
            event = timeout_at(deadline, events.recv()) => {
                let event = event.expect("live edge deadline").expect("event stream open while running");
                match event {
                    TunnelEvent::Connected { conn_index, .. } => { connected.insert(conn_index); }
                    TunnelEvent::Unregistered { conn_index } => { unregistered.insert(conn_index); }
                    TunnelEvent::Disconnected { .. } | TunnelEvent::Stopping => {}
                }
                if !stopping && connected.len() == usize::from(DEFAULT_HA_CONNECTIONS) {
                    stopping = true;
                    deadline = Instant::now() + SHUTDOWN_DEADLINE;
                    shutdown.cancel();
                }
            }
        }
    };
    result.expect("tunnel exited successfully");
    while let Ok(event) = events.try_recv() {
        if let TunnelEvent::Unregistered { conn_index } = event {
            unregistered.insert(conn_index);
        }
    }
    let expected: BTreeSet<u8> = (0..DEFAULT_HA_CONNECTIONS).collect();
    assert_eq!(connected, expected);
    assert_eq!(unregistered, expected);
}
