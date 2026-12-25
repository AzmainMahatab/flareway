//! Waiting until a public URL actually reaches this connector.
//!
//! Registration only means the edge accepted the connection; a fresh quick-tunnel hostname took 15-30 s more to
//! route in live tests, and a re-pointed relay Worker a few seconds. Polling a path the connector itself answers
//! is the definitive signal.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use flareway_edge::service::READY_PATH;
use hickory_resolver::Resolver;
use hickory_resolver::config::{CLOUDFLARE, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use reqwest::StatusCode;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::time::{Instant, sleep};
use tracing::debug;

use crate::error::{Error, Result};

// Why: 4x the slowest quick-hostname routing delay seen live (30 s).
pub const READY_DEADLINE: Duration = Duration::from_mins(2);
// Why: 2 s keeps the wait close to the real moment without hammering the edge.
const POLL_INTERVAL: Duration = Duration::from_secs(2);
// Why: routing does not flip everywhere at once. After re-pointing the relay, one colo kept failing for 12 s while
// another already served (live measurement 2026-09-30), so readiness means an unbroken run of successes this long.
const STABLE_WINDOW: Duration = Duration::from_secs(15);
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// How probe requests find the host's address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// The system resolver; right for names that already exist, such as `*.workers.dev`.
    System,
    /// Ask Cloudflare's resolvers directly. A brand-new hostname must not be looked up through the OS first:
    /// Windows caches the early NXDOMAIN and keeps failing after the name exists.
    Cloudflare,
}

/// Polls `https://{host}{READY_PATH}` until the connector has answered `204` for the stability window without a single
/// failure, or fails with [`Error::ReadyTimeout`] after `deadline`.
pub async fn wait_until_ready(host: &str, lookup: Lookup, deadline: Duration) -> Result<()> {
    let give_up = Instant::now() + deadline;
    let client = probe_client(lookup)?;
    let mut last = String::from("no attempt finished");
    let mut streak = Streak::default();
    while Instant::now() < give_up {
        let now = Instant::now();
        match probe(&client, host).await {
            Ok(StatusCode::NO_CONTENT) => {
                if streak.succeeded(now) >= STABLE_WINDOW {
                    return Ok(());
                }
            }
            Ok(status) => last = streak.failed(format!("HTTP {status}")),
            Err(err) => last = streak.failed(err.to_string()),
        }
        debug!(host, %last, "not ready yet");
        sleep(POLL_INTERVAL).await;
    }
    Err(Error::ReadyTimeout { host: host.to_owned(), deadline, last })
}

/// An unbroken run of successful probes.
#[derive(Default)]
struct Streak {
    since: Option<Instant>,
}

impl Streak {
    /// Records a success at `at`; returns how long the current run has lasted.
    fn succeeded(&mut self, at: Instant) -> Duration {
        at - *self.since.get_or_insert(at)
    }

    /// Records a failure, ending the run; returns the failure description for reporting.
    fn failed(&mut self, reason: String) -> String {
        self.since = None;
        reason
    }
}

fn probe_client(lookup: Lookup) -> Result<reqwest::Client> {
    // Why: the stability window was measured with a new connection per probe; pooling would keep probing one
    // connection's route and could hide a colo that has not converged yet.
    let mut client = flareway_auth::http_client_builder()?
        .timeout(PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(0);
    if matches!(lookup, Lookup::Cloudflare) {
        let mut resolver =
            Resolver::builder_with_config(ResolverConfig::udp_and_tcp(&CLOUDFLARE), TokioRuntimeProvider::default());
        // Why: a new DNS record took 9-14 s to appear in live tests, and a remembered miss would outlast that.
        resolver.options_mut().negative_max_ttl = Some(Duration::ZERO);
        let resolver = resolver.build()?;
        client = client.dns_resolver(Arc::new(CloudflareDns(resolver)));
    }
    Ok(client.build()?)
}

async fn probe(client: &reqwest::Client, host: &str) -> Result<StatusCode> {
    let response = client.get(format!("https://{host}{READY_PATH}")).send().await?;
    Ok(response.status())
}

/// Looks names up through Cloudflare's public resolvers, bypassing the operating system's cache.
struct CloudflareDns(Resolver<TokioRuntimeProvider>);

impl Resolve for CloudflareDns {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.0.clone();
        Box::pin(async move {
            let ips = resolver.lookup_ip(name.as_str()).await?;
            // Why: the HTTP connector replaces port 0 with the request URL's port.
            Ok(Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0))) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_restarts_the_stability_window() {
        let t0 = Instant::now();
        let mut streak = Streak::default();
        assert_eq!(streak.succeeded(t0), Duration::ZERO);
        assert_eq!(streak.succeeded(t0 + Duration::from_secs(10)), Duration::from_secs(10));
        streak.failed("HTTP 502".into());
        assert_eq!(streak.succeeded(t0 + Duration::from_secs(12)), Duration::ZERO);
        assert_eq!(streak.succeeded(t0 + Duration::from_secs(30)), Duration::from_secs(18));
    }
}
