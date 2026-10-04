//! Waiting until a public URL actually reaches this connector.
//!
//! Registration only means the edge accepted the connection; a fresh quick-tunnel hostname took 15-30 s more to
//! route in live tests, and a re-pointed relay Worker a few seconds. Polling a path the connector itself answers
//! is the definitive signal.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, bail};
use hickory_resolver::Resolver;
use hickory_resolver::config::{CLOUDFLARE, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use reqwest::StatusCode;
use tokio::time::{Instant, sleep};
use tracing::debug;

use flareway_edge::service::READY_PATH;

// Why: 4x the slowest quick-hostname routing delay seen live (30 s).
pub const READY_DEADLINE: Duration = Duration::from_secs(120);
// Why: 2 s keeps the wait close to the real moment without hammering the edge.
const POLL_INTERVAL: Duration = Duration::from_secs(2);
// Why: routing does not flip everywhere at once. After re-pointing the relay, one colo kept failing for 12 s while
// another already served (live measurement 2026-09-30), so readiness means an unbroken run of successes this long.
const STABLE_WINDOW: Duration = Duration::from_secs(15);
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTPS_PORT: u16 = 443;

/// How probe requests find the host's address.
pub enum Lookup {
    /// The system resolver; right for names that already exist, such as `*.workers.dev`.
    System,
    /// Ask Cloudflare's resolvers directly. A brand-new quick hostname must not be looked up through the OS first:
    /// Windows caches the early NXDOMAIN and keeps failing after the name exists.
    Cloudflare,
}

/// Polls `https://{host}{READY_PATH}` until the connector has answered `204` for [`STABLE_WINDOW`] without a single
/// failure, or fails after `deadline`.
pub async fn wait_until_ready(host: &str, lookup: &Lookup, deadline: Duration) -> anyhow::Result<()> {
    let give_up = Instant::now() + deadline;
    let resolver = match lookup {
        Lookup::System => None,
        Lookup::Cloudflare => Some(
            Resolver::builder_with_config(ResolverConfig::udp_and_tcp(&CLOUDFLARE), TokioRuntimeProvider::default())
                .build()?,
        ),
    };
    let mut last = String::from("no attempt finished");
    let mut streak = Streak::default();
    while Instant::now() < give_up {
        let now = Instant::now();
        match probe(host, resolver.as_ref()).await {
            Ok(StatusCode::NO_CONTENT) => {
                if streak.succeeded(now) >= STABLE_WINDOW {
                    return Ok(());
                }
            }
            Ok(status) => last = streak.failed(format!("HTTP {status}")),
            Err(err) => last = streak.failed(format!("{err:#}")),
        }
        debug!(host, %last, "not ready yet");
        sleep(POLL_INTERVAL).await;
    }
    bail!("https://{host} did not reach this connector within {}s (last: {last})", deadline.as_secs())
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

async fn probe(host: &str, resolver: Option<&Resolver<TokioRuntimeProvider>>) -> anyhow::Result<StatusCode> {
    let mut client = reqwest::Client::builder().timeout(PROBE_TIMEOUT).redirect(reqwest::redirect::Policy::none());
    if let Some(resolver) = resolver {
        let ip: IpAddr = resolver.lookup_ip(host).await?.iter().next().context("no address records")?;
        client = client.resolve(host, SocketAddr::new(ip, HTTPS_PORT));
    }
    let response = client.build()?.get(format!("https://{host}{READY_PATH}")).send().await?;
    Ok(response.status())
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
