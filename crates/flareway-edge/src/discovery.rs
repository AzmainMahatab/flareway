//! Edge address discovery: the same SRV record `cloudflared` resolves, with DNS-over-TLS fallback.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use flareway_protocol::endpoint::EDGE_SRV_NAME;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{CLOUDFLARE, LookupIpStrategy, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;
use rustls_pki_types::CertificateDer;
use tracing::warn;

use crate::EdgeError;

// Why: matches cloudflared's `dotTimeout` (`edgediscovery/allregions/discovery.go`).
#[cfg(any(not(target_os = "android"), test))]
const DOT_FALLBACK_TIMEOUT: Duration = Duration::from_secs(15);
// Why: on Android DNS-over-TLS comes first, so a network that drops port 853 delays every start by each try; a reachable
// resolver answers within a second. This is also hickory's own default.
#[cfg(target_os = "android")]
const DOT_PRIMARY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IpVersion {
    #[default]
    Auto,
    V4,
    V6,
}

impl IpVersion {
    fn lookup_strategy(self) -> LookupIpStrategy {
        match self {
            // Why: queries AAAA and A in parallel and succeeds if either family resolves.
            Self::Auto => LookupIpStrategy::Ipv6AndIpv4,
            Self::V4 => LookupIpStrategy::Ipv4Only,
            Self::V6 => LookupIpStrategy::Ipv6Only,
        }
    }

    fn admits(self, ip: IpAddr) -> bool {
        match self {
            Self::Auto => true,
            Self::V4 => ip.is_ipv4(),
            Self::V6 => ip.is_ipv6(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V6,
    V4,
}

impl IpFamily {
    #[must_use]
    pub fn other(self) -> Self {
        match self {
            Self::V6 => Self::V4,
            Self::V4 => Self::V6,
        }
    }

    #[must_use]
    pub fn of(addr: SocketAddr) -> Self {
        if addr.is_ipv6() { Self::V6 } else { Self::V4 }
    }
}

fn canonicalize_addrs(mut addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    // Why: std::net::IpAddr sorts V4 before V6; order IPv6 first per RFC 6724/8305 with deterministic order per family.
    addrs.sort_unstable_by_key(|addr| (matches!(addr, SocketAddr::V4(_)), *addr));
    addrs.dedup();
    addrs
}

fn filter_addrs(ips: impl IntoIterator<Item = IpAddr>, port: u16, ip_version: IpVersion) -> Vec<SocketAddr> {
    canonicalize_addrs(
        ips.into_iter().filter(|ip| ip_version.admits(*ip)).map(|ip| SocketAddr::new(ip, port)).collect(),
    )
}

/// One SRV target (`region1.v2.argotunnel.com`, `region2...`) and its resolved addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    pub name: String,
    pub addrs: Vec<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeAddresses {
    regions: Vec<Region>,
}

impl EdgeAddresses {
    pub fn new(regions: Vec<Region>) -> Result<Self, EdgeError> {
        let regions: Vec<Region> = regions
            .into_iter()
            .map(|r| Region { name: r.name, addrs: canonicalize_addrs(r.addrs) })
            .filter(|r| !r.addrs.is_empty())
            .collect();
        if regions.is_empty() {
            return Err(EdgeError::NoEdgeAddresses);
        }
        Ok(Self { regions })
    }

    #[must_use]
    pub fn regions(&self) -> &[Region] {
        &self.regions
    }

    fn region(&self, conn_index: u8) -> &Region {
        &self.regions[usize::from(conn_index) % self.regions.len()]
    }

    fn family_addrs(&self, conn_index: u8, family: IpFamily) -> &[SocketAddr] {
        let addrs = &self.region(conn_index).addrs;
        // Why: EdgeAddresses::new stores every region with IPv6 addresses partitioned strictly before IPv4.
        let split = addrs.partition_point(SocketAddr::is_ipv6);
        match family {
            IpFamily::V6 => &addrs[..split],
            IpFamily::V4 => &addrs[split..],
        }
    }

    #[must_use]
    pub fn address_count(&self, conn_index: u8) -> usize {
        self.region(conn_index).addrs.len()
    }

    #[must_use]
    pub fn preferred_family(&self, conn_index: u8) -> IpFamily {
        if self.has_family(conn_index, IpFamily::V6) { IpFamily::V6 } else { IpFamily::V4 }
    }

    #[must_use]
    pub fn has_family(&self, conn_index: u8, family: IpFamily) -> bool {
        !self.family_addrs(conn_index, family).is_empty()
    }

    #[must_use]
    pub fn family_address_count(&self, conn_index: u8, family: IpFamily) -> usize {
        self.family_addrs(conn_index, family).len()
    }

    /// The address in `family` a given HA connection should dial on its `attempt`-th try.
    ///
    /// Intention: like `cloudflared`, spread connections across regions (index modulo region count) and move to the
    /// next address in that region and family on every retry, so one bad edge IP never pins a connection.
    ///
    /// # Panics
    ///
    /// On unsupported targets whose pointer width is smaller than 32 bits, if `attempt` does not fit.
    #[must_use]
    pub fn pick_family(&self, conn_index: u8, family: IpFamily, attempt: u32) -> Option<SocketAddr> {
        let addrs = self.family_addrs(conn_index, family);
        if addrs.is_empty() {
            return None;
        }
        let region_count = self.regions.len();
        let base = usize::from(conn_index) / region_count;
        let attempt = usize::try_from(attempt).expect("invariant: supported targets have at least 32-bit usize");
        let slot = (base + attempt) % addrs.len();
        Some(addrs[slot])
    }
}

/// Edge servers to dial instead of discovering Cloudflare's, such as an edge a test runs on loopback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeEndpoint {
    /// Dialed as given, whatever [`IpVersion`] is chosen.
    pub addresses: EdgeAddresses,
    /// Trusted in addition to Cloudflare's roots. The certificate must name [`HTTP2_SERVER_NAME`] or
    /// [`QUIC_SERVER_NAME`], depending on the protocol.
    ///
    /// [`HTTP2_SERVER_NAME`]: flareway_protocol::endpoint::HTTP2_SERVER_NAME
    /// [`QUIC_SERVER_NAME`]: flareway_protocol::endpoint::QUIC_SERVER_NAME
    pub extra_roots: Vec<CertificateDer<'static>>,
}

/// Resolves the edge SRV record with the system resolver, falling back to Cloudflare DNS-over-TLS (`1.1.1.1:853`)
/// when system DNS fails (for example, resolvers that drop or mangle SRV responses).
#[cfg(not(target_os = "android"))]
pub async fn discover(ip_version: IpVersion) -> Result<EdgeAddresses, EdgeError> {
    discover_with(|| discover_via_system(ip_version), || discover_via_dot(ip_version, DOT_FALLBACK_TIMEOUT)).await
}

/// Resolves the edge SRV record through Cloudflare DNS-over-TLS (`1.1.1.1:853`), falling back to plain DNS on the same
/// resolvers where a network blocks that port.
// Why: Android hands out its resolvers only through Java with the app's `Context`, which a native library may never be
// given; asking for them without it panics.
#[cfg(target_os = "android")]
pub async fn discover(ip_version: IpVersion) -> Result<EdgeAddresses, EdgeError> {
    discover_with(|| discover_via_dot(ip_version, DOT_PRIMARY_TIMEOUT), || discover_via_plain_dns(ip_version)).await
}

async fn discover_with<F, Fut, G, Gut>(primary: F, fallback: G) -> Result<EdgeAddresses, EdgeError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<EdgeAddresses, EdgeError>>,
    G: FnOnce() -> Gut,
    Gut: Future<Output = Result<EdgeAddresses, EdgeError>>,
{
    match primary().await {
        Ok(edges) => Ok(edges),
        Err(primary_err) => {
            warn!(%primary_err, "edge discovery failed; falling back to Cloudflare's resolvers (cloudflare-dns.com)");
            match fallback().await {
                Ok(edges) => Ok(edges),
                Err(fallback_err) => {
                    warn!(%fallback_err, "fallback edge discovery also failed");
                    // Why: preserve the original error like cloudflared so local resolver misconfiguration stays obvious.
                    Err(primary_err)
                }
            }
        }
    }
}

#[cfg(not(target_os = "android"))]
async fn discover_via_system(ip_version: IpVersion) -> Result<EdgeAddresses, EdgeError> {
    let mut builder = TokioResolver::builder_tokio()?;
    builder.options_mut().ip_strategy = ip_version.lookup_strategy();
    let resolver = builder.build()?;
    lookup_edges(&resolver, ip_version).await
}

async fn discover_via_dot(ip_version: IpVersion, timeout: Duration) -> Result<EdgeAddresses, EdgeError> {
    let mut builder =
        TokioResolver::builder_with_config(ResolverConfig::tls(&CLOUDFLARE), TokioRuntimeProvider::default());
    let options = builder.options_mut();
    options.ip_strategy = ip_version.lookup_strategy();
    options.timeout = timeout;
    let resolver = builder.build()?;
    lookup_edges(&resolver, ip_version).await
}

// Why unauthenticated answers are enough: the edge still has to prove itself with a certificate from Cloudflare's roots.
#[cfg(any(target_os = "android", test))]
async fn discover_via_plain_dns(ip_version: IpVersion) -> Result<EdgeAddresses, EdgeError> {
    let mut builder =
        TokioResolver::builder_with_config(ResolverConfig::udp_and_tcp(&CLOUDFLARE), TokioRuntimeProvider::default());
    builder.options_mut().ip_strategy = ip_version.lookup_strategy();
    let resolver = builder.build()?;
    lookup_edges(&resolver, ip_version).await
}

async fn lookup_edges(resolver: &TokioResolver, ip_version: IpVersion) -> Result<EdgeAddresses, EdgeError> {
    let srv = resolver.srv_lookup(EDGE_SRV_NAME).await?;
    let mut targets: Vec<(u16, u16, String, u16)> = srv
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            RData::SRV(s) => Some((s.priority, s.weight, s.target.to_ascii(), s.port)),
            _ => None,
        })
        .collect();
    // Why: RFC 2782 orders by ascending priority, then descending weight; sorting makes region order deterministic.
    targets.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));

    let mut regions = Vec::with_capacity(targets.len());
    for (_, _, target, port) in targets {
        let ips = resolver.lookup_ip(target.as_str()).await?;
        let addrs = filter_addrs(ips.iter(), port, ip_version);
        regions.push(Region { name: target, addrs });
    }
    EdgeAddresses::new(regions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn region_v4(name: &str, last_octets: &[u8]) -> Region {
        Region {
            name: name.into(),
            addrs: last_octets.iter().map(|o| SocketAddr::from(([198, 41, 192, *o], 7844))).collect(),
        }
    }

    fn v4(octet: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(198, 41, 192, octet))
    }

    fn v6(tail: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, tail))
    }

    #[test]
    fn filter_addrs_orders_ipv6_before_ipv4_and_respects_ip_version() {
        let input = [v4(20), v6(2), v4(10), v6(1), v4(10), v6(2)];

        let auto = filter_addrs(input, 7844, IpVersion::Auto);
        assert_eq!(
            auto,
            vec![
                SocketAddr::new(v6(1), 7844),
                SocketAddr::new(v6(2), 7844),
                SocketAddr::new(v4(10), 7844),
                SocketAddr::new(v4(20), 7844),
            ]
        );

        assert_eq!(
            filter_addrs(input, 7844, IpVersion::V4),
            vec![SocketAddr::new(v4(10), 7844), SocketAddr::new(v4(20), 7844)]
        );
        assert_eq!(
            filter_addrs(input, 7844, IpVersion::V6),
            vec![SocketAddr::new(v6(1), 7844), SocketAddr::new(v6(2), 7844)]
        );
    }

    #[test]
    fn dual_stack_selection_prefers_ipv6_spreads_connections_and_picks_per_family() {
        let dual = EdgeAddresses::new(vec![
            Region {
                name: "r1".into(),
                addrs: vec![
                    SocketAddr::new(v4(1), 7844),
                    SocketAddr::new(v6(2), 7844),
                    SocketAddr::new(v4(2), 7844),
                    SocketAddr::new(v6(1), 7844),
                ],
            },
            Region {
                name: "r2".into(),
                addrs: vec![
                    SocketAddr::new(v4(102), 7844),
                    SocketAddr::new(v6(102), 7844),
                    SocketAddr::new(v4(101), 7844),
                    SocketAddr::new(v6(101), 7844),
                ],
            },
        ])
        .expect("non-empty");

        assert_eq!(dual.preferred_family(0), IpFamily::V6);
        assert!(dual.has_family(0, IpFamily::V6));
        assert!(dual.has_family(0, IpFamily::V4));
        assert_eq!(dual.family_address_count(0, IpFamily::V6), 2);
        assert_eq!(dual.family_address_count(0, IpFamily::V4), 2);

        let v6_first: Vec<_> = (0..4).map(|i| dual.pick_family(i, IpFamily::V6, 0).expect("v6")).collect();
        assert_eq!(
            v6_first,
            vec![
                SocketAddr::new(v6(1), 7844),
                SocketAddr::new(v6(101), 7844),
                SocketAddr::new(v6(2), 7844),
                SocketAddr::new(v6(102), 7844),
            ]
        );
        assert_eq!(dual.pick_family(0, IpFamily::V6, 1), Some(SocketAddr::new(v6(2), 7844)));
        assert_eq!(dual.pick_family(0, IpFamily::V6, 2), Some(SocketAddr::new(v6(1), 7844)));

        let v4_first: Vec<_> = (0..4).map(|i| dual.pick_family(i, IpFamily::V4, 0).expect("v4")).collect();
        assert_eq!(
            v4_first,
            vec![
                SocketAddr::new(v4(1), 7844),
                SocketAddr::new(v4(101), 7844),
                SocketAddr::new(v4(2), 7844),
                SocketAddr::new(v4(102), 7844),
            ]
        );

        let v4_only = EdgeAddresses::new(vec![region_v4("r1", &[1, 2])]).expect("non-empty");
        assert_eq!(v4_only.preferred_family(0), IpFamily::V4);
        assert!(!v4_only.has_family(0, IpFamily::V6));
        assert_eq!(v4_only.pick_family(0, IpFamily::V6, 0), None);
        assert_eq!(v4_only.pick_family(0, IpFamily::V4, 0), Some(SocketAddr::new(v4(1), 7844)));

        let v6_only = EdgeAddresses::new(vec![Region { name: "r1".into(), addrs: vec![SocketAddr::new(v6(1), 7844)] }])
            .expect("non-empty");
        assert_eq!(v6_only.preferred_family(0), IpFamily::V6);
        assert!(!v6_only.has_family(0, IpFamily::V4));
        assert_eq!(v6_only.pick_family(0, IpFamily::V4, 0), None);
    }

    #[test]
    fn spreads_connections_across_regions_and_rotates_on_retry() {
        let edges =
            EdgeAddresses::new(vec![region_v4("r1", &[1, 2]), region_v4("r2", &[101, 102])]).expect("non-empty");
        let first_try: Vec<u8> =
            (0..4).map(|i| last_octet(edges.pick_family(i, IpFamily::V4, 0).expect("v4"))).collect();
        assert_eq!(first_try, [1, 101, 2, 102]);
        assert_eq!(last_octet(edges.pick_family(0, IpFamily::V4, 1).expect("v4")), 2);
        assert_eq!(last_octet(edges.pick_family(0, IpFamily::V4, 2).expect("v4")), 1);
    }

    #[test]
    fn rejects_an_empty_address_set() {
        let empty = EdgeAddresses::new(vec![region_v4("r1", &[])]);
        assert!(matches!(empty, Err(EdgeError::NoEdgeAddresses)));
    }

    #[tokio::test]
    async fn discover_with_uses_fallback_only_on_primary_failure_and_preserves_primary_error() {
        let primary_edges = EdgeAddresses::new(vec![region_v4("r1", &[1])]).expect("primary");
        let fallback_edges = EdgeAddresses::new(vec![region_v4("r2", &[2])]).expect("fallback");

        let ok = discover_with(
            || async { Ok(primary_edges.clone()) },
            || async { panic!("fallback must not run when system DNS succeeds") },
        )
        .await
        .expect("primary succeeds");
        assert_eq!(ok, primary_edges);

        let recovered =
            discover_with(|| async { Err(EdgeError::NoEdgeAddresses) }, || async { Ok(fallback_edges.clone()) })
                .await
                .expect("fallback recovers");
        assert_eq!(recovered, fallback_edges);

        let both_failed = discover_with(
            || async { Err(EdgeError::NoEdgeAddresses) },
            || async { Err(EdgeError::Timeout("DoT unreachable")) },
        )
        .await;
        assert!(matches!(both_failed, Err(EdgeError::NoEdgeAddresses)));
    }

    #[tokio::test]
    #[ignore = "queries Cloudflare's resolvers over TLS (cloudflare-dns.com:853) and plain DNS directly"]
    async fn live_cloudflare_resolvers_discover_real_edge_regions() {
        let over_tls = discover_via_dot(IpVersion::Auto, DOT_FALLBACK_TIMEOUT).await.expect("DoT edge discovery");
        let plain = discover_via_plain_dns(IpVersion::Auto).await.expect("plain DNS edge discovery");
        for edges in [over_tls, plain] {
            assert!(edges.regions().len() >= 2, "expected multiple edge regions, got {:?}", edges.regions());
            for region in edges.regions() {
                assert!(!region.addrs.is_empty(), "region {} had no addresses", region.name);
                assert!(region.addrs.iter().all(|addr| addr.port() == 7844), "unexpected port in {:?}", region.addrs);
            }
        }
    }

    fn last_octet(addr: SocketAddr) -> u8 {
        match addr.ip() {
            IpAddr::V4(v4) => v4.octets()[3],
            IpAddr::V6(_) => unreachable!("test fixtures are IPv4"),
        }
    }
}
