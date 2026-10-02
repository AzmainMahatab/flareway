//! Edge address discovery: the same SRV record `cloudflared` resolves.

use std::net::{IpAddr, SocketAddr};

use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::RData;

use crate::EdgeError;

pub const EDGE_SRV_NAME: &str = "_v2-origintunneld._tcp.argotunnel.com.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    V4,
    V6,
}

impl IpVersion {
    fn admits(self, ip: IpAddr) -> bool {
        match self {
            Self::V4 => ip.is_ipv4(),
            Self::V6 => ip.is_ipv6(),
        }
    }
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
        let regions: Vec<Region> = regions.into_iter().filter(|r| !r.addrs.is_empty()).collect();
        if regions.is_empty() {
            return Err(EdgeError::NoEdgeAddresses);
        }
        Ok(Self { regions })
    }

    #[must_use]
    pub fn regions(&self) -> &[Region] {
        &self.regions
    }

    #[must_use]
    pub fn address_count(&self, conn_index: u8) -> usize {
        self.regions[usize::from(conn_index) % self.regions.len()].addrs.len()
    }

    /// The address a given HA connection should dial on its `attempt`-th try.
    ///
    /// Intention: like `cloudflared`, spread connections across regions (index modulo region count) and move to the
    /// next address in that region on every retry, so one bad edge IP never pins a connection.
    ///
    /// # Panics
    ///
    /// On unsupported targets whose pointer width is smaller than 32 bits, if `attempt` does not fit.
    #[must_use]
    pub fn pick(&self, conn_index: u8, attempt: u32) -> SocketAddr {
        let region_count = self.regions.len();
        let region = &self.regions[usize::from(conn_index) % region_count];
        let base = usize::from(conn_index) / region_count;
        let attempt = usize::try_from(attempt).expect("invariant: supported targets have at least 32-bit usize");
        let slot = (base + attempt) % region.addrs.len();
        region.addrs[slot]
    }
}

/// Resolves the edge SRV record with the system resolver.
pub async fn discover(ip_version: IpVersion) -> Result<EdgeAddresses, EdgeError> {
    let resolver = TokioResolver::builder_tokio()?.build()?;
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
        let mut addrs: Vec<SocketAddr> =
            ips.iter().filter(|ip| ip_version.admits(*ip)).map(|ip| SocketAddr::new(ip, port)).collect();
        addrs.sort_unstable();
        regions.push(Region { name: target, addrs });
    }
    EdgeAddresses::new(regions)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(name: &str, last_octets: &[u8]) -> Region {
        Region {
            name: name.into(),
            addrs: last_octets.iter().map(|o| SocketAddr::from(([198, 41, 192, *o], 7844))).collect(),
        }
    }

    #[test]
    fn spreads_connections_across_regions_and_rotates_on_retry() {
        let edges = EdgeAddresses::new(vec![region("r1", &[1, 2]), region("r2", &[101, 102])]).expect("non-empty");
        let first_try: Vec<u8> = (0..4).map(|i| last_octet(edges.pick(i, 0))).collect();
        assert_eq!(first_try, [1, 101, 2, 102]);
        assert_eq!(last_octet(edges.pick(0, 1)), 2);
        assert_eq!(last_octet(edges.pick(0, 2)), 1);
    }

    #[test]
    fn rejects_an_empty_address_set() {
        let empty = EdgeAddresses::new(vec![region("r1", &[])]);
        assert!(matches!(empty, Err(EdgeError::NoEdgeAddresses)));
    }

    fn last_octet(addr: SocketAddr) -> u8 {
        match addr.ip() {
            IpAddr::V4(v4) => v4.octets()[3],
            IpAddr::V6(_) => unreachable!("test fixtures are IPv4"),
        }
    }
}
