//! Edge transport preferences independent of CLI flag syntax.

use flareway_edge::discovery::IpVersion;
use flareway_edge::tunnel::ProtocolMode;

/// How the connector reaches Cloudflare's tunnel edge (port 7844).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EdgeTransport {
    pub protocol: ProtocolMode,
    pub ip_version: IpVersion,
}

impl EdgeTransport {
    #[must_use]
    pub const fn new(protocol: ProtocolMode, ip_version: IpVersion) -> Self {
        Self { protocol, ip_version }
    }
}
