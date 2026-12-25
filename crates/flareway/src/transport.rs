//! Edge transport preferences independent of CLI flag syntax.

use std::sync::Arc;

use flareway_edge::credentials::TunnelCredentials;
use flareway_edge::discovery::IpVersion;
use flareway_edge::ingress::Ingress;
use flareway_edge::tunnel::{ProtocolMode, TunnelConfig};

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

    /// The configuration of a tunnel served at the public `hostname` with these preferences.
    #[must_use]
    pub fn tunnel_config(
        self,
        credentials: TunnelCredentials,
        ingress: Ingress,
        hostname: impl Into<Arc<str>>,
    ) -> TunnelConfig {
        let mut config = TunnelConfig::new(credentials, ingress, hostname);
        config.protocol = self.protocol;
        config.ip_version = self.ip_version;
        config
    }
}
