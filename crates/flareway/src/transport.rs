use clap::{Args, ValueEnum};
use flareway_edge::discovery::IpVersion;
use flareway_edge::tunnel::ProtocolMode;

#[derive(Debug, Clone, Copy, ValueEnum, Default)]
pub enum ProtocolArg {
    /// Start with QUIC; fall back to HTTP/2 if a QUIC connection fails.
    #[default]
    Auto,
    /// Use HTTP/2 over TCP, including HTTP trailers.
    Http2,
    /// Use QUIC over UDP without fallback.
    Quic,
}

impl From<ProtocolArg> for ProtocolMode {
    fn from(value: ProtocolArg) -> Self {
        match value {
            ProtocolArg::Auto => Self::Auto,
            ProtocolArg::Http2 => Self::Http2,
            ProtocolArg::Quic => Self::Quic,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum, Default)]
pub enum IpVersionArg {
    /// Dial the edge's IPv4 addresses.
    #[default]
    #[value(name = "4")]
    V4,
    /// Dial the edge's IPv6 addresses, for IPv6-only networks.
    #[value(name = "6")]
    V6,
}

impl From<IpVersionArg> for IpVersion {
    fn from(value: IpVersionArg) -> Self {
        match value {
            IpVersionArg::V4 => Self::V4,
            IpVersionArg::V6 => Self::V6,
        }
    }
}

#[derive(Args, Default)]
pub struct TransportArgs {
    /// Transport to Cloudflare's tunnel edge (both use port 7844).
    #[arg(long, value_enum, default_value_t = ProtocolArg::Auto)]
    pub protocol: ProtocolArg,
    /// IP family used to reach Cloudflare's tunnel edge.
    #[arg(long, value_enum, default_value_t = IpVersionArg::V4)]
    pub edge_ip_version: IpVersionArg,
}

/// How the connector reaches the edge, independent of the command-line syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeTransport {
    pub protocol: ProtocolMode,
    pub ip_version: IpVersion,
}

impl From<&TransportArgs> for EdgeTransport {
    fn from(args: &TransportArgs) -> Self {
        Self { protocol: args.protocol.into(), ip_version: args.edge_ip_version.into() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Options {
        #[command(flatten)]
        transport: TransportArgs,
    }

    #[test]
    fn defaults_to_auto_over_ipv4_and_accepts_only_supported_overrides() {
        let options = Options::try_parse_from(["test"]).expect("default");
        let default = EdgeTransport { protocol: ProtocolMode::Auto, ip_version: IpVersion::V4 };
        assert_eq!(EdgeTransport::from(&options.transport), default);
        for (name, protocol) in [("quic", ProtocolMode::Quic), ("http2", ProtocolMode::Http2)] {
            let options = Options::try_parse_from(["test", "--protocol", name]).expect("override");
            assert_eq!(EdgeTransport::from(&options.transport).protocol, protocol);
        }
        let options = Options::try_parse_from(["test", "--edge-ip-version", "6"]).expect("IPv6");
        assert_eq!(EdgeTransport::from(&options.transport).ip_version, IpVersion::V6);
        for invalid in [["--protocol", "http3"], ["--edge-ip-version", "auto"]] {
            assert!(Options::try_parse_from(["test", invalid[0], invalid[1]]).is_err());
        }
    }
}
