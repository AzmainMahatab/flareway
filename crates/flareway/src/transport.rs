use std::fmt;

use clap::{Args, ValueEnum};
use flareway_edge::discovery::IpVersion;
use flareway_edge::tunnel::ProtocolMode;
use serde::de::{self, Deserializer, Visitor};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum IpVersionArg {
    /// Discover both IPv6 and IPv4 edge addresses, preferring IPv6 with automatic fallback.
    #[default]
    Auto,
    /// Dial only the edge's IPv4 addresses.
    #[value(name = "4")]
    V4,
    /// Dial only the edge's IPv6 addresses.
    #[value(name = "6")]
    V6,
}

impl<'de> serde::Deserialize<'de> for IpVersionArg {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct IpVisitor;

        impl Visitor<'_> for IpVisitor {
            type Value = IpVersionArg;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("\"auto\", \"4\", \"6\", 4 or 6")
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                match value {
                    4 => Ok(IpVersionArg::V4),
                    6 => Ok(IpVersionArg::V6),
                    other => Err(E::custom(format!("expected 4 or 6 for edge_ip_version, got {other}"))),
                }
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                match value {
                    4 => Ok(IpVersionArg::V4),
                    6 => Ok(IpVersionArg::V6),
                    other => Err(E::custom(format!("expected 4 or 6 for edge_ip_version, got {other}"))),
                }
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "auto" => Ok(IpVersionArg::Auto),
                    "4" => Ok(IpVersionArg::V4),
                    "6" => Ok(IpVersionArg::V6),
                    other => {
                        Err(E::custom(format!("expected \"auto\", \"4\" or \"6\" for edge_ip_version, got {other:?}")))
                    }
                }
            }
        }

        deserializer.deserialize_any(IpVisitor)
    }
}

impl From<IpVersionArg> for IpVersion {
    fn from(value: IpVersionArg) -> Self {
        match value {
            IpVersionArg::Auto => Self::Auto,
            IpVersionArg::V4 => Self::V4,
            IpVersionArg::V6 => Self::V6,
        }
    }
}

#[derive(Args, Default)]
pub struct TransportArgs {
    /// Transport to Cloudflare's tunnel edge (both use port 7844; default: auto).
    #[arg(long, value_enum)]
    pub protocol: Option<ProtocolArg>,
    /// IP family used to reach Cloudflare's tunnel edge (default: auto).
    #[arg(long, value_enum)]
    pub edge_ip_version: Option<IpVersionArg>,
}

/// How the connector reaches the edge, independent of the command-line syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeTransport {
    pub protocol: ProtocolMode,
    pub ip_version: IpVersion,
}

impl From<&TransportArgs> for EdgeTransport {
    fn from(args: &TransportArgs) -> Self {
        Self {
            protocol: args.protocol.unwrap_or_default().into(),
            ip_version: args.edge_ip_version.unwrap_or_default().into(),
        }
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
    fn defaults_to_auto_and_accepts_only_supported_overrides() {
        let options = Options::try_parse_from(["test"]).expect("default");
        let default = EdgeTransport { protocol: ProtocolMode::Auto, ip_version: IpVersion::Auto };
        assert_eq!(EdgeTransport::from(&options.transport), default);
        for (name, protocol) in [("quic", ProtocolMode::Quic), ("http2", ProtocolMode::Http2)] {
            let options = Options::try_parse_from(["test", "--protocol", name]).expect("override");
            assert_eq!(EdgeTransport::from(&options.transport).protocol, protocol);
        }
        for (value, ip_version) in [("auto", IpVersion::Auto), ("4", IpVersion::V4), ("6", IpVersion::V6)] {
            let options = Options::try_parse_from(["test", "--edge-ip-version", value]).expect("ip version");
            assert_eq!(EdgeTransport::from(&options.transport).ip_version, ip_version);
        }
        for invalid in [["--protocol", "http3"], ["--edge-ip-version", "5"]] {
            assert!(Options::try_parse_from(["test", invalid[0], invalid[1]]).is_err());
        }
    }

    #[test]
    fn deserializes_transport_options_from_toml() {
        #[derive(serde::Deserialize)]
        struct Doc {
            protocol: Option<ProtocolArg>,
            edge_ip_version: Option<IpVersionArg>,
        }
        let parsed: Doc = toml::from_str("protocol = \"quic\"\nedge_ip_version = 4\n").expect("toml");
        assert_eq!(parsed.protocol, Some(ProtocolArg::Quic));
        assert_eq!(parsed.edge_ip_version, Some(IpVersionArg::V4));
        for (doc, expected) in [
            ("edge_ip_version = \"auto\"", IpVersionArg::Auto),
            ("edge_ip_version = \"4\"", IpVersionArg::V4),
            ("edge_ip_version = \"6\"", IpVersionArg::V6),
            ("edge_ip_version = 6", IpVersionArg::V6),
        ] {
            assert_eq!(toml::from_str::<Doc>(doc).expect(doc).edge_ip_version, Some(expected));
        }
        for bad in ["edge_ip_version = 5", "edge_ip_version = \"5\"", "protocol = \"http3\""] {
            assert!(toml::from_str::<Doc>(bad).is_err(), "{bad}");
        }
    }
}
