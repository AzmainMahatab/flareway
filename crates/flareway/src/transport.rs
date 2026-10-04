use clap::{Args, ValueEnum};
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

#[derive(Args, Default)]
pub struct TransportArgs {
    /// Transport to Cloudflare's tunnel edge (both use port 7844).
    #[arg(long, value_enum, default_value_t = ProtocolArg::Auto)]
    pub protocol: ProtocolArg,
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
        assert_eq!(ProtocolMode::from(options.transport.protocol), ProtocolMode::Auto);
        for (name, protocol) in [("quic", ProtocolMode::Quic), ("http2", ProtocolMode::Http2)] {
            let options = Options::try_parse_from(["test", "--protocol", name]).expect("override");
            assert_eq!(ProtocolMode::from(options.transport.protocol), protocol);
        }
        assert!(Options::try_parse_from(["test", "--protocol", "http3"]).is_err());
    }
}
