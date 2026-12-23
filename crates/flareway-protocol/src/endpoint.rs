//! Where the edge is found and how its TLS certificate is checked (`cloudflared` `edgediscovery/`,
//! `connection/protocol.go`, `tlsconfig/cloudflare_ca.go`).

/// The SRV record naming the edge regions; each target's addresses accept connections on the record's port.
pub const EDGE_SRV_NAME: &str = "_v2-origintunneld._tcp.argotunnel.com.";

/// SNI for the HTTP/2 transport.
pub const HTTP2_SERVER_NAME: &str = "h2.cftunnel.com";
pub const QUIC_SERVER_NAME: &str = "quic.cftunnel.com";
pub const QUIC_ALPN: &[u8] = b"argotunnel";

/// The Cloudflare Origin CA roots that issue the edge's certificate; no public root store contains them.
pub const CLOUDFLARE_ROOTS_PEM: &str = include_str!("../certs/cloudflare-roots.pem");
