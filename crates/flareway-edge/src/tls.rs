//! TLS to the tunnel edge.
//!
//! The edge presents a certificate issued by the Cloudflare Origin CA (SAN `*.cftunnel.com`), which no public root
//! store contains, so its roots are embedded. The Mozilla roots are added as well, mirroring `cloudflared`'s
//! "system pool plus Cloudflare roots", so an edge move to a public CA keeps working.

use std::sync::Arc;

use crate::tunnel::Protocol;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};

const CLOUDFLARE_ROOTS_PEM: &[u8] = include_bytes!("../certs/cloudflare-roots.pem");

/// SNI for the HTTP/2 transport, from `cloudflared` `connection/protocol.go`.
pub const HTTP2_SERVER_NAME: &str = "h2.cftunnel.com";
pub const QUIC_SERVER_NAME: &str = "quic.cftunnel.com";
pub const QUIC_ALPN: &[u8] = b"argotunnel";

fn cloudflare_roots() -> impl Iterator<Item = CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(CLOUDFLARE_ROOTS_PEM)
        .map(|cert| cert.expect("invariant: the embedded Cloudflare root PEM is well-formed (checked by tests)"))
}

pub fn edge_client_config(protocol: Protocol) -> Arc<ClientConfig> {
    let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let (added, _ignored) = roots.add_parsable_certificates(cloudflare_roots());
    assert!(added > 0, "invariant: at least one embedded Cloudflare root parses");
    let builder = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let builder = match protocol {
        Protocol::Http2 => builder.with_safe_default_protocol_versions(),
        Protocol::Quic => builder.with_protocol_versions(&[&rustls::version::TLS13]),
    }
    .expect("invariant: AWS-LC supports the selected TLS versions");
    let mut config = builder.with_root_certificates(roots).with_no_client_auth();
    if protocol == Protocol::Quic {
        config.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    }
    Arc::new(config)
}

pub fn http2_server_name() -> ServerName<'static> {
    ServerName::try_from(HTTP2_SERVER_NAME).expect("invariant: the edge SNI constant is a valid DNS name")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_the_three_cloudflare_origin_ca_roots() {
        let certs: Vec<_> = CertificateDer::pem_slice_iter(CLOUDFLARE_ROOTS_PEM).collect();
        assert_eq!(certs.len(), 3);
        assert!(certs.iter().all(Result::is_ok));
        let mut store = RootCertStore::empty();
        let (added, ignored) = store.add_parsable_certificates(cloudflare_roots());
        assert_eq!((added, ignored), (3, 0));
    }
}
