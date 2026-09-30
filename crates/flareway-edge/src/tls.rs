//! TLS to the tunnel edge.
//!
//! The edge presents a certificate issued by the Cloudflare Origin CA (SAN `*.cftunnel.com`), which no public root
//! store contains, so its roots are embedded. The Mozilla roots are added as well, mirroring `cloudflared`'s
//! "system pool plus Cloudflare roots", so an edge move to a public CA keeps working.

use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};

const CLOUDFLARE_ROOTS_PEM: &[u8] = include_bytes!("../certs/cloudflare-roots.pem");

/// SNI for the HTTP/2 transport, from `cloudflared` `connection/protocol.go`.
pub const HTTP2_SERVER_NAME: &str = "h2.cftunnel.com";

fn cloudflare_roots() -> impl Iterator<Item = CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(CLOUDFLARE_ROOTS_PEM)
        .map(|cert| cert.expect("invariant: the embedded Cloudflare root PEM is well-formed (checked by tests)"))
}

pub fn edge_client_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let (added, _ignored) = roots.add_parsable_certificates(cloudflare_roots());
    assert!(added > 0, "invariant: at least one embedded Cloudflare root parses");
    let config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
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
