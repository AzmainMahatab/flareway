//! TLS to the tunnel edge.
//!
//! The edge presents a certificate issued by the Cloudflare Origin CA (SAN `*.cftunnel.com`), which no public root
//! store contains, so its roots are embedded. The Mozilla roots are added as well, mirroring `cloudflared`'s
//! "system pool plus Cloudflare roots", so an edge move to a public CA keeps working.

use std::sync::Arc;

use crate::tunnel::Protocol;
use flareway_protocol::endpoint::{CLOUDFLARE_ROOTS_PEM, HTTP2_SERVER_NAME, QUIC_ALPN};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};

fn cloudflare_roots() -> impl Iterator<Item = CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(CLOUDFLARE_ROOTS_PEM.as_bytes())
        .map(|cert| cert.expect("invariant: the embedded Cloudflare root PEM is well-formed (checked by tests)"))
}

/// The TLS crypto backend this build was compiled with.
#[must_use]
pub fn crypto_provider() -> Arc<CryptoProvider> {
    flareway_auth::tls_provider()
}

/// Verifies the edge with Cloudflare's roots, the public web roots and `extra_roots`.
pub(crate) fn edge_client_config(
    protocol: Protocol,
    extra_roots: &[CertificateDer<'static>],
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let (added, _ignored) = roots.add_parsable_certificates(cloudflare_roots());
    assert!(added > 0, "invariant: at least one embedded Cloudflare root parses");
    for root in extra_roots {
        roots.add(root.clone())?;
    }
    let builder = ClientConfig::builder_with_provider(crypto_provider());
    let builder = match protocol {
        Protocol::Http2 => builder.with_safe_default_protocol_versions(),
        Protocol::Quic => builder.with_protocol_versions(&[&rustls::version::TLS13]),
    }
    .expect("invariant: the crypto backend supports the selected TLS versions");
    let mut config = builder.with_root_certificates(roots).with_no_client_auth();
    if protocol == Protocol::Quic {
        config.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    }
    Ok(Arc::new(config))
}

pub(crate) fn http2_server_name() -> ServerName<'static> {
    ServerName::try_from(HTTP2_SERVER_NAME).expect("invariant: the edge SNI constant is a valid DNS name")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_the_three_cloudflare_origin_ca_roots() {
        let certs: Vec<_> = CertificateDer::pem_slice_iter(CLOUDFLARE_ROOTS_PEM.as_bytes()).collect();
        assert_eq!(certs.len(), 3);
        assert!(certs.iter().all(Result::is_ok));
        let mut store = RootCertStore::empty();
        let (added, ignored) = store.add_parsable_certificates(cloudflare_roots());
        assert_eq!((added, ignored), (3, 0));
    }
}
