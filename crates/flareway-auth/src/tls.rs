//! Which servers a TLS client trusts when its caller names no roots.

use rustls::client::WantsClientCert;
use rustls::{ClientConfig, ConfigBuilder, WantsVerifier};

use crate::{AuthError, tls_provider};

/// A TLS client configuration that verifies servers with the operating system's trust store, or on Android with the
/// public web roots.
///
/// # Panics
/// Never in practice: both crypto backends support the default TLS versions.
pub fn client_tls_config() -> Result<ClientConfig, AuthError> {
    let builder = ClientConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .expect("invariant: the crypto backend supports the default TLS versions");
    Ok(with_default_trust(builder)?.with_no_client_auth())
}

/// Starts an HTTP client that trusts the servers [`client_tls_config`] does.
pub fn http_client_builder() -> Result<reqwest::ClientBuilder, AuthError> {
    // Why: left to itself, reqwest panics when compiled without AWS-LC and no process-wide provider (which a library
    // must not install for its host), and on Android when nothing has initialised its verifier.
    Ok(reqwest::Client::builder().tls_backend_preconfigured(client_tls_config()?))
}

#[cfg(not(target_os = "android"))]
fn with_default_trust(
    builder: ConfigBuilder<ClientConfig, WantsVerifier>,
) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>, rustls::Error> {
    use rustls_platform_verifier::BuilderVerifierExt;

    builder.with_platform_verifier()
}

// Why: Android's trust store is reachable only through Java with the app's `Context`. A native library may never be given
// one, and the platform verifier panics without it.
#[cfg(target_os = "android")]
#[expect(clippy::unnecessary_wraps, reason = "the other platforms' trust stores can fail to load")]
fn with_default_trust(
    builder: ConfigBuilder<ClientConfig, WantsVerifier>,
) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>, rustls::Error> {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    Ok(builder.with_root_certificates(roots))
}
