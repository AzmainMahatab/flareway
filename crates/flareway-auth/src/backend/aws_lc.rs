//! AWS-LC, the default backend.

use std::sync::Arc;

use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, ParsedPublicKey};
use rustls::crypto::CryptoProvider;

use super::Rejected;
use crate::AuthError;

pub(crate) struct Ed25519Pair(Ed25519KeyPair);

impl Ed25519Pair {
    pub(crate) fn generate() -> Result<Self, Rejected> {
        Ed25519KeyPair::generate().map(Self).map_err(|_| Rejected)
    }

    pub(crate) fn from_pkcs8(der: &[u8]) -> Result<Self, Rejected> {
        Ed25519KeyPair::from_pkcs8(der).map(Self).map_err(|_| Rejected)
    }

    pub(crate) fn pkcs8_der(&self) -> Result<Vec<u8>, Rejected> {
        Ok(self.0.to_pkcs8().map_err(|_| Rejected)?.as_ref().to_vec())
    }

    pub(crate) fn public_key(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    pub(crate) fn sign(&self, message: &[u8]) -> impl AsRef<[u8]> + use<> {
        self.0.sign(message)
    }
}

pub(crate) fn verify_ed25519(raw: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Rejected> {
    let key = ParsedPublicKey::new(&ED25519, raw).map_err(|_| Rejected)?;
    key.verify_sig(message, signature).map_err(|_| Rejected)
}

/// `jsonwebtoken` selects its AWS-LC provider from its own Cargo feature.
pub(crate) const fn prepare_jwt() {}

/// The rustls crypto provider of this build's backend.
#[must_use]
pub fn tls_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Starts an HTTP client that verifies servers with the operating system's trust store.
pub fn http_client_builder() -> Result<reqwest::ClientBuilder, AuthError> {
    Ok(reqwest::Client::builder())
}
