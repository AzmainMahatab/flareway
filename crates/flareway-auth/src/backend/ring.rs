//! `ring`, for hosts that already standardize on it or cannot build AWS-LC.

use std::sync::Arc;

use jsonwebtoken::crypto::{CryptoProvider as JwtProvider, JwtSigner, JwtVerifier, KeyUtils};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::signature::{Error as SignatureError, Signer, Verifier};
use jsonwebtoken::{Algorithm, AlgorithmFamily, DecodingKey, EncodingKey};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED, ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use rustls::crypto::CryptoProvider;
use rustls_platform_verifier::BuilderVerifierExt;
use zeroize::Zeroizing;

use super::Rejected;
use crate::AuthError;

pub(crate) struct Ed25519Pair {
    pair: Ed25519KeyPair,
    // Why: ring cannot export a key pair, so the document it was read from is kept for saving and JWT signing.
    pkcs8: Zeroizing<Vec<u8>>,
}

impl Ed25519Pair {
    pub(crate) fn generate() -> Result<Self, Rejected> {
        let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| Rejected)?;
        Self::from_pkcs8(document.as_ref())
    }

    pub(crate) fn from_pkcs8(der: &[u8]) -> Result<Self, Rejected> {
        // Why: OpenSSL writes version 1 documents, which hold no public key to check against the private one.
        let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).map_err(|_| Rejected)?;
        Ok(Self { pair, pkcs8: Zeroizing::new(der.to_vec()) })
    }

    #[expect(clippy::unnecessary_wraps, reason = "exporting a key can fail on the AWS-LC backend")]
    pub(crate) fn pkcs8_der(&self) -> Result<Vec<u8>, Rejected> {
        Ok(self.pkcs8.to_vec())
    }

    pub(crate) fn public_key(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }

    pub(crate) fn sign(&self, message: &[u8]) -> impl AsRef<[u8]> + use<> {
        self.pair.sign(message)
    }
}

pub(crate) fn verify_ed25519(raw: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Rejected> {
    UnparsedPublicKey::new(&ED25519, raw).verify(message, signature).map_err(|_| Rejected)
}

/// Gives `jsonwebtoken` a `ring` provider unless the process already has one.
///
/// Why process-wide: `jsonwebtoken` takes its provider from nowhere else. A host that uses it with other algorithms
/// installs its own provider before the first flareway call.
pub(crate) fn prepare_jwt() {
    if JwtProvider::try_get_default().is_none() {
        // Why: an error means another thread installed a provider first, which serves as well.
        let _ = JWT_PROVIDER.install_default();
    }
}

/// Stand-in for the `ring` backend `jsonwebtoken` lacks (it offers AWS-LC and `RustCrypto`), limited to the
/// algorithms flareway uses: `EdDSA` carrier tokens and `ES256` broker assertions.
static JWT_PROVIDER: JwtProvider = JwtProvider {
    signer_factory: jwt_signer,
    verifier_factory: jwt_verifier,
    key_utils: KeyUtils::new_unimplemented(),
};

#[expect(clippy::trivially_copy_pass_by_ref, reason = "the signature jsonwebtoken declares")]
fn jwt_signer(algorithm: &Algorithm, key: &EncodingKey) -> jsonwebtoken::errors::Result<Box<dyn JwtSigner>> {
    match (algorithm, key.family()) {
        (Algorithm::EdDSA, AlgorithmFamily::Ed) => {
            let pair =
                Ed25519KeyPair::from_pkcs8_maybe_unchecked(key.as_bytes()).map_err(|_| ErrorKind::InvalidEddsaKey)?;
            Ok(Box::new(EdDsaSigner(pair)))
        }
        #[cfg(test)]
        (Algorithm::ES256, AlgorithmFamily::Ec) => Ok(Box::new(test_signer::Es256Signer::new(key)?)),
        _ => Err(ErrorKind::InvalidAlgorithm.into()),
    }
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "the signature jsonwebtoken declares")]
fn jwt_verifier(algorithm: &Algorithm, key: &DecodingKey) -> jsonwebtoken::errors::Result<Box<dyn JwtVerifier>> {
    let scheme: &'static dyn ring::signature::VerificationAlgorithm = match (algorithm, key.family()) {
        (Algorithm::EdDSA, AlgorithmFamily::Ed) => &ED25519,
        (Algorithm::ES256, AlgorithmFamily::Ec) => &ECDSA_P256_SHA256_FIXED,
        _ => return Err(ErrorKind::InvalidAlgorithm.into()),
    };
    let key = UnparsedPublicKey::new(scheme, key.try_get_as_bytes()?.to_vec());
    Ok(Box::new(RingVerifier { algorithm: *algorithm, key }))
}

struct EdDsaSigner(Ed25519KeyPair);

impl Signer<Vec<u8>> for EdDsaSigner {
    fn try_sign(&self, message: &[u8]) -> Result<Vec<u8>, SignatureError> {
        Ok(self.0.sign(message).as_ref().to_vec())
    }
}

impl JwtSigner for EdDsaSigner {
    fn algorithm(&self) -> Algorithm {
        Algorithm::EdDSA
    }
}

struct RingVerifier {
    algorithm: Algorithm,
    key: UnparsedPublicKey<Vec<u8>>,
}

impl Verifier<Vec<u8>> for RingVerifier {
    fn verify(&self, message: &[u8], signature: &Vec<u8>) -> Result<(), SignatureError> {
        self.key.verify(message, signature).map_err(SignatureError::from_source)
    }
}

impl JwtVerifier for RingVerifier {
    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
}

/// The rustls crypto provider of this build's backend.
#[must_use]
#[expect(
    deprecated,
    reason = "deprecated only for lacking post-quantum key exchange, which choosing this backend accepts"
)]
pub fn tls_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Starts an HTTP client that verifies servers with the operating system's trust store.
///
/// # Panics
/// Never in practice: `ring` supports the default TLS versions.
pub fn http_client_builder() -> Result<reqwest::ClientBuilder, AuthError> {
    // Why: reqwest compiled without AWS-LC panics unless it is given a provider, and a library must not install one
    // process-wide for its host.
    let tls = rustls::ClientConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .expect("invariant: ring supports the default TLS versions")
        .with_platform_verifier()?
        .with_no_client_auth();
    Ok(reqwest::Client::builder().tls_backend_preconfigured(tls))
}

#[cfg(test)]
mod test_signer {
    use super::{Algorithm, EncodingKey, ErrorKind, JwtSigner, SignatureError, Signer, SystemRandom};
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};

    /// Signs the broker assertions the tests forge; production code only verifies them.
    pub(super) struct Es256Signer(EcdsaKeyPair);

    impl Es256Signer {
        pub(super) fn new(key: &EncodingKey) -> jsonwebtoken::errors::Result<Self> {
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, key.as_bytes(), &SystemRandom::new())
                .map(Self)
                .map_err(|_| ErrorKind::InvalidEcdsaKey.into())
        }
    }

    impl Signer<Vec<u8>> for Es256Signer {
        fn try_sign(&self, message: &[u8]) -> Result<Vec<u8>, SignatureError> {
            let signature = self.0.sign(&SystemRandom::new(), message).map_err(SignatureError::from_source)?;
            Ok(signature.as_ref().to_vec())
        }
    }

    impl JwtSigner for Es256Signer {
        fn algorithm(&self) -> Algorithm {
            Algorithm::ES256
        }
    }
}
