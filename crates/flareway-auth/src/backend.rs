//! The crypto backend this build was compiled with: Ed25519 keys, the JWT provider and the rustls provider.
//!
//! Why one module per backend with the same items: Cargo unifies features across a dependency graph, so both can be
//! enabled at once. AWS-LC then wins, because it alone offers the post-quantum key exchange.

use curve25519_dalek::edwards::CompressedEdwardsY;

#[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
compile_error!("flareway needs a crypto backend: enable the `aws-lc-rs` (default) or the `ring` feature");

#[cfg(feature = "aws-lc-rs")]
mod aws_lc;
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
mod ring;

#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
pub(crate) use self::ring::{Ed25519Pair, prepare_jwt, verify_ed25519};
#[cfg(feature = "aws-lc-rs")]
pub(crate) use aws_lc::{Ed25519Pair, prepare_jwt, verify_ed25519};

#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
pub use self::ring::{http_client_builder, tls_provider};
#[cfg(feature = "aws-lc-rs")]
pub use aws_lc::{http_client_builder, tls_provider};

/// The backend refused a key or an operation; the callers' typed errors say which one.
#[derive(Debug)]
pub(crate) struct Rejected;

/// Why neither backend: both accept any 32 bytes as a public key and fail only when verifying with it, so a mistyped key
/// would enter a policy unnoticed.
pub(crate) fn is_ed25519_public_key(raw: &[u8]) -> bool {
    CompressedEdwardsY::from_slice(raw).is_ok_and(|point| point.decompress().is_some())
}
