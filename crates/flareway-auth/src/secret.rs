use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::AuthError;

// Why: generated relay keys, states, browser bindings, tickets and sessions use 256 bits of entropy.
const RANDOM_BYTES: usize = 32;
// Why: accept a 256-bit random text key while bounding accidental input of an unrelated file.
pub const MIN_SECRET_BYTES: usize = 32;
pub const MAX_SECRET_BYTES: usize = 256;

#[derive(Clone)]
pub struct Secret(String);

/// A secret's SHA-256 digest for map lookups. Ordering compares digests, so lookup timing reveals nothing about
/// how much of a presented token matches a stored one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SecretKey([u8; 32]);

impl fmt::Debug for SecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretKey([redacted])")
    }
}

impl Serialize for SecretKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl<'de> Deserialize<'de> for SecretKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = URL_SAFE_NO_PAD.decode(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)?;
        bytes.try_into().map(Self).map_err(|_| serde::de::Error::custom("a secret's digest has 32 bytes"))
    }
}

impl Secret {
    pub fn random() -> Result<Self, AuthError> {
        let mut bytes = [0; RANDOM_BYTES];
        getrandom::fill(&mut bytes)?;
        Ok(Self(URL_SAFE_NO_PAD.encode(bytes)))
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn key(&self) -> SecretKey {
        SecretKey(Sha256::digest(self.0.as_bytes()).into())
    }

    #[must_use]
    pub fn matches(&self, candidate: &str) -> bool {
        let expected = Sha256::digest(self.0.as_bytes());
        let actual = Sha256::digest(candidate.as_bytes());
        bool::from(expected.ct_eq(&actual))
    }

    pub fn nonce(value: &str) -> Result<Self, AuthError> {
        let bytes = URL_SAFE_NO_PAD.decode(value).map_err(|_| AuthError::Invalid("invalid nonce"))?;
        if bytes.len() != RANDOM_BYTES || URL_SAFE_NO_PAD.encode(bytes) != value {
            return Err(AuthError::Invalid("invalid nonce"));
        }
        Ok(Self(value.to_owned()))
    }
}

impl FromStr for Secret {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if !(MIN_SECRET_BYTES..=MAX_SECRET_BYTES).contains(&value.len())
            || !value.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(AuthError::Invalid("secret must contain 32 to 256 visible ASCII characters"));
        }
        Ok(Self(value.to_owned()))
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        self.matches(&other.0)
    }
}

impl Eq for Secret {}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret([redacted])")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}
