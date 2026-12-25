use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::ProtocolError;

/// What the edge needs to accept a connection registration for one tunnel.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelCredentials {
    pub account_tag: String,
    pub tunnel_id: Uuid,
    #[serde(serialize_with = "secret_to_base64", deserialize_with = "secret_from_base64")]
    pub secret: Vec<u8>,
}

impl TunnelCredentials {
    /// Checks credentials that came from outside: an API answer or saved state.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.account_tag.is_empty() || self.tunnel_id.is_nil() || self.secret.is_empty() {
            return Err(ProtocolError::IncompleteCredentials);
        }
        Ok(())
    }
}

impl std::fmt::Debug for TunnelCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelCredentials")
            .field("account_tag", &self.account_tag)
            .field("tunnel_id", &self.tunnel_id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

fn secret_to_base64<S: Serializer>(secret: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&STANDARD.encode(secret))
}

fn secret_from_base64<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let encoded = String::deserialize(d)?;
    STANDARD.decode(encoded).map_err(serde::de::Error::custom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_json_with_base64_secret() {
        let creds =
            TunnelCredentials { account_tag: "acct".into(), tunnel_id: Uuid::from_u128(7), secret: vec![0, 1, 2, 250] };
        let json = serde_json::to_string(&creds).expect("serializable");
        assert!(json.contains(r#""secret":"AAEC+g==""#), "{json}");
        let back: TunnelCredentials = serde_json::from_str(&json).expect("deserializable");
        assert_eq!(back, creds);
    }

    #[test]
    fn debug_output_redacts_the_secret() {
        let creds =
            TunnelCredentials { account_tag: "acct".into(), tunnel_id: Uuid::nil(), secret: b"top-secret".to_vec() };
        let shown = format!("{creds:?}");
        assert!(!shown.contains("top-secret") && shown.contains("<redacted>"), "{shown}");
    }
}
