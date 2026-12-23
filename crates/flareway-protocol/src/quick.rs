//! Quick Tunnel provisioning through `api.trycloudflare.com`: the request to send and the answer it gives.
//!
//! A quick tunnel is a Cloudflare-owned tunnel with a random `*.trycloudflare.com` hostname. The API hands out its
//! credentials without any account. The same credentials can register again under the same hostname until the edge
//! garbage-collects the idle tunnel.

use http::StatusCode;
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::ProtocolError;
use crate::credentials::TunnelCredentials;

/// Takes a `POST` with [`provision_request`] as its JSON body.
pub const QUICK_TUNNEL_API: &str = "https://api.trycloudflare.com/tunnel";
const QUICK_TUNNEL_SUFFIX: &str = ".trycloudflare.com";

// Why: error bodies are only echoed into diagnostics; a runaway HTML error page must not flood the log.
const MAX_ERROR_BODY_CHARS: usize = 300;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    #[default]
    Public,
    Otp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickTunnel {
    pub hostname: String,
    pub credentials: TunnelCredentials,
    // Why: quick tunnels persisted before authentication was added were public.
    #[serde(default)]
    pub auth_mode: AuthMode,
}

impl QuickTunnel {
    /// Validates the API or persisted hostname and required registration credentials.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let url = Url::parse(&self.url()).map_err(|_| ProtocolError::InvalidQuickTunnel("invalid URL"))?;
        let below_namespace = self
            .hostname
            .strip_suffix(QUICK_TUNNEL_SUFFIX)
            .is_some_and(|name| name.split('.').all(|label| !label.is_empty()));
        if !below_namespace
            || url.host_str() != Some(self.hostname.as_str())
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(ProtocolError::InvalidQuickTunnel("hostname must be below trycloudflare.com"));
        }
        if self.credentials.account_tag.is_empty()
            || self.credentials.tunnel_id.is_nil()
            || self.credentials.secret.is_empty()
        {
            return Err(ProtocolError::InvalidQuickTunnel("credentials must not be empty"));
        }
        Ok(())
    }

    #[must_use]
    pub fn url(&self) -> String {
        format!("https://{}", self.hostname)
    }
}

#[derive(Deserialize)]
struct Envelope {
    success: bool,
    #[serde(default)]
    errors: Vec<ApiMessage>,
    result: Option<ProvisionedTunnel>,
}

#[derive(Deserialize)]
struct ApiMessage {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct ProvisionedTunnel {
    id: Uuid,
    hostname: String,
    account_tag: String,
    #[serde(with = "base64_secret")]
    secret: Vec<u8>,
}

mod base64_secret {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer};

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(d)?;
        STANDARD.decode(encoded).map_err(serde::de::Error::custom)
    }
}

/// The JSON body asking the quick tunnel API for a new tunnel.
#[must_use]
pub const fn provision_request(auth_mode: AuthMode) -> ProvisionRequest {
    ProvisionRequest {
        auth_mode: match auth_mode {
            AuthMode::Public => None,
            AuthMode::Otp => Some("otp"),
        },
    }
}

#[derive(Debug, Serialize)]
pub struct ProvisionRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_mode: Option<&'static str>,
}

/// Reads the quick tunnel API's answer; `auth_mode` is the one that was asked for.
pub fn parse_provision_response(
    status: StatusCode,
    body: &str,
    auth_mode: AuthMode,
) -> Result<QuickTunnel, ProtocolError> {
    let envelope: Envelope = serde_json::from_str(body).map_err(|_| {
        let excerpt: String = body.chars().take(MAX_ERROR_BODY_CHARS).collect();
        ProtocolError::QuickApiRefused { status, details: format!("unexpected body: {excerpt}") }
    })?;
    match envelope.result {
        Some(t) if envelope.success => {
            let tunnel = QuickTunnel {
                auth_mode,
                hostname: t.hostname,
                credentials: TunnelCredentials { account_tag: t.account_tag, tunnel_id: t.id, secret: t.secret },
            };
            tunnel.validate()?;
            Ok(tunnel)
        }
        _ => Err(ProtocolError::QuickApiRefused { status, details: describe_errors(&envelope.errors) }),
    }
}

fn describe_errors(errors: &[ApiMessage]) -> String {
    let details: Vec<String> = errors.iter().map(|e| format!("{} ({})", e.message, e.code)).collect();
    if details.is_empty() { "no error details".to_owned() } else { details.join("; ") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otp_mode_is_requested_explicitly_and_public_remains_the_default() {
        assert_eq!(serde_json::to_value(provision_request(AuthMode::Public)).expect("JSON"), serde_json::json!({}));
        assert_eq!(
            serde_json::to_value(provision_request(AuthMode::Otp)).expect("JSON"),
            serde_json::json!({"auth_mode":"otp"})
        );
        let tunnel = parse_provision_response(StatusCode::OK, OK_BODY, AuthMode::Otp).expect("tunnel");
        assert_eq!(tunnel.auth_mode, AuthMode::Otp);
    }

    const OK_BODY: &str = r#"{"success":true,"result":{"id":"6b1f0c4e-2a57-4f0e-9d7c-3a3f5b1e8c11",
        "name":"qt-abc","hostname":"alpha-beta-gamma.trycloudflare.com","account_tag":"acct123",
        "secret":"c2VjcmV0LWJ5dGVz"},"errors":[],"messages":[]}"#;

    #[test]
    fn parses_a_successful_provisioning() {
        let t = parse_provision_response(StatusCode::OK, OK_BODY, AuthMode::Public).expect("valid response");
        assert_eq!(t.url(), "https://alpha-beta-gamma.trycloudflare.com");
        assert_eq!(t.credentials.account_tag, "acct123");
        assert_eq!(t.credentials.secret, b"secret-bytes");
        assert_eq!(t.credentials.tunnel_id.to_string(), "6b1f0c4e-2a57-4f0e-9d7c-3a3f5b1e8c11");
    }

    #[test]
    fn reports_api_errors_and_retries_only_overload_or_service_failures() {
        let body = r#"{"success":false,"result":null,"errors":[{"code":1015,"message":"rate limited"}]}"#;
        let err = parse_provision_response(StatusCode::TOO_MANY_REQUESTS, body, AuthMode::Public).expect_err("refused");
        assert!(err.to_string().contains("rate limited (1015)"), "{err}");
        assert!(err.is_transient_api_failure());
        let refused = parse_provision_response(StatusCode::BAD_REQUEST, body, AuthMode::Public).expect_err("refused");
        assert!(!refused.is_transient_api_failure());
        let invalid = parse_provision_response(
            StatusCode::OK,
            &OK_BODY.replace("trycloudflare.com", "evil.example"),
            AuthMode::Public,
        )
        .expect_err("invalid tunnel");
        assert!(!invalid.is_transient_api_failure());
    }

    #[test]
    fn reports_non_json_bodies() {
        let err = parse_provision_response(StatusCode::BAD_GATEWAY, "<html>oops</html>", AuthMode::Public)
            .expect_err("refused");
        assert!(err.to_string().contains("502") && err.to_string().contains("oops"), "{err}");
        assert!(err.is_transient_api_failure());
    }

    #[test]
    fn rejects_hosts_outside_the_quick_namespace_and_url_components() {
        let valid = parse_provision_response(StatusCode::OK, OK_BODY, AuthMode::Public).expect("tunnel");
        for hostname in [
            "evil.example",
            "evil.example.com",
            "trycloudflare.com",
            ".trycloudflare.com",
            "foo..trycloudflare.com",
            "foo.trycloudflare.com/path",
            "foo.trycloudflare.com:8443",
            "user@foo.trycloudflare.com",
            "foo.trycloudflare.com?x",
            "foo.trycloudflare.com#x",
        ] {
            let mut tunnel = valid.clone();
            tunnel.hostname = hostname.into();
            assert!(tunnel.validate().is_err(), "{hostname}");
        }
    }
}
