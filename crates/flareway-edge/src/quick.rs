//! Quick Tunnel provisioning through `api.trycloudflare.com`.
//!
//! A quick tunnel is a Cloudflare-owned tunnel with a random `*.trycloudflare.com` hostname. The API hands out its
//! credentials without any account. The same credentials can register again under the same hostname until the edge
//! garbage-collects the idle tunnel.

use hickory_resolver::proto::rr::Name;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::EdgeError;
use crate::credentials::TunnelCredentials;

pub const QUICK_TUNNEL_API: &str = "https://api.trycloudflare.com/tunnel";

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
    ///
    /// # Panics
    ///
    /// Only if the built-in quick-tunnel namespace is changed to invalid DNS text.
    pub fn validate(&self) -> Result<(), EdgeError> {
        let namespace =
            Name::from_ascii("trycloudflare.com.").expect("invariant: the quick tunnel namespace is valid DNS");
        let host = Name::from_ascii(&self.hostname).map_err(|_| EdgeError::InvalidQuickTunnel("invalid hostname"))?;
        let url = reqwest::Url::parse(&self.url()).map_err(|_| EdgeError::InvalidQuickTunnel("invalid URL"))?;
        if !namespace.zone_of(&host)
            || host.num_labels() <= namespace.num_labels()
            || url.host_str() != Some(self.hostname.as_str())
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(EdgeError::InvalidQuickTunnel("hostname must be below trycloudflare.com"));
        }
        if self.credentials.account_tag.is_empty()
            || self.credentials.tunnel_id.is_nil()
            || self.credentials.secret.is_empty()
        {
            return Err(EdgeError::InvalidQuickTunnel("credentials must not be empty"));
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

/// Asks the quick tunnel API for a new tunnel.
pub async fn provision(http: &reqwest::Client, auth_mode: AuthMode) -> Result<QuickTunnel, EdgeError> {
    let body = ProvisionOptions {
        auth_mode: match auth_mode {
            AuthMode::Public => None,
            AuthMode::Otp => Some("otp"),
        },
    };
    let response = http.post(QUICK_TUNNEL_API).json(&body).send().await?;
    let status = response.status();
    let body = response.text().await?;
    parse_provision_response(status, &body, auth_mode)
}

#[derive(Serialize)]
struct ProvisionOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_mode: Option<&'static str>,
}

fn parse_provision_response(
    status: reqwest::StatusCode,
    body: &str,
    auth_mode: AuthMode,
) -> Result<QuickTunnel, EdgeError> {
    let envelope: Envelope = serde_json::from_str(body).map_err(|_| {
        let excerpt: String = body.chars().take(MAX_ERROR_BODY_CHARS).collect();
        EdgeError::QuickApiRefused { status, details: format!("unexpected body: {excerpt}") }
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
        _ => Err(EdgeError::QuickApiRefused { status, details: describe_errors(&envelope.errors) }),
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
        assert_eq!(serde_json::to_value(ProvisionOptions { auth_mode: None }).expect("JSON"), serde_json::json!({}));
        assert_eq!(
            serde_json::to_value(ProvisionOptions { auth_mode: Some("otp") }).expect("JSON"),
            serde_json::json!({"auth_mode":"otp"})
        );
        let tunnel = parse_provision_response(reqwest::StatusCode::OK, OK_BODY, AuthMode::Otp).expect("tunnel");
        assert_eq!(tunnel.auth_mode, AuthMode::Otp);
    }

    const OK_BODY: &str = r#"{"success":true,"result":{"id":"6b1f0c4e-2a57-4f0e-9d7c-3a3f5b1e8c11",
        "name":"qt-abc","hostname":"alpha-beta-gamma.trycloudflare.com","account_tag":"acct123",
        "secret":"c2VjcmV0LWJ5dGVz"},"errors":[],"messages":[]}"#;

    #[test]
    fn parses_a_successful_provisioning() {
        let t = parse_provision_response(reqwest::StatusCode::OK, OK_BODY, AuthMode::Public).expect("valid response");
        assert_eq!(t.url(), "https://alpha-beta-gamma.trycloudflare.com");
        assert_eq!(t.credentials.account_tag, "acct123");
        assert_eq!(t.credentials.secret, b"secret-bytes");
        assert_eq!(t.credentials.tunnel_id.to_string(), "6b1f0c4e-2a57-4f0e-9d7c-3a3f5b1e8c11");
    }

    #[test]
    fn reports_api_errors_and_retries_only_overload_or_service_failures() {
        let body = r#"{"success":false,"result":null,"errors":[{"code":1015,"message":"rate limited"}]}"#;
        let err = parse_provision_response(reqwest::StatusCode::TOO_MANY_REQUESTS, body, AuthMode::Public)
            .expect_err("refused");
        assert!(err.to_string().contains("rate limited (1015)"), "{err}");
        assert!(err.is_transient_api_failure());
        let refused =
            parse_provision_response(reqwest::StatusCode::BAD_REQUEST, body, AuthMode::Public).expect_err("refused");
        assert!(!refused.is_transient_api_failure());
        let invalid = parse_provision_response(
            reqwest::StatusCode::OK,
            &OK_BODY.replace("trycloudflare.com", "evil.example"),
            AuthMode::Public,
        )
        .expect_err("invalid tunnel");
        assert!(!invalid.is_transient_api_failure());
    }

    #[test]
    fn reports_non_json_bodies() {
        let err = parse_provision_response(reqwest::StatusCode::BAD_GATEWAY, "<html>oops</html>", AuthMode::Public)
            .expect_err("refused");
        assert!(err.to_string().contains("502") && err.to_string().contains("oops"), "{err}");
        assert!(err.is_transient_api_failure());
    }

    #[test]
    fn rejects_hosts_outside_the_quick_namespace_and_url_components() {
        let valid = parse_provision_response(reqwest::StatusCode::OK, OK_BODY, AuthMode::Public).expect("tunnel");
        for hostname in [
            "evil.example",
            "evil.example.com",
            "trycloudflare.com",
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
