//! A minimal client for the Cloudflare v4 REST API, scoped to one account.

use reqwest::{Method, RequestBuilder, StatusCode, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;

pub const API_BASE: &str = "https://api.cloudflare.com/client/v4";

// Why: error bodies are only echoed into diagnostics; a runaway HTML error page must not flood the output.
const MAX_ERROR_BODY_CHARS: usize = 300;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("Worker {0} is not tagged as owned by flareway; refusing to modify it")]
    UnmanagedWorker(String),
    #[error("no active zone of this account holds {0}, or the token lacks Zone: Read for it")]
    NoZone(String),
    #[error("{0} already has a DNS record that flareway did not create for this tunnel; refusing to change it")]
    UnmanagedRecord(String),
    #[error("Cloudflare API request failed: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("Cloudflare API {operation} failed (HTTP {status}): {details}")]
    Refused { operation: String, status: StatusCode, details: String },
    #[error("Cloudflare API {operation} returned an unexpected body (HTTP {status}): {excerpt}")]
    UnexpectedBody { operation: String, status: StatusCode, excerpt: String },
}

impl ApiError {
    /// Whether repeating the whole operation may succeed: the request got no answer, or Cloudflare reported
    /// overload (429) or an internal failure (5xx). Ownership and validation refusals are final.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Transport(err) => !err.is_builder(),
            Self::Refused { status, .. } | Self::UnexpectedBody { status, .. } => {
                *status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
            }
            Self::UnmanagedWorker(_) | Self::NoZone(_) | Self::UnmanagedRecord(_) => false,
        }
    }

    /// Whether Cloudflare answered that the token may not do this.
    #[must_use]
    pub fn is_permission_denied(&self) -> bool {
        matches!(self, Self::Refused { status: StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN, .. })
    }
}

/// An account-scoped API token and the account it belongs to.
#[derive(Clone)]
pub struct Credentials {
    pub account_id: String,
    pub api_token: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials").field("account_id", &self.account_id).field("api_token", &"<redacted>").finish()
    }
}

#[derive(Debug, Clone)]
pub struct CloudflareApi {
    http: reqwest::Client,
    credentials: Credentials,
    base: String,
}

#[derive(Deserialize)]
struct Envelope<T> {
    success: bool,
    // Why: GET /workers/workers returns `"errors": null` on success while other endpoints return `[]`.
    #[serde(default)]
    errors: Option<Vec<ApiMessage>>,
    result: Option<T>,
    #[serde(default)]
    result_info: Option<ResultInfo>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
pub(crate) struct ResultInfo {
    pub(crate) page: usize,
    pub(crate) per_page: usize,
    pub(crate) total_count: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Page<T> {
    pub(crate) items: Vec<T>,
    pub(crate) info: Option<ResultInfo>,
}

/// A refusal that a caller expects and handles.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Refusal {
    pub(crate) status: StatusCode,
    /// Cloudflare's own error code.
    pub(crate) code: i64,
}

#[derive(Deserialize)]
struct ApiMessage {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

impl CloudflareApi {
    #[must_use]
    pub fn new(http: reqwest::Client, credentials: Credentials) -> Self {
        Self { http, credentials, base: API_BASE.to_owned() }
    }

    /// Like [`Self::new`] for an API served elsewhere, such as an outbound gateway in front of Cloudflare.
    /// The account token is sent to `base`.
    #[must_use]
    pub fn with_base(http: reqwest::Client, credentials: Credentials, base: &Url) -> Self {
        Self { http, credentials, base: base.as_str().trim_end_matches('/').to_owned() }
    }

    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.credentials.account_id
    }

    /// A request to `/accounts/{account}/{path}`, authenticated.
    pub(crate) fn account_request(&self, method: Method, path: &str) -> RequestBuilder {
        self.request(method, &format!("accounts/{}/{path}", self.credentials.account_id))
    }

    /// A request to `/{path}`, authenticated.
    pub(crate) fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.http.request(method, format!("{}/{path}", self.base)).bearer_auth(&self.credentials.api_token)
    }

    /// Sends a request and unwraps the `{success, errors, result}` envelope.
    pub(crate) async fn send<T: DeserializeOwned>(
        &self,
        operation: &str,
        request: RequestBuilder,
    ) -> Result<T, ApiError> {
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await?;
        parse_envelope(operation, status, &body)
    }

    /// Sends a paginated list request and returns both its items and `result_info`.
    pub(crate) async fn send_page<T: DeserializeOwned>(
        &self,
        operation: &str,
        request: RequestBuilder,
    ) -> Result<Page<T>, ApiError> {
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await?;
        parse_page_envelope(operation, status, &body)
    }

    /// Like [`Self::send`], but the `expected` refusal answers `None`.
    pub(crate) async fn send_optional<T: DeserializeOwned>(
        &self,
        operation: &str,
        request: RequestBuilder,
        expected: Refusal,
    ) -> Result<Option<T>, ApiError> {
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await?;
        parse_optional_envelope(operation, status, &body, expected)
    }

    /// Like [`Self::send`] for operations whose `result` carries nothing we use (it may even be `null`).
    pub(crate) async fn send_unit(&self, operation: &str, request: RequestBuilder) -> Result<(), ApiError> {
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await?;
        parse_success(operation, status, &body)
    }
}

fn parse_success(operation: &str, status: StatusCode, body: &str) -> Result<(), ApiError> {
    let envelope: Envelope<serde::de::IgnoredAny> =
        serde_json::from_str(body).map_err(|_| ApiError::UnexpectedBody {
            operation: operation.to_owned(),
            status,
            excerpt: body.chars().take(MAX_ERROR_BODY_CHARS).collect(),
        })?;
    if envelope.success {
        return Ok(());
    }
    Err(ApiError::Refused {
        operation: operation.to_owned(),
        status,
        details: describe(envelope.errors.as_deref().unwrap_or(&[])),
    })
}

fn parse_envelope<T: DeserializeOwned>(operation: &str, status: StatusCode, body: &str) -> Result<T, ApiError> {
    let envelope: Envelope<T> = serde_json::from_str(body).map_err(|_| ApiError::UnexpectedBody {
        operation: operation.to_owned(),
        status,
        excerpt: body.chars().take(MAX_ERROR_BODY_CHARS).collect(),
    })?;
    match envelope.result {
        Some(result) if envelope.success => Ok(result),
        _ => Err(ApiError::Refused {
            operation: operation.to_owned(),
            status,
            details: describe(envelope.errors.as_deref().unwrap_or(&[])),
        }),
    }
}

fn parse_page_envelope<T: DeserializeOwned>(
    operation: &str,
    status: StatusCode,
    body: &str,
) -> Result<Page<T>, ApiError> {
    let envelope: Envelope<Vec<T>> = serde_json::from_str(body).map_err(|_| ApiError::UnexpectedBody {
        operation: operation.to_owned(),
        status,
        excerpt: body.chars().take(MAX_ERROR_BODY_CHARS).collect(),
    })?;
    match envelope.result {
        Some(items) if envelope.success => Ok(Page { items, info: envelope.result_info }),
        _ => Err(ApiError::Refused {
            operation: operation.to_owned(),
            status,
            details: describe(envelope.errors.as_deref().unwrap_or(&[])),
        }),
    }
}

fn parse_optional_envelope<T: DeserializeOwned>(
    operation: &str,
    status: StatusCode,
    body: &str,
    expected: Refusal,
) -> Result<Option<T>, ApiError> {
    let envelope: Envelope<T> = serde_json::from_str(body).map_err(|_| ApiError::UnexpectedBody {
        operation: operation.to_owned(),
        status,
        excerpt: body.chars().take(MAX_ERROR_BODY_CHARS).collect(),
    })?;
    if envelope.success {
        return envelope.result.map(Some).ok_or_else(|| ApiError::Refused {
            operation: operation.to_owned(),
            status,
            details: describe(envelope.errors.as_deref().unwrap_or(&[])),
        });
    }
    let errors = envelope.errors.as_deref().unwrap_or(&[]);
    if status == expected.status && errors.iter().any(|e| e.code == expected.code) {
        return Ok(None);
    }
    Err(ApiError::Refused { operation: operation.to_owned(), status, details: describe(errors) })
}

fn describe(errors: &[ApiMessage]) -> String {
    if errors.is_empty() {
        return "no error details".to_owned();
    }
    errors.iter().map(|e| format!("{} ({})", e.message, e.code)).collect::<Vec<_>>().join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize, PartialEq)]
    struct Subdomain {
        subdomain: String,
    }

    #[test]
    fn unwraps_a_successful_envelope() {
        let body = r#"{"success":true,"errors":[],"messages":[],"result":{"subdomain":"alice"}}"#;
        let parsed: Subdomain = parse_envelope("get subdomain", StatusCode::OK, body).expect("success");
        assert_eq!(parsed, Subdomain { subdomain: "alice".into() });
    }

    #[test]
    fn unwraps_paginated_envelope_with_null_errors() {
        let body = r#"{"success":true,"errors":null,"messages":[],"result":[{"subdomain":"alice"}],"result_info":{"page":1,"per_page":100,"count":1,"total_count":1}}"#;
        let page: Page<Subdomain> = parse_page_envelope("list", StatusCode::OK, body).expect("page");
        assert_eq!(
            page,
            Page {
                items: vec![Subdomain { subdomain: "alice".into() }],
                info: Some(ResultInfo { page: 1, per_page: 100, total_count: 1 }),
            }
        );
    }

    #[test]
    fn optional_envelope_treats_only_the_expected_refusal_as_absent() {
        let expected = Refusal { status: StatusCode::NOT_FOUND, code: 10007 };
        let absent = r#"{"success":false,"errors":[{"code":10007,"message":"not found"}],"result":null}"#;
        assert_eq!(
            parse_optional_envelope::<Subdomain>("get", StatusCode::NOT_FOUND, absent, expected).expect("ok"),
            None
        );
        let wrong_route = r#"{"success":false,"errors":[{"code":7003,"message":"Could not route"}],"result":null}"#;
        assert!(parse_optional_envelope::<Subdomain>("get", StatusCode::NOT_FOUND, wrong_route, expected).is_err());
        let forbidden = r#"{"success":false,"errors":[{"code":10007,"message":"forbidden"}],"result":null}"#;
        assert!(parse_optional_envelope::<Subdomain>("get", StatusCode::FORBIDDEN, forbidden, expected).is_err());
    }

    #[test]
    fn reports_api_errors_with_codes() {
        let body = r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],"result":null}"#;
        let err = parse_envelope::<Subdomain>("get subdomain", StatusCode::FORBIDDEN, body).expect_err("refused");
        let text = err.to_string();
        assert!(
            text.contains("get subdomain") && text.contains("403") && text.contains("Authentication error (10000)"),
            "{text}"
        );
    }

    #[test]
    fn reports_non_json_bodies() {
        let err = parse_envelope::<Subdomain>("upload", StatusCode::BAD_GATEWAY, "<html>bad gateway</html>")
            .expect_err("bad");
        assert!(matches!(err, ApiError::UnexpectedBody { .. }), "{err}");
        assert!(err.is_transient());
    }

    #[test]
    fn only_overload_and_service_failures_are_transient() {
        let body = r#"{"success":false,"errors":[{"code":10013,"message":"try again"}],"result":null}"#;
        for (status, transient) in [
            (StatusCode::TOO_MANY_REQUESTS, true),
            (StatusCode::SERVICE_UNAVAILABLE, true),
            (StatusCode::FORBIDDEN, false),
            (StatusCode::NOT_FOUND, false),
            (StatusCode::BAD_REQUEST, false),
        ] {
            let err = parse_success("deploy", status, body).expect_err("refused");
            assert_eq!(err.is_transient(), transient, "{status}");
        }
        assert!(!ApiError::UnmanagedWorker("box".into()).is_transient());
    }

    #[test]
    fn accepts_success_with_a_null_result() {
        let body = r#"{"success":true,"errors":[],"messages":[],"result":null}"#;
        parse_success("delete", StatusCode::OK, body).expect("success");
        let refused = r#"{"success":false,"errors":[{"code":10007,"message":"not found"}],"result":null}"#;
        assert!(parse_success("delete", StatusCode::NOT_FOUND, refused).is_err());
    }

    #[test]
    fn debug_redacts_the_token() {
        let creds = Credentials { account_id: "acct".into(), api_token: "secret-token".into() };
        let shown = format!("{creds:?}");
        assert!(!shown.contains("secret-token"), "{shown}");
    }
}
