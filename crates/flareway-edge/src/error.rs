use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum EdgeError {
    #[error("invalid tunnel configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP/2 error: {0}")]
    Http2(#[from] h2::Error),

    #[error("QUIC connection error: {0}")]
    QuicConnection(#[from] quinn::ConnectionError),

    #[error("QUIC setup error: {0}")]
    QuicConnect(#[from] quinn::ConnectError),

    #[error("QUIC TLS configuration error: {0}")]
    QuicTls(#[from] quinn::crypto::rustls::NoInitialCipherSuite),

    #[error("QUIC protocol violation: {0}")]
    QuicProtocol(&'static str),

    #[error("Cap'n Proto error: {0}")]
    Capnp(#[from] capnp::Error),

    #[error("edge sent text that is not UTF-8: {0}")]
    InvalidText(#[from] std::str::Utf8Error),

    #[error("DNS lookup failed: {0}")]
    Dns(#[from] hickory_resolver::net::NetError),

    #[error("quick tunnel API request failed: {0}")]
    QuickApi(#[from] reqwest::Error),

    #[error("quick tunnel API refused the request (HTTP {status}): {details}")]
    QuickApiRefused { status: reqwest::StatusCode, details: String },

    #[error("invalid quick tunnel: {0}")]
    InvalidQuickTunnel(&'static str),

    #[error("edge discovery returned no addresses")]
    NoEdgeAddresses,

    #[error("edge RPC protocol violation: {0}")]
    RpcProtocol(String),

    #[error("edge RPC call failed: {0}")]
    RpcException(String),

    #[error("edge refused the connection registration: {cause}")]
    Registration { cause: String, retry_after: Option<Duration>, should_retry: bool },

    #[error("already connected to this edge server; trying another address")]
    DuplicateConnection,

    #[error("timed out waiting for {0}")]
    Timeout(&'static str),

    #[error("edge closed the connection before {0}")]
    EdgeClosed(&'static str),
}

impl EdgeError {
    /// Whether reconnecting with the same credentials can succeed. A permanent refusal (for example a quick tunnel
    /// the edge has already garbage-collected) needs new credentials instead.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Registration { should_retry, .. } => *should_retry,
            _ => true,
        }
    }

    /// Whether a failed quick-tunnel API call may succeed if repeated: the request never got an answer, or the
    /// service reported overload or an internal failure. Refusals of the request itself are final.
    #[must_use]
    pub fn is_transient_api_failure(&self) -> bool {
        match self {
            Self::QuickApi(err) => !err.is_builder(),
            Self::QuickApiRefused { status, .. } => is_transient_status(*status),
            _ => false,
        }
    }
}

/// HTTP 429 and 5xx answers mean the service did not handle the request and asks for, or allows, a later retry.
fn is_transient_status(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}
