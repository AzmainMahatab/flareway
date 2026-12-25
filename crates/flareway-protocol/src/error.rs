use std::time::Duration;

use http::StatusCode;

#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP/2 error: {0}")]
    Http2(#[from] h2::Error),

    #[error("QUIC protocol violation: {0}")]
    QuicProtocol(&'static str),

    #[error("Cap'n Proto error: {0}")]
    Capnp(#[from] capnp::Error),

    #[error("edge sent text that is not UTF-8: {0}")]
    InvalidText(#[from] std::str::Utf8Error),

    #[error("quick tunnel API refused the request (HTTP {status}): {details}")]
    QuickApiRefused { status: StatusCode, details: String },

    #[error("invalid quick tunnel: {0}")]
    InvalidQuickTunnel(&'static str),
    #[error("tunnel credentials must name an account, a tunnel and a secret")]
    IncompleteCredentials,

    #[error("edge RPC protocol violation: {0}")]
    RpcProtocol(String),

    #[error("edge RPC call failed: {0}")]
    RpcException(String),

    #[error("edge refused the connection registration: {cause}")]
    Registration { cause: String, retry_after: Option<Duration>, should_retry: bool },

    #[error("already connected to this edge server; trying another address")]
    DuplicateConnection,

    #[error("edge closed the connection before {0}")]
    EdgeClosed(&'static str),
}

impl ProtocolError {
    /// Whether reconnecting with the same credentials can succeed. A permanent refusal (for example a quick tunnel
    /// the edge has already garbage-collected) needs new credentials instead.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Registration { should_retry, .. } => *should_retry,
            _ => true,
        }
    }

    /// Whether the quick-tunnel service reported overload or an internal failure, so the same call may succeed later.
    /// Refusals of the request itself are final.
    #[must_use]
    pub fn is_transient_api_failure(&self) -> bool {
        match self {
            Self::QuickApiRefused { status, .. } => {
                *status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
            }
            _ => false,
        }
    }
}
