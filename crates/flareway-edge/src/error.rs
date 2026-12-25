use flareway_protocol::ProtocolError;

#[derive(Debug, thiserror::Error)]
pub enum EdgeError {
    #[error("invalid tunnel configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error("QUIC connection error: {0}")]
    QuicConnection(#[from] quinn::ConnectionError),

    #[error("QUIC setup error: {0}")]
    QuicConnect(#[from] quinn::ConnectError),

    #[error("QUIC TLS configuration error: {0}")]
    QuicTls(#[from] quinn::crypto::rustls::NoInitialCipherSuite),

    #[error("invalid edge root certificate: {0}")]
    EdgeRoot(#[from] rustls::Error),

    #[error("DNS lookup failed: {0}")]
    Dns(#[from] hickory_resolver::net::NetError),

    #[error("quick tunnel API request failed: {0}")]
    QuickApi(#[from] reqwest::Error),

    #[error("cannot verify HTTPS origins: {0}")]
    OriginTrust(#[source] flareway_auth::AuthError),

    #[error("edge discovery returned no addresses")]
    NoEdgeAddresses,

    #[error("timed out waiting for {0}")]
    Timeout(&'static str),

    #[error("another connector took over this address")]
    Replaced,

    #[error("the relay Worker no longer exists")]
    RelayGone,
}

impl EdgeError {
    /// Whether reconnecting with the same credentials can succeed; see [`ProtocolError::is_retryable`].
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Protocol(err) => err.is_retryable(),
            Self::Replaced | Self::RelayGone => false,
            _ => true,
        }
    }

    /// Whether a failed quick-tunnel API call may succeed if repeated: the request never got an answer, or the
    /// service reported overload or an internal failure. Refusals of the request itself are final.
    #[must_use]
    pub fn is_transient_api_failure(&self) -> bool {
        match self {
            Self::QuickApi(err) => !err.is_builder(),
            Self::Protocol(err) => err.is_transient_api_failure(),
            _ => false,
        }
    }
}
