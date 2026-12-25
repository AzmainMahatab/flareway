//! Typed errors returned by the `flareway` library.

use std::time::Duration;

use flareway_auth::AuthError;
use flareway_edge::EdgeError;
use flareway_edge::carrier::CarrierError;
use flareway_edge::ingress::InvalidPathPrefix;

use crate::login::LoginError;
use crate::origin::OriginAddrError;

/// Convenience result alias using [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Typed error for high-level `flareway` tunnel and carrier operations.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    InvalidConfig(String),
    #[error(transparent)]
    OriginAddr(#[from] OriginAddrError),
    #[error(transparent)]
    PathPrefix(#[from] InvalidPathPrefix),
    #[error(transparent)]
    Edge(#[from] EdgeError),
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error(transparent)]
    Carrier(#[from] CarrierError),
    #[cfg(feature = "relay")]
    #[error(transparent)]
    Relay(#[from] flareway_relay::api::ApiError),
    #[cfg(feature = "relay")]
    #[error(transparent)]
    WorkerName(#[from] flareway_relay::worker::InvalidWorkerName),
    #[error("HTTP request failed: {0}")]
    HttpClient(#[from] reqwest::Error),
    #[error("DNS lookup failed: {0}")]
    Dns(#[from] hickory_resolver::net::NetError),
    #[error("https://{host} did not reach this connector within {}s (last: {last})", deadline.as_secs())]
    ReadyTimeout { host: String, deadline: Duration, last: String },
    #[error("operation cancelled before tunnel became ready")]
    Cancelled,
    #[error("credential store failed: {0}")]
    StateStore(String),
    #[cfg(feature = "relay")]
    #[error(
        "the vpc backend needs an account token with Cloudflare Tunnel: Edit and Connectivity Directory: Admin: {0}"
    )]
    VpcAccess(#[source] flareway_relay::api::ApiError),
    #[cfg(feature = "relay")]
    #[error(
        "the zone backend needs an account token with Cloudflare Tunnel: Edit, and Zone: Read and DNS: Edit for the \
         hostname's zone: {0}"
    )]
    ZoneAccess(#[source] flareway_relay::api::ApiError),
    #[cfg(feature = "relay")]
    #[error(transparent)]
    ZoneHostname(#[from] flareway_relay::zone::InvalidHostname),
    #[cfg(feature = "relay")]
    #[error(
        "another connector created a new tunnel for {name}; stop that one, or clean {name} up before starting again"
    )]
    TunnelTakenOver { name: String },
    #[cfg(feature = "relay")]
    #[error("live access policy updates need a relay tunnel started with an access policy or carrier email rules")]
    AccessPolicyNotEnabled,
    #[cfg(feature = "relay")]
    #[error("the connector enforces the new access policy, but updating the relay Worker failed: {source}")]
    PolicyRedeploy { source: Box<Self> },
    #[cfg(feature = "relay")]
    #[error("the tunnel is stopping or has stopped")]
    TunnelStopped,
    #[error(transparent)]
    Login(#[from] LoginError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
