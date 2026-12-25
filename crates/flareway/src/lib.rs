//! Embeddable Cloudflare Tunnel connector, fixed `workers.dev` relay, and Noise-encrypted TCP carrier SDK.
//!
//! `flareway` wraps [`flareway_edge`], [`flareway_auth`], and (when the default `relay` feature is enabled)
//! [`flareway_relay`] behind a typed, CLI-free async API. It installs no global log subscriber (emitters use
//! `tracing` only) and registers no OS signal handlers (shutdown is driven by a caller-owned
//! [`tokio_util::sync::CancellationToken`]).
//!
//! # Quick tunnel example
//! ```no_run
//! # async fn example() -> flareway::Result<()> {
//! let shutdown = tokio_util::sync::CancellationToken::new();
//! let tunnel = flareway::quick()
//!     .http("/", "127.0.0.1:8080")?
//!     .tcp("pg", "127.0.0.1:5432")?
//!     .e2e_ephemeral()
//!     .start(shutdown.clone())
//!     .await?;
//! let _url = tunnel.url();
//! tunnel.shutdown().await?;
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod carrier;
pub mod endpoints;
pub mod error;
pub mod health;
pub mod login;
pub mod origin;
pub mod ready;
pub mod retry;
pub mod session;
pub mod target;
pub mod transport;
pub mod tunnel;
#[cfg(feature = "relay")]
pub mod workers;

pub use flareway_auth as auth;
pub use flareway_edge as edge;
#[cfg(feature = "relay")]
pub use flareway_relay as relay;

pub use carrier::{CarrierConnection, CarrierDialer, TcpForwarder, TcpForwarderBuilder};
pub use endpoints::CloudflareEndpoints;
pub use error::{Error, Result};
pub use flareway_auth::flow::LoginLifetime;
pub use flareway_auth::passkey::{PasskeyBook, PasskeyId, passkey_invitation_url};
pub use flareway_auth::password::{PasswordAccounts, PasswordHash};
pub use flareway_edge::carrier::CarrierStream;
pub use flareway_edge::service::{AUDIT_TARGET, MemoryPasskeyStore, PasskeyStore, PasswordOptions};
pub use health::{
    ActiveProtocol, ConnectionState, ConnectionStatus, HealthHandle, HealthMeta, HealthMode, HealthPhase,
    HealthSnapshot, HealthTracker, ProtocolSummary,
};
pub use login::{BrowserLogin, LoginError, LoginToken, TokenSource, TokenStore, TokenStoreError};
pub use origin::{HttpOriginTarget, HttpRoute, OriginAddr, OriginAddrError, RouteSet, TcpName, TcpRoute};
pub use ready::{Lookup, READY_DEADLINE, wait_until_ready};
pub use target::{CarrierTarget, ForwardTarget};
pub use transport::EdgeTransport;
#[cfg(feature = "relay")]
pub use tunnel::{
    BackendTunnel, CredentialStore, MemoryCredentialStore, RelayAuth, RelayBackend, RelayCheckpoint, RelayTunnelBuilder,
};
pub use tunnel::{QuickTunnelBuilder, TunnelHandle, default_http_client};
#[cfg(feature = "relay")]
pub use workers::{
    Cleanup, DeployedWorker, OwnershipCheck, WorkerName, ZoneHostname, cleanup_worker, cleanup_zone, list_workers,
};

/// Starts building an account-free quick tunnel (`https://<random>.trycloudflare.com`).
#[must_use]
pub const fn quick() -> QuickTunnelBuilder {
    QuickTunnelBuilder::new()
}

/// Starts building a fixed `https://<name>.<account>.workers.dev` relay tunnel.
#[cfg(feature = "relay")]
pub fn relay_tunnel(credentials: flareway_relay::api::Credentials, name: &str) -> Result<RelayTunnelBuilder> {
    RelayTunnelBuilder::new(credentials, name)
}

/// Starts building a carrier WebSocket client from `HOST` (implies `/.flareway/ssh`) or a full `https://` URL.
pub fn carrier(target: &str) -> Result<CarrierDialer> {
    CarrierDialer::parse(target)
}

/// Starts building a local TCP forwarder from `HOST/NAME` or a full `https://` carrier URL.
pub fn forward(target: &str) -> Result<TcpForwarderBuilder> {
    TcpForwarderBuilder::parse(target)
}
