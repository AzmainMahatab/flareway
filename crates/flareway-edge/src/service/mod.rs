//! Origin services: what an edge stream is proxied to.

mod audit;
mod auth_response;
mod guarded_ingress;
mod http_origin;
mod passkey_login;
mod password_login;
mod sessions;
mod sign_in;
mod tcp_origin;
#[cfg(test)]
mod user_headers;

use std::sync::Arc;
use std::time::Duration;

pub use flareway_protocol::request::Exchange;
use http::{Request, StatusCode};
use tracing::debug;

pub use audit::AUDIT_TARGET;
pub use guarded_ingress::{CarrierGuardConfig, Front, GuardedIngress, PublicOrigin};
pub use http_origin::{HttpOrigin, HttpOriginOptions, OriginTlsConfig, validate_origin_server_name};
pub use passkey_login::{MemoryPasskeyStore, PasskeyStore};
pub use password_login::PasswordOptions;
pub use sessions::SessionRegistry;
pub use sign_in::{EmailOtp, SignIn, SignInOptions};
pub use tcp_origin::TcpOrigin;

pub const SSH_PATH: &str = "/.flareway/ssh";
pub const TCP_PATH_PREFIX: &str = "/.flareway/tcp";
pub const READY_PATH: &str = "/.flareway/ready";

// Why: origins are local services that accept within milliseconds; an unanswered dial (a firewalled or
// blackholed address) must fail the eyeball's request instead of holding its edge stream open indefinitely.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

use crate::transport::{EdgeBody, EdgeResponder};

/// One eyeball request handed to a service, with the handle to answer it on.
pub struct EdgeRequest {
    pub exchange: Exchange,
    pub request: Request<EdgeBody>,
    pub respond: EdgeResponder,
    /// The public hostname of the tunnel it arrived through.
    pub tunnel: Arc<str>,
}

#[derive(Debug, Clone)]
pub enum Service {
    /// Reverse-proxy to a local HTTP server; WebSocket upgrades pass through end to end.
    Http(HttpOrigin),
    /// Terminate the eyeball WebSocket here and carry its binary messages to a TCP service (SSH).
    TcpOverWebSocket(TcpOrigin),
    /// Answer every request with a fixed status.
    Status(StatusCode),
    /// Enforce relay provenance, sign-in and carrier authentication before dispatching to inner ingress.
    Guarded(GuardedIngress),
}

impl Service {
    pub async fn serve(&self, req: EdgeRequest) {
        match self {
            Self::Http(origin) => origin.serve(req).await,
            Self::TcpOverWebSocket(origin) => origin.serve(req).await,
            Self::Status(status) => respond_with_status(req.respond, *status).await,
            Self::Guarded(ingress) => Box::pin(ingress.serve(req)).await,
        }
    }
}

/// Answers with a connector-generated status and no body.
pub(crate) async fn respond_with_status(respond: EdgeResponder, status: StatusCode) {
    if let Err(err) = respond.send_status(status).await {
        debug!(%err, "edge stream closed before the status response");
    }
}
