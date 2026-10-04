//! Origin services: what an edge stream is proxied to.

mod guarded_ingress;
mod http_origin;
mod tcp_origin;

use bytes::Bytes;
use h2::RecvStream;
use h2::server::SendResponse;
use http::{Request, StatusCode};
use tracing::debug;

pub use guarded_ingress::{EmailOtp, GuardedIngress};
pub use http_origin::HttpOrigin;
pub use tcp_origin::TcpOrigin;

pub const SSH_PATH: &str = "/.flareway/ssh";
pub const READY_PATH: &str = "/.flareway/ready";

use crate::headers::connector_response;

/// Whether the eyeball asked for a plain HTTP exchange or a WebSocket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exchange {
    Http,
    WebSocket,
}

/// One eyeball request handed to a service, with the handle to answer it on.
pub struct EdgeRequest {
    pub exchange: Exchange,
    pub request: Request<RecvStream>,
    pub respond: SendResponse<Bytes>,
}

#[derive(Debug, Clone)]
pub enum Service {
    /// Reverse-proxy to a local HTTP server; WebSocket upgrades pass through end to end.
    Http(HttpOrigin),
    /// Terminate the eyeball WebSocket here and carry its binary messages to a TCP service (SSH).
    TcpOverWebSocket(TcpOrigin),
    /// Answer every request with a fixed status.
    Status(StatusCode),
    /// Enforce relay provenance and optional email authentication before dispatching to inner ingress.
    Guarded(GuardedIngress),
}

impl Service {
    pub async fn serve(&self, req: EdgeRequest) {
        match self {
            Self::Http(origin) => origin.serve(req).await,
            Self::TcpOverWebSocket(origin) => origin.serve(req).await,
            Self::Status(status) => respond_with_status(req.respond, *status),
            Self::Guarded(ingress) => Box::pin(ingress.serve(req)).await,
        }
    }
}

/// Answers with a connector-generated status and no body.
pub(crate) fn respond_with_status(mut respond: SendResponse<Bytes>, status: StatusCode) {
    if let Err(err) = respond.send_response(connector_response(status), true) {
        debug!(%err, "edge stream closed before the status response");
    }
}
