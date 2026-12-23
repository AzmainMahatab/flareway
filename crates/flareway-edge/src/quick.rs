//! Asks the quick tunnel API for a tunnel over HTTPS.

pub use flareway_protocol::quick::{AuthMode, QUICK_TUNNEL_API, QuickTunnel};
use flareway_protocol::quick::{parse_provision_response, provision_request};

use crate::EdgeError;

/// Asks the quick tunnel API for a new tunnel.
pub async fn provision(http: &reqwest::Client, auth_mode: AuthMode) -> Result<QuickTunnel, EdgeError> {
    let response = http.post(QUICK_TUNNEL_API).json(&provision_request(auth_mode)).send().await?;
    let status = response.status();
    let body = response.text().await?;
    Ok(parse_provision_response(status, &body, auth_mode)?)
}
