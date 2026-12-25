//! Which servers a tunnel talks to instead of Cloudflare's.

use flareway_edge::discovery::EdgeEndpoint;
use flareway_edge::quick::QUICK_TUNNEL_API;
use url::Url;

/// Replacements for Cloudflare's servers, such as an outbound gateway or servers a test runs on loopback. Whatever is
/// `None` stays Cloudflare's.
///
/// The readiness check still asks for the tunnel's public URL; skip it where that URL leads nowhere.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CloudflareEndpoints {
    /// The quick tunnel API's full address. It hands out the tunnel's credentials.
    pub quick_api: Option<Url>,
    /// The base of the account API that relay tunnels deploy with. The account token is sent there.
    pub account_api: Option<Url>,
    /// The edge the tunnel connects to.
    pub edge: Option<EdgeEndpoint>,
}

impl CloudflareEndpoints {
    /// Everything at Cloudflare.
    #[must_use]
    pub const fn cloudflare() -> Self {
        Self { quick_api: None, account_api: None, edge: None }
    }

    pub(crate) fn quick_api(&self) -> &str {
        self.quick_api.as_ref().map_or(QUICK_TUNNEL_API, Url::as_str)
    }
}
