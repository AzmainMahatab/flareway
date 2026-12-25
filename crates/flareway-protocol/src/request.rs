//! What the edge wants from a stream it opens, decided by its internal request headers
//! (`cloudflared` `connection/http2.go` `determineHTTP2Type`).

use http::HeaderMap;

pub const INTERNAL_UPGRADE: &str = "cf-cloudflared-proxy-connection-upgrade";
pub const INTERNAL_TCP_PROXY_SRC: &str = "cf-cloudflared-proxy-src";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    /// Cap'n Proto RPC with the edge; the first stream on every connection.
    Control,
    /// A remotely managed configuration push (JSON).
    ConfigurationUpdate,
    /// An eyeball WebSocket, also the carrier for TCP-over-WebSocket services such as SSH.
    WebSocket,
    /// A raw TCP flow from the account's private network: a Workers VPC binding or a WARP client.
    Tcp,
    /// An ordinary HTTP request.
    Http,
}

/// Whether the eyeball asked for a plain HTTP exchange or a WebSocket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exchange {
    Http,
    WebSocket,
}

#[must_use]
pub fn classify(headers: &HeaderMap) -> StreamKind {
    let upgrade = headers.get(INTERNAL_UPGRADE).map(http::HeaderValue::as_bytes);
    match upgrade {
        Some(b"update-configuration") => StreamKind::ConfigurationUpdate,
        Some(b"websocket") => StreamKind::WebSocket,
        _ if headers.get(INTERNAL_TCP_PROXY_SRC).is_some_and(|v| !v.is_empty()) => StreamKind::Tcp,
        Some(b"control-stream") => StreamKind::Control,
        _ => StreamKind::Http,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn with(name: &'static str, value: &'static str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(name, HeaderValue::from_static(value));
        h
    }

    #[test]
    fn classifies_by_internal_headers() {
        assert_eq!(classify(&with(INTERNAL_UPGRADE, "control-stream")), StreamKind::Control);
        assert_eq!(classify(&with(INTERNAL_UPGRADE, "update-configuration")), StreamKind::ConfigurationUpdate);
        assert_eq!(classify(&with(INTERNAL_UPGRADE, "websocket")), StreamKind::WebSocket);
        assert_eq!(classify(&with(INTERNAL_TCP_PROXY_SRC, "warp")), StreamKind::Tcp);
        assert_eq!(classify(&HeaderMap::new()), StreamKind::Http);
    }

    #[test]
    fn tcp_source_outranks_the_control_stream_marker() {
        let mut h = with(INTERNAL_UPGRADE, "control-stream");
        h.insert(INTERNAL_TCP_PROXY_SRC, HeaderValue::from_static("warp"));
        assert_eq!(classify(&h), StreamKind::Tcp);
    }
}
