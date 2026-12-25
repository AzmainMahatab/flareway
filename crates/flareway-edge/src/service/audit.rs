//! Structured audit events of carrier sessions.

use std::time::Duration;

use flareway_auth::carrier::{CarrierIdentity, CarrierRoute, TokenId};
use tracing::{info, warn};

use crate::carrier::PipeStats;

/// Dedicated tracing target routed into the connector's rotating JSONL audit log.
pub const AUDIT_TARGET: &str = "flareway::audit";

/// Who asked for which carrier route of which tunnel: what every event about that request says.
#[derive(Clone, Copy)]
pub(super) struct CarrierAudit<'a> {
    /// The tunnel's public hostname, since one process may serve several.
    pub tunnel: &'a str,
    pub route: &'a CarrierRoute,
    pub origin: &'a str,
    pub identity: &'a CarrierIdentity,
    pub client_ip: Option<&'a str>,
}

/// How a carrier session ended.
pub(super) struct SessionEnd {
    pub duration: Duration,
    pub stats: PipeStats,
    pub outcome: &'static str,
}

impl CarrierAudit<'_> {
    pub(super) fn denied(&self, reason: &str) {
        warn!(
            target: AUDIT_TARGET,
            event = "carrier_denied",
            tunnel = self.tunnel,
            route = %self.route.label(),
            origin = self.origin,
            sub = %self.identity.sub_label(),
            auth = self.identity.auth.as_str(),
            jti = self.jti(),
            kid = self.kid(),
            client_ip = self.client_ip(),
            reason,
            "carrier request denied"
        );
    }

    pub(super) fn opened(&self, e2e: bool) {
        info!(
            target: AUDIT_TARGET,
            event = "carrier_connect",
            tunnel = self.tunnel,
            route = %self.route.label(),
            origin = self.origin,
            sub = %self.identity.sub_label(),
            auth = self.identity.auth.as_str(),
            jti = self.jti(),
            kid = self.kid(),
            client_ip = self.client_ip(),
            e2e,
            "carrier session opened"
        );
    }

    pub(super) fn closed(&self, e2e: bool, end: &SessionEnd) {
        info!(
            target: AUDIT_TARGET,
            event = "carrier_disconnect",
            tunnel = self.tunnel,
            route = %self.route.label(),
            origin = self.origin,
            sub = %self.identity.sub_label(),
            auth = self.identity.auth.as_str(),
            jti = self.jti(),
            kid = self.kid(),
            client_ip = self.client_ip(),
            e2e,
            duration_ms = u64::try_from(end.duration.as_millis()).unwrap_or(u64::MAX),
            bytes_in = end.stats.bytes_in,
            bytes_out = end.stats.bytes_out,
            outcome = end.outcome,
            "carrier session closed"
        );
    }

    fn jti(&self) -> &str {
        self.identity.jti.as_ref().map_or("-", TokenId::as_str)
    }

    fn kid(&self) -> &str {
        self.identity.kid.as_deref().unwrap_or("-")
    }

    fn client_ip(&self) -> &str {
        self.client_ip.unwrap_or("-")
    }
}
