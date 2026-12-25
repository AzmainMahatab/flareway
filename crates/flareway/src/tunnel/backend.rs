//! The kinds of tunnel behind a fixed address, and how one is obtained.

use flareway_auth::Secret;
use flareway_edge::ProtocolError;
use flareway_edge::credentials::TunnelCredentials;
use flareway_edge::quick::{AuthMode, QuickTunnel};
use flareway_relay::api::ApiError;
use flareway_relay::named_tunnel::tunnel_name;
use flareway_relay::worker::{Relay, RelayTarget, WorkerName};
use flareway_relay::zone::ZoneHostname;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::relay::{CredentialStore, RelayCheckpoint, TunnelNetwork};
use crate::error::{Error, Result};
use crate::transport::EdgeTransport;
use crate::{retry, session};

/// How the fixed address reaches the connector.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RelayBackend {
    /// [`Self::Vpc`] where the account token allows it and no email login is configured, otherwise [`Self::Relay`]. Where
    /// the network blocks port 7844, [`Self::DurableObject`] until the next start.
    #[default]
    Auto,
    /// A permanent tunnel of the account, bound to the Worker through Workers VPC. Besides `Workers Scripts: Edit`,
    /// the account token needs `Cloudflare Tunnel: Edit` and `Connectivity Directory: Admin`.
    Vpc,
    /// A quick tunnel at `trycloudflare.com`, replaced whenever it expires. `Workers Scripts: Edit` is enough.
    Relay,
    /// A permanent tunnel of the account at this hostname in one of its zones, without a Worker. The account token
    /// needs `Cloudflare Tunnel: Edit`, and `Zone: Read` and `DNS: Edit` for that zone.
    Zone(ZoneHostname),
    /// No tunnel: a Durable Object of the Worker joins clients and connector over port 443, for networks that block port
    /// 7844. Everything but email login works, and SSH and TCP clients must be flareway. `Workers Scripts: Edit` is
    /// enough.
    DurableObject,
}

/// What is behind a relay Worker, with what it takes to serve it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendTunnel {
    Quick(QuickTunnel),
    /// A permanent tunnel of the account, reached through Workers VPC or a DNS record.
    Named(TunnelCredentials),
    // Why braces: a unit variant cannot be flattened into the saved checkpoint.
    /// The Worker's own Durable Object instead of a tunnel.
    DurableObject {},
}

impl BackendTunnel {
    /// Checks a tunnel that was read from storage.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        match self {
            Self::Quick(quick) => quick.validate(),
            Self::Named(credentials) => credentials.validate(),
            Self::DurableObject {} => Ok(()),
        }
    }

    /// The host the login broker sends browsers back to; a tunnel without one cannot offer email login.
    #[must_use]
    pub fn login_host(&self) -> Option<&str> {
        match self {
            Self::Quick(quick) => Some(&quick.hostname),
            Self::Named(_) | Self::DurableObject {} => None,
        }
    }

    pub(super) fn target(&self) -> RelayTarget {
        match self {
            Self::Quick(quick) => RelayTarget::Url(quick.url()),
            Self::Named(credentials) => RelayTarget::Vpc(credentials.tunnel_id),
            Self::DurableObject {} => RelayTarget::DurableObject,
        }
    }
}

/// The hostname of a quick tunnel or the ID of a permanent one.
impl std::fmt::Display for BackendTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Quick(quick) => f.write_str(&quick.hostname),
            Self::Named(credentials) => credentials.tunnel_id.fmt(f),
            Self::DurableObject {} => f.write_str("durable object"),
        }
    }
}

/// A tunnel to serve, together with the rest of the saved checkpoint.
pub(super) struct Acquired {
    pub(super) checkpoint: RelayCheckpoint,
    /// Whether the tunnel comes from an earlier run, so that a refusal means it no longer exists.
    pub(super) reused: bool,
}

/// Provisions the tunnels of one relay Worker.
pub(super) struct TunnelSource<N> {
    pub(super) network: N,
    pub(super) relay: Relay,
    pub(super) name: WorkerName,
    pub(super) mode: AuthMode,
    pub(super) backend: RelayBackend,
}

impl<N: TunnelNetwork> TunnelSource<N> {
    pub(super) fn new(
        network: N,
        relay: Relay,
        name: WorkerName,
        mode: AuthMode,
        requested: RelayBackend,
    ) -> Result<Self> {
        // Why: the login broker only sends browsers back to a trycloudflare.com host, which a permanent tunnel lacks.
        let backend = match (requested, mode) {
            (RelayBackend::Vpc | RelayBackend::Zone(_) | RelayBackend::DurableObject, AuthMode::Otp) => {
                return Err(Error::InvalidConfig(
                    "email login needs a quick tunnel: use the relay or auto backend, or sign in with a password or \
                     passkey"
                        .into(),
                ));
            }
            (RelayBackend::Auto, AuthMode::Otp) => RelayBackend::Relay,
            (requested, _) => requested,
        };
        Ok(Self { network, relay, name, mode, backend })
    }

    /// Changes to the Durable Object if this network blocks the port that every tunnel needs.
    ///
    /// Intention: called only after the account API answered, which shows that the network is up and lets HTTPS out.
    pub(super) async fn leave_blocked_port(&mut self, transport: EdgeTransport) -> Result<()> {
        if self.network.edge_answers(transport).await? {
            return Ok(());
        }
        if self.mode == AuthMode::Otp {
            return Err(Error::InvalidConfig(
                "this network blocks Cloudflare's tunnel port 7844, and email login does not work without it: sign in with \
                 a password or passkey, or open the port"
                    .into(),
            ));
        }
        warn!(
            "this network blocks Cloudflare's tunnel port 7844; using the do-relay backend over port 443 until the next \
             start. SSH and TCP clients must be flareway"
        );
        self.backend = RelayBackend::DurableObject;
        Ok(())
    }

    /// Loads the saved tunnel, or provisions one if none is saved or the saved one does not fit this run.
    pub(super) async fn acquire(&self, store: &dyn CredentialStore, stop: &CancellationToken) -> Result<Acquired> {
        let saved = store.load()?;
        let reusable = |fits: fn(&BackendTunnel, AuthMode) -> bool| {
            saved.clone().filter(|checkpoint| fits(&checkpoint.tunnel, self.mode))
        };
        if self.backend == RelayBackend::DurableObject {
            return match reusable(|tunnel, _| matches!(tunnel, BackendTunnel::DurableObject {})) {
                Some(checkpoint) => Ok(Acquired::reused(checkpoint)),
                None => Acquired::fresh(BackendTunnel::DurableObject {}, saved, store),
            };
        }
        if self.backend != RelayBackend::Relay {
            if let Some(checkpoint) = reusable(|tunnel, _| matches!(tunnel, BackendTunnel::Named(_))) {
                return Ok(Acquired::reused(checkpoint));
            }
            match session::unless_cancelled(stop, self.first_named()).await {
                Ok(tunnel) => return Acquired::fresh(tunnel.ok_or(Error::Cancelled)?, saved, store),
                Err(err) if self.may_fall_back(&err) => warn!(%err, "{FALLING_BACK}"),
                Err(err) => return Err(err),
            }
        }
        if let Some(checkpoint) =
            reusable(|tunnel, mode| matches!(tunnel, BackendTunnel::Quick(quick) if quick.auth_mode == mode))
        {
            return Ok(Acquired::reused(checkpoint));
        }
        Acquired::fresh(self.quick(stop).await?.ok_or(Error::Cancelled)?, saved, store)
    }

    /// Provisions a successor for a tunnel the edge refused permanently, or returns `None` if `stop` fires first.
    pub(super) async fn replace(
        &self,
        refused: &BackendTunnel,
        stop: &CancellationToken,
    ) -> Result<Option<BackendTunnel>> {
        match refused {
            BackendTunnel::Quick(_) => self.quick(stop).await,
            // The Worker is gone; the same kind of relay is deployed again.
            BackendTunnel::DurableObject {} => Ok(Some(BackendTunnel::DurableObject {})),
            BackendTunnel::Named(refused) => {
                session::unless_cancelled(stop, async {
                    // Why: two connectors that replaced each other's tunnel would never stop doing so.
                    let current = retry::transient("looking up the tunnel", ApiError::is_transient, || {
                        self.relay.find_tunnel(&self.name)
                    });
                    if current.await?.is_some_and(|id| id != refused.tunnel_id) {
                        return Err(Error::TunnelTakenOver { name: self.name.to_string() });
                    }
                    self.named().await
                })
                .await
            }
        }
    }

    /// Provisions a quick tunnel in place of a permanent one that the Worker could not be bound to, if `refusal` and
    /// the chosen backend allow that. `Ok(None)` means that `stop` fired first.
    pub(super) async fn fall_back(
        &self,
        unbound: &RelayCheckpoint,
        refusal: Error,
        stop: &CancellationToken,
    ) -> Result<Option<BackendTunnel>> {
        let BackendTunnel::Named(credentials) = &unbound.tunnel else { return Err(refusal) };
        if unbound.is_deployed() || !self.may_fall_back(&refusal) {
            return Err(refusal);
        }
        warn!(err = %refusal, "{FALLING_BACK}");
        if let Err(err) = self.relay.delete_tunnel(credentials.tunnel_id).await {
            warn!(%err, tunnel = tunnel_name(&self.name), "the unused tunnel could not be deleted; cleanup removes it");
        }
        self.quick(stop).await
    }

    fn may_fall_back(&self, err: &Error) -> bool {
        self.backend == RelayBackend::Auto
            && matches!(err, Error::VpcAccess(err) | Error::Relay(err)
                if matches!(err, ApiError::Refused { .. }) && !err.is_transient())
    }

    /// Names the permissions that the chosen backend needs, if `err` is about them.
    fn access_error(&self, err: ApiError) -> Error {
        match self.backend {
            RelayBackend::Zone(_) => zone_error(err),
            _ if !err.is_permission_denied() => Error::Relay(err),
            RelayBackend::Auto | RelayBackend::Vpc | RelayBackend::Relay | RelayBackend::DurableObject => {
                Error::VpcAccess(err)
            }
        }
    }

    async fn quick(&self, stop: &CancellationToken) -> Result<Option<BackendTunnel>> {
        let quick = session::unless_cancelled(stop, self.network.provision(self.mode)).await?;
        if let Some(quick) = &quick {
            info!(hostname = %quick.hostname, "quick tunnel provisioned");
        }
        Ok(quick.map(BackendTunnel::Quick))
    }

    async fn first_named(&self) -> Result<BackendTunnel> {
        if matches!(self.backend, RelayBackend::Zone(_)) {
            return self.named().await;
        }
        retry::transient("checking access to Workers VPC", ApiError::is_transient, || self.relay.check_vpc_access())
            .await
            .map_err(|err| self.access_error(err))?;
        self.named().await
    }

    /// Creates the account's tunnel for this Worker. One that already exists is deleted first, because only the
    /// connector that created it knows its secret.
    async fn named(&self) -> Result<BackendTunnel> {
        let secret = Secret::random()?;
        let secret = secret.expose().as_bytes();
        let created = retry::transient("creating the tunnel", ApiError::is_transient, || async {
            if let Some(stale) = self.relay.find_tunnel(&self.name).await? {
                self.relay.delete_tunnel(stale).await?;
            }
            self.relay.create_tunnel(&self.name, secret).await
        })
        .await
        .map_err(|err| self.access_error(err))?;
        info!(tunnel = tunnel_name(&self.name), id = %created.id, "tunnel created");
        Ok(BackendTunnel::Named(TunnelCredentials {
            account_tag: created.account_tag,
            tunnel_id: created.id,
            secret: secret.to_vec(),
        }))
    }
}

const FALLING_BACK: &str = "the vpc backend is not available; using the relay backend with a quick tunnel instead";

pub(super) fn zone_error(err: ApiError) -> Error {
    if err.is_permission_denied() { Error::ZoneAccess(err) } else { Error::Relay(err) }
}

impl Acquired {
    fn reused(checkpoint: RelayCheckpoint) -> Self {
        info!(tunnel = %checkpoint.tunnel, "reusing the saved tunnel");
        Self { checkpoint, reused: true }
    }

    fn fresh(tunnel: BackendTunnel, saved: Option<RelayCheckpoint>, store: &dyn CredentialStore) -> Result<Self> {
        let checkpoint = match saved {
            Some(saved) => saved.with_tunnel(tunnel),
            None => RelayCheckpoint::new(tunnel),
        };
        store.save(&checkpoint)?;
        Ok(Self { checkpoint, reused: false })
    }
}
