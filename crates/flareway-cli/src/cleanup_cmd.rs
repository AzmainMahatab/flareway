use clap::Args;
use flareway::{Cleanup, Error, OwnershipCheck, WorkerName, ZoneHostname};
use tracing::{info, warn};

use crate::account::AccountArgs;
use crate::state::StateStore;
use crate::{http_client, platform};

#[derive(Args)]
pub struct CleanupArgs {
    /// Exact name of the flareway-owned relay Worker to delete, together with its permanent tunnel.
    #[arg(long)]
    name: WorkerName,
    /// Hostname whose DNS record flareway created for this tunnel. Only needed if the saved state is lost.
    #[arg(long, value_name = "FQDN")]
    hostname: Option<ZoneHostname>,
    #[command(flatten)]
    account: AccountArgs,
}

pub async fn run(args: CleanupArgs) -> anyhow::Result<()> {
    let store = StateStore::open(&platform::state_root()?, args.account.account_id, &args.name)?;
    let credentials = args.account.load()?;
    let hostname = args.hostname.or_else(|| saved_hostname(&store));
    let http = http_client()?;
    // Why: retain local credentials when Cloudflare refuses deletion, so a failed cleanup can be retried.
    let record_or_tunnel_deleted = match &hostname {
        Some(hostname) => {
            let cleanup = flareway::cleanup_zone(http.clone(), credentials.clone(), &args.name, hostname).await?;
            info!(%hostname, "the DNS record of this tunnel is gone");
            cleanup == Cleanup::Deleted
        }
        None => false,
    };
    let worker_deleted = match flareway::cleanup_worker(http, credentials, &args.name, OwnershipCheck::RequireTag).await
    {
        Ok(cleanup) => cleanup == Cleanup::Deleted,
        // Why: the zone backend needs no access to Workers, and created none.
        Err(Error::Relay(err)) if hostname.is_some() && err.is_permission_denied() => {
            warn!(%err, worker = %args.name, "the token cannot see Workers; one with this name would be kept");
            false
        }
        Err(err) => return Err(err.into()),
    };
    store.remove()?;
    info!(worker = %args.name, worker_deleted, record_or_tunnel_deleted, "relay and local tunnel state cleaned up");
    Ok(())
}

fn saved_hostname(store: &StateStore) -> Option<ZoneHostname> {
    match store.load() {
        Ok(saved) => saved?.zone_hostname,
        Err(err) => {
            warn!(
                err = format!("{err:#}"),
                "the saved state cannot be read; name the DNS record to delete with --hostname, if there is one"
            );
            None
        }
    }
}
