use clap::Args;
use flareway::{Cleanup, OwnershipCheck, WorkerName};

use crate::account::AccountArgs;
use crate::state::StateStore;
use crate::{http_client, platform};

#[derive(Args)]
pub struct CleanupArgs {
    /// Exact name of the flareway-owned relay Worker to delete, together with its permanent tunnel.
    #[arg(long)]
    name: WorkerName,
    #[command(flatten)]
    account: AccountArgs,
}

pub async fn run(args: CleanupArgs) -> anyhow::Result<()> {
    let store = StateStore::open(&platform::state_root()?, args.account.account_id, &args.name)?;
    let credentials = args.account.load()?;
    // Why: retain local credentials when Cloudflare refuses deletion, so a failed cleanup can be retried.
    let cleanup = flareway::cleanup_worker(http_client()?, credentials, &args.name, OwnershipCheck::RequireTag).await?;
    store.remove()?;
    let worker_deleted = cleanup == Cleanup::Deleted;
    tracing::info!(worker = %args.name, worker_deleted, "relay and local tunnel state cleaned up");
    Ok(())
}
