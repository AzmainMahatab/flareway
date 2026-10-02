use clap::Args;
use flareway_relay::api::CloudflareApi;
use flareway_relay::worker::{Relay, WorkerName};

use crate::account::AccountArgs;
use crate::state::StateStore;
use crate::{http_client, platform};

#[derive(Args)]
pub struct CleanupArgs {
    /// Exact name of the flareway-owned relay Worker to delete.
    #[arg(long)]
    name: WorkerName,
    #[command(flatten)]
    account: AccountArgs,
}

pub async fn run(args: CleanupArgs) -> anyhow::Result<()> {
    let store = StateStore::open(&platform::state_root()?, args.account.account_id, &args.name)?;
    let relay = Relay::new(CloudflareApi::new(http_client()?, args.account.load()?));
    // Why: retain local credentials when Cloudflare refuses deletion, so a failed cleanup can be retried.
    relay.delete(&args.name).await?;
    store.remove()?;
    tracing::info!(worker = %args.name, "relay and local tunnel state cleaned up");
    Ok(())
}
