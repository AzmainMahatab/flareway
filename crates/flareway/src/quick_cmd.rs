use anyhow::Context;
use clap::Args;
use flareway_edge::quick;
use tracing::info;

use crate::expose::ExposeArgs;
use crate::ready::{Lookup, READY_DEADLINE, wait_until_ready};
use crate::{http_client, session};

#[derive(Args)]
pub struct QuickArgs {
    #[command(flatten)]
    expose: ExposeArgs,
}

pub async fn run(args: QuickArgs) -> anyhow::Result<()> {
    let quick = quick::provision(&http_client()?).await.context("provisioning a quick tunnel")?;
    info!(hostname = %quick.hostname, "quick tunnel provisioned");
    let ingress = args.expose.ingress();
    let credentials = quick.credentials.clone();
    session::run(credentials, ingress, move || async move {
        wait_until_ready(&quick.hostname, &Lookup::Cloudflare, READY_DEADLINE).await?;
        for line in args.expose.announcement(&quick.url()) {
            println!("{line}");
        }
        Ok(())
    })
    .await
}
