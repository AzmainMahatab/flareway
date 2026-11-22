use anyhow::Context;
use clap::Args;
use flareway_edge::{EdgeError, quick};
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::expose::{AnnouncementSecrets, ExposeArgs};
use crate::ready::{Lookup, READY_DEADLINE, wait_until_ready};
use crate::{http_client, retry, session};

#[derive(Args)]
pub struct QuickArgs {
    #[command(flatten)]
    expose: ExposeArgs,
    #[command(flatten)]
    transport: crate::transport::TransportArgs,
}

pub async fn run(args: QuickArgs) -> anyhow::Result<()> {
    session::until_interrupt(|shutdown| run_command(args, shutdown)).await
}

async fn run_command(args: QuickArgs, shutdown: CancellationToken) -> anyhow::Result<()> {
    let ingress = args.expose.ingress()?;
    let http = http_client()?;
    let Some(quick) = session::unless_cancelled(&shutdown, async {
        retry::transient("provisioning a quick tunnel", EdgeError::is_transient_api_failure, || {
            quick::provision(&http, quick::AuthMode::Public)
        })
        .await
        .context("provisioning a quick tunnel")
    })
    .await?
    else {
        return Ok(());
    };
    info!(hostname = %quick.hostname, "quick tunnel provisioned");
    let public_url = quick.url().parse().context("quick tunnel URL")?;
    let credentials = quick.credentials.clone();
    session::run(credentials, ingress, (&args.transport).into(), shutdown, move || async move {
        wait_until_ready(&quick.hostname, &Lookup::Cloudflare, READY_DEADLINE).await?;
        for line in args.expose.announcement(&public_url, AnnouncementSecrets::default())? {
            // Why: URL and SSH announcements are the command's data output, separate from diagnostics.
            println!("{line}");
        }
        Ok(())
    })
    .await?;
    Ok(())
}
