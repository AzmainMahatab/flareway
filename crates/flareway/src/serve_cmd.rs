use anyhow::Context;
use clap::Args;
use flareway_edge::quick;
use flareway_relay::api::{CloudflareApi, Credentials};
use flareway_relay::worker::{Relay, WorkerName, relay_url};
use http::Uri;
use tracing::info;

use crate::expose::ExposeArgs;
use crate::ready::{Lookup, READY_DEADLINE, wait_until_ready};
use crate::{http_client, session};

#[derive(Args)]
pub struct ServeArgs {
    /// Relay Worker name; the fixed URL becomes `https://NAME.<account-subdomain>.workers.dev`.
    #[arg(long)]
    name: WorkerName,
    #[command(flatten)]
    expose: ExposeArgs,
    /// Cloudflare account ID that owns the relay Worker.
    #[arg(long, env = "CLOUDFLARE_ACCOUNT_ID", hide_env_values = true)]
    account_id: String,
    /// Account API token with the "Workers Scripts: Edit" permission.
    #[arg(long, env = "CLOUDFLARE_API_TOKEN", hide_env_values = true)]
    api_token: String,
}

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    let http = http_client()?;
    let api = CloudflareApi::new(http.clone(), Credentials { account_id: args.account_id, api_token: args.api_token });
    let relay = Relay::new(api);
    let subdomain = relay.account_subdomain().await.context("checking the Cloudflare account")?;
    let public_url = relay_url(&args.name, &subdomain);

    let quick = quick::provision(&http).await.context("provisioning a quick tunnel")?;
    info!(hostname = %quick.hostname, "quick tunnel provisioned");
    let ingress = args.expose.ingress();
    let credentials = quick.credentials.clone();
    let name = args.name;
    let expose = args.expose;
    session::run(credentials, ingress, move || async move {
        let target: Uri = quick.url().parse().context("quick tunnel URL")?;
        relay.deploy(&name, &target).await.context("deploying the relay Worker")?;
        info!(worker = %name, target = %target, "relay Worker deployed");
        let relay_host = public_url.trim_start_matches("https://");
        wait_until_ready(relay_host, &Lookup::System, READY_DEADLINE).await?;
        for line in expose.announcement(&public_url) {
            println!("{line}");
        }
        Ok(())
    })
    .await
}
