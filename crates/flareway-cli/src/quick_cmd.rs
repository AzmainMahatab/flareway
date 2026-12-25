use clap::Args;
use flareway::Error;
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::auth_options::{PasswordArgs, read_noise_private_key};
use crate::expose::{AnnouncementSecrets, CarrierHint, ExposeArgs};
use crate::health::{HealthArgs, HealthMeta, HealthReporter};
use crate::session;

#[derive(Args)]
pub struct QuickArgs {
    #[command(flatten)]
    expose: ExposeArgs,
    #[command(flatten)]
    password: PasswordArgs,
    #[command(flatten)]
    transport: crate::transport::TransportArgs,
    #[command(flatten)]
    health: HealthArgs,
}

pub async fn run(args: QuickArgs) -> anyhow::Result<()> {
    session::until_interrupt(|shutdown| run_command(args, shutdown)).await
}

async fn run_command(args: QuickArgs, shutdown: CancellationToken) -> anyhow::Result<()> {
    args.expose.validate()?;
    args.health.validate()?;
    let transport: crate::transport::EdgeTransport = (&args.transport).into();
    let mut builder = flareway::quick().routes(args.expose.route_set()).transport(transport);
    if let Some(path) = &args.expose.e2e_key_file {
        builder = builder.e2e_key(read_noise_private_key(path)?);
    } else if args.expose.e2e {
        builder = builder.e2e_ephemeral();
    }
    let password = args.password.load()?;
    let secrets = if password.is_some() {
        AnnouncementSecrets { ssh: CarrierHint::Login, tcp: CarrierHint::Login }
    } else {
        AnnouncementSecrets::default()
    };
    if let Some(password) = password {
        builder = builder.password(password).login_lifetime(args.password.login_lifetime.unwrap_or_default());
    }

    let reporter = HealthReporter::start(HealthMeta::quick(transport), &args.health, None).await?;
    let builder = builder.health_handle(reporter.handle().clone());
    let outcome: anyhow::Result<()> = async {
        let tunnel = match builder.start(shutdown).await {
            Ok(tunnel) => tunnel,
            Err(Error::Cancelled) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        if let Some(pubkey) = tunnel.e2e_public_key() {
            info!(e2e_pubkey = %pubkey, "TCP E2E encryption enabled");
        }
        for line in args.expose.announcement(tunnel.url(), secrets, tunnel.e2e_public_key())? {
            // Why: URL and SSH announcements are the command's data output, separate from diagnostics.
            println!("{line}");
        }
        Ok(tunnel.wait().await?)
    }
    .await;
    reporter.finish().await;
    outcome
}
