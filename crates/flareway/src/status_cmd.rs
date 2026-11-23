use std::fmt::Write;

use clap::Args;
use uuid::Uuid;

use crate::account::parse_account;
use crate::platform;
use crate::state::{SavedTunnel, list_saved};

#[derive(Args)]
pub struct StatusArgs {
    /// Show only this Cloudflare account's tunnels (32 hexadecimal digits).
    #[arg(long, value_parser = parse_account)]
    account_id: Option<Uuid>,
}

/// Lists the saved tunnels on this machine from local state alone.
pub fn run(args: &StatusArgs) -> anyhow::Result<()> {
    let account = args.account_id.map(|id| id.simple().to_string());
    let tunnels: Vec<SavedTunnel> = list_saved(&platform::state_root()?)?
        .into_iter()
        .filter(|tunnel| account.as_ref().is_none_or(|account| *account == tunnel.account))
        .collect();
    // Why: the table is the command's data output, separate from diagnostics.
    print!("{}", render(&tunnels));
    Ok(())
}

fn render(tunnels: &[SavedTunnel]) -> String {
    if tunnels.is_empty() {
        return "No saved tunnels.\n".to_owned();
    }
    let mut out = String::from("ACCOUNT\tNAME\tCONNECTOR\tAUTH\tQUICK HOSTNAME\tRELAY TARGET\n");
    for tunnel in tunnels {
        let connector = if tunnel.running { "running" } else { "stopped" };
        let details = match &tunnel.state {
            Ok(state) => {
                let http =
                    if state.quick.auth_mode == flareway_edge::quick::AuthMode::Otp { "email-otp" } else { "public" };
                let relay = if state.deployed_hostname.as_deref() == Some(state.quick.hostname.as_str()) {
                    "deployed"
                } else {
                    "pending"
                };
                format!("{http}\t{}\t{relay}", state.quick.hostname)
            }
            Err(err) => format!("-\tunreadable: {err:#}\t-"),
        };
        writeln!(out, "{}\t{}\t{connector}\t{details}", tunnel.account, tunnel.name)
            .expect("invariant: writing to a String cannot fail");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ServeState;
    use flareway_edge::credentials::TunnelCredentials;
    use flareway_edge::quick::{AuthMode, QuickTunnel};

    fn saved(name: &str, running: bool, deployed: Option<&str>, auth_mode: AuthMode) -> SavedTunnel {
        SavedTunnel {
            account: "acct".into(),
            name: name.into(),
            running,
            state: Ok(ServeState {
                quick: QuickTunnel {
                    hostname: format!("{name}.trycloudflare.com"),
                    auth_mode,
                    credentials: TunnelCredentials {
                        account_tag: "t".into(),
                        tunnel_id: Uuid::from_u128(1),
                        secret: vec![1],
                    },
                },
                deployed_hostname: deployed.map(str::to_owned),
                relay_secret: None,
                deployed_fingerprint: None,
                e2e_key: None,
            }),
        }
    }

    #[test]
    fn renders_owner_mode_and_relay_state_without_credentials() {
        let tunnels = [
            saved("box", true, Some("box.trycloudflare.com"), AuthMode::Otp),
            saved("web", false, Some("old.trycloudflare.com"), AuthMode::Public),
            SavedTunnel {
                account: "acct".into(),
                name: "bad".into(),
                running: false,
                state: Err(anyhow::anyhow!("parsing saved tunnel state")),
            },
        ];
        assert_eq!(
            render(&tunnels),
            "ACCOUNT\tNAME\tCONNECTOR\tAUTH\tQUICK HOSTNAME\tRELAY TARGET\n\
             acct\tbox\trunning\temail-otp\tbox.trycloudflare.com\tdeployed\n\
             acct\tweb\tstopped\tpublic\tweb.trycloudflare.com\tpending\n\
             acct\tbad\tstopped\t-\tunreadable: parsing saved tunnel state\t-\n"
        );
        assert_eq!(render(&[]), "No saved tunnels.\n");
    }
}
