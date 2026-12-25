use std::fmt::Write;

use anyhow::Context;
use clap::Args;
use flareway::{BackendTunnel, RelayCheckpoint};
use flareway_edge::quick::AuthMode;
use serde::Serialize;
use uuid::Uuid;

use crate::account::parse_account;
use crate::health::HealthSnapshot;
use crate::platform;
use crate::state::{SavedTunnel, list_saved};

#[derive(Args)]
pub struct StatusArgs {
    /// Show only this Cloudflare account's tunnels (32 hexadecimal digits).
    #[arg(long, value_parser = parse_account)]
    account_id: Option<Uuid>,
    /// Print saved tunnel status and live health snapshots as JSON.
    #[arg(long)]
    json: bool,
}

/// Lists the saved tunnels on this machine from local state alone.
pub fn run(args: &StatusArgs) -> anyhow::Result<()> {
    let account = args.account_id.map(|id| id.simple().to_string());
    let tunnels: Vec<SavedTunnel> = list_saved(&platform::state_root()?)?
        .into_iter()
        .filter(|tunnel| account.as_ref().is_none_or(|account| *account == tunnel.account))
        .collect();
    // Why: status output is the command's data stream on stdout, separate from diagnostics.
    let output = if args.json { render_json(&tunnels)? } else { render(&tunnels) };
    print!("{output}");
    Ok(())
}

fn format_health_column(tunnel: &SavedTunnel) -> String {
    if !tunnel.running {
        return "-".to_owned();
    }
    let Some(health) = &tunnel.health else {
        return "unknown".to_owned();
    };
    match health.protocol {
        Some(proto) => format!(
            "{} ({}/{} {})",
            health.phase.as_str(),
            health.connected_connections,
            health.expected_connections,
            proto.as_str()
        ),
        None => format!("{} ({}/{})", health.phase.as_str(), health.connected_connections, health.expected_connections),
    }
}

/// What the saved state says about a tunnel, in the words of the status output.
struct Summary {
    auth: &'static str,
    backend: &'static str,
    tunnel: String,
    relay_target: &'static str,
}

impl From<&RelayCheckpoint> for Summary {
    fn from(state: &RelayCheckpoint) -> Self {
        let (backend, auth) = match &state.tunnel {
            BackendTunnel::Quick(quick) if quick.auth_mode == AuthMode::Otp => ("relay", "email-otp"),
            BackendTunnel::Quick(_) => ("relay", "public"),
            BackendTunnel::Named(_) if state.zone_hostname.is_some() => ("zone", "public"),
            BackendTunnel::Named(_) => ("vpc", "public"),
            BackendTunnel::DurableObject {} => ("do-relay", "public"),
        };
        let relay_target = if state.is_deployed() { "deployed" } else { "pending" };
        Self { auth, backend, tunnel: state.tunnel.to_string(), relay_target }
    }
}

fn render(tunnels: &[SavedTunnel]) -> String {
    if tunnels.is_empty() {
        return "No saved tunnels.\n".to_owned();
    }
    let mut out = String::from("ACCOUNT\tNAME\tCONNECTOR\tHEALTH\tAUTH\tBACKEND\tTUNNEL\tRELAY TARGET\n");
    for tunnel in tunnels {
        let connector = if tunnel.running { "running" } else { "stopped" };
        let health = format_health_column(tunnel);
        let details = match &tunnel.state {
            Ok(state) => {
                let Summary { auth, backend, tunnel, relay_target } = state.into();
                format!("{auth}\t{backend}\t{tunnel}\t{relay_target}")
            }
            Err(err) => format!("-\t-\tunreadable: {err:#}\t-"),
        };
        writeln!(out, "{}\t{}\t{connector}\t{health}\t{details}", tunnel.account, tunnel.name)
            .expect("invariant: writing to a String cannot fail");
    }
    out
}

#[derive(Serialize)]
struct StatusEntry<'a> {
    account: &'a str,
    name: &'a str,
    running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backend: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tunnel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_target: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    health: Option<&'a HealthSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn render_json(tunnels: &[SavedTunnel]) -> anyhow::Result<String> {
    let entries: Vec<StatusEntry<'_>> = tunnels
        .iter()
        .map(|tunnel| match &tunnel.state {
            Ok(state) => {
                let Summary { auth, backend, tunnel: id, relay_target } = state.into();
                StatusEntry {
                    account: &tunnel.account,
                    name: &tunnel.name,
                    running: tunnel.running,
                    auth: Some(auth),
                    backend: Some(backend),
                    tunnel: Some(id),
                    relay_target: Some(relay_target),
                    health: tunnel.health.as_ref(),
                    error: None,
                }
            }
            Err(err) => StatusEntry {
                account: &tunnel.account,
                name: &tunnel.name,
                running: tunnel.running,
                auth: None,
                backend: None,
                tunnel: None,
                relay_target: None,
                health: tunnel.health.as_ref(),
                error: Some(format!("{err:#}")),
            },
        })
        .collect();
    let mut json = serde_json::to_string_pretty(&entries).context("serializing status JSON")?;
    json.push('\n');
    Ok(json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::{HealthMeta, HealthTracker, ProtocolSummary};
    use flareway_edge::credentials::TunnelCredentials;
    use flareway_edge::discovery::IpVersion;
    use flareway_edge::quick::QuickTunnel;
    use flareway_edge::tunnel::{ConnectionProtocol, ProtocolMode, TunnelEvent};
    use std::net::SocketAddr;

    fn sample_health(name: &str) -> HealthSnapshot {
        let mut tracker = HealthTracker::new(
            HealthMeta::serve(
                name,
                crate::transport::EdgeTransport { protocol: ProtocolMode::Auto, ip_version: IpVersion::Auto },
            ),
            100,
        );
        let edge: SocketAddr = "198.41.192.10:7844".parse().expect("edge");
        for idx in 0..4 {
            tracker.on_tunnel_event(
                &TunnelEvent::Connected {
                    conn_index: idx,
                    location: "iad01".into(),
                    edge,
                    protocol: ConnectionProtocol::Quic,
                },
                101,
            );
        }
        tracker.mark_published(102);
        tracker.snapshot().clone()
    }

    fn saved(
        name: &str,
        running: bool,
        health: Option<HealthSnapshot>,
        deployed: bool,
        tunnel: BackendTunnel,
    ) -> SavedTunnel {
        SavedTunnel {
            account: "acct".into(),
            name: name.into(),
            running,
            health,
            state: Ok(RelayCheckpoint {
                tunnel,
                relay_secret: None,
                deployed_fingerprint: deployed.then(|| "fingerprint".into()),
                zone_hostname: None,
                e2e_key: None,
            }),
        }
    }

    fn credentials() -> TunnelCredentials {
        TunnelCredentials { account_tag: "t".into(), tunnel_id: Uuid::from_u128(1), secret: vec![1] }
    }

    fn quick(name: &str, auth_mode: AuthMode) -> BackendTunnel {
        let hostname = format!("{name}.trycloudflare.com");
        BackendTunnel::Quick(QuickTunnel { hostname, auth_mode, credentials: credentials() })
    }

    #[test]
    fn renders_owner_mode_health_and_relay_state_without_credentials() {
        let tunnels = [
            saved("box", true, Some(sample_health("box")), true, quick("box", AuthMode::Otp)),
            saved("nometa", true, None, true, BackendTunnel::Named(credentials())),
            saved("web", false, None, false, quick("web", AuthMode::Public)),
            SavedTunnel {
                account: "acct".into(),
                name: "bad".into(),
                running: false,
                health: None,
                state: Err(anyhow::anyhow!("parsing saved tunnel state")),
            },
        ];
        assert_eq!(
            render(&tunnels),
            "ACCOUNT\tNAME\tCONNECTOR\tHEALTH\tAUTH\tBACKEND\tTUNNEL\tRELAY TARGET\n\
             acct\tbox\trunning\tready (4/4 quic)\temail-otp\trelay\tbox.trycloudflare.com\tdeployed\n\
             acct\tnometa\trunning\tunknown\tpublic\tvpc\t00000000-0000-0000-0000-000000000001\tdeployed\n\
             acct\tweb\tstopped\t-\tpublic\trelay\tweb.trycloudflare.com\tpending\n\
             acct\tbad\tstopped\t-\t-\t-\tunreadable: parsing saved tunnel state\t-\n"
        );
        assert_eq!(render(&[]), "No saved tunnels.\n");

        let json: Vec<serde_json::Value> =
            serde_json::from_str(&render_json(&tunnels).expect("json")).expect("parse json");
        assert_eq!(json.len(), 4);
        assert_eq!(json[0]["name"], "box");
        assert_eq!(json[0]["running"], true);
        assert_eq!(json[0]["health"]["phase"], "ready");
        assert_eq!(json[0]["health"]["protocol"], serde_json::to_value(ProtocolSummary::Quic).expect("proto"));
        assert!(json[0].get("error").is_none());
        assert_eq!(json[0]["backend"], "relay");
        assert_eq!(json[1]["backend"], "vpc");
        assert_eq!(json[1]["tunnel"], "00000000-0000-0000-0000-000000000001");
        assert_eq!(json[2]["running"], false);
        assert!(json[2].get("health").is_none());
        assert_eq!(json[3]["error"], "parsing saved tunnel state");
    }
}
