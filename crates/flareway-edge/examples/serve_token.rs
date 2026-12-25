//! Serves one local HTTP origin through an existing Cloudflare tunnel, until interrupted by its parent process.
//!
//! `TUNNEL_TOKEN=<connector token> cargo run --example serve_token -- <quic|http2> <host:port>`

use std::process::ExitCode;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flareway_edge::credentials::TunnelCredentials;
use flareway_edge::ingress::{Ingress, PathPrefix};
use flareway_edge::service::{HttpOrigin, Service};
use flareway_edge::tunnel::{self, ProtocolMode, TunnelConfig};
use serde::Deserialize;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// The connector token Cloudflare's API and dashboard hand out: base64 of this JSON.
#[derive(Deserialize)]
struct ConnectorToken {
    a: String,
    t: Uuid,
    s: String,
}

fn config(token: &str, protocol: &str, origin: &str) -> Result<TunnelConfig, Box<dyn std::error::Error>> {
    let token: ConnectorToken = serde_json::from_slice(&STANDARD.decode(token)?)?;
    let credentials = TunnelCredentials { account_tag: token.a, tunnel_id: token.t, secret: STANDARD.decode(token.s)? };
    let ingress = Ingress::default().route(PathPrefix::new("/")?, Service::Http(HttpOrigin::new(origin.parse()?)));
    let mut config = TunnelConfig::new(credentials, ingress, "serve_token");
    config.protocol = match protocol {
        "quic" => ProtocolMode::Quic,
        "http2" => ProtocolMode::Http2,
        other => return Err(format!("unknown protocol {other}").into()),
    };
    Ok(config)
}

#[tokio::main]
async fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let (Ok(token), [protocol, origin]) = (std::env::var("TUNNEL_TOKEN"), arguments.as_slice()) else {
        // Why: usage goes to the terminal; the example configures no logger.
        eprintln!("usage: TUNNEL_TOKEN=<connector token> serve_token <quic|http2> <host:port>");
        return ExitCode::FAILURE;
    };
    let config = match config(&token, protocol, origin) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("invalid configuration: {err}");
            return ExitCode::FAILURE;
        }
    };
    let (events, mut received) = mpsc::unbounded_channel();
    let watching = async {
        while let Some(event) = received.recv().await {
            eprintln!("{event:?}");
        }
    };
    let (ended, ()) = tokio::join!(tunnel::run(config, events, CancellationToken::new()), watching);
    match ended {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("tunnel ended: {err}");
            ExitCode::FAILURE
        }
    }
}
