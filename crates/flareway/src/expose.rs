//! What a tunnel exposes, shared by `quick` and `serve`.

use anyhow::Context;
use clap::Args;
use flareway_edge::ingress::{Ingress, PathPrefix};
use flareway_edge::service::{HttpOrigin, Service, TcpOrigin};
use http::uri::Scheme;
use http::{StatusCode, Uri};

use crate::origin::OriginAddr;

/// Path that carries SSH as TCP-over-WebSocket; every other path goes to the HTTP origin.
pub const SSH_PATH: &str = "/.flareway/ssh";
/// Path the connector itself answers with `204 No Content`, proving a public URL reaches this connector.
pub const READY_PATH: &str = "/.flareway/ready";

#[derive(Args)]
#[group(required = true, multiple = true)]
pub struct ExposeArgs {
    /// Local HTTP server to expose, as a port or host:port.
    #[arg(long, value_name = "ADDR")]
    pub http: Option<OriginAddr>,
    /// Local SSH server to expose, as a port or host:port.
    #[arg(long, value_name = "ADDR")]
    pub ssh: Option<OriginAddr>,
}

impl ExposeArgs {
    #[must_use]
    pub fn ingress(&self) -> Ingress {
        let mut ingress = Ingress::default().route(prefix(READY_PATH), Service::Status(StatusCode::NO_CONTENT));
        if let Some(ssh) = &self.ssh {
            ingress = ingress.route(prefix(SSH_PATH), Service::TcpOverWebSocket(TcpOrigin::new(ssh.socket_address())));
        }
        if let Some(http) = &self.http {
            ingress = ingress.fallback(Service::Http(HttpOrigin::new(http.authority().clone())));
        }
        ingress
    }

    /// The lines to print once `base_url` serves this tunnel.
    pub fn announcement(&self, base_url: &Uri) -> anyhow::Result<Vec<String>> {
        anyhow::ensure!(base_url.scheme() == Some(&Scheme::HTTPS), "public URL must use HTTPS");
        let host = base_url.host().context("public URL has no hostname")?;
        let mut lines = Vec::new();
        if self.http.is_some() {
            lines.push(format!("HTTP: {base_url}"));
        }
        if self.ssh.is_some() {
            lines.push(format!("SSH:  ssh -o ProxyCommand=\"flareway proxy %h\" <user>@{host}"));
        }
        Ok(lines)
    }
}

fn prefix(path: &'static str) -> PathPrefix {
    PathPrefix::new(path).expect("invariant: flareway's reserved paths are valid prefixes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_announcement_uses_the_hostname_without_the_url_path() {
        let expose = ExposeArgs { http: None, ssh: Some("22".parse().expect("origin")) };
        let url = "https://mybox.example.workers.dev/".parse().expect("URL");
        let lines = expose.announcement(&url).expect("announcement");
        assert_eq!(lines, ["SSH:  ssh -o ProxyCommand=\"flareway proxy %h\" <user>@mybox.example.workers.dev"]);
    }

    #[test]
    fn announcements_require_an_absolute_https_url() {
        let expose = ExposeArgs { http: Some("8080".parse().expect("origin")), ssh: None };
        for input in ["/relative", "http://mybox.example.workers.dev/"] {
            assert!(expose.announcement(&input.parse().expect("URI")).is_err());
        }
    }
}
