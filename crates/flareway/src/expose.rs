//! What a tunnel exposes, shared by `quick` and `serve`.

use std::collections::HashSet;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::Context;
use clap::Args;
use flareway_auth::carrier::{CarrierRoute, validate_tcp_name};
use flareway_auth::noise::{NoisePrivateKey, NoisePublicKey};
use flareway_edge::ingress::{Ingress, PathPrefix};
use flareway_edge::service::{HttpOrigin, READY_PATH, SSH_PATH, Service, SessionRegistry, TCP_PATH_PREFIX, TcpOrigin};
use http::uri::Scheme;
use http::{StatusCode, Uri};

use crate::origin::OriginAddr;

/// A named TCP route exposed under `/.flareway/tcp/<name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpName(String);

impl FromStr for TcpName {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        validate_tcp_name(input).map_err(|_| {
            anyhow::anyhow!(
                "{input:?} is not a valid TCP route name: use 1-63 lowercase letters, digits and inner hyphens"
            )
        })?;
        Ok(Self(input.to_owned()))
    }
}

impl TcpName {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for TcpName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// One `NAME=ADDR` flag value mapping `/.flareway/tcp/NAME` to a local TCP origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpRoute {
    pub name: TcpName,
    pub origin: OriginAddr,
}

impl FromStr for TcpRoute {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (name, addr) =
            input.split_once('=').with_context(|| format!("{input:?} must be formatted as NAME=ADDR"))?;
        Ok(Self { name: name.parse()?, origin: addr.parse()? })
    }
}

/// Recommended client authentication flag for announced SSH or TCP commands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CarrierHint {
    #[default]
    Public,
    EmailOtp,
    SharedSecret,
    AccessPolicy,
}

impl CarrierHint {
    #[must_use]
    pub const fn flag(self) -> &'static str {
        match self {
            Self::Public => "",
            Self::EmailOtp => " --login",
            Self::SharedSecret => " --tcp-secret-file PATH",
            Self::AccessPolicy => " --key-file PATH",
        }
    }
}

/// Which carrier authentication hints apply to announced SSH and `--tcp` commands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AnnouncementSecrets {
    pub ssh: CarrierHint,
    pub tcp: CarrierHint,
}

#[derive(Args, Default)]
#[group(required = true, multiple = true)]
pub struct ExposeArgs {
    /// Local HTTP server to expose, as a port or host:port.
    #[arg(long, value_name = "ADDR")]
    pub http: Option<OriginAddr>,
    /// Local SSH server to expose, as a port or host:port.
    #[arg(long, value_name = "ADDR")]
    pub ssh: Option<OriginAddr>,
    /// Local TCP server to expose as NAME=ADDR (port or host:port); repeat for multiple routes.
    #[arg(long, value_name = "NAME=ADDR")]
    pub tcp: Vec<TcpRoute>,
    /// Encrypt `--tcp` carrier payloads end to end with Noise NK (X25519), hiding plaintext from Cloudflare TLS termination.
    #[arg(long, requires = "tcp", conflicts_with = "e2e_key_file")]
    pub e2e: bool,
    /// PKCS#8 X25519 private key PEM file for `--tcp` Noise E2E encryption.
    #[arg(long = "e2e-key-file", value_name = "PATH", requires = "tcp", conflicts_with = "e2e")]
    pub e2e_key_file: Option<PathBuf>,
}

impl ExposeArgs {
    #[must_use]
    pub fn has_carrier(&self) -> bool {
        self.ssh.is_some() || !self.tcp.is_empty()
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.e2e || self.e2e_key_file.is_some() {
            anyhow::ensure!(!self.tcp.is_empty(), "--e2e and --e2e-key-file require at least one --tcp route");
            anyhow::ensure!(!(self.e2e && self.e2e_key_file.is_some()), "--e2e and --e2e-key-file cannot be combined");
        }
        let mut seen = HashSet::with_capacity(self.tcp.len());
        for route in &self.tcp {
            anyhow::ensure!(seen.insert(route.name.as_str()), "duplicate --tcp route name {:?}", route.name.as_str());
        }
        Ok(())
    }

    pub fn ingress_with_options(
        &self,
        sessions: Option<&SessionRegistry>,
        e2e_key: Option<&Arc<NoisePrivateKey>>,
    ) -> anyhow::Result<Ingress> {
        self.validate()?;
        let mut ingress = Ingress::default()
            .route(prefix(READY_PATH), Service::Status(StatusCode::NO_CONTENT))
            // Why: keep unconfigured /.flareway/tcp/* names on 404 instead of falling through to --http.
            .route(prefix(TCP_PATH_PREFIX), Service::Status(StatusCode::NOT_FOUND));
        if let Some(ssh) = &self.ssh {
            ingress =
                ingress.route(prefix(SSH_PATH), tcp_service(ssh.socket_address(), CarrierRoute::Ssh, sessions, None));
        }
        for route in &self.tcp {
            let route_path = format!("{TCP_PATH_PREFIX}/{}", route.name);
            let path = PathPrefix::new(&route_path)
                .expect("invariant: TCP route names are single path segments without slashes");
            let tcp_route = CarrierRoute::Tcp(route.name.as_str().to_owned());
            ingress =
                ingress.route(path, tcp_service(route.origin.socket_address(), tcp_route, sessions, e2e_key.cloned()));
        }
        if let Some(http) = &self.http {
            ingress = ingress.fallback(Service::Http(HttpOrigin::new(http.authority().clone())));
        }
        Ok(ingress)
    }

    /// The lines to print once `base_url` serves this tunnel.
    pub fn announcement(
        &self,
        base_url: &Uri,
        secrets: AnnouncementSecrets,
        e2e_pubkey: Option<&NoisePublicKey>,
    ) -> anyhow::Result<Vec<String>> {
        anyhow::ensure!(base_url.scheme() == Some(&Scheme::HTTPS), "public URL must use HTTPS");
        let host = base_url.host().context("public URL has no hostname")?;
        let mut lines = Vec::new();
        if self.http.is_some() {
            lines.push(format!("HTTP: {base_url}"));
        }
        if self.ssh.is_some() {
            lines.push(format!("SSH:  ssh -o ProxyCommand=\"flareway proxy %h{}\" <user>@{host}", secrets.ssh.flag()));
        }
        let e2e_flag = e2e_pubkey.map_or_else(String::new, |pubkey| format!(" --e2e-pubkey {pubkey}"));
        for route in &self.tcp {
            lines.push(format!(
                "TCP ({}): flareway forward {host}/{} --listen {}{}{e2e_flag}",
                route.name,
                route.name,
                route.origin.port(),
                secrets.tcp.flag()
            ));
        }
        Ok(lines)
    }
}

fn tcp_service(
    addr: String,
    route: CarrierRoute,
    sessions: Option<&SessionRegistry>,
    e2e_key: Option<Arc<NoisePrivateKey>>,
) -> Service {
    let mut origin = TcpOrigin::new(addr, route);
    if let Some(sessions) = sessions {
        origin = origin.with_sessions(sessions.clone());
    }
    if let Some(key) = e2e_key {
        origin = origin.with_e2e(key);
    }
    Service::TcpOverWebSocket(origin)
}

fn prefix(path: &'static str) -> PathPrefix {
    PathPrefix::new(path).expect("invariant: flareway's reserved paths are valid prefixes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Options {
        #[command(flatten)]
        expose: ExposeArgs,
    }

    #[test]
    fn parses_tcp_names_routes_and_expose_group_constraints() {
        let parsed =
            Options::try_parse_from(["test", "--tcp", "pg=5432", "--tcp", "vnc=10.0.0.2:5900"]).expect("tcp routes");
        assert_eq!(parsed.expose.tcp.len(), 2);
        assert_eq!(parsed.expose.tcp[0].name.as_str(), "pg");
        assert_eq!(parsed.expose.tcp[0].origin.socket_address(), "127.0.0.1:5432");
        assert_eq!(parsed.expose.tcp[1].origin.socket_address(), "10.0.0.2:5900");
        assert!(parsed.expose.has_carrier());
        assert!(Options::try_parse_from(["test"]).is_err(), "empty expose must be rejected");

        for bad in ["", "-pg", "pg-", "PG", "a/b", "a.b", "pg=localhost", "pg5432", &format!("{}=1", "a".repeat(64))] {
            assert!(bad.parse::<TcpRoute>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rejects_duplicate_tcp_route_names() {
        let duplicate = Options::try_parse_from(["test", "--tcp", "pg=5432", "--tcp", "pg=5433"]).expect("syntax ok");
        assert!(duplicate.expose.ingress_with_options(None, None).is_err());
    }

    #[test]
    fn ingress_routes_tcp_segments_and_isolates_unknown_names_from_http() {
        let options = Options::try_parse_from(["test", "--http", "8080", "--tcp", "pg=5432"]).expect("valid");
        let ingress = options.expose.ingress_with_options(None, None).expect("ingress");
        assert!(
            matches!(ingress.resolve("/.flareway/tcp/pg"), Service::TcpOverWebSocket(o) if o.address() == "127.0.0.1:5432")
        );
        assert!(matches!(ingress.resolve("/.flareway/tcp/unknown"), Service::Status(StatusCode::NOT_FOUND)));
        assert!(matches!(ingress.resolve("/.flareway/tcp"), Service::Status(StatusCode::NOT_FOUND)));
        assert!(matches!(ingress.resolve("/.flareway/tcp-other"), Service::Http(_)));
    }

    #[test]
    fn announcements_cover_http_ssh_and_tcp_secrets() {
        let expose = ExposeArgs {
            http: None,
            ssh: Some("22".parse().expect("origin")),
            tcp: vec!["pg=5432".parse().expect("route")],
            ..ExposeArgs::default()
        };
        let url = "https://mybox.example.workers.dev/".parse().expect("URL");
        assert_eq!(
            expose.announcement(&url, AnnouncementSecrets::default(), None).expect("public"),
            [
                "SSH:  ssh -o ProxyCommand=\"flareway proxy %h\" <user>@mybox.example.workers.dev",
                "TCP (pg): flareway forward mybox.example.workers.dev/pg --listen 5432",
            ]
        );
        let protected = expose
            .announcement(&url, AnnouncementSecrets { ssh: CarrierHint::SharedSecret, tcp: CarrierHint::Public }, None)
            .expect("ssh only");
        assert!(protected[0].contains("--tcp-secret-file PATH"));
        assert!(!protected[1].contains("--tcp-secret-file"));
        let policy_only = expose
            .announcement(
                &url,
                AnnouncementSecrets { ssh: CarrierHint::AccessPolicy, tcp: CarrierHint::AccessPolicy },
                None,
            )
            .expect("policy");
        assert!(policy_only[0].contains("--key-file PATH"));
        assert!(policy_only[1].contains("--key-file PATH"));
        let otp_only = expose
            .announcement(&url, AnnouncementSecrets { ssh: CarrierHint::EmailOtp, tcp: CarrierHint::EmailOtp }, None)
            .expect("otp");
        assert!(otp_only[0].contains(" --login"));
        assert!(otp_only[1].contains(" --login"));
        let both = expose
            .announcement(
                &url,
                AnnouncementSecrets { ssh: CarrierHint::SharedSecret, tcp: CarrierHint::SharedSecret },
                None,
            )
            .expect("both");
        assert!(both[0].contains("--tcp-secret-file PATH"));
        assert!(both[1].contains("--tcp-secret-file PATH"));

        let e2e_pub = NoisePrivateKey::generate().expect("e2e").public_key();
        let e2e_lines = expose
            .announcement(
                &url,
                AnnouncementSecrets { ssh: CarrierHint::EmailOtp, tcp: CarrierHint::EmailOtp },
                Some(&e2e_pub),
            )
            .expect("e2e announcement");
        assert!(!e2e_lines[0].contains("--e2e-pubkey"), "SSH never enables Noise E2E");
        assert!(e2e_lines[1].contains(&format!("--login --e2e-pubkey {e2e_pub}")));

        let ingress =
            expose.ingress_with_options(None, Some(&Arc::new(NoisePrivateKey::generate().expect("k")))).expect("ing");
        assert!(matches!(ingress.resolve("/.flareway/ssh"), Service::TcpOverWebSocket(o) if !o.is_e2e()));
        assert!(matches!(ingress.resolve("/.flareway/tcp/pg"), Service::TcpOverWebSocket(o) if o.is_e2e()));
    }

    #[test]
    fn announcements_require_an_absolute_https_url() {
        let expose = ExposeArgs { http: Some("8080".parse().expect("origin")), ..ExposeArgs::default() };
        for input in ["/relative", "http://mybox.example.workers.dev/"] {
            assert!(expose.announcement(&input.parse().expect("URI"), AnnouncementSecrets::default(), None).is_err());
        }
        let no_tcp_e2e = ExposeArgs { http: Some("8080".parse().expect("origin")), e2e: true, ..ExposeArgs::default() };
        assert!(no_tcp_e2e.validate().is_err());
    }
}
