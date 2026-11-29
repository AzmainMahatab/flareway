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
use flareway_edge::service::{
    HttpOrigin, HttpOriginOptions, OriginTlsConfig, READY_PATH, SSH_PATH, Service, SessionRegistry, TCP_PATH_PREFIX,
    TcpOrigin, validate_origin_server_name,
};
use http::uri::{Authority, Scheme};
use http::{HeaderValue, StatusCode, Uri};

use crate::auth_options::read_bounded;
use crate::origin::{HttpOriginTarget, OriginAddr};

// Why: bounds local CA PEM bundles read from disk cleanly while allowing multi-cert chains.
const MAX_CA_FILE_BYTES: u64 = 1024 * 1024;

/// One HTTP or HTTPS route mapping `[PREFIX=]TARGET` to a local HTTP/HTTPS origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRoute {
    pub prefix: PathPrefix,
    pub origin: HttpOriginTarget,
    pub strip_prefix: bool,
    pub host_header: Option<HeaderValue>,
    pub no_tls_verify: bool,
    pub ca_file: Option<PathBuf>,
    pub origin_server_name: Option<String>,
}

impl HttpRoute {
    #[must_use]
    pub fn plain(prefix: PathPrefix, origin: HttpOriginTarget, strip_prefix: bool) -> Self {
        Self {
            prefix,
            origin,
            strip_prefix,
            host_header: None,
            no_tls_verify: false,
            ca_file: None,
            origin_server_name: None,
        }
    }
}

/// Parses and validates an HTTP `Host` header override (`host` or `host:port`, no userinfo/whitespace).
pub fn parse_host_header(input: &str) -> anyhow::Result<HeaderValue> {
    anyhow::ensure!(!input.is_empty(), "HTTP Host header override must not be empty");
    let authority: Authority =
        input.parse().with_context(|| format!("{input:?} is not a valid HTTP Host header (use host or host:port)"))?;
    anyhow::ensure!(!authority.as_str().contains('@'), "HTTP Host header override must not contain user information");
    HeaderValue::from_str(authority.as_str()).context("HTTP Host header override must be valid header ASCII")
}

/// Validates a TLS SNI server name for local `https://` origins.
pub fn parse_origin_server_name(input: &str) -> anyhow::Result<String> {
    validate_origin_server_name(input)?;
    Ok(input.to_owned())
}

impl FromStr for HttpRoute {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        if let Some((raw_prefix, raw_addr)) = input.split_once('=') {
            return parse_prefixed_http_route(raw_prefix, raw_addr, false);
        }
        if input.starts_with('/') {
            anyhow::bail!("HTTP route {input:?} must be ADDR or PREFIX=ADDR");
        }
        let origin: HttpOriginTarget = input.parse()?;
        Ok(Self::plain(PathPrefix::new("/").expect("invariant: root prefix is valid"), origin, false))
    }
}

/// One `PREFIX=ADDR` flag value for `--http-strip` that strips `PREFIX` before forwarding to the origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrippedHttpRoute(pub HttpRoute);

impl FromStr for StrippedHttpRoute {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (raw_prefix, raw_addr) =
            input.split_once('=').with_context(|| format!("{input:?} must be formatted as PREFIX=ADDR"))?;
        let route = parse_prefixed_http_route(raw_prefix, raw_addr, true)?;
        Ok(Self(route))
    }
}

fn parse_prefixed_http_route(raw_prefix: &str, raw_addr: &str, strip_prefix: bool) -> anyhow::Result<HttpRoute> {
    let prefix: PathPrefix = raw_prefix.parse()?;
    if strip_prefix {
        anyhow::ensure!(!prefix.is_root(), "--http-strip requires a non-root path prefix (use --http for \"/\")");
    }
    validate_http_prefix(&prefix)?;
    let origin: HttpOriginTarget = raw_addr.parse()?;
    Ok(HttpRoute::plain(prefix, origin, strip_prefix))
}

pub(crate) fn validate_http_prefix(prefix: &PathPrefix) -> anyhow::Result<()> {
    for reserved in ["/.flareway", "/.cloudflared"] {
        let reserved_prefix = PathPrefix::new(reserved).expect("invariant: reserved prefix is valid");
        anyhow::ensure!(
            !reserved_prefix.matches(prefix.as_str()),
            "HTTP route prefix {:?} conflicts with flareway's reserved {reserved} namespace",
            prefix.as_str()
        );
    }
    Ok(())
}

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
pub struct ExposeArgs {
    /// Local HTTP/HTTPS/Unix origin to expose as [PREFIX=]TARGET (port, host:port, `http://...`, `https://...`, `unix:/path`, or `unix+tls:/path`); repeat for multiple routes.
    #[arg(long, value_name = "[PREFIX=]TARGET")]
    pub http: Vec<HttpRoute>,
    /// Local HTTP/HTTPS/Unix origin to expose as PREFIX=TARGET, stripping PREFIX before forwarding and setting X-Forwarded-Prefix.
    #[arg(long = "http-strip", value_name = "PREFIX=TARGET")]
    pub http_strip: Vec<StrippedHttpRoute>,
    /// Override the HTTP `Host` header sent to local HTTP/HTTPS/Unix origins (e.g. `localhost:3000`).
    #[arg(long = "http-host-header", value_name = "HOST", value_parser = parse_host_header)]
    pub http_host_header: Option<HeaderValue>,
    /// Disable TLS certificate verification for local `https://` or `unix+tls:` origins (for self-signed local dev certs).
    #[arg(long = "http-no-tls-verify", conflicts_with = "http_ca_file")]
    pub http_no_tls_verify: bool,
    /// PEM CA certificate bundle to trust for local `https://` or `unix+tls:` origins.
    #[arg(long = "http-ca-file", value_name = "PATH", conflicts_with = "http_no_tls_verify")]
    pub http_ca_file: Option<PathBuf>,
    /// Override TLS SNI server name for local `https://` or `unix+tls:` origins.
    #[arg(long = "http-origin-server-name", value_name = "HOST", value_parser = parse_origin_server_name)]
    pub http_origin_server_name: Option<String>,
    /// Local SSH server to expose, as a port or host:port.
    #[arg(long, value_name = "ADDR")]
    pub ssh: Option<OriginAddr>,
    /// Local TCP server to expose as NAME=ADDR (port or host:port); repeat for multiple routes.
    #[arg(long, value_name = "NAME=ADDR")]
    pub tcp: Vec<TcpRoute>,
    /// Encrypt `--tcp` carrier payloads end to end with Noise NK (X25519), hiding plaintext from Cloudflare TLS termination.
    #[arg(long, conflicts_with = "e2e_key_file")]
    pub e2e: bool,
    /// PKCS#8 X25519 private key PEM file for `--tcp` Noise E2E encryption.
    #[arg(long = "e2e-key-file", value_name = "PATH", conflicts_with = "e2e")]
    pub e2e_key_file: Option<PathBuf>,
}

impl ExposeArgs {
    #[must_use]
    pub fn has_http(&self) -> bool {
        !self.http.is_empty() || !self.http_strip.is_empty()
    }

    #[must_use]
    pub fn has_carrier(&self) -> bool {
        self.ssh.is_some() || !self.tcp.is_empty()
    }

    #[must_use]
    pub fn http_routes(&self) -> Vec<HttpRoute> {
        let mut routes: Vec<HttpRoute> = self
            .http
            .iter()
            .cloned()
            .chain(self.http_strip.iter().map(|stripped| stripped.0.clone()))
            .map(|mut route| {
                if let Some(host) = &self.http_host_header {
                    route.host_header = Some(host.clone());
                }
                if route.origin.is_tls() {
                    if self.http_no_tls_verify {
                        route.no_tls_verify = true;
                        route.ca_file = None;
                    } else if let Some(ca_file) = &self.http_ca_file {
                        route.ca_file = Some(ca_file.clone());
                        route.no_tls_verify = false;
                    }
                    if let Some(sni) = &self.http_origin_server_name {
                        route.origin_server_name = Some(sni.clone());
                    }
                }
                route
            })
            .collect();
        routes.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        routes
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.has_http() || self.has_carrier(),
            "expose at least one service with --http, --http-strip, --ssh or --tcp"
        );
        if self.e2e || self.e2e_key_file.is_some() {
            anyhow::ensure!(!self.tcp.is_empty(), "--e2e and --e2e-key-file require at least one --tcp route");
            anyhow::ensure!(!(self.e2e && self.e2e_key_file.is_some()), "--e2e and --e2e-key-file cannot be combined");
        }
        if self.http_host_header.is_some() {
            anyhow::ensure!(self.has_http(), "--http-host-header requires at least one --http or --http-strip route");
        }
        anyhow::ensure!(
            !(self.http_no_tls_verify && self.http_ca_file.is_some()),
            "--http-no-tls-verify and --http-ca-file cannot be combined"
        );
        if let Some(path) = &self.http_ca_file {
            anyhow::ensure!(!path.as_os_str().is_empty(), "--http-ca-file must not be empty");
        }
        if let Some(sni) = &self.http_origin_server_name {
            validate_origin_server_name(sni)?;
        }
        let has_tls = self.http.iter().chain(self.http_strip.iter().map(|s| &s.0)).any(|route| route.origin.is_tls());
        if self.http_no_tls_verify || self.http_ca_file.is_some() || self.http_origin_server_name.is_some() {
            anyhow::ensure!(
                has_tls,
                "--http-no-tls-verify, --http-ca-file and --http-origin-server-name require at least one https:// or unix+tls: origin"
            );
        }
        let mut seen_http = HashSet::with_capacity(self.http.len() + self.http_strip.len());
        for route in self.http_routes() {
            validate_http_prefix(&route.prefix)?;
            if route.strip_prefix {
                anyhow::ensure!(
                    !route.prefix.is_root(),
                    "--http-strip requires a non-root path prefix (use --http for \"/\")"
                );
            }
            #[cfg(not(unix))]
            if route.origin.is_unix() {
                anyhow::bail!(
                    "HTTP route {:?} uses Unix domain socket origin {:?}, which is only supported on Unix (Linux/macOS)",
                    route.prefix.as_str(),
                    route.origin.display_address()
                );
            }
            if !route.origin.is_tls() {
                anyhow::ensure!(
                    !route.no_tls_verify && route.ca_file.is_none() && route.origin_server_name.is_none(),
                    "HTTP route {:?} uses TLS options (no_tls_verify/ca_file/origin_server_name) on a non-TLS origin",
                    route.prefix.as_str()
                );
            }
            anyhow::ensure!(
                !(route.no_tls_verify && route.ca_file.is_some()),
                "HTTP route {:?} cannot set both no_tls_verify and ca_file",
                route.prefix.as_str()
            );
            if let Some(ca_file) = &route.ca_file {
                anyhow::ensure!(
                    !ca_file.as_os_str().is_empty(),
                    "HTTP route {:?} ca_file must not be empty",
                    route.prefix.as_str()
                );
            }
            if let Some(sni) = &route.origin_server_name {
                validate_origin_server_name(sni)?;
            }
            anyhow::ensure!(
                seen_http.insert(route.prefix.as_str().to_owned()),
                "duplicate HTTP route prefix {:?}",
                route.prefix.as_str()
            );
        }
        let mut seen_tcp = HashSet::with_capacity(self.tcp.len());
        for route in &self.tcp {
            anyhow::ensure!(
                seen_tcp.insert(route.name.as_str()),
                "duplicate --tcp route name {:?}",
                route.name.as_str()
            );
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
        for route in self.http_routes() {
            let tls = if route.origin.is_tls() {
                let ca_pem = match &route.ca_file {
                    Some(path) => {
                        let bytes = read_bounded(
                            path,
                            MAX_CA_FILE_BYTES + 1,
                            "reading HTTPS origin CA file",
                            "HTTPS origin CA file",
                        )?;
                        anyhow::ensure!(
                            u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= MAX_CA_FILE_BYTES,
                            "HTTPS origin CA file {} exceeds maximum size ({MAX_CA_FILE_BYTES} bytes)",
                            path.display()
                        );
                        Some(bytes)
                    }
                    None => None,
                };
                Some(OriginTlsConfig {
                    no_tls_verify: route.no_tls_verify,
                    server_name: route.origin_server_name.clone(),
                    ca_pem,
                })
            } else {
                None
            };
            let options = HttpOriginOptions {
                strip_prefix: route.strip_prefix.then(|| route.prefix.clone()),
                host_header: route.host_header,
                tls,
            };
            let origin = match &route.origin {
                HttpOriginTarget::Http(addr) | HttpOriginTarget::Https(addr) => {
                    HttpOrigin::with_options(addr.authority().clone(), options)?
                }
                HttpOriginTarget::Unix(path) | HttpOriginTarget::UnixTls(path) => {
                    HttpOrigin::with_unix_options(path.clone(), options)?
                }
            };
            if route.prefix.is_root() {
                ingress = ingress.fallback(Service::Http(origin));
            } else {
                ingress = ingress.route(route.prefix, Service::Http(origin));
            }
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
        let authority = base_url.authority().context("public URL has no hostname")?;
        let host = authority.host();
        let mut lines = Vec::new();
        let http_routes = self.http_routes();
        if http_routes.len() == 1 && http_routes[0].prefix.is_root() && !http_routes[0].strip_prefix {
            lines.push(format!("HTTP: {base_url}"));
        } else {
            for route in &http_routes {
                let strip = if route.strip_prefix { " (strip prefix)" } else { "" };
                lines.push(format!(
                    "HTTP ({}): https://{authority}{} -> {}{strip}",
                    route.prefix,
                    route.prefix,
                    route.origin.display_address()
                ));
            }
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
        let empty = Options::try_parse_from(["test"]).expect("clap defers service validation");
        assert!(empty.expose.validate().is_err(), "empty expose must be rejected");
        let stray_e2e = Options::try_parse_from(["test", "--ssh", "22", "--e2e"]).expect("clap defers e2e validation");
        assert!(stray_e2e.expose.validate().is_err(), "--e2e without --tcp must be rejected");

        for bad in ["", "-pg", "pg-", "PG", "a/b", "a.b", "pg=localhost", "pg5432", &format!("{}=1", "a".repeat(64))] {
            assert!(bad.parse::<TcpRoute>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn parses_http_routes_and_rejects_reserved_or_malformed_prefixes() {
        for (input, expected_prefix, expected_addr, expected_strip) in [
            ("8080", "/", "127.0.0.1:8080", false),
            ("localhost:3000", "/", "localhost:3000", false),
            ("[::1]:8080", "/", "[::1]:8080", false),
            ("http://127.0.0.1:8080", "/", "127.0.0.1:8080", false),
            ("https://127.0.0.1:8443", "/", "https://127.0.0.1:8443", false),
            ("/=3000", "/", "127.0.0.1:3000", false),
            ("/api=8080", "/api", "127.0.0.1:8080", false),
            ("/api=https://127.0.0.1:8443", "/api", "https://127.0.0.1:8443", false),
            ("/api/v2=localhost:9000", "/api/v2", "localhost:9000", false),
            ("unix:/run/app.sock", "/", "unix:/run/app.sock", false),
            ("/sock=unix+tls:/run/tls.sock", "/sock", "unix+tls:/run/tls.sock", false),
        ] {
            let route: HttpRoute = input.parse().expect("valid http route");
            assert_eq!(route.prefix.as_str(), expected_prefix, "{input}");
            assert_eq!(route.origin.display_address(), expected_addr, "{input}");
            assert_eq!(route.strip_prefix, expected_strip, "{input}");
        }

        let stripped: StrippedHttpRoute = "/docs=4000".parse().expect("valid stripped route");
        assert_eq!(stripped.0.prefix.as_str(), "/docs");
        assert_eq!(stripped.0.origin.display_address(), "127.0.0.1:4000");
        assert!(stripped.0.strip_prefix);

        let https_cli = Options::try_parse_from([
            "test",
            "--http",
            "https://127.0.0.1:8443",
            "--http-host-header",
            "dev.local:8443",
            "--http-no-tls-verify",
            "--http-origin-server-name",
            "dev.local",
        ])
        .expect("https cli flags");
        https_cli.expose.validate().expect("valid https cli flags");
        let routes = https_cli.expose.http_routes();
        assert!(routes[0].origin.is_tls());
        assert!(routes[0].no_tls_verify);
        assert_eq!(routes[0].host_header.as_ref().map(HeaderValue::as_bytes), Some(&b"dev.local:8443"[..]));
        assert_eq!(routes[0].origin_server_name.as_deref(), Some("dev.local"));

        // TLS flags require at least one https:// or unix+tls: route; --http-host-header requires an HTTP route.
        for bad_argv in [
            ["test", "--http", "8080", "--http-no-tls-verify"].as_slice(),
            ["test", "--http", "8080", "--http-origin-server-name", "dev.local"].as_slice(),
            ["test", "--ssh", "22", "--http-host-header", "dev.local"].as_slice(),
        ] {
            let parsed = Options::try_parse_from(bad_argv).expect("syntax ok");
            assert!(parsed.expose.validate().is_err(), "{bad_argv:?}");
        }

        let strip_only = Options::try_parse_from(["test", "--http-strip", "/docs=4000"]).expect("group accepts strip");
        assert!(strip_only.expose.has_http());
        assert_eq!(strip_only.expose.http_routes().len(), 1);

        for bad in [
            "/api",
            "api=8080",
            "/api/=8080",
            "/api?q=1=8080",
            "/a/../b=8080",
            "/.flareway=8080",
            "/.flareway/ssh=8080",
            "/.flareway/tcp/pg=8080",
            "/.cloudflared=8080",
            "/.cloudflared/qt-auth/callback=8080",
        ] {
            assert!(bad.parse::<HttpRoute>().is_err(), "HttpRoute should reject {bad:?}");
        }

        for bad_strip in ["8080", "/=8080", "/.flareway/x=8080", "/.cloudflared=8080", "/docs/=4000"] {
            assert!(bad_strip.parse::<StrippedHttpRoute>().is_err(), "StrippedHttpRoute should reject {bad_strip:?}");
        }

        // Non-reserved prefixes starting with similarly named dot folders stay allowed.
        assert!("/.well-known=8080".parse::<HttpRoute>().is_ok());
        assert!("/.flareway-demo=8080".parse::<HttpRoute>().is_ok());
    }

    #[test]
    fn unix_socket_routes_validate_by_platform_and_tls_rules() {
        let unix_cli =
            Options::try_parse_from(["test", "--http", "/sock=unix+tls:/run/app.sock", "--http-no-tls-verify"])
                .expect("unix cli syntax");
        #[cfg(unix)]
        {
            unix_cli.expose.validate().expect("unix socket route valid on unix");
            let ingress = unix_cli.expose.ingress_with_options(None, None).expect("unix ingress");
            assert!(matches!(
                ingress.resolve("/sock/ping"),
                Service::Http(o) if o.unix_path() == Some(std::path::Path::new("/run/app.sock")) && o.is_https()
            ));
        }
        #[cfg(not(unix))]
        {
            let err = unix_cli.expose.validate().expect_err("unix socket route refused on non-unix");
            assert!(err.to_string().contains("Unix"), "{err}");
        }

        let plain_unix_with_tls_flag =
            Options::try_parse_from(["test", "--http", "unix:/run/app.sock", "--http-no-tls-verify"])
                .expect("syntax ok");
        assert!(plain_unix_with_tls_flag.expose.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_http_and_tcp_routes() {
        let duplicate_tcp =
            Options::try_parse_from(["test", "--tcp", "pg=5432", "--tcp", "pg=5433"]).expect("syntax ok");
        assert!(duplicate_tcp.expose.ingress_with_options(None, None).is_err());

        for argv in [
            ["test", "--http", "8080", "--http", "/=9000"].as_slice(),
            ["test", "--http", "/api=8080", "--http", "/api=9000"].as_slice(),
            ["test", "--http", "/api=8080", "--http-strip", "/api=9000"].as_slice(),
        ] {
            let dup = Options::try_parse_from(argv).expect("syntax ok");
            assert!(dup.expose.validate().is_err(), "{argv:?}");
            assert!(dup.expose.ingress_with_options(None, None).is_err(), "{argv:?}");
        }
    }

    #[test]
    fn ingress_routes_multiple_http_prefixes_and_isolates_carrier_paths() {
        let options = Options::try_parse_from([
            "test",
            "--http",
            "/api=8081",
            "--http",
            "8080",
            "--http",
            "/api/v2=8082",
            "--http-strip",
            "/docs=4000",
            "--tcp",
            "pg=5432",
        ])
        .expect("valid");
        let ingress = options.expose.ingress_with_options(None, None).expect("ingress");

        assert!(
            matches!(ingress.resolve("/"), Service::Http(o) if o.authority().as_str() == "127.0.0.1:8080" && o.strip_prefix().is_none())
        );
        assert!(matches!(ingress.resolve("/api2"), Service::Http(o) if o.authority().as_str() == "127.0.0.1:8080"));
        assert!(
            matches!(ingress.resolve("/api/items"), Service::Http(o) if o.authority().as_str() == "127.0.0.1:8081" && o.strip_prefix().is_none())
        );
        assert!(
            matches!(ingress.resolve("/api/v2/users"), Service::Http(o) if o.authority().as_str() == "127.0.0.1:8082" && o.strip_prefix().is_none())
        );
        assert!(
            matches!(ingress.resolve("/docs/guide"), Service::Http(o) if o.authority().as_str() == "127.0.0.1:4000" && o.strip_prefix().map(PathPrefix::as_str) == Some("/docs"))
        );
        assert!(matches!(ingress.resolve("/.flareway/ready"), Service::Status(StatusCode::NO_CONTENT)));
        assert!(
            matches!(ingress.resolve("/.flareway/tcp/pg"), Service::TcpOverWebSocket(o) if o.address() == "127.0.0.1:5432")
        );
        assert!(matches!(ingress.resolve("/.flareway/tcp/unknown"), Service::Status(StatusCode::NOT_FOUND)));
        assert!(matches!(ingress.resolve("/.flareway/tcp"), Service::Status(StatusCode::NOT_FOUND)));
        assert!(
            matches!(ingress.resolve("/.flareway/tcp-other"), Service::Http(o) if o.authority().as_str() == "127.0.0.1:8080")
        );

        // Without a root `/` route, unmatched paths return 404 instead of routing to a prefixed HTTP origin.
        let prefix_only = Options::try_parse_from(["test", "--http", "/api=8081"]).expect("valid");
        let prefix_ingress = prefix_only.expose.ingress_with_options(None, None).expect("ingress");
        assert!(matches!(prefix_ingress.resolve("/"), Service::Status(StatusCode::NOT_FOUND)));
        assert!(
            matches!(prefix_ingress.resolve("/api/ping"), Service::Http(o) if o.authority().as_str() == "127.0.0.1:8081")
        );
    }

    #[test]
    fn announcements_cover_http_ssh_and_tcp_secrets() {
        let expose = ExposeArgs {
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

        // Single root HTTP keeps the exact legacy HTTP line.
        let single_root = ExposeArgs { http: vec!["8080".parse().expect("origin")], ..ExposeArgs::default() };
        assert_eq!(
            single_root.announcement(&url, AnnouncementSecrets::default(), None).expect("single"),
            ["HTTP: https://mybox.example.workers.dev/"]
        );

        // Single non-root prefix and multi-route HTTP print sorted route mappings.
        let prefix_only = ExposeArgs { http: vec!["/api=8080".parse().expect("api")], ..ExposeArgs::default() };
        assert_eq!(
            prefix_only.announcement(&url, AnnouncementSecrets::default(), None).expect("prefix"),
            ["HTTP (/api): https://mybox.example.workers.dev/api -> 127.0.0.1:8080"]
        );

        let multi = ExposeArgs {
            http: vec!["/api=8081".parse().expect("api"), "3000".parse().expect("root")],
            http_strip: vec!["/docs=4000".parse().expect("docs")],
            ..ExposeArgs::default()
        };
        assert_eq!(
            multi.announcement(&url, AnnouncementSecrets::default(), None).expect("multi"),
            [
                "HTTP (/): https://mybox.example.workers.dev/ -> 127.0.0.1:3000",
                "HTTP (/api): https://mybox.example.workers.dev/api -> 127.0.0.1:8081",
                "HTTP (/docs): https://mybox.example.workers.dev/docs -> 127.0.0.1:4000 (strip prefix)",
            ]
        );
    }

    #[test]
    fn announcements_require_an_absolute_https_url() {
        let expose = ExposeArgs { http: vec!["8080".parse().expect("origin")], ..ExposeArgs::default() };
        for input in ["/relative", "http://mybox.example.workers.dev/"] {
            assert!(expose.announcement(&input.parse().expect("URI"), AnnouncementSecrets::default(), None).is_err());
        }
        let no_tcp_e2e = ExposeArgs { http: vec!["8080".parse().expect("origin")], e2e: true, ..ExposeArgs::default() };
        assert!(no_tcp_e2e.validate().is_err());
    }
}
