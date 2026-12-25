//! Declarative TOML configuration loader for `flareway serve`.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};
use flareway::{LoginLifetime, ZoneHostname};
use flareway_auth::MailRule;
use flareway_edge::ingress::PathPrefix;
use flareway_relay::worker::WorkerName;
use serde::Deserialize;
use uuid::Uuid;

use crate::account::parse_account;
use crate::auth_options::{parse_login_lifetime, read_bounded};
use crate::expose::{
    HttpRoute, StrippedHttpRoute, TcpRoute, parse_host_header, parse_origin_server_name, validate_http_prefix,
};
use crate::logging::LoggingArgs;
use crate::origin::{HttpOriginTarget, OriginAddr};
use crate::serve_cmd::BackendArg;
use crate::transport::{IpVersionArg, ProtocolArg};

// Why: bounds arbitrary config files cleanly without restricting multi-route service profiles.
const MAX_CONFIG_BYTES: usize = 128 * 1024;

#[derive(Default)]
pub struct ServeConfig {
    pub name: Option<WorkerName>,
    pub account_id: Option<Uuid>,
    pub api_token_file: Option<PathBuf>,
    pub http: Vec<HttpRoute>,
    pub http_strip: Vec<StrippedHttpRoute>,
    pub ssh: Option<OriginAddr>,
    pub tcp: Vec<TcpRoute>,
    pub e2e: bool,
    pub e2e_key_file: Option<PathBuf>,
    pub relay: RelayConfigSection,
    pub auth: AuthConfigSection,
    pub transport: TransportConfigSection,
    pub logging: LoggingArgs,
    pub health: HealthConfigSection,
}

#[derive(Default)]
pub struct HealthConfigSection {
    pub addr: Option<OriginAddr>,
    pub file: Option<PathBuf>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RelayConfigSection {
    pub backend: Option<BackendArg>,
    pub hostname: Option<ZoneHostname>,
}

#[derive(Default)]
pub struct AuthConfigSection {
    pub password_file: Option<PathBuf>,
    pub passkey_file: Option<PathBuf>,
    pub basic: bool,
    pub login_lifetime: Option<LoginLifetime>,
    pub allow_email: Vec<MailRule>,
    pub allow_tcp_email: Vec<MailRule>,
    pub tcp_secret_file: Option<PathBuf>,
    pub ssh_secret_file: Option<PathBuf>,
    pub access_policy: Option<PathBuf>,
}

#[derive(Default)]
pub struct TransportConfigSection {
    pub protocol: Option<ProtocolArg>,
    pub edge_ip_version: Option<IpVersionArg>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawServeConfig {
    name: Option<String>,
    account_id: Option<String>,
    api_token_file: Option<PathBuf>,
    #[serde(default)]
    http: Vec<RawHttpRoute>,
    ssh: Option<OriginAddr>,
    #[serde(default)]
    tcp: BTreeMap<String, OriginAddr>,
    #[serde(default)]
    e2e: bool,
    e2e_key_file: Option<PathBuf>,
    #[serde(default)]
    relay: RelayConfigSection,
    #[serde(default)]
    auth: RawAuthConfig,
    #[serde(default)]
    transport: RawTransportConfig,
    #[serde(default)]
    logging: RawLoggingConfig,
    #[serde(default)]
    health: RawHealthConfig,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawHealthConfig {
    addr: Option<OriginAddr>,
    file: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHttpRoute {
    prefix: Option<String>,
    origin: HttpOriginTarget,
    #[serde(default)]
    strip_prefix: bool,
    host_header: Option<String>,
    #[serde(default)]
    no_tls_verify: bool,
    ca_file: Option<PathBuf>,
    origin_server_name: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawAuthConfig {
    password_file: Option<PathBuf>,
    passkey_file: Option<PathBuf>,
    #[serde(default)]
    basic: bool,
    login_lifetime: Option<String>,
    #[serde(default)]
    allow_email: Vec<String>,
    #[serde(default)]
    allow_tcp_email: Vec<String>,
    tcp_secret_file: Option<PathBuf>,
    ssh_secret_file: Option<PathBuf>,
    access_policy: Option<PathBuf>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawTransportConfig {
    protocol: Option<ProtocolArg>,
    edge_ip_version: Option<IpVersionArg>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawLoggingConfig {
    log: Option<String>,
    file_log: Option<String>,
    log_dir: Option<PathBuf>,
    log_retain: Option<usize>,
}

pub fn load_serve_config(path: &Path) -> anyhow::Result<ServeConfig> {
    let limit = u64::try_from(MAX_CONFIG_BYTES + 1).unwrap_or(u64::MAX);
    let bytes = read_bounded(path, limit, "opening the configuration file", "configuration file")?;
    ensure!(
        bytes.len() <= MAX_CONFIG_BYTES,
        "configuration file {} exceeds maximum size ({MAX_CONFIG_BYTES} bytes)",
        path.display()
    );
    let text = String::from_utf8(bytes)
        .with_context(|| format!("configuration file {} must be valid UTF-8", path.display()))?;
    let abs = std::path::absolute(path).with_context(|| format!("resolving config path {}", path.display()))?;
    let base_dir = abs.parent().context("config path has no parent directory")?;
    parse_serve_config(&text, base_dir).with_context(|| format!("loading configuration file {}", path.display()))
}

pub fn parse_serve_config(text: &str, base_dir: &Path) -> anyhow::Result<ServeConfig> {
    let raw: RawServeConfig = toml::from_str(text).context("parsing TOML configuration")?;
    let name = raw.name.as_deref().map(str::parse).transpose()?;
    let account_id = raw.account_id.as_deref().map(parse_account).transpose()?;
    let api_token_file = resolve_opt_path(raw.api_token_file, base_dir, "api_token_file")?;
    let (http, http_strip) = parse_http_routes(raw.http, base_dir)?;
    let tcp = parse_tcp_routes(raw.tcp)?;
    let e2e_key_file = resolve_opt_path(raw.e2e_key_file, base_dir, "e2e_key_file")?;
    ensure!(!(raw.e2e && e2e_key_file.is_some()), "e2e and e2e_key_file cannot both be set in config");
    ensure!(
        raw.relay.hostname.is_none() || raw.relay.backend.is_none_or(|backend| backend == BackendArg::Zone),
        "relay.hostname needs relay.backend = \"zone\""
    );

    let auth = AuthConfigSection {
        password_file: resolve_opt_path(raw.auth.password_file, base_dir, "auth.password_file")?,
        passkey_file: resolve_opt_path(raw.auth.passkey_file, base_dir, "auth.passkey_file")?,
        basic: raw.auth.basic,
        login_lifetime: raw
            .auth
            .login_lifetime
            .as_deref()
            .map(|text| parse_login_lifetime(text).context("validating auth.login_lifetime"))
            .transpose()?,
        allow_email: parse_mail_rules(raw.auth.allow_email, "auth.allow_email")?,
        allow_tcp_email: parse_mail_rules(raw.auth.allow_tcp_email, "auth.allow_tcp_email")?,
        tcp_secret_file: resolve_opt_path(raw.auth.tcp_secret_file, base_dir, "auth.tcp_secret_file")?,
        ssh_secret_file: resolve_opt_path(raw.auth.ssh_secret_file, base_dir, "auth.ssh_secret_file")?,
        access_policy: resolve_opt_path(raw.auth.access_policy, base_dir, "auth.access_policy")?,
    };
    let transport =
        TransportConfigSection { protocol: raw.transport.protocol, edge_ip_version: raw.transport.edge_ip_version };
    let logging = parse_logging(raw.logging, base_dir)?;
    let health = HealthConfigSection {
        addr: raw.health.addr,
        file: resolve_opt_path(raw.health.file, base_dir, "health.file")?,
    };

    Ok(ServeConfig {
        name,
        account_id,
        api_token_file,
        http,
        http_strip,
        ssh: raw.ssh,
        tcp,
        e2e: raw.e2e,
        e2e_key_file,
        relay: raw.relay,
        auth,
        transport,
        logging,
        health,
    })
}

fn resolve_opt_path(path: Option<PathBuf>, base_dir: &Path, field: &str) -> anyhow::Result<Option<PathBuf>> {
    path.map(|value| resolve_config_path(value, base_dir, field)).transpose()
}

fn resolve_config_path(path: PathBuf, base_dir: &Path, field: &str) -> anyhow::Result<PathBuf> {
    ensure!(!path.as_os_str().is_empty(), "{field} must not be empty");
    if path.is_absolute() {
        return Ok(path);
    }
    Ok(base_dir.join(path))
}

fn parse_http_routes(
    raw_routes: Vec<RawHttpRoute>,
    base_dir: &Path,
) -> anyhow::Result<(Vec<HttpRoute>, Vec<StrippedHttpRoute>)> {
    let mut seen = HashSet::with_capacity(raw_routes.len());
    let mut http = Vec::new();
    let mut http_strip = Vec::new();
    for mut route in raw_routes {
        let prefix: PathPrefix = route.prefix.as_deref().unwrap_or("/").parse()?;
        validate_http_prefix(&prefix)?;
        ensure!(seen.insert(prefix.as_str().to_owned()), "duplicate HTTP route prefix {:?}", prefix.as_str());
        route.origin.resolve_relative_to(base_dir);
        let host_header = route.host_header.as_deref().map(parse_host_header).transpose()?;
        let ca_file = resolve_opt_path(route.ca_file, base_dir, "http.ca_file")?;
        let origin_server_name = route.origin_server_name.as_deref().map(parse_origin_server_name).transpose()?;
        if !route.origin.is_tls() {
            ensure!(
                !route.no_tls_verify && ca_file.is_none() && origin_server_name.is_none(),
                "HTTP route {:?} sets TLS options (no_tls_verify/ca_file/origin_server_name) on a non-TLS origin",
                prefix.as_str()
            );
        }
        ensure!(
            !(route.no_tls_verify && ca_file.is_some()),
            "HTTP route {:?} cannot set both no_tls_verify and ca_file",
            prefix.as_str()
        );
        let parsed = HttpRoute {
            prefix: prefix.clone(),
            origin: route.origin,
            strip_prefix: route.strip_prefix,
            host_header,
            no_tls_verify: route.no_tls_verify,
            ca_file,
            ca_pem: None,
            origin_server_name,
        };
        if route.strip_prefix {
            ensure!(!prefix.is_root(), "strip_prefix requires a non-root HTTP prefix");
            http_strip.push(StrippedHttpRoute(parsed));
        } else {
            http.push(parsed);
        }
    }
    Ok((http, http_strip))
}

fn parse_tcp_routes(raw_tcp: BTreeMap<String, OriginAddr>) -> anyhow::Result<Vec<TcpRoute>> {
    raw_tcp.into_iter().map(|(name, origin)| Ok(TcpRoute { name: name.parse()?, origin })).collect()
}

fn parse_mail_rules(raw_rules: Vec<String>, field: &str) -> anyhow::Result<Vec<MailRule>> {
    raw_rules.into_iter().map(|rule| rule.parse().with_context(|| format!("validating {field} rule"))).collect()
}

fn parse_logging(raw: RawLoggingConfig, base_dir: &Path) -> anyhow::Result<LoggingArgs> {
    ensure!(!raw.log.as_deref().is_some_and(|v| v.trim().is_empty()), "logging.log must not be empty");
    ensure!(!raw.file_log.as_deref().is_some_and(|v| v.trim().is_empty()), "logging.file_log must not be empty");
    ensure!(raw.log_retain != Some(0), "logging.log_retain must be at least one file");
    let log_dir = resolve_opt_path(raw.log_dir, base_dir, "logging.log_dir")?;
    Ok(LoggingArgs { log: raw.log, file_log: raw.file_log, log_dir, log_retain: raw.log_retain })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_serve_profile_and_resolves_relative_paths_from_config_directory() {
        let dir = tempfile::tempdir().expect("dir");
        let abs_policy = dir.path().join("abs-policy.json");
        let abs_policy_toml = abs_policy.to_string_lossy().replace('\\', "/");
        let doc = format!(
            r#"
name = "mybox"
account_id = "0123456789abcdef0123456789abcdef"
api_token_file = "./secrets/cf-token"
ssh = 22
e2e = true

[[http]]
origin = 3000

[[http]]
prefix = "/api"
origin = "127.0.0.1:8080"

[[http]]
prefix = "/docs"
origin = 4000
strip_prefix = true

[tcp]
pg = 5432
vnc = "10.0.0.2:5900"

[auth]
password_file = "secrets/accounts"
passkey_file = "secrets/passkeys.json"
basic = true
login_lifetime = "7d"
allow_email = ["*@example.com"]
allow_tcp_email = ["ops@example.com"]
tcp_secret_file = "secrets/tcp-secret"
ssh_secret_file = "secrets/ssh-secret"
access_policy = "{abs_policy_toml}"

[relay]
backend = "vpc"

[transport]
protocol = "http2"
edge_ip_version = 4

[logging]
log = "debug"
file_log = "warn"
log_dir = "./logs"
log_retain = 14

[health]
addr = 20241
file = "./run/health.json"
"#
        );

        let parsed = parse_serve_config(&doc, dir.path()).expect("valid profile");
        assert_eq!(parsed.name.as_ref().map(WorkerName::as_str), Some("mybox"));
        assert_eq!(parsed.relay.backend, Some(BackendArg::Vpc));
        assert_eq!(parsed.account_id, Some("0123456789abcdef0123456789abcdef".parse::<Uuid>().expect("uuid")));
        assert_eq!(parsed.api_token_file, Some(dir.path().join("./secrets/cf-token")));
        assert_eq!(parsed.http.len(), 2);
        assert_eq!(parsed.http[0].prefix.as_str(), "/");
        assert_eq!(parsed.http[0].origin.display_address(), "127.0.0.1:3000");
        assert_eq!(parsed.http[1].prefix.as_str(), "/api");
        assert_eq!(parsed.http[1].origin.display_address(), "127.0.0.1:8080");
        assert_eq!(parsed.http_strip.len(), 1);
        assert_eq!(parsed.http_strip[0].0.prefix.as_str(), "/docs");
        assert_eq!(parsed.http_strip[0].0.origin.display_address(), "127.0.0.1:4000");
        assert!(parsed.http_strip[0].0.strip_prefix);
        assert_eq!(parsed.ssh.as_ref().map(OriginAddr::socket_address).as_deref(), Some("127.0.0.1:22"));
        assert_eq!(parsed.tcp.len(), 2);
        assert_eq!(parsed.tcp[0].name.as_str(), "pg");
        assert_eq!(parsed.tcp[1].name.as_str(), "vnc");
        assert!(parsed.e2e);
        assert!(parsed.e2e_key_file.is_none());
        assert_eq!(parsed.auth.password_file, Some(dir.path().join("secrets/accounts")));
        assert_eq!(parsed.auth.passkey_file, Some(dir.path().join("secrets/passkeys.json")));
        assert!(parsed.auth.basic);
        assert_eq!(parsed.auth.login_lifetime, Some(parse_login_lifetime("7d").expect("lifetime")));
        assert_eq!(parsed.auth.allow_email.len(), 1);
        assert_eq!(parsed.auth.allow_tcp_email.len(), 1);
        assert_eq!(parsed.auth.tcp_secret_file, Some(dir.path().join("secrets/tcp-secret")));
        assert_eq!(parsed.auth.ssh_secret_file, Some(dir.path().join("secrets/ssh-secret")));
        assert_eq!(parsed.auth.access_policy, Some(abs_policy));
        assert_eq!(parsed.transport.protocol, Some(ProtocolArg::Http2));
        assert_eq!(parsed.transport.edge_ip_version, Some(IpVersionArg::V4));
        assert_eq!(parsed.logging.log.as_deref(), Some("debug"));
        assert_eq!(parsed.logging.file_log.as_deref(), Some("warn"));
        assert_eq!(parsed.logging.log_dir, Some(dir.path().join("./logs")));
        assert_eq!(parsed.logging.log_retain, Some(14));
        assert_eq!(parsed.health.addr.as_ref().map(OriginAddr::socket_address).as_deref(), Some("127.0.0.1:20241"));
        assert_eq!(parsed.health.file, Some(dir.path().join("./run/health.json")));
    }

    #[test]
    fn parses_https_routes_host_header_and_rejects_invalid_tls_route_options() {
        let dir = tempfile::tempdir().expect("dir");
        let ok_doc = r#"
[[http]]
origin = "https://127.0.0.1:8443"
host_header = "app.local:8443"
ca_file = "./certs/dev-ca.pem"
origin_server_name = "app.local"

[[http]]
prefix = "/alt"
origin = "https://localhost:9443"
strip_prefix = true
no_tls_verify = true

[[http]]
prefix = "/sock"
origin = "unix:/run/app.sock"

[[http]]
prefix = "/sock-tls"
origin = "unix+tls:./run/tls.sock"
no_tls_verify = true
"#;
        let parsed = parse_serve_config(ok_doc, dir.path()).expect("valid https/unix routes");
        assert_eq!(parsed.http.len(), 3);
        assert!(parsed.http[0].origin.is_tls());
        assert_eq!(parsed.http[0].host_header.as_ref().map(http::HeaderValue::as_bytes), Some(&b"app.local:8443"[..]));
        assert_eq!(parsed.http[0].ca_file, Some(dir.path().join("./certs/dev-ca.pem")));
        assert_eq!(parsed.http[0].origin_server_name.as_deref(), Some("app.local"));
        assert_eq!(parsed.http[1].origin.display_address(), "unix:/run/app.sock");
        assert!(parsed.http[1].origin.is_unix());
        assert!(!parsed.http[1].origin.is_tls());
        assert!(parsed.http[2].origin.is_unix());
        assert!(parsed.http[2].origin.is_tls());
        assert_eq!(
            parsed.http[2].origin.display_address(),
            format!("unix+tls:{}", dir.path().join("./run/tls.sock").display())
        );
        assert_eq!(parsed.http_strip.len(), 1);
        assert!(parsed.http_strip[0].0.no_tls_verify);

        for bad in [
            "[[http]]\norigin = 8080\nno_tls_verify = true\n",
            "[[http]]\norigin = \"http://127.0.0.1:8080\"\nca_file = \"./ca.pem\"\n",
            "[[http]]\norigin = \"unix:/run/app.sock\"\nno_tls_verify = true\n",
            "[[http]]\norigin = 8080\norigin_server_name = \"app.local\"\n",
            "[[http]]\norigin = \"https://127.0.0.1:8443\"\nno_tls_verify = true\nca_file = \"./ca.pem\"\n",
            "[[http]]\norigin = 8080\nhost_header = \"bad host\"\n",
            "[[http]]\norigin = \"https://127.0.0.1:8443\"\norigin_server_name = \"bad host!\"\n",
        ] {
            assert!(parse_serve_config(bad, dir.path()).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_inline_secrets_unknown_fields_invalid_routes_conflicts_and_oversized_files() {
        let dir = tempfile::tempdir().expect("dir");
        for bad in [
            "api_token = \"plaintext-secret\"",
            "unknown_key = true",
            "account_id = \"01234567-89ab-cdef-0123-456789abcdef\"",
            "name = \"-bad\"",
            "api_token_file = \"\"",
            "e2e = true\ne2e_key_file = \"e2e.pem\"",
            "[[http]]\nprefix = \"/.flareway/ssh\"\norigin = 8080",
            "[[http]]\nprefix = \"/.cloudflared/callback\"\norigin = 8080",
            "[[http]]\nprefix = \"/\"\norigin = 8080\nstrip_prefix = true",
            "[[http]]\norigin = 3000\n[[http]]\nprefix = \"/\"\norigin = 4000",
            "[relay]\nbackend = \"vpc\"\nhostname = \"app.example.com\"",
            "[relay]\nhostname = \"box.alice.workers.dev\"",
            "[logging]\nlog_retain = 0",
            "[logging]\nlog = \"   \"",
            "[logging]\nfile_log = \"\"",
            "[health]\nfile = \"\"",
            "[health]\nunknown_health_key = 1",
        ] {
            assert!(parse_serve_config(bad, dir.path()).is_err(), "expected rejection for:\n{bad}");
        }

        let oversized_path = dir.path().join("huge.toml");
        std::fs::write(&oversized_path, "a".repeat(MAX_CONFIG_BYTES + 1)).expect("write huge");
        assert!(load_serve_config(&oversized_path).is_err());
    }
}
