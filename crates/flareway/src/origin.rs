//! Local origin addresses, HTTP/TCP routes, validation, and [`Ingress`] assembly.

use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use flareway_auth::carrier::{CarrierRoute, validate_tcp_name};
use flareway_auth::noise::NoisePrivateKey;
use flareway_edge::ingress::{Ingress, PathPrefix};
use flareway_edge::service::{
    HttpOrigin, HttpOriginOptions, OriginTlsConfig, READY_PATH, SSH_PATH, Service, SessionRegistry, TCP_PATH_PREFIX,
    TcpOrigin, validate_origin_server_name,
};
use http::uri::Authority;
use http::{HeaderValue, StatusCode, Uri};
use serde::de::{self, Deserializer, Visitor};

use crate::error::{Error, Result};

// Why: bounds local CA PEM bundles read from disk cleanly while allowing multi-cert chains.
const MAX_CA_FILE_BYTES: u64 = 1024 * 1024;

/// Local TCP origin address: a bare port (`8080`) means `127.0.0.1:8080`, otherwise `host:port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginAddr(Authority);

/// Local HTTP, HTTPS, or Unix domain socket origin target:
/// bare `PORT`, `HOST:PORT`, `http://HOST[:PORT]`, `https://HOST[:PORT]`, `unix:/PATH`, or `unix+tls:/PATH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpOriginTarget {
    Http(OriginAddr),
    Https(OriginAddr),
    Unix(PathBuf),
    UnixTls(PathBuf),
}

impl HttpOriginTarget {
    #[must_use]
    pub const fn is_tls(&self) -> bool {
        matches!(self, Self::Https(_) | Self::UnixTls(_))
    }

    #[must_use]
    pub const fn is_unix(&self) -> bool {
        matches!(self, Self::Unix(_) | Self::UnixTls(_))
    }

    /// Resolves a relative Unix socket path against `base_dir` (leaving absolute Unix paths and TCP targets unchanged).
    pub fn resolve_relative_to(&mut self, base_dir: &Path) {
        let path = match self {
            Self::Unix(path) | Self::UnixTls(path) => path,
            Self::Http(_) | Self::Https(_) => return,
        };
        // Why: on Windows a POSIX absolute path like `/run/app.sock` has `is_absolute() == false`; preserve leading `/`.
        let already_abs = path.is_absolute() || path.to_str().is_some_and(|text| text.starts_with('/'));
        if !already_abs {
            *path = base_dir.join(&*path);
        }
    }

    #[must_use]
    pub fn display_address(&self) -> String {
        match self {
            Self::Http(addr) => addr.socket_address(),
            Self::Https(addr) => format!("https://{}", addr.socket_address()),
            Self::Unix(path) => format!("unix:{}", path.display()),
            Self::UnixTls(path) => format!("unix+tls:{}", path.display()),
        }
    }
}

fn parse_unix_socket_path(raw: &str, full_input: &str) -> std::result::Result<PathBuf, OriginAddrError> {
    let normalized = if let Some(after_triple) = raw.strip_prefix("///") {
        format!("/{after_triple}")
    } else if raw.starts_with("//") {
        // Why: `unix://host/path` looks like an authority-bearing URL rather than a local socket path.
        return Err(OriginAddrError::Malformed(full_input.to_owned()));
    } else {
        raw.to_owned()
    };
    if normalized.trim().is_empty()
        || normalized == "/"
        || normalized.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(OriginAddrError::Malformed(full_input.to_owned()));
    }
    Ok(PathBuf::from(normalized))
}

impl FromStr for HttpOriginTarget {
    type Err = OriginAddrError;

    fn from_str(input: &str) -> std::result::Result<Self, Self::Err> {
        if let Some(rest) = input.strip_prefix("unix+tls:") {
            return Ok(Self::UnixTls(parse_unix_socket_path(rest, input)?));
        }
        if let Some(rest) = input.strip_prefix("unix:") {
            return Ok(Self::Unix(parse_unix_socket_path(rest, input)?));
        }
        if let Some((scheme, _)) = input.split_once("://") {
            let is_https = match scheme {
                "http" => false,
                "https" => true,
                _ => return Err(OriginAddrError::Malformed(input.to_owned())),
            };
            let uri: Uri = input.parse().map_err(|_| OriginAddrError::Malformed(input.to_owned()))?;
            if uri.query().is_some() || !matches!(uri.path(), "" | "/") {
                return Err(OriginAddrError::Malformed(input.to_owned()));
            }
            let auth = uri.authority().ok_or_else(|| OriginAddrError::Malformed(input.to_owned()))?;
            if auth.as_str().contains('@') {
                return Err(OriginAddrError::Malformed(input.to_owned()));
            }
            let default_port = if is_https { 443 } else { 80 };
            let port = auth.port_u16().unwrap_or(default_port);
            let canonical = Authority::try_from(format!("{}:{port}", auth.host()))
                .map_err(|_| OriginAddrError::Malformed(input.to_owned()))?;
            let addr = OriginAddr(canonical);
            return Ok(if is_https { Self::Https(addr) } else { Self::Http(addr) });
        }
        Ok(Self::Http(input.parse()?))
    }
}

impl<'de> serde::Deserialize<'de> for HttpOriginTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct HttpOriginVisitor;

        impl Visitor<'_> for HttpOriginVisitor {
            type Value = HttpOriginTarget;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a TCP port (0-65535), host:port, http://host[:port], https://host[:port], unix:/path, or unix+tls:/path",
                )
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Self::Value, E> {
                let port =
                    u16::try_from(value).map_err(|_| E::custom(format!("port {value} out of range 0..=65535")))?;
                Ok(HttpOriginTarget::Http(OriginAddr::loopback(port)))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Self::Value, E> {
                let port =
                    u16::try_from(value).map_err(|_| E::custom(format!("port {value} out of range 0..=65535")))?;
                Ok(HttpOriginTarget::Http(OriginAddr::loopback(port)))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                value.parse().map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_any(HttpOriginVisitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OriginAddrError {
    #[error("{0:?} is not a port number or a host:port address")]
    Malformed(String),
    #[error("{0:?} has no port; write host:port")]
    MissingPort(String),
}

impl FromStr for OriginAddr {
    type Err = OriginAddrError;

    fn from_str(input: &str) -> std::result::Result<Self, Self::Err> {
        if let Ok(port) = input.parse::<u16>() {
            return Ok(Self::loopback(port));
        }
        let parsed = Authority::from_str(input).map_err(|_| OriginAddrError::Malformed(input.to_owned()))?;
        let port = parsed.port_u16().ok_or_else(|| OriginAddrError::MissingPort(input.to_owned()))?;
        // Why: rebuilding from host and port drops any `user@` part, which has no meaning for a local origin.
        let canonical = Authority::try_from(format!("{}:{port}", parsed.host()))
            .map_err(|_| OriginAddrError::Malformed(input.to_owned()))?;
        Ok(Self(canonical))
    }
}

impl OriginAddr {
    /// Creates `127.0.0.1:<port>`.
    ///
    /// # Panics
    /// Never in practice: `127.0.0.1:<u16>` is always a valid HTTP authority.
    #[must_use]
    pub fn loopback(port: u16) -> Self {
        let local = Authority::try_from(format!("127.0.0.1:{port}"))
            .expect("invariant: a loopback address with a u16 port is a valid authority");
        Self(local)
    }

    #[must_use]
    pub const fn authority(&self) -> &Authority {
        &self.0
    }

    /// `host:port` as a socket address string, with IPv6 hosts kept in brackets.
    #[must_use]
    pub fn socket_address(&self) -> String {
        self.0.as_str().to_owned()
    }

    /// Returns the port stored in this origin address.
    ///
    /// # Panics
    /// Never in practice: `OriginAddr` enforces a valid port at construction.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.0.port_u16().expect("invariant: OriginAddr always stores a port")
    }
}

impl From<u16> for OriginAddr {
    fn from(port: u16) -> Self {
        Self::loopback(port)
    }
}

impl<'de> serde::Deserialize<'de> for OriginAddr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct OriginVisitor;

        impl Visitor<'_> for OriginVisitor {
            type Value = OriginAddr;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a TCP port (0-65535) or host:port string")
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Self::Value, E> {
                let port =
                    u16::try_from(value).map_err(|_| E::custom(format!("port {value} out of range 0..=65535")))?;
                Ok(OriginAddr::loopback(port))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Self::Value, E> {
                let port =
                    u16::try_from(value).map_err(|_| E::custom(format!("port {value} out of range 0..=65535")))?;
                Ok(OriginAddr::loopback(port))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                value.parse().map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_any(OriginVisitor)
    }
}

/// One HTTP or HTTPS route mapping `[PREFIX=]TARGET` to a local HTTP/HTTPS/Unix origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRoute {
    pub prefix: PathPrefix,
    pub origin: HttpOriginTarget,
    pub strip_prefix: bool,
    pub host_header: Option<HeaderValue>,
    pub no_tls_verify: bool,
    pub ca_file: Option<PathBuf>,
    pub ca_pem: Option<Vec<u8>>,
    pub origin_server_name: Option<String>,
}

impl HttpRoute {
    #[must_use]
    pub const fn plain(prefix: PathPrefix, origin: HttpOriginTarget, strip_prefix: bool) -> Self {
        Self {
            prefix,
            origin,
            strip_prefix,
            host_header: None,
            no_tls_verify: false,
            ca_file: None,
            ca_pem: None,
            origin_server_name: None,
        }
    }

    #[must_use]
    pub fn with_host_header(mut self, host: HeaderValue) -> Self {
        self.host_header = Some(host);
        self
    }

    #[must_use]
    pub const fn with_no_tls_verify(mut self, enabled: bool) -> Self {
        self.no_tls_verify = enabled;
        self
    }

    #[must_use]
    pub fn with_ca_pem(mut self, pem: Vec<u8>) -> Self {
        self.ca_pem = Some(pem);
        self
    }

    #[must_use]
    pub fn with_origin_server_name(mut self, server_name: impl Into<String>) -> Self {
        self.origin_server_name = Some(server_name.into());
        self
    }
}

/// Parses and validates an HTTP `Host` header override (`host` or `host:port`, no userinfo/whitespace).
pub fn parse_host_header(input: &str) -> Result<HeaderValue> {
    if input.is_empty() {
        return Err(Error::InvalidConfig("HTTP Host header override must not be empty".into()));
    }
    let authority: Authority = input.parse().map_err(|_| {
        Error::InvalidConfig(format!("{input:?} is not a valid HTTP Host header (use host or host:port)"))
    })?;
    if authority.as_str().contains('@') {
        return Err(Error::InvalidConfig("HTTP Host header override must not contain user information".into()));
    }
    HeaderValue::from_str(authority.as_str())
        .map_err(|_| Error::InvalidConfig("HTTP Host header override must be valid header ASCII".into()))
}

/// Validates a TLS SNI server name for local `https://` or `unix+tls:` origins.
pub fn parse_origin_server_name(input: &str) -> Result<String> {
    validate_origin_server_name(input)?;
    Ok(input.to_owned())
}

/// Rejects HTTP prefixes that would collide with flareway's reserved internal namespaces.
///
/// # Panics
/// Never in practice: the built-in reserved namespace strings are valid path prefixes.
pub fn validate_http_prefix(prefix: &PathPrefix) -> Result<()> {
    for reserved in ["/.flareway", "/.cloudflared"] {
        let reserved_prefix = PathPrefix::new(reserved).expect("invariant: reserved prefix is valid");
        if reserved_prefix.matches(prefix.as_str()) {
            return Err(Error::InvalidConfig(format!(
                "HTTP route prefix {:?} conflicts with flareway's reserved {reserved} namespace",
                prefix.as_str()
            )));
        }
    }
    Ok(())
}

impl FromStr for HttpRoute {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self> {
        if let Some((raw_prefix, raw_addr)) = input.split_once('=') {
            return parse_prefixed_http_route(raw_prefix, raw_addr, false);
        }
        if input.starts_with('/') {
            return Err(Error::InvalidConfig(format!("HTTP route {input:?} must be ADDR or PREFIX=ADDR")));
        }
        let origin: HttpOriginTarget = input.parse()?;
        Ok(Self::plain(PathPrefix::new("/").expect("invariant: root prefix is valid"), origin, false))
    }
}

/// Parses a `PREFIX=ADDR` HTTP route, optionally stripping `PREFIX` before forwarding.
pub fn parse_prefixed_http_route(raw_prefix: &str, raw_addr: &str, strip_prefix: bool) -> Result<HttpRoute> {
    let prefix: PathPrefix = raw_prefix.parse()?;
    if strip_prefix && prefix.is_root() {
        return Err(Error::InvalidConfig("--http-strip requires a non-root path prefix (use --http for \"/\")".into()));
    }
    validate_http_prefix(&prefix)?;
    let origin: HttpOriginTarget = raw_addr.parse()?;
    Ok(HttpRoute::plain(prefix, origin, strip_prefix))
}

/// A named TCP route exposed under `/.flareway/tcp/<name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpName(String);

impl FromStr for TcpName {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self> {
        validate_tcp_name(input).map_err(|_| {
            Error::InvalidConfig(format!(
                "{input:?} is not a valid TCP route name: use 1-63 lowercase letters, digits and inner hyphens"
            ))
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

impl fmt::Display for TcpName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One `NAME=ADDR` route mapping `/.flareway/tcp/NAME` to a local TCP origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpRoute {
    pub name: TcpName,
    pub origin: OriginAddr,
}

impl FromStr for TcpRoute {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self> {
        let (name, addr) = input
            .split_once('=')
            .ok_or_else(|| Error::InvalidConfig(format!("{input:?} must be formatted as NAME=ADDR")))?;
        Ok(Self { name: name.parse()?, origin: addr.parse()? })
    }
}

/// Validated set of HTTP, SSH, and named TCP routes exposed by a tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteSet {
    pub http: Vec<HttpRoute>,
    pub ssh: Option<OriginAddr>,
    pub tcp: Vec<TcpRoute>,
}

impl RouteSet {
    #[must_use]
    pub const fn has_http(&self) -> bool {
        !self.http.is_empty()
    }

    #[must_use]
    pub const fn has_carrier(&self) -> bool {
        self.ssh.is_some() || !self.tcp.is_empty()
    }

    /// Validates all HTTP, SSH, and TCP routes without opening network sockets or reading CA files.
    pub fn validate(&self) -> Result<()> {
        if !self.has_http() && !self.has_carrier() {
            return Err(Error::InvalidConfig("expose at least one service (HTTP, SSH, or TCP route)".into()));
        }
        let mut seen_http = HashSet::with_capacity(self.http.len());
        for route in &self.http {
            validate_http_prefix(&route.prefix)?;
            if route.strip_prefix && route.prefix.is_root() {
                return Err(Error::InvalidConfig("HTTP route stripping requires a non-root path prefix".into()));
            }
            #[cfg(not(unix))]
            if route.origin.is_unix() {
                return Err(Error::InvalidConfig(format!(
                    "HTTP route {:?} uses Unix domain socket origin {:?}, which is only supported on Unix (Linux/macOS)",
                    route.prefix.as_str(),
                    route.origin.display_address()
                )));
            }
            if !route.origin.is_tls()
                && (route.no_tls_verify
                    || route.ca_file.is_some()
                    || route.ca_pem.is_some()
                    || route.origin_server_name.is_some())
            {
                return Err(Error::InvalidConfig(format!(
                    "HTTP route {:?} uses TLS options (no_tls_verify/ca_file/ca_pem/origin_server_name) on a non-TLS origin",
                    route.prefix.as_str()
                )));
            }
            if route.no_tls_verify && (route.ca_file.is_some() || route.ca_pem.is_some()) {
                return Err(Error::InvalidConfig(format!(
                    "HTTP route {:?} cannot set both no_tls_verify and a custom CA",
                    route.prefix.as_str()
                )));
            }
            if route.ca_file.is_some() && route.ca_pem.is_some() {
                return Err(Error::InvalidConfig(format!(
                    "HTTP route {:?} cannot set both ca_file and ca_pem",
                    route.prefix.as_str()
                )));
            }
            if let Some(ca_file) = &route.ca_file
                && ca_file.as_os_str().is_empty()
            {
                return Err(Error::InvalidConfig(format!(
                    "HTTP route {:?} ca_file must not be empty",
                    route.prefix.as_str()
                )));
            }
            if let Some(sni) = &route.origin_server_name {
                validate_origin_server_name(sni)?;
            }
            if !seen_http.insert(route.prefix.as_str().to_owned()) {
                return Err(Error::InvalidConfig(format!("duplicate HTTP route prefix {:?}", route.prefix.as_str())));
            }
        }
        let mut seen_tcp = HashSet::with_capacity(self.tcp.len());
        for route in &self.tcp {
            if !seen_tcp.insert(route.name.as_str()) {
                return Err(Error::InvalidConfig(format!("duplicate TCP route name {:?}", route.name.as_str())));
            }
        }
        Ok(())
    }

    /// Builds the edge [`Ingress`] router including the internal readiness endpoint and 404 carrier guard.
    ///
    /// # Panics
    /// Never in practice: built-in reserved route paths and validated TCP names always form valid prefixes.
    pub fn build_ingress(
        &self,
        sessions: Option<&SessionRegistry>,
        e2e_key: Option<&Arc<NoisePrivateKey>>,
    ) -> Result<Ingress> {
        self.validate()?;
        let mut ingress = Ingress::default()
            .route(static_prefix(READY_PATH), Service::Status(StatusCode::NO_CONTENT))
            // Why: keep unconfigured /.flareway/tcp/* names on 404 instead of falling through to HTTP.
            .route(static_prefix(TCP_PATH_PREFIX), Service::Status(StatusCode::NOT_FOUND));
        if let Some(ssh) = &self.ssh {
            ingress = ingress
                .route(static_prefix(SSH_PATH), tcp_service(ssh.socket_address(), CarrierRoute::Ssh, sessions, None));
        }
        for route in &self.tcp {
            let route_path = format!("{TCP_PATH_PREFIX}/{}", route.name);
            let path = PathPrefix::new(&route_path)
                .expect("invariant: TCP route names are single path segments without slashes");
            let tcp_route = CarrierRoute::Tcp(route.name.as_str().to_owned());
            ingress =
                ingress.route(path, tcp_service(route.origin.socket_address(), tcp_route, sessions, e2e_key.cloned()));
        }
        let mut http_routes = self.http.clone();
        http_routes.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        for route in http_routes {
            let tls = if route.origin.is_tls() {
                let ca_pem = match (&route.ca_pem, &route.ca_file) {
                    (Some(pem), None) => Some(pem.clone()),
                    (None, Some(path)) => Some(read_ca_file(path)?),
                    (None, None) => None,
                    (Some(_), Some(_)) => unreachable!("invariant: validate() rejects both ca_pem and ca_file"),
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
}

fn read_ca_file(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_CA_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CA_FILE_BYTES {
        return Err(Error::InvalidConfig(format!(
            "HTTPS origin CA file {} exceeds maximum size ({MAX_CA_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    Ok(bytes)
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

fn static_prefix(path: &str) -> PathPrefix {
    PathPrefix::new(path).expect("invariant: built-in route path is a valid prefix")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_port_means_loopback() {
        let addr: OriginAddr = "8080".parse().expect("valid");
        assert_eq!(addr.socket_address(), "127.0.0.1:8080");
    }

    #[test]
    fn accepts_host_and_port() {
        assert_eq!("localhost:22".parse::<OriginAddr>().expect("valid").socket_address(), "localhost:22");
        assert_eq!("[::1]:22".parse::<OriginAddr>().expect("valid").socket_address(), "[::1]:22");
    }

    #[test]
    fn rejects_missing_ports_and_junk() {
        assert!(matches!("localhost".parse::<OriginAddr>(), Err(OriginAddrError::MissingPort(_))));
        assert!(matches!("99999".parse::<OriginAddr>(), Err(OriginAddrError::MissingPort(_))));
        assert!(matches!("http://x:1".parse::<OriginAddr>(), Err(OriginAddrError::Malformed(_))));
        assert!("".parse::<OriginAddr>().is_err());
    }

    #[test]
    fn drops_user_info() {
        assert_eq!("user@host:22".parse::<OriginAddr>().expect("valid").socket_address(), "host:22");
    }

    #[test]
    fn deserializes_from_toml_and_json_ports_or_addresses() {
        #[derive(serde::Deserialize)]
        struct Wrapper {
            addr: OriginAddr,
        }
        for (doc, expected) in [
            ("addr = 8080", "127.0.0.1:8080"),
            ("addr = \"8080\"", "127.0.0.1:8080"),
            ("addr = \"localhost:3000\"", "localhost:3000"),
            ("addr = \"[::1]:8080\"", "[::1]:8080"),
        ] {
            let parsed: Wrapper = toml::from_str(doc).expect(doc);
            assert_eq!(parsed.addr.socket_address(), expected);
        }
        for bad in ["addr = -1", "addr = 65536", "addr = \"\"", "addr = \"localhost\""] {
            assert!(toml::from_str::<Wrapper>(bad).is_err(), "{bad}");
        }
        let json: OriginAddr = serde_json::from_str("8080").expect("json port");
        assert_eq!(json.socket_address(), "127.0.0.1:8080");
    }

    #[test]
    fn http_origin_target_parses_http_https_unix_and_rejects_invalid_inputs() {
        for (input, expected_tls, expected_unix, expected_display) in [
            ("8080", false, false, "127.0.0.1:8080"),
            ("localhost:3000", false, false, "localhost:3000"),
            ("http://127.0.0.1:8080", false, false, "127.0.0.1:8080"),
            ("http://localhost", false, false, "localhost:80"),
            ("https://127.0.0.1:8443", true, false, "https://127.0.0.1:8443"),
            ("https://localhost", true, false, "https://localhost:443"),
            ("https://[::1]:8443/", true, false, "https://[::1]:8443"),
            ("unix:/run/app.sock", false, true, "unix:/run/app.sock"),
            ("unix:///run/app.sock", false, true, "unix:/run/app.sock"),
            ("unix:./app.sock", false, true, "unix:./app.sock"),
            ("unix+tls:/run/app.sock", true, true, "unix+tls:/run/app.sock"),
            ("unix+tls:///run/app.sock", true, true, "unix+tls:/run/app.sock"),
        ] {
            let parsed: HttpOriginTarget = input.parse().expect(input);
            assert_eq!(parsed.is_tls(), expected_tls, "{input}");
            assert_eq!(parsed.is_unix(), expected_unix, "{input}");
            assert_eq!(parsed.display_address(), expected_display, "{input}");
        }
        for bad in [
            "ftp://127.0.0.1:21",
            "https://127.0.0.1:8443/sub",
            "https://127.0.0.1:8443?a=1",
            "https://user@127.0.0.1:8443",
            "https://",
            "unix:",
            "unix:   ",
            "unix:/",
            "unix:///",
            "unix://host/app.sock",
            "unix+tls:",
            "unix+tls://host/app.sock",
            "unix:/bad\npath.sock",
            "unix:/bad\0path.sock",
        ] {
            assert!(bad.parse::<HttpOriginTarget>().is_err(), "{bad}");
        }
    }

    #[test]
    fn route_set_validates_duplicates_and_reserved_prefixes() {
        assert!(RouteSet::default().validate().is_err());
        let mut dup = RouteSet::default();
        dup.http.push("8080".parse().expect("root"));
        dup.http.push("3000".parse().expect("dup root"));
        assert!(dup.validate().is_err());
        assert!("/.flareway/foo=8080".parse::<HttpRoute>().is_err());
        assert!("/.cloudflared/foo=8080".parse::<HttpRoute>().is_err());
    }
}
