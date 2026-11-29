//! Command-line origin addresses: `8080` means `127.0.0.1:8080`, otherwise `host:port`.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use http::Uri;
use http::uri::Authority;
use serde::de::{self, Deserializer, Visitor};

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
    pub fn is_tls(&self) -> bool {
        matches!(self, Self::Https(_) | Self::UnixTls(_))
    }

    #[cfg(any(test, not(unix)))]
    #[must_use]
    pub fn is_unix(&self) -> bool {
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

fn parse_unix_socket_path(raw: &str, full_input: &str) -> Result<PathBuf, OriginAddrError> {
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

    fn from_str(input: &str) -> Result<Self, Self::Err> {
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
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HttpOriginVisitor;

        impl Visitor<'_> for HttpOriginVisitor {
            type Value = HttpOriginTarget;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a TCP port (0-65535), host:port, http://host[:port], https://host[:port], unix:/path, or unix+tls:/path",
                )
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                let port =
                    u16::try_from(value).map_err(|_| E::custom(format!("port {value} out of range 0..=65535")))?;
                let local = Authority::try_from(format!("127.0.0.1:{port}"))
                    .expect("invariant: a loopback address with a u16 port is a valid authority");
                Ok(HttpOriginTarget::Http(OriginAddr(local)))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                let port =
                    u16::try_from(value).map_err(|_| E::custom(format!("port {value} out of range 0..=65535")))?;
                let local = Authority::try_from(format!("127.0.0.1:{port}"))
                    .expect("invariant: a loopback address with a u16 port is a valid authority");
                Ok(HttpOriginTarget::Http(OriginAddr(local)))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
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

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        if let Ok(port) = input.parse::<u16>() {
            let local = Authority::try_from(format!("127.0.0.1:{port}"))
                .expect("invariant: a loopback address with a u16 port is a valid authority");
            return Ok(Self(local));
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
    #[must_use]
    pub fn authority(&self) -> &Authority {
        &self.0
    }

    /// `host:port` as a socket address string, with IPv6 hosts kept in brackets.
    #[must_use]
    pub fn socket_address(&self) -> String {
        self.0.as_str().to_owned()
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.0.port_u16().expect("invariant: OriginAddr always stores a port")
    }
}

impl<'de> serde::Deserialize<'de> for OriginAddr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OriginVisitor;

        impl Visitor<'_> for OriginVisitor {
            type Value = OriginAddr;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a TCP port (0-65535) or host:port string")
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                let port =
                    u16::try_from(value).map_err(|_| E::custom(format!("port {value} out of range 0..=65535")))?;
                let local = Authority::try_from(format!("127.0.0.1:{port}"))
                    .expect("invariant: a loopback address with a u16 port is a valid authority");
                Ok(OriginAddr(local))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                let port =
                    u16::try_from(value).map_err(|_| E::custom(format!("port {value} out of range 0..=65535")))?;
                let local = Authority::try_from(format!("127.0.0.1:{port}"))
                    .expect("invariant: a loopback address with a u16 port is a valid authority");
                Ok(OriginAddr(local))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                value.parse().map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_any(OriginVisitor)
    }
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
}
