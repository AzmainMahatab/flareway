//! Parsed carrier and TCP-forward endpoint targets (`HOST`, `HOST/NAME`, or full `https://` URL).

use std::str::FromStr;

use flareway_edge::service::{SSH_PATH, TCP_PATH_PREFIX};
use http::Uri;
use http::uri::{Authority, PathAndQuery, Scheme};

use crate::error::{Error, Result};
use crate::origin::TcpName;

/// Where an SSH carrier client connects: `HOST` means `https://HOST/.flareway/ssh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierTarget(pub Uri);

impl FromStr for CarrierTarget {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self> {
        let parsed =
            Uri::from_str(input).map_err(|_| Error::InvalidConfig(format!("{input:?} is not a hostname or URL")))?;
        let authority: Authority =
            parsed.authority().cloned().ok_or_else(|| Error::InvalidConfig(format!("{input:?} has no host")))?;
        match parsed.scheme() {
            None => Ok(Self(carrier_url(authority, SSH_PATH)?)),
            Some(scheme) if *scheme == Scheme::HTTPS => {
                let explicit_path = parsed.path_and_query().is_some_and(|p| p.as_str() != "/");
                if explicit_path { Ok(Self(parsed)) } else { Ok(Self(carrier_url(authority, SSH_PATH)?)) }
            }
            Some(other) => {
                Err(Error::InvalidConfig(format!("{input:?} uses {other}://; flareway carriers are https://")))
            }
        }
    }
}

/// Where a TCP carrier forwarder connects: `HOST/NAME` means `https://HOST/.flareway/tcp/NAME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardTarget(pub Uri);

impl FromStr for ForwardTarget {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self> {
        if input.contains("://") {
            let parsed =
                Uri::from_str(input).map_err(|_| Error::InvalidConfig(format!("{input:?} is not a carrier URL")))?;
            let Some(scheme) = parsed.scheme() else {
                return Err(Error::InvalidConfig(format!("{input:?} is not a carrier URL")));
            };
            if *scheme != Scheme::HTTPS {
                return Err(Error::InvalidConfig(format!(
                    "{input:?} uses {scheme}://; flareway carriers are https://"
                )));
            }
            let authority = validated_authority(parsed.authority(), input)?;
            let has_route = parsed.path_and_query().is_some_and(|p| p.path() != "/");
            if !has_route {
                return Err(Error::InvalidConfig(format!(
                    "{input:?} must name a route path under https://{}",
                    authority.as_str()
                )));
            }
            return Ok(Self(parsed));
        }
        let Some((host, name)) = input.split_once('/') else {
            return Err(Error::InvalidConfig(format!("{input:?} must be HOST/NAME or an https:// carrier URL")));
        };
        let authority =
            Authority::from_str(host).map_err(|_| Error::InvalidConfig(format!("{input:?} has an invalid host")))?;
        let authority = validated_authority(Some(&authority), input)?;
        let name: TcpName = name.parse()?;
        Ok(Self(carrier_url(authority.clone(), &format!("{TCP_PATH_PREFIX}/{name}"))?))
    }
}

fn validated_authority<'a>(authority: Option<&'a Authority>, input: &str) -> Result<&'a Authority> {
    let authority = authority.ok_or_else(|| Error::InvalidConfig(format!("{input:?} has no host")))?;
    if authority.as_str().contains('@') || authority.host().is_empty() {
        return Err(Error::InvalidConfig(format!("{input:?} has an invalid host")));
    }
    Ok(authority)
}

fn carrier_url(authority: Authority, path: &str) -> Result<Uri> {
    let path_and_query =
        PathAndQuery::from_str(path).map_err(|_| Error::InvalidConfig(format!("invalid carrier path {path:?}")))?;
    Uri::builder()
        .scheme(Scheme::HTTPS)
        .authority(authority)
        .path_and_query(path_and_query)
        .build()
        .map_err(|_| Error::InvalidConfig("failed to build carrier URL".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn carrier(input: &str) -> String {
        input.parse::<CarrierTarget>().expect("valid target").0.to_string()
    }

    fn forward(input: &str) -> String {
        input.parse::<ForwardTarget>().expect("valid forward target").0.to_string()
    }

    #[test]
    fn a_hostname_implies_the_ssh_path() {
        assert_eq!(carrier("box.example.workers.dev"), "https://box.example.workers.dev/.flareway/ssh");
        assert_eq!(carrier("https://box.example.workers.dev"), "https://box.example.workers.dev/.flareway/ssh");
    }

    #[test]
    fn an_explicit_path_is_kept() {
        assert_eq!(carrier("https://h.example/custom/ssh"), "https://h.example/custom/ssh");
    }

    #[test]
    fn rejects_other_schemes_and_junk() {
        assert!("http://h.example".parse::<CarrierTarget>().is_err());
        assert!("".parse::<CarrierTarget>().is_err());
        assert!("/just/a/path".parse::<CarrierTarget>().is_err());
    }

    #[test]
    fn forward_target_expands_host_and_name_and_keeps_explicit_urls() {
        assert_eq!(forward("box.example.workers.dev/pg"), "https://box.example.workers.dev/.flareway/tcp/pg");
        assert_eq!(forward("127.0.0.1:8443/pg-main"), "https://127.0.0.1:8443/.flareway/tcp/pg-main");
        assert_eq!(forward("[::1]:8443/pg"), "https://[::1]:8443/.flareway/tcp/pg");
        assert_eq!(
            forward("https://box.example.workers.dev/.flareway/tcp/pg"),
            "https://box.example.workers.dev/.flareway/tcp/pg"
        );
        assert_eq!(forward("https://h.example/custom/tcp?q=1"), "https://h.example/custom/tcp?q=1");
    }

    #[test]
    fn forward_target_rejects_missing_routes_userinfo_and_non_https_schemes() {
        for bad in [
            "",
            "box.example.workers.dev",
            "https://box.example.workers.dev",
            "https://box.example.workers.dev/",
            "https://box.example.workers.dev/?q=1",
            "http://box.example.workers.dev/.flareway/tcp/pg",
            "ws://box.example.workers.dev/.flareway/tcp/pg",
            "user@box.example.workers.dev/pg",
            "https://user@box.example.workers.dev/.flareway/tcp/pg",
            "https:///pg",
            "box.example.workers.dev/",
            "box.example.workers.dev/a/b",
            "box.example.workers.dev/PG",
            "/just/a/path",
        ] {
            assert!(bad.parse::<ForwardTarget>().is_err(), "{bad:?}");
        }
    }
}
