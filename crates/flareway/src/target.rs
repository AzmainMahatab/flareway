use anyhow::Context;
use flareway_edge::service::SSH_PATH;
use http::Uri;
use http::uri::{Authority, PathAndQuery, Scheme};
use std::str::FromStr;

/// Where the client's WebSocket goes: `host` means `https://host/.flareway/ssh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierTarget(pub Uri);

impl FromStr for CarrierTarget {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let parsed = Uri::from_str(input).with_context(|| format!("{input:?} is not a hostname or URL"))?;
        let authority: Authority = parsed.authority().cloned().with_context(|| format!("{input:?} has no host"))?;
        match parsed.scheme() {
            None => Ok(Self(ssh_url(authority)?)),
            Some(scheme) if *scheme == Scheme::HTTPS => {
                let explicit_path = parsed.path_and_query().is_some_and(|p| p.as_str() != "/");
                if explicit_path { Ok(Self(parsed)) } else { Ok(Self(ssh_url(authority)?)) }
            }
            Some(other) => anyhow::bail!("{input:?} uses {other}://; flareway carriers are https://"),
        }
    }
}

fn ssh_url(authority: Authority) -> anyhow::Result<Uri> {
    Ok(Uri::builder()
        .scheme(Scheme::HTTPS)
        .authority(authority)
        .path_and_query(PathAndQuery::from_static(SSH_PATH))
        .build()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(input: &str) -> String {
        input.parse::<CarrierTarget>().expect("valid target").0.to_string()
    }

    #[test]
    fn a_hostname_implies_the_ssh_path() {
        assert_eq!(target("box.example.workers.dev"), "https://box.example.workers.dev/.flareway/ssh");
        assert_eq!(target("https://box.example.workers.dev"), "https://box.example.workers.dev/.flareway/ssh");
    }

    #[test]
    fn an_explicit_path_is_kept() {
        assert_eq!(target("https://h.example/custom/ssh"), "https://h.example/custom/ssh");
    }

    #[test]
    fn rejects_other_schemes_and_junk() {
        assert!("http://h.example".parse::<CarrierTarget>().is_err());
        assert!("".parse::<CarrierTarget>().is_err());
        assert!("/just/a/path".parse::<CarrierTarget>().is_err());
    }
}
