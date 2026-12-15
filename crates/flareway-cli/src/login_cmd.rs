//! Interactive CLI Email OTP login (`flareway login`) and cached token removal (`flareway logout`).

use std::path::Path;
use std::str::FromStr;

use anyhow::Context;
use clap::Args;
use flareway_auth::carrier::{CarrierScope, normalize_authority, normalize_host_port};
use http::Uri;
use url::Url;

use crate::cli_login::{LOGIN_TIMEOUT, LoginOptions, perform_browser_login};
use crate::token_cache::TokenCache;
use crate::{platform, session};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayHostTarget {
    pub host: String,
    pub origin: Url,
}

impl FromStr for RelayHostTarget {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let host = if input.contains("://") {
            let uri = Uri::from_str(input).with_context(|| format!("{input:?} is not a valid relay URL"))?;
            let scheme = uri.scheme_str().with_context(|| format!("{input:?} has no URL scheme"))?;
            anyhow::ensure!(scheme == "https", "{input:?} uses {scheme}://; relay targets must use https://");
            let authority = uri.authority().with_context(|| format!("{input:?} has no host"))?;
            anyhow::ensure!(!authority.as_str().contains('@'), "{input:?} must not contain userinfo");
            normalize_host_port(authority.host(), authority.port_u16())?
        } else {
            normalize_authority(input)?
        };
        let origin = Url::parse(&format!("https://{host}/")).context("building relay origin URL")?;
        Ok(Self { host, origin })
    }
}

#[derive(Args)]
pub struct LoginArgs {
    /// Relay hostname (`NAME.SUB.workers.dev`) or `https://...` URL.
    target: RelayHostTarget,
    /// Requested token scope (`ssh`, `tcp:<name>`, `tcp:*` or `*`).
    #[arg(long, default_value = "*")]
    scope: CarrierScope,
    /// Print the login URL to stderr instead of opening a web browser automatically.
    #[arg(long)]
    no_browser: bool,
}

#[derive(Args)]
pub struct LogoutArgs {
    /// Relay hostname or URL to log out of; omit to clear all cached logins.
    target: Option<RelayHostTarget>,
}

/// Runs interactive browser Email OTP login and saves a short-lived capability token in the private cache.
pub async fn run_login(args: LoginArgs) -> anyhow::Result<()> {
    let state_root = platform::state_root()?;
    let cache = TokenCache::open(&state_root);
    let options = LoginOptions { scope: args.scope.clone(), open_browser: !args.no_browser, timeout: LOGIN_TIMEOUT };
    let origin = args.target.origin;
    let entry =
        session::until_interrupt(|shutdown| async move { perform_browser_login(&origin, options, shutdown).await })
            .await?;
    cache.save(&entry)?;
    // Why: sign-in confirmation is the command's own status line on stdout without printing any token secret.
    println!("Signed in to {} as {} (scope: {})", entry.host, entry.sub, args.scope);
    Ok(())
}

/// Removes one or all cached Email OTP carrier tokens from the private token cache.
pub fn run_logout(args: &LogoutArgs) -> anyhow::Result<()> {
    let message = logout_in_root(&platform::state_root()?, args.target.as_ref())?;
    // Why: logout confirmation is the command's own data output on stdout.
    println!("{message}");
    Ok(())
}

fn logout_in_root(state_root: &Path, target: Option<&RelayHostTarget>) -> anyhow::Result<String> {
    let cache = TokenCache::open(state_root);
    if let Some(target) = target {
        if cache.remove(&target.host)? {
            Ok(format!("Removed cached login for {}", target.host))
        } else {
            Ok(format!("No cached login for {}", target.host))
        }
    } else {
        let removed = cache.remove_all()?;
        Ok(format!("Removed {removed} cached login(s)"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token_cache::CachedToken;

    #[test]
    fn relay_host_target_normalizes_hosts_and_rejects_non_https_or_paths() {
        let bare: RelayHostTarget = "BOX.Sub.Workers.Dev:443".parse().expect("bare host");
        assert_eq!(bare.host, "box.sub.workers.dev");
        assert_eq!(bare.origin.as_str(), "https://box.sub.workers.dev/");

        let url: RelayHostTarget = "https://box.sub.workers.dev/".parse().expect("https url");
        assert_eq!(url, bare);

        let v6: RelayHostTarget = "https://[::1]:8443/".parse().expect("ipv6");
        assert_eq!(v6.host, "[::1]:8443");

        for bad in ["", "http://box.sub.workers.dev", "ws://box.sub.workers.dev", "user@box.sub.workers.dev", "box/pg"]
        {
            assert!(bad.parse::<RelayHostTarget>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn logout_in_root_removes_target_and_all_idempotently() {
        let root = tempfile::tempdir().expect("tempdir");
        let cache = TokenCache::open(root.path());
        cache
            .save(&CachedToken {
                host: "one.workers.dev".into(),
                sub: "a@example.com".parse().expect("sub"),
                exp: 5_000,
                scopes: vec![CarrierScope::All],
                token: "h.p.s1".parse().expect("tok"),
            })
            .expect("save 1");
        cache
            .save(&CachedToken {
                host: "two.workers.dev".into(),
                sub: "b@example.com".parse().expect("sub"),
                exp: 5_000,
                scopes: vec![CarrierScope::All],
                token: "h.p.s2".parse().expect("tok"),
            })
            .expect("save 2");

        let target: RelayHostTarget = "one.workers.dev".parse().expect("target");
        assert_eq!(logout_in_root(root.path(), Some(&target)).expect("rm"), "Removed cached login for one.workers.dev");
        assert_eq!(logout_in_root(root.path(), Some(&target)).expect("repeat"), "No cached login for one.workers.dev");
        assert_eq!(logout_in_root(root.path(), None).expect("rm all"), "Removed 1 cached login(s)");
        assert_eq!(logout_in_root(root.path(), None).expect("repeat all"), "Removed 0 cached login(s)");
    }
}
