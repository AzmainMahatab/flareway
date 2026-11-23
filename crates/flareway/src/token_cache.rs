//! Private per-host cache of short-lived capability tokens minted via `flareway login`.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use anyhow::Context;
use flareway_auth::carrier::{CarrierRoute, CarrierScope, CarrierToken, Subject, normalize_authority};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::platform;

// Why: renew tokens slightly ahead of exact expiry so SSH/TCP upgrades do not race boundary seconds.
pub const DEFAULT_EXPIRY_MARGIN_SECS: u64 = 60;
const MAX_CACHED_TOKEN_FILE_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedToken {
    pub host: String,
    pub sub: Subject,
    pub exp: u64,
    pub scopes: Vec<CarrierScope>,
    pub token: CarrierToken,
}

impl CachedToken {
    #[must_use]
    pub fn permits(&self, host: &str, route: Option<&CarrierRoute>, unix_secs: u64, margin_secs: u64) -> bool {
        let Ok(expected) = normalize_authority(host) else { return false };
        let Ok(actual) = normalize_authority(&self.host) else { return false };
        if actual != expected || self.exp <= unix_secs.saturating_add(margin_secs) {
            return false;
        }
        route.is_none_or(|route| self.scopes.iter().any(|scope| scope.matches_route(route)))
    }
}

#[derive(Debug, Clone)]
pub struct TokenCache {
    dir: PathBuf,
}

impl TokenCache {
    #[must_use]
    pub fn open(root: &Path) -> Self {
        Self { dir: root.join("tokens") }
    }

    pub fn load_valid(
        &self,
        host: &str,
        route: Option<&CarrierRoute>,
        unix_secs: u64,
        margin_secs: u64,
    ) -> anyhow::Result<Option<CachedToken>> {
        let Some(entry) = self.read_host(host)? else {
            return Ok(None);
        };
        if entry.permits(host, route, unix_secs, margin_secs) { Ok(Some(entry)) } else { Ok(None) }
    }

    pub fn save(&self, entry: &CachedToken) -> anyhow::Result<()> {
        let normalized_host = normalize_authority(&entry.host)?;
        let normalized = CachedToken {
            host: normalized_host.clone(),
            sub: entry.sub.clone(),
            exp: entry.exp,
            scopes: entry.scopes.clone(),
            token: entry.token.clone(),
        };
        platform::create_private_directory(&self.dir).context("creating private token cache directory")?;
        let path = self.path_for_normalized(&normalized_host);
        let bytes = serde_json::to_vec_pretty(&normalized).context("serializing cached carrier token")?;
        platform::write_atomic(&path, &bytes, true).context("persisting cached carrier token")?;
        Ok(())
    }

    pub fn remove(&self, host: &str) -> anyhow::Result<bool> {
        let path = self.path_for_host(host)?;
        remove_if_present(&path)
    }

    /// Removes the cached token only if its stored JWS matches `rejected`, returning whether a file was deleted.
    pub fn remove_if_matches(&self, host: &str, rejected: &CarrierToken) -> anyhow::Result<bool> {
        let path = self.path_for_host(host)?;
        let Some(existing) = read_entry(&path)? else {
            return Ok(false);
        };
        if existing.token.expose() == rejected.expose() {
            return remove_if_present(&path);
        }
        Ok(false)
    }

    pub fn remove_all(&self) -> anyhow::Result<usize> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(err).with_context(|| format!("listing {}", self.dir.display())),
        };
        let mut removed = 0;
        for entry in entries {
            let entry = entry.with_context(|| format!("reading entry in {}", self.dir.display()))?;
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "json") && remove_if_present(&path)? {
                removed += 1;
            }
        }
        Ok(removed)
    }

    fn read_host(&self, host: &str) -> anyhow::Result<Option<CachedToken>> {
        let path = self.path_for_host(host)?;
        read_entry(&path)
    }

    fn path_for_host(&self, host: &str) -> anyhow::Result<PathBuf> {
        let normalized = normalize_authority(host)?;
        Ok(self.path_for_normalized(&normalized))
    }

    fn path_for_normalized(&self, normalized: &str) -> PathBuf {
        let digest = Sha256::digest(normalized.as_bytes());
        let mut hex = String::with_capacity(digest.len() * 2);
        for byte in digest {
            let _ = write!(hex, "{byte:02x}");
        }
        self.dir.join(format!("{hex}.json"))
    }
}

fn read_entry(path: &Path) -> anyhow::Result<Option<CachedToken>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("opening cached token {}", path.display())),
    };
    let mut bytes = Vec::new();
    file.take(MAX_CACHED_TOKEN_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading cached token {}", path.display()))?;
    anyhow::ensure!(
        u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= MAX_CACHED_TOKEN_FILE_BYTES,
        "cached token file exceeds maximum size: {}",
        path.display()
    );
    let entry: CachedToken =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing cached token {}", path.display()))?;
    Ok(Some(entry))
}

fn remove_if_present(path: &Path) -> anyhow::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("removing cached token {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_token(host: &str, exp: u64, scopes: Vec<CarrierScope>) -> CachedToken {
        CachedToken {
            host: host.to_owned(),
            sub: "alice@example.com".parse().expect("sub"),
            exp,
            scopes,
            token: "header.payload.signature".parse().expect("token"),
        }
    }

    #[test]
    fn saves_normalizes_validates_scope_margin_and_removes_atomically() {
        let root = tempfile::tempdir().expect("tempdir");
        let cache = TokenCache::open(root.path());
        assert!(cache.load_valid("box.sub.workers.dev", Some(&CarrierRoute::Ssh), 1_000, 60).expect("empty").is_none());

        let entry = sample_token("BOX.sub.workers.dev:443", 2_000, vec![CarrierScope::Tcp("pg".into())]);
        assert!(format!("{entry:?}").contains("[redacted]"));
        cache.save(&entry).expect("save");

        // Normalized host lookup finds matching route with sufficient margin; wrong route or low margin is ignored.
        let hit = cache
            .load_valid("box.sub.workers.dev", Some(&CarrierRoute::Tcp("pg".into())), 1_900, 60)
            .expect("valid read")
            .expect("cache hit");
        assert_eq!(hit.host, "box.sub.workers.dev");
        assert_eq!(hit.sub.as_str(), "alice@example.com");

        assert!(
            cache
                .load_valid("box.sub.workers.dev", Some(&CarrierRoute::Ssh), 1_900, 60)
                .expect("wrong scope")
                .is_none()
        );
        assert!(
            cache
                .load_valid("box.sub.workers.dev", Some(&CarrierRoute::Tcp("pg".into())), 1_940, 60)
                .expect("margin expired")
                .is_none()
        );

        // Conditional eviction only removes when token matches the failed value.
        let other: CarrierToken = "other.payload.sig".parse().expect("other");
        assert!(!cache.remove_if_matches("box.sub.workers.dev", &other).expect("mismatch"));
        assert!(cache.load_valid("box.sub.workers.dev", None, 1_000, 0).expect("still present").is_some());
        assert!(cache.remove_if_matches("box.sub.workers.dev", &entry.token).expect("match"));
        assert!(!cache.remove("box.sub.workers.dev").expect("idempotent remove"));

        // Save multiple hosts (including IPv6 authority) and clear all cleanly.
        cache.save(&sample_token("one.workers.dev", 5_000, vec![CarrierScope::All])).expect("save 1");
        cache.save(&sample_token("[::1]:8443", 5_000, vec![CarrierScope::All])).expect("save 2");
        assert_eq!(cache.remove_all().expect("remove all"), 2);
        assert_eq!(cache.remove_all().expect("repeat"), 0);
    }

    #[test]
    fn corrupt_cached_token_file_returns_an_explicit_error() {
        let root = tempfile::tempdir().expect("tempdir");
        let cache = TokenCache::open(root.path());
        std::fs::create_dir_all(root.path().join("tokens")).expect("dir");
        let path = cache.path_for_host("box.sub.workers.dev").expect("path");
        std::fs::write(path, b"{corrupt").expect("write corrupt");
        assert!(cache.load_valid("box.sub.workers.dev", None, 1_000, 0).is_err());
    }
}
