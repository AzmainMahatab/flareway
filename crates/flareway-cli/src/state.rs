//! Atomic credential state, scoped by account and Worker name.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::Context;
use flareway_auth::Secret;
use flareway_auth::noise::NoisePrivateKey;
use flareway_edge::quick::QuickTunnel;
use flareway_relay::worker::WorkerName;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServeState {
    pub quick: QuickTunnel,
    pub deployed_hostname: Option<String>,
    #[serde(default)]
    pub relay_secret: Option<Secret>,
    #[serde(default)]
    pub deployed_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2e_key: Option<NoisePrivateKey>,
}

impl ServeState {
    pub fn needs_deploy(&self, fingerprint: &str) -> bool {
        self.deployed_hostname.as_deref() != Some(self.quick.hostname.as_str())
            || self.deployed_fingerprint.as_deref() != Some(fingerprint)
    }
}

pub struct StateStore {
    path: PathBuf,
    // Why: the OS lock lasts for the serve lifetime and is released even if the process crashes.
    _lock: File,
    private_files: crate::platform::PrivateFiles,
}

impl StateStore {
    pub fn open(root: &Path, account: Uuid, name: &WorkerName) -> anyhow::Result<Self> {
        let directory = root.join("tunnels").join(account.simple().to_string());
        crate::platform::create_private_directory(&directory).context("creating the tunnel state directory")?;
        let path = directory.join(format!("{name}.json"));
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(directory.join(format!("{name}.lock")))
            .context("opening the tunnel state lock")?;
        lock.try_lock().context("locking the tunnel state; another serve process may own this account and name")?;
        Ok(Self { path, _lock: lock, private_files: crate::platform::PrivateFiles::resolve()? })
    }

    #[must_use]
    pub fn health_path(&self) -> PathBuf {
        health_path_for(&self.path)
    }

    pub fn load(&self) -> anyhow::Result<Option<ServeState>> {
        read_state(&self.path)
    }

    pub fn save(&self, state: &ServeState) -> anyhow::Result<()> {
        state.quick.validate().context("validating quick tunnel before saving")?;
        let directory = self.path.parent().expect("invariant: state paths have an account directory");
        // Why: a same-directory temporary file makes replacement atomic and leaves existing state intact on failure.
        let mut file = NamedTempFile::new_in(directory).context("creating temporary tunnel state")?;
        self.private_files.protect(file.path()).context("protecting tunnel credentials")?;
        serde_json::to_writer_pretty(&mut file, state).context("serializing tunnel state")?;
        file.as_file().sync_all().context("syncing tunnel state")?;
        file.persist(&self.path).context("replacing saved tunnel state")?;
        Ok(())
    }

    pub fn remove(&self) -> anyhow::Result<()> {
        // Why: the lock file must survive deletion so another process cannot lock a different inode for this name.
        remove_if_exists(&self.path, "removing saved tunnel state")?;
        remove_if_exists(&self.health_path(), "removing tunnel runtime health snapshot")
    }
}

fn health_path_for(state_path: &Path) -> PathBuf {
    state_path.with_extension("health.json")
}

fn remove_if_exists(path: &Path, context_msg: &str) -> anyhow::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| context_msg.to_owned()),
    }
}

fn read_state(path: &Path) -> anyhow::Result<Option<ServeState>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).context("reading saved tunnel state"),
    };
    let state: ServeState = serde_json::from_reader(file).context("parsing saved tunnel state")?;
    state.quick.validate().context("validating saved quick tunnel")?;
    Ok(Some(state))
}

/// One saved tunnel found in the state directory.
pub struct SavedTunnel {
    pub account: String,
    pub name: String,
    pub running: bool,
    pub health: Option<crate::health::HealthSnapshot>,
    /// The parsed state, or why it could not be read; one unreadable file never hides the others.
    pub state: anyhow::Result<ServeState>,
}

/// Lists every saved tunnel under `root`, ordered by account and name, without network access.
pub fn list_saved(root: &Path) -> anyhow::Result<Vec<SavedTunnel>> {
    let mut found = Vec::new();
    for account in read_dir_or_empty(&root.join("tunnels"))? {
        let account = account.context("listing tunnel accounts")?;
        if !account.file_type().context("inspecting a tunnel account")?.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(account.path()).context("listing saved tunnels")? {
            let path = entry.context("listing saved tunnels")?.path();
            let Some(name) = saved_name(&path) else { continue };
            let running = lock_held(&path.with_extension("lock"))?;
            let health = if running {
                match crate::health::read_health_snapshot(&health_path_for(&path)) {
                    Ok(snapshot) => snapshot,
                    Err(err) => {
                        tracing::debug!(
                            %err,
                            path = %health_path_for(&path).display(),
                            "ignoring unreadable runtime health snapshot"
                        );
                        None
                    }
                }
            } else {
                None
            };
            let state = read_state(&path).and_then(|state| state.context("saved tunnel state disappeared"));
            found.push(SavedTunnel {
                account: account.file_name().to_string_lossy().into_owned(),
                name: name.to_string(),
                running,
                health,
                state,
            });
        }
    }
    found.sort_by(|a, b| (&a.account, &a.name).cmp(&(&b.account, &b.name)));
    Ok(found)
}

fn read_dir_or_empty(path: &Path) -> anyhow::Result<Vec<std::io::Result<std::fs::DirEntry>>> {
    match std::fs::read_dir(path) {
        Ok(entries) => Ok(entries.collect()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err).context("listing the tunnel state directory"),
    }
}

/// The Worker name of a `<NAME>.json` state file; temporary files and other names are not saved tunnels.
fn saved_name(path: &Path) -> Option<WorkerName> {
    if path.extension()? != "json" {
        return None;
    }
    path.file_stem()?.to_str()?.parse().ok()
}

/// Whether a `serve` or `cleanup` process holds this name's lock right now.
fn lock_held(path: &Path) -> anyhow::Result<bool> {
    let lock = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(lock) => lock,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err).context("opening a tunnel state lock"),
    };
    // Why: the OS lock is the definitive ownership signal; acquiring it here releases it again when `lock` drops.
    match lock.try_lock() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(err)) => Err(err).context("probing a tunnel state lock"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flareway_edge::credentials::TunnelCredentials;
    use std::fs;

    fn state(host: &str) -> ServeState {
        ServeState {
            quick: QuickTunnel {
                hostname: host.into(),
                auth_mode: flareway_edge::quick::AuthMode::Public,
                credentials: TunnelCredentials {
                    account_tag: "test-account".into(),
                    tunnel_id: Uuid::from_u128(1),
                    secret: b"test-secret".to_vec(),
                },
            },
            deployed_hostname: None,
            relay_secret: None,
            deployed_fingerprint: None,
            e2e_key: None,
        }
    }

    #[test]
    fn persists_credentials_and_deployment_across_restarts_and_replaces_atomically() {
        let directory = tempfile::tempdir().expect("directory");
        let name = "test".parse().expect("name");
        let store = StateStore::open(directory.path(), Uuid::from_u128(2), &name).expect("store");
        assert!(store.load().expect("read").is_none());
        let mut first = state("first.trycloudflare.com");
        store.save(&first).expect("save credentials");
        first.deployed_hostname = Some(first.quick.hostname.clone());
        first.deployed_fingerprint = Some("test-deployment".into());
        store.save(&first).expect("save deployment");
        drop(store);
        let store = StateStore::open(directory.path(), Uuid::from_u128(2), &name).expect("reopen");
        let loaded = store.load().expect("read").expect("state");
        assert_eq!(loaded.quick, first.quick);
        assert!(!loaded.needs_deploy("test-deployment"));
        let second = state("second.trycloudflare.com");
        store.save(&second).expect("replace");
        assert_eq!(store.load().expect("read").expect("state").quick, second.quick);
    }

    #[test]
    fn another_owner_cannot_lock_the_same_state_and_accounts_are_isolated() {
        let directory = tempfile::tempdir().expect("directory");
        let name = "test".parse().expect("name");
        let _store = StateStore::open(directory.path(), Uuid::from_u128(2), &name).expect("store");
        assert!(StateStore::open(directory.path(), Uuid::from_u128(2), &name).is_err());
        let other = StateStore::open(directory.path(), Uuid::from_u128(3), &name).expect("other account");
        assert!(other.load().expect("read").is_none());
    }

    #[test]
    fn malformed_state_is_an_error_instead_of_a_new_tunnel() {
        let directory = tempfile::tempdir().expect("directory");
        let store = StateStore::open(directory.path(), Uuid::nil(), &"test".parse().expect("name")).expect("store");
        fs::write(&store.path, b"{broken").expect("write");
        assert!(store.load().is_err());
        fs::write(&store.path, serde_json::to_vec(&state("evil.example/path")).expect("json")).expect("write");
        assert!(store.load().is_err());
    }

    #[test]
    fn changed_hostname_or_settings_need_deployment() {
        let mut state = state("first.trycloudflare.com");
        assert!(state.needs_deploy("test-deployment"));
        state.deployed_hostname = Some(state.quick.hostname.clone());
        state.deployed_fingerprint = Some("test-deployment".into());
        assert!(!state.needs_deploy("test-deployment"));
        assert!(state.needs_deploy("changed-settings"));
        state.quick.hostname = "second.trycloudflare.com".into();
        assert!(state.needs_deploy("test-deployment"));
    }

    #[test]
    fn lists_saved_tunnels_with_their_owner_state_and_keeps_listing_past_unreadable_files() {
        let directory = tempfile::tempdir().expect("directory");
        assert!(list_saved(directory.path()).expect("empty root").is_empty());
        let running =
            StateStore::open(directory.path(), Uuid::from_u128(2), &"web".parse().expect("name")).expect("store");
        running.save(&state("running.trycloudflare.com")).expect("save");
        let stopped =
            StateStore::open(directory.path(), Uuid::from_u128(1), &"box".parse().expect("name")).expect("store");
        stopped.save(&state("stopped.trycloudflare.com")).expect("save");
        drop(stopped);
        let broken =
            StateStore::open(directory.path(), Uuid::from_u128(1), &"bad".parse().expect("name")).expect("store");
        fs::write(&broken.path, b"{broken").expect("write");
        drop(broken);

        let listed = list_saved(directory.path()).expect("list");
        let summary: Vec<_> = listed
            .iter()
            .map(|t| {
                (
                    t.account.as_str(),
                    t.name.as_str(),
                    t.running,
                    t.state.as_ref().ok().map(|s| s.quick.hostname.as_str()),
                )
            })
            .collect();
        let first = Uuid::from_u128(1).simple().to_string();
        let second = Uuid::from_u128(2).simple().to_string();
        assert_eq!(
            summary,
            [
                (first.as_str(), "bad", false, None),
                (first.as_str(), "box", false, Some("stopped.trycloudflare.com")),
                (second.as_str(), "web", true, Some("running.trycloudflare.com")),
            ]
        );
        drop(running);
        assert!(!list_saved(directory.path()).expect("list").iter().any(|t| t.running));
    }

    #[test]
    fn removal_is_idempotent_and_keeps_ownership_locked() {
        let directory = tempfile::tempdir().expect("directory");
        let name = "test".parse().expect("name");
        let store = StateStore::open(directory.path(), Uuid::nil(), &name).expect("store");
        store.save(&state("test.trycloudflare.com")).expect("save");
        store.remove().expect("remove");
        store.remove().expect("repeat");
        assert!(store.load().expect("load").is_none());
        assert!(StateStore::open(directory.path(), Uuid::nil(), &name).is_err());
        drop(store);
        assert!(StateStore::open(directory.path(), Uuid::nil(), &name).is_ok());
    }

    #[test]
    fn previous_public_state_is_preserved_and_new_secrets_are_redacted() {
        let mut json = serde_json::to_value(state("test.trycloudflare.com")).expect("state");
        let object = json.as_object_mut().expect("object");
        object.remove("relay_secret");
        object.remove("deployed_fingerprint");
        object["quick"].as_object_mut().expect("quick").remove("auth_mode");
        let mut state: ServeState = serde_json::from_value(json).expect("old state");
        assert_eq!(state.quick.auth_mode, flareway_edge::quick::AuthMode::Public);
        assert!(state.needs_deploy("new-script"));
        assert!(state.e2e_key.is_none());
        let proof = Secret::random().expect("proof");
        state.relay_secret = Some(proof.clone());
        assert!(!format!("{state:?}").contains(proof.expose()));

        let e2e = NoisePrivateKey::generate().expect("e2e");
        let directory = tempfile::tempdir().expect("dir");
        let store = StateStore::open(directory.path(), Uuid::from_u128(9), &"e2e".parse().expect("name")).expect("st");
        state.e2e_key = Some(e2e.clone());
        let encoded_key = serde_json::to_string(&e2e).expect("json");
        assert!(!format!("{state:?}").contains(encoded_key.trim_matches('"')));
        assert!(format!("{state:?}").contains("NoisePrivateKey([redacted])"));
        store.save(&state).expect("save e2e");
        let reloaded = store.load().expect("reload").expect("state");
        assert_eq!(reloaded.e2e_key.as_ref().map(NoisePrivateKey::public_key), Some(e2e.public_key()));
    }

    #[test]
    fn attaches_runtime_health_only_while_locked_and_ignores_health_json_as_a_tunnel() {
        let directory = tempfile::tempdir().expect("directory");
        let name: WorkerName = "box".parse().expect("name");
        let store = StateStore::open(directory.path(), Uuid::from_u128(1), &name).expect("store");
        store.save(&state("box.trycloudflare.com")).expect("save");

        let meta = crate::health::HealthMeta::serve(
            name.as_str(),
            crate::transport::EdgeTransport {
                protocol: flareway_edge::tunnel::ProtocolMode::Auto,
                ip_version: flareway_edge::discovery::IpVersion::Auto,
            },
        );
        let tracker = crate::health::HealthTracker::new(meta, 100);
        let bytes = serde_json::to_vec_pretty(tracker.snapshot()).expect("json");
        std::fs::write(store.health_path(), bytes).expect("write health");

        let running = list_saved(directory.path()).expect("list running");
        assert_eq!(running.len(), 1);
        assert_eq!(running[0].name, "box");
        assert!(running[0].running);
        assert_eq!(running[0].health.as_ref().map(|h| h.phase), Some(crate::health::HealthPhase::Starting));

        drop(store);
        let stale = list_saved(directory.path()).expect("list unlocked");
        assert_eq!(stale.len(), 1);
        assert!(!stale[0].running);
        assert!(stale[0].health.is_none());
    }
}
