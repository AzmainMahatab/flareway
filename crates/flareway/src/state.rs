//! Atomic credential state, scoped by account and Worker name.

use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::Context;
use flareway_auth::Secret;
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

    pub fn load(&self) -> anyhow::Result<Option<ServeState>> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err).context("reading saved tunnel state"),
        };
        let state: ServeState = serde_json::from_reader(file).context("parsing saved tunnel state")?;
        state.quick.validate().context("validating saved quick tunnel")?;
        Ok(Some(state))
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
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).context("removing saved tunnel state"),
        }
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
        let proof = Secret::random().expect("proof");
        state.relay_secret = Some(proof.clone());
        assert!(!format!("{state:?}").contains(proof.expose()));
    }
}
