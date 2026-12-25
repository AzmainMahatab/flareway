//! The `--auth-passkey-file`, which a running `serve` and the `auth passkey` commands change side by side.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use anyhow::Context;
use flareway::auth::AuthError;
use flareway::{PasskeyBook, PasskeyStore};

use crate::auth_options::read_bounded;
use crate::platform;

// Why: far above the largest accepted number of passkeys, at 1 to 2 KiB each.
const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;

/// Passkeys in a JSON file. A missing file holds none.
#[derive(Debug)]
pub struct PasskeyFile {
    path: PathBuf,
}

impl PasskeyFile {
    pub const fn new(path: PathBuf) -> Self {
        Self { path }
    }

    fn read(&self) -> anyhow::Result<PasskeyBook> {
        if !self.path.try_exists().with_context(|| format!("looking for {}", self.path.display()))? {
            return Ok(PasskeyBook::empty());
        }
        let limit = u64::try_from(MAX_FILE_BYTES + 1).expect("invariant: the limit is small");
        let bytes = read_bounded(&self.path, limit, "opening the passkey file", "passkey file")?;
        anyhow::ensure!(bytes.len() <= MAX_FILE_BYTES, "passkey file exceeds maximum size");
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", self.path.display()))
    }

    /// Opens the file whose OS lock guards this one, which is replaced on every change and so cannot carry a lock.
    fn lock_file(&self) -> anyhow::Result<File> {
        let mut name = self.path.file_name().context("the passkey file path names no file")?.to_owned();
        name.push(".lock");
        let path = self.path.with_file_name(name);
        if let Some(directory) = path.parent().filter(|directory| *directory != Path::new("")) {
            std::fs::create_dir_all(directory).with_context(|| format!("creating {}", directory.display()))?;
        }
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        options.open(&path).with_context(|| format!("opening {}", path.display()))
    }

    fn read_locked(&self) -> anyhow::Result<PasskeyBook> {
        let lock = self.lock_file()?;
        // Why: Windows refuses to replace a file that a reader has open, so reading also takes the lock.
        lock.lock_shared().context("locking the passkey file")?;
        self.read()
    }

    fn write(&self, book: &PasskeyBook) -> anyhow::Result<()> {
        let json = serde_json::to_vec_pretty(book).context("serializing the passkeys")?;
        platform::write_atomic(&self.path, &json, true)
    }

    fn lock_exclusively(&self) -> anyhow::Result<File> {
        let lock = self.lock_file()?;
        lock.lock().context("locking the passkey file")?;
        Ok(lock)
    }
}

impl PasskeyStore for PasskeyFile {
    fn load(&self) -> Result<PasskeyBook, AuthError> {
        self.read_locked().map_err(store_error)
    }

    fn update(&self, change: &mut dyn FnMut(&mut PasskeyBook) -> Result<(), AuthError>) -> Result<(), AuthError> {
        let _lock = self.lock_exclusively().map_err(store_error)?;
        let mut book = self.read().map_err(store_error)?;
        change(&mut book)?;
        self.write(&book).map_err(store_error)
    }
}

fn store_error(error: anyhow::Error) -> AuthError {
    AuthError::PasskeyStore(error.into())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    const HOUR: u64 = 3600;

    #[test]
    fn changes_made_side_by_side_are_all_kept() {
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join("new").join("passkeys.json");
        assert!(PasskeyFile::new(path.clone()).load().expect("a missing file is empty").invites().is_empty());

        let writers: Vec<_> = (0..8)
            .map(|number| {
                // Why a store each: separate processes share nothing but the file.
                let store = PasskeyFile::new(path.clone());
                std::thread::spawn(move || {
                    let user: flareway::auth::carrier::Subject = format!("user{number}").parse().expect("name");
                    store.update(&mut |book| book.invite(user.clone(), HOUR, 0).map(drop)).expect("update");
                    store.load().expect("load");
                })
            })
            .collect();
        for writer in writers {
            writer.join().expect("writer");
        }
        assert_eq!(PasskeyFile::new(path).load().expect("load").invites().len(), 8);
    }

    #[test]
    fn a_failed_change_or_a_damaged_file_is_never_overwritten() {
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join("passkeys.json");
        let store: Arc<dyn PasskeyStore> = Arc::new(PasskeyFile::new(path.clone()));
        let refused = store.update(&mut |book| {
            book.invite("alice".parse()?, HOUR, 0)?;
            Err(AuthError::Passkey)
        });
        assert!(matches!(refused, Err(AuthError::Passkey)));
        assert!(!path.exists());

        std::fs::write(&path, "{\"version\":1,").expect("write");
        assert!(matches!(store.load(), Err(AuthError::PasskeyStore(_))));
        assert!(store.update(&mut |_| Ok(())).is_err());
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "{\"version\":1,");
    }
}
