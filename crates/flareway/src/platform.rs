//! Platform paths and file permissions for local state.

use std::path::PathBuf;

use anyhow::Context;

pub fn state_root() -> anyhow::Result<PathBuf> {
    if let Some(path) = std::env::var_os("FLAREWAY_STATE_DIR") {
        anyhow::ensure!(!path.is_empty(), "FLAREWAY_STATE_DIR must not be empty");
        return Ok(PathBuf::from(path));
    }
    Ok(default_state_dir()
        .context("cannot locate the user's state directory; set FLAREWAY_STATE_DIR")?
        .join("flareway"))
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn default_state_dir() -> Option<PathBuf> {
    // Why: Windows and macOS have no XDG state directory; local application data holds persistent state.
    dirs::data_local_dir()
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn default_state_dir() -> Option<PathBuf> {
    dirs::state_dir()
}

pub fn create_private_directory(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn ssh_config_path() -> anyhow::Result<PathBuf> {
    Ok(dirs::home_dir().context("cannot locate the user's home directory; use --config")?.join(".ssh").join("config"))
}

pub fn ssh_path_text(path: &std::path::Path) -> anyhow::Result<String> {
    #[cfg(windows)]
    let path = {
        use std::path::{Component, Prefix};
        let mut components = path.components();
        let first = components.next().context("SSH path is empty")?;
        let mut normalized = match first {
            Component::Prefix(prefix) => match prefix.kind() {
                // Why: canonicalize returns verbatim paths; OpenSSH Include uses normal filesystem paths.
                Prefix::VerbatimDisk(drive) => PathBuf::from(format!("{}:", char::from(drive))),
                Prefix::VerbatimUNC(server, share) => PathBuf::from("\\\\").join(server).join(share),
                Prefix::Verbatim(_) | Prefix::DeviceNS(_) => anyhow::bail!("OpenSSH does not support device paths"),
                _ => PathBuf::from(first.as_os_str()),
            },
            _ => PathBuf::from(first.as_os_str()),
        };
        normalized.extend(components);
        normalized
    };
    let text = path.to_str().map(str::to_owned).context("SSH paths must be UTF-8")?;
    // Why: forward slashes work across both Windows OpenSSH and Git for Windows (MSYS) OpenSSH while
    // eliminating backslashes that MSYS `/bin/sh -c` would interpret as escapes in ProxyCommand.
    #[cfg(windows)]
    let text = text.replace('\\', "/");
    Ok(text)
}

pub fn command_syntax() -> crate::ssh_config::CommandSyntax {
    #[cfg(windows)]
    {
        crate::ssh_config::CommandSyntax::Windows
    }
    #[cfg(not(windows))]
    {
        crate::ssh_config::CommandSyntax::Posix
    }
}

/// Owner-only permissions for newly created tunnel state and SSH config files, applied before they hold data.
pub struct PrivateFiles {
    #[cfg(windows)]
    sid: String,
}

impl PrivateFiles {
    #[cfg_attr(
        not(windows),
        expect(clippy::unnecessary_wraps, reason = "Windows resolves the current user SID fallibly")
    )]
    pub fn resolve() -> anyhow::Result<Self> {
        #[cfg(windows)]
        {
            let output = std::process::Command::new("whoami.exe").args(["/user", "/fo", "csv", "/nh"]).output()?;
            anyhow::ensure!(output.status.success(), "whoami failed: {}", String::from_utf8_lossy(&output.stderr));
            let mut reader = csv::ReaderBuilder::new().has_headers(false).from_reader(output.stdout.as_slice());
            let rows = reader.byte_records().collect::<Result<Vec<_>, _>>()?;
            anyhow::ensure!(rows.len() == 1 && rows[0].len() == 2, "whoami returned an unexpected user record");
            let sid = std::str::from_utf8(&rows[0][1])?.to_owned();
            anyhow::ensure!(
                sid.starts_with("S-1-") && sid.bytes().all(|b| b.is_ascii_digit() || b == b'S' || b == b'-'),
                "whoami returned an invalid SID"
            );
            Ok(Self { sid })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {})
        }
    }

    #[cfg_attr(not(windows), expect(clippy::unused_self, reason = "Windows reads the cached owner SID from self"))]
    pub fn protect(&self, path: &std::path::Path) -> anyhow::Result<()> {
        #[cfg(windows)]
        {
            // Why: new tempfile ACLs only inherit grants; remove inheritance and grant the owner and trusted system accounts.
            let output = std::process::Command::new("icacls.exe")
                .arg(path)
                .arg("/inheritance:r")
                .arg("/grant:r")
                .arg(format!("*{}:F", self.sid))
                .args(["*S-1-5-18:F", "*S-1-5-32-544:F"])
                .output()?;
            anyhow::ensure!(
                output.status.success(),
                "setting private file permissions failed: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
}
