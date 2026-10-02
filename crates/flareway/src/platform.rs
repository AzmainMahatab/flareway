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
