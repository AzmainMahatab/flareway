//! Native Windows discretionary ACL resolution and enforcement via `windows-sys`.

#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use anyhow::{Context, ensure};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GetLastError, HANDLE, HLOCAL, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::PWSTR;

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned Win32 kernel handle opened for this guard.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

struct LocalAlloc(HLOCAL);

impl Drop for LocalAlloc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned by a Win32 API whose buffer must be released via `LocalFree`.
            let _ = unsafe { LocalFree(self.0) };
        }
    }
}

pub(super) struct WindowsAcl {
    sddl_wide: Vec<u16>,
}

impl WindowsAcl {
    pub(super) fn resolve() -> anyhow::Result<Self> {
        let sid = current_user_sid()?;
        // Why: protect against inherited directory grants while allowing full access only to SYSTEM,
        // built-in Administrators and the current user account.
        let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})");
        let sddl_wide = encode_wide_nul(OsStr::new(&sddl))?;
        parse_dacl(&sddl_wide)?;
        Ok(Self { sddl_wide })
    }

    pub(super) fn protect(&self, path: &Path) -> anyhow::Result<()> {
        let (_sd_guard, dacl) = parse_dacl(&self.sddl_wide)?;
        let wide_path = encode_wide_nul(path.as_os_str())?;
        // SAFETY: `wide_path` is NUL-terminated UTF-16 and `dacl` points into `_sd_guard`, which outlives this call.
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status.cast_signed()))
                .with_context(|| format!("setting private file permissions on {}", path.display()));
        }
        Ok(())
    }
}

fn current_user_sid() -> anyhow::Result<String> {
    let mut raw_token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle and `raw_token` receives an owned process token handle.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token) };
    ensure!(ok != 0, io::Error::last_os_error());
    let token = OwnedHandle(raw_token);

    let mut needed: u32 = 0;
    // SAFETY: Querying `TokenUser` with a null buffer and length 0 is the documented Win32 size probe.
    let ok = unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &raw mut needed) };
    ensure!(ok == 0, "expected ERROR_INSUFFICIENT_BUFFER probing TokenUser size");
    // SAFETY: `GetLastError` reads this thread's last-error code set by `GetTokenInformation`.
    let err = unsafe { GetLastError() };
    ensure!(err == ERROR_INSUFFICIENT_BUFFER && needed > 0, io::Error::from_raw_os_error(err.cast_signed()));

    let words = usize::try_from(needed)?.div_ceil(size_of::<usize>());
    let mut buffer = vec![0usize; words];
    // SAFETY: `buffer` is `usize`-aligned and spans at least `needed` bytes for `TOKEN_USER` and its trailing SID.
    let ok = unsafe { GetTokenInformation(token.0, TokenUser, buffer.as_mut_ptr().cast(), needed, &raw mut needed) };
    ensure!(ok != 0, io::Error::last_os_error());
    ensure!(usize::try_from(needed)? >= size_of::<TOKEN_USER>(), "TokenUser response truncated");

    // SAFETY: `GetTokenInformation` wrote an initialized `TOKEN_USER` whose `User.Sid` targets bytes within `buffer`.
    let token_user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let sid_ptr = token_user.User.Sid;
    ensure!(!sid_ptr.is_null(), "process token returned a null user SID");

    let mut wide_sid: PWSTR = ptr::null_mut();
    // SAFETY: `sid_ptr` points to a valid SID inside `buffer`; Windows allocates `wide_sid` for `LocalFree`.
    let ok = unsafe { ConvertSidToStringSidW(sid_ptr, &raw mut wide_sid) };
    ensure!(ok != 0, io::Error::last_os_error());
    let _sid_guard = LocalAlloc(wide_sid.cast());

    // SAFETY: `wide_sid` is a non-null NUL-terminated UTF-16 string returned by `ConvertSidToStringSidW`.
    let sid = unsafe { utf16_ptr_to_string(wide_sid.cast_const()) }?;
    ensure!(
        sid.starts_with("S-1-") && sid.bytes().all(|b| b.is_ascii_digit() || b == b'S' || b == b'-'),
        "process token returned an invalid SID"
    );
    Ok(sid)
}

fn parse_dacl(sddl_wide: &[u16]) -> anyhow::Result<(LocalAlloc, *const ACL)> {
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl_wide` is NUL-terminated UTF-16 and `sd` receives an owned self-relative security descriptor.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &raw mut sd,
            ptr::null_mut(),
        )
    };
    ensure!(ok != 0, io::Error::last_os_error());
    let sd_guard = LocalAlloc(sd);

    let mut present: i32 = 0;
    let mut defaulted: i32 = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `sd_guard.0` points to a valid security descriptor owned by `sd_guard`.
    let ok = unsafe { GetSecurityDescriptorDacl(sd_guard.0, &raw mut present, &raw mut dacl, &raw mut defaulted) };
    ensure!(ok != 0, io::Error::last_os_error());
    ensure!(present != 0 && !dacl.is_null(), "SDDL descriptor contained no DACL");
    Ok((sd_guard, dacl.cast_const()))
}

fn encode_wide_nul(value: &OsStr) -> anyhow::Result<Vec<u16>> {
    let mut units: Vec<u16> = value.encode_wide().collect();
    ensure!(!units.contains(&0), "Windows string contains an interior NUL character");
    units.push(0);
    Ok(units)
}

// SAFETY: Caller must provide a non-null pointer to a NUL-terminated UTF-16 buffer.
unsafe fn utf16_ptr_to_string(ptr: *const u16) -> anyhow::Result<String> {
    let mut len = 0usize;
    // SAFETY: Scanning elements up to the NUL terminator within the caller-guaranteed allocation.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` spans only the initialized UTF-16 code units before the NUL terminator.
    let units = unsafe { std::slice::from_raw_parts(ptr, len) };
    Ok(String::from_utf16(units)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
    };

    fn read_dacl_sddl(path: &Path) -> String {
        let wide_path = encode_wide_nul(path.as_os_str()).expect("UTF-16 path");
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `wide_path` is NUL-terminated UTF-16 and `sd` receives an owned descriptor released via `LocalFree`.
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut sd,
            )
        };
        assert_eq!(status, ERROR_SUCCESS, "GetNamedSecurityInfoW failed: {status}");
        let _sd_guard = LocalAlloc(sd);

        let mut wide_sddl: PWSTR = ptr::null_mut();
        // SAFETY: `sd` is a valid security descriptor owned by `_sd_guard`; `wide_sddl` is released via `LocalFree`.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &raw mut wide_sddl,
                ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "{}", io::Error::last_os_error());
        let _sddl_guard = LocalAlloc(wide_sddl.cast());

        // SAFETY: `wide_sddl` is a non-null NUL-terminated UTF-16 string returned on success.
        unsafe { utf16_ptr_to_string(wide_sddl.cast_const()) }.expect("UTF-16 SDDL")
    }

    fn sorted_protected_aces(sddl: &str) -> Vec<&str> {
        let body = sddl.strip_prefix("D:PAI").unwrap_or_else(|| panic!("expected protected DACL SDDL, got {sddl}"));
        let mut aces = Vec::new();
        let mut rest = body;
        while !rest.is_empty() {
            assert!(rest.starts_with('('), "unexpected SDDL ACE syntax in {sddl}");
            let end = rest.find(')').expect("closing ACE parenthesis");
            aces.push(&rest[..=end]);
            rest = &rest[end + 1..];
        }
        aces.sort_unstable();
        aces
    }

    #[test]
    fn native_acl_matches_icacls_reference_and_blocks_inheritance() {
        let dir = tempfile::tempdir().expect("temp dir");
        let native = dir.path().join("native.tmp");
        let icacls = dir.path().join("icacls.tmp");
        std::fs::write(&native, "native").expect("write native");
        std::fs::write(&icacls, "icacls").expect("write icacls");

        // Pre-populate an unrelated grant to confirm `protect` strips inherited and preexisting ACEs.
        let seed = std::process::Command::new("icacls.exe")
            .arg(&native)
            .args(["/grant", "*S-1-1-0:R"])
            .output()
            .expect("icacls seed runs");
        assert!(seed.status.success());

        WindowsAcl::resolve().expect("resolve ACL").protect(&native).expect("protect native");
        let sid = current_user_sid().expect("current user SID");
        let output = std::process::Command::new("icacls.exe")
            .arg(&icacls)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg(format!("*{sid}:F"))
            .args(["*S-1-5-18:F", "*S-1-5-32-544:F"])
            .output()
            .expect("icacls runs");
        assert!(
            output.status.success(),
            "icacls failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let native_sddl = read_dacl_sddl(&native);
        let icacls_sddl = read_dacl_sddl(&icacls);
        let native_aces = sorted_protected_aces(&native_sddl);
        let icacls_aces = sorted_protected_aces(&icacls_sddl);
        assert_eq!(native_aces, icacls_aces);
        // Why: Win32 SDDL canonicalizes built-in administrator accounts (RID `-500`) to `LA` on readback.
        let sddl_user = if sid.ends_with("-500") { "LA" } else { sid.as_str() };
        let user_ace = format!("(A;;FA;;;{sddl_user})");
        let mut expected = vec!["(A;;FA;;;BA)", "(A;;FA;;;SY)", user_ace.as_str()];
        expected.sort_unstable();
        assert_eq!(native_aces, expected);
    }

    #[test]
    fn protect_fails_explicitly_on_missing_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let missing = dir.path().join("missing.tmp");
        let acl = WindowsAcl::resolve().expect("resolve ACL");
        assert!(acl.protect(&missing).is_err());
    }
}
