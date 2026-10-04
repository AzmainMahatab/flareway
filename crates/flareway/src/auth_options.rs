use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use clap::Args;
use flareway_auth::broker::Broker;
use flareway_auth::{MailRule, Secret};
use flareway_edge::ingress::Ingress;
use flareway_edge::quick::AuthMode;
use flareway_edge::service::{EmailOtp, GuardedIngress, Service};
use http::Uri;

use crate::state::ServeState;

#[derive(Args, Default)]
pub struct AuthArgs {
    /// Protect HTTP with Cloudflare email OTP; repeat for addresses or *@example.com.
    #[arg(long, value_name = "RULE", requires = "http")]
    pub allow_email: Vec<MailRule>,
    /// Require this shared secret for SSH; file contains 32-256 visible ASCII characters.
    #[arg(long, value_name = "PATH", requires = "ssh")]
    pub ssh_secret_file: Option<PathBuf>,
}

pub struct AuthConfig {
    rules: Vec<MailRule>,
    pub ssh_secret: Option<Secret>,
    broker: Option<Arc<Broker>>,
}

impl AuthConfig {
    pub fn load(args: AuthArgs) -> anyhow::Result<Self> {
        anyhow::ensure!(args.allow_email.len() <= 100, "at most 100 allowed-mail rules may be supplied");
        let ssh_secret = args.ssh_secret_file.as_deref().map(read_secret).transpose()?;
        let broker = if args.allow_email.is_empty() { None } else { Some(Arc::new(Broker::new()?)) };
        Ok(Self { rules: args.allow_email, ssh_secret, broker })
    }

    pub fn mode(&self) -> AuthMode {
        if self.rules.is_empty() { AuthMode::Public } else { AuthMode::Otp }
    }

    pub fn prepare(&self, state: &mut ServeState) -> anyhow::Result<bool> {
        let protected = !self.rules.is_empty() || self.ssh_secret.is_some();
        match (protected, state.relay_secret.is_some()) {
            (true, false) => state.relay_secret = Some(Secret::random()?),
            (false, true) => state.relay_secret = None,
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Builds a protected ingress using the explicitly prepared state.
    ///
    /// # Panics
    /// If an email policy exists without the broker allocated by load.
    pub fn ingress(&self, inner: Ingress, state: &ServeState, relay: &Uri) -> anyhow::Result<Ingress> {
        let Some(proof) = &state.relay_secret else { return Ok(inner) };
        let email = if self.rules.is_empty() {
            None
        } else {
            Some(EmailOtp::new(
                self.rules.clone(),
                self.broker.as_ref().expect("invariant: an email policy owns a broker").clone(),
            )?)
        };
        let guard = GuardedIngress::new(inner, proof.clone(), state.quick.hostname.clone(), relay, email)?;
        Ok(Ingress::default().fallback(Service::Guarded(guard)))
    }
}

pub fn read_secret(path: &Path) -> anyhow::Result<Secret> {
    // Why: the secret contract allows 256 bytes plus one optional CR/LF line ending; read one extra to detect overflow.
    const READ_LIMIT: u64 = 259;
    let mut bytes = Vec::new();
    File::open(path).context("opening the SSH secret file")?.take(READ_LIMIT).read_to_end(&mut bytes)?;
    let text = std::str::from_utf8(&bytes).context("SSH secret file must contain ASCII text")?;
    let secret = text.strip_suffix("\r\n").or_else(|| text.strip_suffix('\n')).unwrap_or(text);
    secret.parse().context("validating the SSH secret file")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn secret_file_accepts_one_line_ending_and_refuses_unrelated_files() {
        let value = "test-file-secret-at-least-32-bytes";
        for suffix in ["", "\n", "\r\n"] {
            let mut file = tempfile::NamedTempFile::new().expect("file");
            write!(file, "{value}{suffix}").expect("write");
            assert!(read_secret(file.path()).expect("secret").matches(value));
        }
        for value in ["short".into(), "x".repeat(300), "x\n".repeat(32), "x ".repeat(32)] {
            let mut file = tempfile::NamedTempFile::new().expect("file");
            file.write_all(value.as_bytes()).expect("write");
            assert!(read_secret(file.path()).is_err());
        }
    }
}
