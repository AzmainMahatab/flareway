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
use flareway_relay::worker::RelaySettings;
use http::Uri;

use crate::expose::{AnnouncementSecrets, ExposeArgs};
use crate::state::ServeState;

#[derive(Args, Default)]
pub struct AuthArgs {
    /// Protect HTTP with Cloudflare email OTP; repeat for addresses or *@example.com.
    #[arg(long, value_name = "RULE", requires = "http")]
    pub allow_email: Vec<MailRule>,
    /// Require this shared secret for SSH and `--tcp` carrier routes; file contains 32-256 visible ASCII bytes.
    #[arg(long, value_name = "PATH")]
    pub tcp_secret_file: Option<PathBuf>,
    /// Override the shared secret for `/.flareway/ssh` only; file contains 32-256 visible ASCII bytes.
    #[arg(long, value_name = "PATH", requires = "ssh")]
    pub ssh_secret_file: Option<PathBuf>,
}

pub struct AuthConfig {
    rules: Vec<MailRule>,
    pub tcp_secret: Option<Secret>,
    pub ssh_secret: Option<Secret>,
    broker: Option<Arc<Broker>>,
}

impl AuthConfig {
    pub fn load(args: AuthArgs, expose: &ExposeArgs) -> anyhow::Result<Self> {
        anyhow::ensure!(args.allow_email.len() <= 100, "at most 100 allowed-mail rules may be supplied");
        if args.tcp_secret_file.is_some() {
            anyhow::ensure!(expose.has_carrier(), "--tcp-secret-file requires --ssh or --tcp");
        }
        if args.ssh_secret_file.is_some() && !expose.tcp.is_empty() && args.tcp_secret_file.is_none() {
            tracing::warn!(
                "--ssh-secret-file protects /.flareway/ssh only; pass --tcp-secret-file to also protect --tcp routes"
            );
        }
        let tcp_secret = args.tcp_secret_file.as_deref().map(read_secret).transpose()?;
        let ssh_secret = args.ssh_secret_file.as_deref().map(read_secret).transpose()?;
        let broker = if args.allow_email.is_empty() { None } else { Some(Arc::new(Broker::new()?)) };
        Ok(Self { rules: args.allow_email, tcp_secret, ssh_secret, broker })
    }

    pub fn mode(&self) -> AuthMode {
        if self.rules.is_empty() { AuthMode::Public } else { AuthMode::Otp }
    }

    pub fn prepare(&self, state: &mut ServeState) -> anyhow::Result<bool> {
        let protected = !self.rules.is_empty() || self.tcp_secret.is_some() || self.ssh_secret.is_some();
        match (protected, state.relay_secret.is_some()) {
            (true, false) => state.relay_secret = Some(Secret::random()?),
            (false, true) => state.relay_secret = None,
            _ => return Ok(false),
        }
        Ok(true)
    }

    #[must_use]
    pub fn relay_settings(&self, state: &ServeState) -> RelaySettings {
        RelaySettings {
            relay_secret: state.relay_secret.clone(),
            tcp_secret: self.tcp_secret.clone(),
            ssh_secret: self.ssh_secret.clone(),
        }
    }

    #[must_use]
    pub fn announcement_secrets(&self) -> AnnouncementSecrets {
        AnnouncementSecrets {
            ssh: self.ssh_secret.is_some() || self.tcp_secret.is_some(),
            tcp: self.tcp_secret.is_some(),
        }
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
    File::open(path).context("opening the secret file")?.take(READ_LIMIT).read_to_end(&mut bytes)?;
    let text = std::str::from_utf8(&bytes).context("secret file must contain ASCII text")?;
    let secret = text.strip_suffix("\r\n").or_else(|| text.strip_suffix('\n')).unwrap_or(text);
    secret.parse().context("validating the secret file")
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

    #[test]
    fn tcp_secret_validation_and_ssh_override_wire_into_settings_and_announcements() {
        let mut tcp_file = tempfile::NamedTempFile::new().expect("tcp file");
        writeln!(tcp_file, "tcp-secret-value-at-least-32-bytes").expect("write");
        let mut ssh_file = tempfile::NamedTempFile::new().expect("ssh file");
        writeln!(ssh_file, "ssh-secret-value-at-least-32-bytes").expect("write");

        let http_only = ExposeArgs { http: Some("8080".parse().expect("origin")), ssh: None, tcp: Vec::new() };
        let http_auth = AuthArgs {
            allow_email: vec![],
            tcp_secret_file: Some(tcp_file.path().to_path_buf()),
            ssh_secret_file: None,
        };
        assert!(AuthConfig::load(http_auth, &http_only).is_err());

        let tcp_only = ExposeArgs { http: None, ssh: None, tcp: vec!["pg=5432".parse().expect("route")] };
        let tcp_auth = AuthArgs {
            allow_email: vec![],
            tcp_secret_file: Some(tcp_file.path().to_path_buf()),
            ssh_secret_file: None,
        };
        let cfg = AuthConfig::load(tcp_auth, &tcp_only).expect("valid");
        assert!(cfg.announcement_secrets().tcp && cfg.announcement_secrets().ssh);

        let ssh_and_tcp = ExposeArgs {
            http: None,
            ssh: Some("22".parse().expect("origin")),
            tcp: vec!["pg=5432".parse().expect("route")],
        };
        let both_auth = AuthArgs {
            allow_email: vec![],
            tcp_secret_file: Some(tcp_file.path().to_path_buf()),
            ssh_secret_file: Some(ssh_file.path().to_path_buf()),
        };
        let cfg = AuthConfig::load(both_auth, &ssh_and_tcp).expect("combined");
        let mut state = ServeState {
            quick: flareway_edge::quick::QuickTunnel {
                hostname: "x.trycloudflare.com".into(),
                auth_mode: AuthMode::Public,
                credentials: flareway_edge::credentials::TunnelCredentials {
                    account_tag: "acct".into(),
                    tunnel_id: uuid::Uuid::from_u128(1),
                    secret: vec![1],
                },
            },
            deployed_hostname: None,
            relay_secret: None,
            deployed_fingerprint: None,
        };
        assert!(cfg.prepare(&mut state).expect("prepare"));
        let settings = cfg.relay_settings(&state);
        assert!(settings.relay_secret.is_some());
        assert!(settings.tcp_secret.as_ref().is_some_and(|s| s.matches("tcp-secret-value-at-least-32-bytes")));
        assert!(settings.ssh_secret.as_ref().is_some_and(|s| s.matches("ssh-secret-value-at-least-32-bytes")));
        assert!(cfg.announcement_secrets().ssh && cfg.announcement_secrets().tcp);
    }
}
