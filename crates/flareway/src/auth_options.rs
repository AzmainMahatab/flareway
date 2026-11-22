use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use clap::Args;
use flareway_auth::broker::Broker;
use flareway_auth::carrier::{AccessPolicy, CarrierSigningKey, CarrierToken, MAX_TOKEN_BYTES};
use flareway_auth::{MailRule, Secret};
use flareway_edge::carrier::CarrierAuth;
use flareway_edge::ingress::Ingress;
use flareway_edge::quick::AuthMode;
use flareway_edge::service::{CarrierGuardConfig, EmailOtp, GuardedIngress, Service, SessionRegistry};
use flareway_relay::worker::RelaySettings;
use http::Uri;

use crate::expose::{AnnouncementSecrets, ExposeArgs};
use crate::state::ServeState;

// Why: PKCS#8 Ed25519 PEM files are a few hundred bytes; bound reads against unrelated large files.
const MAX_PEM_READ_BYTES: usize = 4096;
// Why: human-formatted policy JSON whose compact form must fit Cloudflare's 5 KB binding budget.
const MAX_POLICY_READ_BYTES: usize = 128 * 1024;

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
    /// Gate SSH and `--tcp` carrier routes with an Ed25519 capability-token and public-key policy file.
    #[arg(long, value_name = "PATH")]
    pub access_policy: Option<PathBuf>,
}

/// Client carrier authentication source; at most one credential file may be given.
#[derive(Args, Clone, Default)]
#[group(multiple = false)]
pub struct CarrierAuthArgs {
    /// File containing the relay's shared TCP secret.
    #[arg(long = "tcp-secret-file", value_name = "PATH")]
    pub tcp_secret: Option<PathBuf>,
    /// File containing a signed carrier capability token.
    #[arg(long = "token-file", value_name = "PATH")]
    pub token: Option<PathBuf>,
    /// File containing an Ed25519 PKCS#8 PEM private key for proof-of-possession.
    #[arg(long = "key-file", value_name = "PATH")]
    pub key: Option<PathBuf>,
}

impl CarrierAuthArgs {
    pub fn load(&self) -> anyhow::Result<CarrierAuth> {
        match (&self.tcp_secret, &self.token, &self.key) {
            (Some(path), None, None) => Ok(CarrierAuth::SharedSecret(read_secret(path)?)),
            (None, Some(path), None) => Ok(CarrierAuth::Token(read_carrier_token(path)?)),
            (None, None, Some(path)) => Ok(CarrierAuth::SigningKey(Arc::new(read_signing_key(path)?))),
            (None, None, None) => Ok(CarrierAuth::None),
            _ => anyhow::bail!("provide at most one of --tcp-secret-file, --token-file or --key-file"),
        }
    }
}

pub struct AuthConfig {
    rules: Vec<MailRule>,
    pub tcp_secret: Option<Secret>,
    pub ssh_secret: Option<Secret>,
    pub access_policy_path: Option<PathBuf>,
    initial_policy: Option<AccessPolicy>,
    broker: Option<Arc<Broker>>,
}

impl AuthConfig {
    pub fn load(args: AuthArgs, expose: &ExposeArgs) -> anyhow::Result<Self> {
        anyhow::ensure!(args.allow_email.len() <= 100, "at most 100 allowed-mail rules may be supplied");
        if args.tcp_secret_file.is_some() {
            anyhow::ensure!(expose.has_carrier(), "--tcp-secret-file requires --ssh or --tcp");
        }
        if args.access_policy.is_some() {
            anyhow::ensure!(expose.has_carrier(), "--access-policy requires --ssh or --tcp");
        }
        if args.ssh_secret_file.is_some() && !expose.tcp.is_empty() && args.tcp_secret_file.is_none() {
            tracing::warn!(
                "--ssh-secret-file protects /.flareway/ssh only; pass --tcp-secret-file to also protect --tcp routes"
            );
        }
        let tcp_secret = args.tcp_secret_file.as_deref().map(read_secret).transpose()?;
        let ssh_secret = args.ssh_secret_file.as_deref().map(read_secret).transpose()?;
        let initial_policy = args.access_policy.as_deref().map(read_access_policy).transpose()?;
        let broker = if args.allow_email.is_empty() { None } else { Some(Arc::new(Broker::new()?)) };
        Ok(Self {
            rules: args.allow_email,
            tcp_secret,
            ssh_secret,
            access_policy_path: args.access_policy,
            initial_policy,
            broker,
        })
    }

    pub fn mode(&self) -> AuthMode {
        if self.rules.is_empty() { AuthMode::Public } else { AuthMode::Otp }
    }

    pub fn prepare(&self, state: &mut ServeState) -> anyhow::Result<bool> {
        let protected = !self.rules.is_empty()
            || self.tcp_secret.is_some()
            || self.ssh_secret.is_some()
            || self.initial_policy.is_some();
        match (protected, state.relay_secret.is_some()) {
            (true, false) => state.relay_secret = Some(Secret::random()?),
            (false, true) => state.relay_secret = None,
            _ => return Ok(false),
        }
        Ok(true)
    }

    #[must_use]
    pub fn initial_policy(&self) -> Option<&AccessPolicy> {
        self.initial_policy.as_ref()
    }

    #[must_use]
    pub fn session_registry(&self) -> SessionRegistry {
        SessionRegistry::new(self.initial_policy.clone(), self.initial_policy.is_some())
    }

    pub fn relay_settings(&self, state: &ServeState) -> anyhow::Result<RelaySettings> {
        self.relay_settings_with_policy(state, self.initial_policy.as_ref())
    }

    pub fn relay_settings_with_policy(
        &self,
        state: &ServeState,
        policy: Option<&AccessPolicy>,
    ) -> anyhow::Result<RelaySettings> {
        let access_policy = policy.map(AccessPolicy::to_worker_binding_json).transpose()?;
        Ok(RelaySettings {
            relay_secret: state.relay_secret.clone(),
            tcp_secret: self.tcp_secret.clone(),
            ssh_secret: self.ssh_secret.clone(),
            access_policy,
        })
    }

    #[must_use]
    pub fn announcement_secrets(&self) -> AnnouncementSecrets {
        AnnouncementSecrets {
            ssh: self.ssh_secret.is_some() || self.tcp_secret.is_some(),
            tcp: self.tcp_secret.is_some(),
            access_policy: self.initial_policy.is_some(),
        }
    }

    /// Builds a protected ingress using the explicitly prepared state and live carrier session registry.
    ///
    /// # Panics
    /// If an email policy exists without the broker allocated by load.
    pub fn ingress(
        &self,
        inner: Ingress,
        state: &ServeState,
        relay: &Uri,
        sessions: &SessionRegistry,
    ) -> anyhow::Result<Ingress> {
        let Some(proof) = &state.relay_secret else { return Ok(inner) };
        let email = if self.rules.is_empty() {
            None
        } else {
            Some(EmailOtp::new(
                self.rules.clone(),
                self.broker.as_ref().expect("invariant: an email policy owns a broker").clone(),
            )?)
        };
        let carrier = CarrierGuardConfig {
            sessions: Some(sessions.clone()),
            ssh_secret: self.ssh_secret.is_some() || self.tcp_secret.is_some(),
            tcp_secret: self.tcp_secret.is_some(),
        };
        let guard = GuardedIngress::new(inner, proof.clone(), state.quick.hostname.clone(), relay, email, carrier)?;
        Ok(Ingress::default().fallback(Service::Guarded(guard)))
    }
}

pub fn read_secret(path: &Path) -> anyhow::Result<Secret> {
    // Why: the secret contract allows 256 bytes plus one optional CR/LF line ending; read one extra to detect overflow.
    const READ_LIMIT: u64 = 259;
    let bytes = read_bounded(path, READ_LIMIT, "opening the secret file", "secret file")?;
    let text = std::str::from_utf8(&bytes).context("secret file must contain ASCII text")?;
    let secret = strip_trailing_eol(text);
    secret.parse().context("validating the secret file")
}

pub fn read_carrier_token(path: &Path) -> anyhow::Result<CarrierToken> {
    let limit = u64::try_from(MAX_TOKEN_BYTES + 4).unwrap_or(u64::MAX);
    let bytes = read_bounded(path, limit, "opening the token file", "token file")?;
    let text = std::str::from_utf8(&bytes).context("token file must contain ASCII text")?;
    strip_trailing_eol(text).parse().context("validating the token file")
}

pub fn read_signing_key(path: &Path) -> anyhow::Result<CarrierSigningKey> {
    let limit = u64::try_from(MAX_PEM_READ_BYTES + 1).unwrap_or(u64::MAX);
    let bytes = read_bounded(path, limit, "opening the key file", "key file")?;
    anyhow::ensure!(bytes.len() <= MAX_PEM_READ_BYTES, "key file exceeds maximum PEM size");
    let text = std::str::from_utf8(&bytes).context("key file must be UTF-8 PEM text")?;
    CarrierSigningKey::from_pem(text).with_context(|| format!("validating Ed25519 key file {}", path.display()))
}

pub fn read_access_policy(path: &Path) -> anyhow::Result<AccessPolicy> {
    let limit = u64::try_from(MAX_POLICY_READ_BYTES + 1).unwrap_or(u64::MAX);
    let bytes = read_bounded(path, limit, "opening the access policy file", "access policy file")?;
    anyhow::ensure!(bytes.len() <= MAX_POLICY_READ_BYTES, "access policy file exceeds maximum size");
    let policy: AccessPolicy = serde_json::from_slice(&bytes).context("parsing the access policy file")?;
    policy.validate().context("validating the access policy file")?;
    Ok(policy)
}

fn read_bounded(path: &Path, limit: u64, open_msg: &str, label: &str) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .with_context(|| format!("{open_msg} {}", path.display()))?
        .take(limit)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {label} {}", path.display()))?;
    Ok(bytes)
}

fn strip_trailing_eol(text: &str) -> &str {
    text.strip_suffix("\r\n").or_else(|| text.strip_suffix('\n')).unwrap_or(text)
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
    fn tcp_secret_validation_ssh_override_and_access_policy_wire_into_settings() {
        let mut tcp_file = tempfile::NamedTempFile::new().expect("tcp file");
        writeln!(tcp_file, "tcp-secret-value-at-least-32-bytes").expect("write");
        let mut ssh_file = tempfile::NamedTempFile::new().expect("ssh file");
        writeln!(ssh_file, "ssh-secret-value-at-least-32-bytes").expect("write");
        let policy_file = tempfile::NamedTempFile::new().expect("policy file");
        serde_json::to_writer_pretty(&policy_file, &AccessPolicy::empty()).expect("write policy");

        let http_only = ExposeArgs { http: Some("8080".parse().expect("origin")), ssh: None, tcp: Vec::new() };
        assert!(
            AuthConfig::load(
                AuthArgs { tcp_secret_file: Some(tcp_file.path().to_path_buf()), ..AuthArgs::default() },
                &http_only
            )
            .is_err()
        );
        assert!(
            AuthConfig::load(
                AuthArgs { access_policy: Some(policy_file.path().to_path_buf()), ..AuthArgs::default() },
                &http_only
            )
            .is_err()
        );

        let tcp_only = ExposeArgs { http: None, ssh: None, tcp: vec!["pg=5432".parse().expect("route")] };
        let cfg = AuthConfig::load(
            AuthArgs { tcp_secret_file: Some(tcp_file.path().to_path_buf()), ..AuthArgs::default() },
            &tcp_only,
        )
        .expect("valid");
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
            access_policy: Some(policy_file.path().to_path_buf()),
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
        let settings = cfg.relay_settings(&state).expect("settings");
        assert!(settings.relay_secret.is_some());
        assert!(settings.tcp_secret.as_ref().is_some_and(|s| s.matches("tcp-secret-value-at-least-32-bytes")));
        assert!(settings.ssh_secret.as_ref().is_some_and(|s| s.matches("ssh-secret-value-at-least-32-bytes")));
        assert!(settings.access_policy.is_some());
        assert!(cfg.announcement_secrets().ssh && cfg.announcement_secrets().tcp);
        assert!(cfg.announcement_secrets().access_policy);
    }

    #[test]
    fn carrier_auth_args_load_secret_token_or_key() {
        let key = CarrierSigningKey::generate().expect("key");
        let mut key_file = tempfile::NamedTempFile::new().expect("key file");
        key_file.write_all(key.to_pem().expect("pem").as_bytes()).expect("write");
        let loaded = CarrierAuthArgs { key: Some(key_file.path().to_path_buf()), ..CarrierAuthArgs::default() }
            .load()
            .expect("load key");
        assert!(matches!(loaded, CarrierAuth::SigningKey(_)));

        let mut token_file = tempfile::NamedTempFile::new().expect("token file");
        writeln!(token_file, "header.payload.sig").expect("write");
        let loaded = CarrierAuthArgs { token: Some(token_file.path().to_path_buf()), ..CarrierAuthArgs::default() }
            .load()
            .expect("load token");
        assert!(matches!(loaded, CarrierAuth::Token(_)));
    }
}
