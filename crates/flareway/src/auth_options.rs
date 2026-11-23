use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use clap::Args;
use flareway_auth::broker::Broker;
use flareway_auth::carrier::{
    AccessPolicy, CarrierPublicKey, CarrierSigningKey, CarrierToken, MAX_TOKEN_BYTES, effective_policy,
};
use flareway_auth::noise::{NoisePrivateKey, NoisePublicKey, ParsedPrivateKey, parse_private_key_pem};
use flareway_auth::{MailRule, Secret};
use flareway_edge::carrier::CarrierAuth;
use flareway_edge::ingress::Ingress;
use flareway_edge::quick::AuthMode;
use flareway_edge::service::{CarrierGuardConfig, EmailOtp, GuardedIngress, Service, SessionRegistry};
use flareway_relay::worker::RelaySettings;
use http::Uri;

use crate::expose::{AnnouncementSecrets, CarrierHint, ExposeArgs};
use crate::state::ServeState;

// Why: PKCS#8 Ed25519 PEM files are a few hundred bytes; bound reads against unrelated large files.
const MAX_PEM_READ_BYTES: usize = 4096;
// Why: human-formatted policy JSON whose compact form must fit Cloudflare's 5 KB binding budget.
const MAX_POLICY_READ_BYTES: usize = 128 * 1024;
const MAX_MAIL_RULES: usize = 100;

#[derive(Args, Default)]
pub struct AuthArgs {
    /// Protect HTTP (and SSH/`--tcp` unless `--allow-tcp-email` overrides) with Cloudflare email OTP.
    #[arg(long, value_name = "RULE")]
    pub allow_email: Vec<MailRule>,
    /// Protect or override SSH and `--tcp` routes with Cloudflare email OTP (leaves HTTP public if `--allow-email` is omitted).
    #[arg(long, value_name = "RULE")]
    pub allow_tcp_email: Vec<MailRule>,
    /// Require this shared secret for SSH and `--tcp` carrier routes; file contains 32-256 visible ASCII bytes.
    #[arg(long, value_name = "PATH")]
    pub tcp_secret_file: Option<PathBuf>,
    /// Override the shared secret for `/.flareway/ssh` only; file contains 32-256 visible ASCII bytes.
    #[arg(long, value_name = "PATH")]
    pub ssh_secret_file: Option<PathBuf>,
    /// Gate SSH and `--tcp` carrier routes with an Ed25519 capability-token and public-key policy file.
    #[arg(long, value_name = "PATH")]
    pub access_policy: Option<PathBuf>,
}

/// Client carrier authentication source resolved from CLI flags.
#[derive(Debug, Clone, Default)]
pub enum ClientAuthMode {
    Static(CarrierAuth),
    #[default]
    CachedOrAnonymous,
    InteractiveLogin,
}

/// Client carrier authentication source; at most one credential option may be given.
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
    /// Authenticate via browser Cloudflare Email OTP login and cache the issued capability token.
    #[arg(long)]
    pub login: bool,
    /// Connect anonymously without reading cached `--login` credentials.
    #[arg(long = "no-auth")]
    pub no_auth: bool,
}

impl CarrierAuthArgs {
    pub fn resolve(&self) -> anyhow::Result<ClientAuthMode> {
        let active = usize::from(self.tcp_secret.is_some())
            + usize::from(self.token.is_some())
            + usize::from(self.key.is_some())
            + usize::from(self.login)
            + usize::from(self.no_auth);
        anyhow::ensure!(
            active <= 1,
            "provide at most one of --tcp-secret-file, --token-file, --key-file, --login or --no-auth"
        );
        if let Some(path) = &self.tcp_secret {
            Ok(ClientAuthMode::Static(CarrierAuth::SharedSecret(read_secret(path)?)))
        } else if let Some(path) = &self.token {
            Ok(ClientAuthMode::Static(CarrierAuth::Token(read_carrier_token(path)?)))
        } else if let Some(path) = &self.key {
            Ok(ClientAuthMode::Static(CarrierAuth::SigningKey(Arc::new(read_signing_key(path)?))))
        } else if self.login {
            Ok(ClientAuthMode::InteractiveLogin)
        } else if self.no_auth {
            Ok(ClientAuthMode::Static(CarrierAuth::None))
        } else {
            Ok(ClientAuthMode::CachedOrAnonymous)
        }
    }
}

pub struct AuthConfig {
    http_rules: Vec<MailRule>,
    tcp_rules: Vec<MailRule>,
    cli_issuer: Option<Arc<CarrierSigningKey>>,
    pub tcp_secret: Option<Secret>,
    pub ssh_secret: Option<Secret>,
    pub access_policy_path: Option<PathBuf>,
    base_policy: Option<AccessPolicy>,
    initial_effective_policy: Option<AccessPolicy>,
    broker: Option<Arc<Broker>>,
}

impl AuthConfig {
    pub fn load(args: AuthArgs, expose: &ExposeArgs) -> anyhow::Result<Self> {
        anyhow::ensure!(args.allow_email.len() <= MAX_MAIL_RULES, "at most 100 allowed-mail rules may be supplied");
        anyhow::ensure!(args.allow_tcp_email.len() <= MAX_MAIL_RULES, "at most 100 allowed-mail rules may be supplied");
        if !args.allow_tcp_email.is_empty() {
            anyhow::ensure!(expose.has_carrier(), "--allow-tcp-email requires --ssh or --tcp");
        }
        if args.tcp_secret_file.is_some() {
            anyhow::ensure!(expose.has_carrier(), "--tcp-secret-file requires --ssh or --tcp");
        }
        if args.access_policy.is_some() {
            anyhow::ensure!(expose.has_carrier(), "--access-policy requires --ssh or --tcp");
        }
        if args.ssh_secret_file.is_some() {
            anyhow::ensure!(expose.ssh.is_some(), "--ssh-secret-file requires --ssh");
        }
        if !args.allow_email.is_empty() && !args.allow_tcp_email.is_empty() && !expose.has_http() {
            tracing::warn!("--allow-tcp-email overrides --allow-email for all exposed routes when --http is absent");
        }
        if args.ssh_secret_file.is_some() && !expose.tcp.is_empty() && args.tcp_secret_file.is_none() {
            tracing::warn!(
                "--ssh-secret-file protects /.flareway/ssh only; pass --tcp-secret-file to also protect --tcp routes"
            );
        }

        let http_rules = if expose.has_http() { args.allow_email.clone() } else { Vec::new() };
        let tcp_rules = if !expose.has_carrier() {
            Vec::new()
        } else if !args.allow_tcp_email.is_empty() {
            args.allow_tcp_email
        } else {
            args.allow_email
        };

        let tcp_secret = args.tcp_secret_file.as_deref().map(read_secret).transpose()?;
        let ssh_secret = args.ssh_secret_file.as_deref().map(read_secret).transpose()?;
        let base_policy = args.access_policy.as_deref().map(read_access_policy).transpose()?;
        let cli_issuer = (!tcp_rules.is_empty()).then(|| CarrierSigningKey::generate().map(Arc::new)).transpose()?;
        let cli_issuer_pub = cli_issuer.as_deref().map(CarrierSigningKey::public_key);
        let initial_effective_policy = effective_policy(base_policy.as_ref(), cli_issuer_pub.as_ref())
            .context("merging runtime CLI OTP issuer into access policy")?;
        let broker = if http_rules.is_empty() && tcp_rules.is_empty() { None } else { Some(Arc::new(Broker::new()?)) };
        Ok(Self {
            http_rules,
            tcp_rules,
            cli_issuer,
            tcp_secret,
            ssh_secret,
            access_policy_path: args.access_policy,
            base_policy,
            initial_effective_policy,
            broker,
        })
    }

    pub fn mode(&self) -> AuthMode {
        if self.http_rules.is_empty() && self.tcp_rules.is_empty() { AuthMode::Public } else { AuthMode::Otp }
    }

    pub fn prepare(&self, state: &mut ServeState) -> anyhow::Result<bool> {
        let protected = !self.http_rules.is_empty()
            || !self.tcp_rules.is_empty()
            || self.tcp_secret.is_some()
            || self.ssh_secret.is_some()
            || self.initial_effective_policy.is_some();
        match (protected, state.relay_secret.is_some()) {
            (true, false) => state.relay_secret = Some(Secret::random()?),
            (false, true) => state.relay_secret = None,
            _ => return Ok(false),
        }
        Ok(true)
    }

    #[must_use]
    pub fn cli_issuer_pubkey(&self) -> Option<CarrierPublicKey> {
        self.cli_issuer.as_deref().map(CarrierSigningKey::public_key)
    }

    #[must_use]
    pub fn initial_policy(&self) -> Option<&AccessPolicy> {
        self.initial_effective_policy.as_ref()
    }

    #[must_use]
    pub fn session_registry(&self) -> SessionRegistry {
        let policy = self.initial_effective_policy.clone();
        let required = policy.is_some();
        SessionRegistry::new(policy, required)
    }

    pub fn relay_settings(&self, state: &ServeState) -> anyhow::Result<RelaySettings> {
        self.relay_settings_with_policy(state, self.initial_effective_policy.as_ref())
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
        let hint = |shared_secret: bool| {
            if !self.tcp_rules.is_empty() {
                CarrierHint::EmailOtp
            } else if shared_secret {
                CarrierHint::SharedSecret
            } else if self.base_policy.is_some() {
                CarrierHint::AccessPolicy
            } else {
                CarrierHint::Public
            }
        };
        AnnouncementSecrets {
            ssh: hint(self.ssh_secret.is_some() || self.tcp_secret.is_some()),
            tcp: hint(self.tcp_secret.is_some()),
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
        let email = if self.http_rules.is_empty() && self.tcp_rules.is_empty() {
            None
        } else {
            Some(EmailOtp::new(
                self.http_rules.clone(),
                self.tcp_rules.clone(),
                self.cli_issuer.clone(),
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
    let text = read_pem_text(path)?;
    CarrierSigningKey::from_pem(&text).with_context(|| format!("validating Ed25519 key file {}", path.display()))
}

pub fn read_noise_private_key(path: &Path) -> anyhow::Result<NoisePrivateKey> {
    let text = read_pem_text(path)?;
    NoisePrivateKey::from_pem(&text).with_context(|| format!("validating X25519 key file {}", path.display()))
}

pub fn read_private_key_auto(path: &Path) -> anyhow::Result<ParsedPrivateKey> {
    let text = read_pem_text(path)?;
    parse_private_key_pem(&text).with_context(|| format!("validating private key file {}", path.display()))
}

pub fn read_noise_public_key(path: &Path) -> anyhow::Result<NoisePublicKey> {
    const MAX_PUBKEY_READ_BYTES: usize = 256;
    let limit = u64::try_from(MAX_PUBKEY_READ_BYTES + 1).unwrap_or(u64::MAX);
    let bytes = read_bounded(path, limit, "opening the E2E public key file", "E2E public key file")?;
    anyhow::ensure!(bytes.len() <= MAX_PUBKEY_READ_BYTES, "E2E public key file exceeds maximum size");
    let text = std::str::from_utf8(&bytes).context("E2E public key file must contain ASCII text")?;
    strip_trailing_eol(text)
        .trim()
        .parse()
        .with_context(|| format!("validating E2E public key file {}", path.display()))
}

fn read_pem_text(path: &Path) -> anyhow::Result<String> {
    let limit = u64::try_from(MAX_PEM_READ_BYTES + 1).unwrap_or(u64::MAX);
    let bytes = read_bounded(path, limit, "opening the key file", "key file")?;
    anyhow::ensure!(bytes.len() <= MAX_PEM_READ_BYTES, "key file exceeds maximum PEM size");
    String::from_utf8(bytes).context("key file must be UTF-8 PEM text")
}

pub fn read_access_policy(path: &Path) -> anyhow::Result<AccessPolicy> {
    let limit = u64::try_from(MAX_POLICY_READ_BYTES + 1).unwrap_or(u64::MAX);
    let bytes = read_bounded(path, limit, "opening the access policy file", "access policy file")?;
    anyhow::ensure!(bytes.len() <= MAX_POLICY_READ_BYTES, "access policy file exceeds maximum size");
    let policy: AccessPolicy = serde_json::from_slice(&bytes).context("parsing the access policy file")?;
    policy.validate().context("validating the access policy file")?;
    Ok(policy)
}

pub(crate) fn read_bounded(path: &Path, limit: u64, open_msg: &str, label: &str) -> anyhow::Result<Vec<u8>> {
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

        let http_only = ExposeArgs { http: vec!["8080".parse().expect("origin")], ..ExposeArgs::default() };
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
        assert!(
            AuthConfig::load(
                AuthArgs { allow_tcp_email: vec!["ops@example.com".parse().expect("mail")], ..AuthArgs::default() },
                &http_only
            )
            .is_err()
        );

        let tcp_only = ExposeArgs { tcp: vec!["pg=5432".parse().expect("route")], ..ExposeArgs::default() };
        assert!(
            AuthConfig::load(
                AuthArgs { ssh_secret_file: Some(ssh_file.path().to_path_buf()), ..AuthArgs::default() },
                &tcp_only
            )
            .is_err()
        );
        let cfg = AuthConfig::load(
            AuthArgs { tcp_secret_file: Some(tcp_file.path().to_path_buf()), ..AuthArgs::default() },
            &tcp_only,
        )
        .expect("valid");
        assert_eq!(cfg.announcement_secrets().tcp, CarrierHint::SharedSecret);
        assert_eq!(cfg.announcement_secrets().ssh, CarrierHint::SharedSecret);

        let ssh_and_tcp = ExposeArgs {
            ssh: Some("22".parse().expect("origin")),
            tcp: vec!["pg=5432".parse().expect("route")],
            ..ExposeArgs::default()
        };
        let both_auth = AuthArgs {
            allow_email: vec![],
            allow_tcp_email: vec![],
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
            e2e_key: None,
        };
        assert!(cfg.prepare(&mut state).expect("prepare"));
        let settings = cfg.relay_settings(&state).expect("settings");
        assert!(settings.relay_secret.is_some());
        assert!(settings.tcp_secret.as_ref().is_some_and(|s| s.matches("tcp-secret-value-at-least-32-bytes")));
        assert!(settings.ssh_secret.as_ref().is_some_and(|s| s.matches("ssh-secret-value-at-least-32-bytes")));
        assert!(settings.access_policy.is_some());
        assert_eq!(cfg.announcement_secrets().ssh, CarrierHint::SharedSecret);
        assert_eq!(cfg.announcement_secrets().tcp, CarrierHint::SharedSecret);
    }

    #[test]
    fn allow_email_and_allow_tcp_email_configure_broker_and_ephemeral_issuer() {
        let ssh_only = ExposeArgs { ssh: Some("22".parse().expect("ssh")), ..ExposeArgs::default() };
        let cfg = AuthConfig::load(
            AuthArgs { allow_email: vec!["alice@example.com".parse().expect("rule")], ..AuthArgs::default() },
            &ssh_only,
        )
        .expect("ssh with allow-email");
        assert_eq!(cfg.mode(), AuthMode::Otp);
        assert_eq!(cfg.http_rules, Vec::<MailRule>::new());
        assert_eq!(cfg.tcp_rules.len(), 1);
        assert!(cfg.cli_issuer_pubkey().is_some());
        assert!(cfg.initial_policy().is_some_and(|p| p.issuers.len() == 1));
        assert_eq!(cfg.announcement_secrets().ssh, CarrierHint::EmailOtp);

        let http_and_ssh = ExposeArgs {
            http: vec!["8080".parse().expect("http")],
            ssh: Some("22".parse().expect("ssh")),
            ..ExposeArgs::default()
        };
        let split = AuthConfig::load(
            AuthArgs {
                allow_email: vec!["*@example.com".parse().expect("http rule")],
                allow_tcp_email: vec!["ops@example.com".parse().expect("tcp rule")],
                ..AuthArgs::default()
            },
            &http_and_ssh,
        )
        .expect("split allowlists");
        assert_eq!(split.http_rules.len(), 1);
        assert_eq!(split.tcp_rules.len(), 1);
        assert!(split.cli_issuer_pubkey().is_some());

        let http_only = ExposeArgs { http: vec!["8080".parse().expect("http")], ..ExposeArgs::default() };
        let web_only = AuthConfig::load(
            AuthArgs { allow_email: vec!["alice@example.com".parse().expect("rule")], ..AuthArgs::default() },
            &http_only,
        )
        .expect("http-only otp");
        assert_eq!(web_only.mode(), AuthMode::Otp);
        assert!(web_only.cli_issuer_pubkey().is_none());
        assert!(web_only.initial_policy().is_none());
        assert_eq!(web_only.announcement_secrets().ssh, CarrierHint::Public);

        let strip_only =
            ExposeArgs { http_strip: vec!["/docs=4000".parse().expect("strip route")], ..ExposeArgs::default() };
        let strip_web = AuthConfig::load(
            AuthArgs { allow_email: vec!["alice@example.com".parse().expect("rule")], ..AuthArgs::default() },
            &strip_only,
        )
        .expect("stripped http-only otp");
        assert_eq!(strip_web.mode(), AuthMode::Otp);
        assert_eq!(strip_web.http_rules.len(), 1);
        assert_eq!(strip_web.tcp_rules, Vec::<MailRule>::new());
    }

    #[test]
    fn carrier_auth_args_resolve_all_modes_and_reject_conflicts() {
        let key = CarrierSigningKey::generate().expect("key");
        let mut key_file = tempfile::NamedTempFile::new().expect("key file");
        key_file.write_all(key.to_pem().expect("pem").as_bytes()).expect("write");
        let loaded = CarrierAuthArgs { key: Some(key_file.path().to_path_buf()), ..CarrierAuthArgs::default() }
            .resolve()
            .expect("load key");
        assert!(matches!(loaded, ClientAuthMode::Static(CarrierAuth::SigningKey(_))));

        let mut token_file = tempfile::NamedTempFile::new().expect("token file");
        writeln!(token_file, "header.payload.sig").expect("write");
        let loaded = CarrierAuthArgs { token: Some(token_file.path().to_path_buf()), ..CarrierAuthArgs::default() }
            .resolve()
            .expect("load token");
        assert!(matches!(loaded, ClientAuthMode::Static(CarrierAuth::Token(_))));

        assert!(matches!(CarrierAuthArgs::default().resolve().expect("default"), ClientAuthMode::CachedOrAnonymous));
        assert!(matches!(
            CarrierAuthArgs { login: true, ..CarrierAuthArgs::default() }.resolve().expect("login"),
            ClientAuthMode::InteractiveLogin
        ));
        assert!(matches!(
            CarrierAuthArgs { no_auth: true, ..CarrierAuthArgs::default() }.resolve().expect("no_auth"),
            ClientAuthMode::Static(CarrierAuth::None)
        ));
        assert!(
            CarrierAuthArgs { login: true, no_auth: true, ..CarrierAuthArgs::default() }.resolve().is_err(),
            "login and no_auth must conflict"
        );

        let noise_pub = flareway_auth::noise::NoisePrivateKey::generate().expect("noise").public_key();
        let mut pub_file = tempfile::NamedTempFile::new().expect("pub file");
        writeln!(pub_file, "  {noise_pub}  ").expect("write pub");
        assert_eq!(read_noise_public_key(pub_file.path()).expect("read pub"), noise_pub);
    }
}
