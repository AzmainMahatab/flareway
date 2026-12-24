use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use clap::Args;
use flareway::RelayAuth;
use flareway_auth::carrier::{AccessPolicy, CarrierSigningKey, CarrierToken, MAX_TOKEN_BYTES};
use flareway_auth::noise::{NoisePrivateKey, NoisePublicKey, ParsedPrivateKey, parse_private_key_pem};
use flareway_auth::{MailRule, Secret};
use flareway_edge::carrier::CarrierAuth;

use crate::expose::{AnnouncementSecrets, CarrierHint, ExposeArgs};

// Why: PKCS#8 Ed25519 PEM files are a few hundred bytes; bound reads against unrelated large files.
const MAX_PEM_READ_BYTES: usize = 4096;
// Why: human-formatted policy JSON whose compact form must fit Cloudflare's 5 KB binding budget.
const MAX_POLICY_READ_BYTES: usize = 128 * 1024;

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

/// The protections of one `serve` run, with their files read.
pub struct AuthConfig {
    pub relay: RelayAuth,
    pub access_policy_path: Option<PathBuf>,
    has_carrier: bool,
}

impl AuthConfig {
    pub fn load(args: AuthArgs, expose: &ExposeArgs) -> anyhow::Result<Self> {
        let relay = RelayAuth {
            allow_email: args.allow_email,
            allow_tcp_email: args.allow_tcp_email,
            tcp_secret: args.tcp_secret_file.as_deref().map(read_secret).transpose()?,
            ssh_secret: args.ssh_secret_file.as_deref().map(read_secret).transpose()?,
            access_policy: args.access_policy.as_deref().map(read_access_policy).transpose()?,
        };
        relay.validate(&expose.route_set())?;
        Ok(Self { relay, access_policy_path: args.access_policy, has_carrier: expose.has_carrier() })
    }

    #[must_use]
    pub fn announcement_secrets(&self) -> AnnouncementSecrets {
        let relay = &self.relay;
        let email_login = self.has_carrier && !(relay.allow_email.is_empty() && relay.allow_tcp_email.is_empty());
        let hint = |shared_secret: bool| {
            if email_login {
                CarrierHint::EmailOtp
            } else if shared_secret {
                CarrierHint::SharedSecret
            } else if relay.access_policy.is_some() {
                CarrierHint::AccessPolicy
            } else {
                CarrierHint::Public
            }
        };
        AnnouncementSecrets {
            ssh: hint(relay.ssh_secret.is_some() || relay.tcp_secret.is_some()),
            tcp: hint(relay.tcp_secret.is_some()),
        }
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
    fn protection_files_are_read_and_need_a_matching_route() {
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
        let RelayAuth { tcp_secret, ssh_secret, access_policy, .. } = &cfg.relay;
        assert!(tcp_secret.as_ref().is_some_and(|s| s.matches("tcp-secret-value-at-least-32-bytes")));
        assert!(ssh_secret.as_ref().is_some_and(|s| s.matches("ssh-secret-value-at-least-32-bytes")));
        assert_eq!(access_policy, &Some(AccessPolicy::empty()));
        assert_eq!(cfg.access_policy_path.as_deref(), Some(policy_file.path()));
        assert_eq!(cfg.announcement_secrets().ssh, CarrierHint::SharedSecret);
        assert_eq!(cfg.announcement_secrets().tcp, CarrierHint::SharedSecret);
    }

    #[test]
    fn mail_rules_announce_email_login_for_carrier_routes_only() {
        let rule = |rule: &str| vec![rule.parse().expect("rule")];
        let ssh = || Some("22".parse().expect("ssh"));
        let http = || vec!["8080".parse().expect("http")];
        let everywhere = || AuthArgs { allow_email: rule("*@example.com"), ..AuthArgs::default() };
        let split = AuthArgs { allow_tcp_email: rule("ops@example.com"), ..everywhere() };
        for (args, expose, expected) in [
            (everywhere(), ExposeArgs { ssh: ssh(), ..ExposeArgs::default() }, CarrierHint::EmailOtp),
            (split, ExposeArgs { http: http(), ssh: ssh(), ..ExposeArgs::default() }, CarrierHint::EmailOtp),
            (everywhere(), ExposeArgs { http: http(), ..ExposeArgs::default() }, CarrierHint::Public),
        ] {
            let cfg = AuthConfig::load(args, &expose).expect("valid");
            assert_eq!(cfg.announcement_secrets().ssh, expected);
            assert_eq!(cfg.announcement_secrets().tcp, expected);
        }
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
