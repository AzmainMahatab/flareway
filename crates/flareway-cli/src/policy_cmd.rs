use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, ensure};
use clap::{Args, Subcommand};
use flareway_auth::carrier::{AccessPolicy, CarrierPublicKey, CarrierScope, MAX_WORKER_POLICY_BYTES, Subject, TokenId};

use crate::{auth_options, platform};

#[derive(Args)]
pub struct PolicyArgs {
    #[command(subcommand)]
    command: PolicyCommand,
}

#[derive(Subcommand)]
enum PolicyCommand {
    /// Create a new carrier access-policy JSON file.
    Init {
        /// Policy file path to create.
        file: PathBuf,
        /// Optional `ed25519:...` issuer public key to trust for capability tokens (repeatable).
        #[arg(long = "issuer", value_name = "PUBKEY")]
        issuers: Vec<CarrierPublicKey>,
        /// Overwrite an existing policy file.
        #[arg(long)]
        force: bool,
    },
    /// Manage trusted capability-token issuer public keys.
    Issuer {
        #[command(subcommand)]
        command: IssuerCommand,
    },
    /// Manage authorized client Ed25519 public keys and route scopes.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Revoke a subject (`--sub`) or individual token (`--jti`).
    Revoke(RevokeArgs),
    /// Clear revocation entries for a subject (`--sub`) or token (`--jti`).
    Unrevoke(UnrevokeArgs),
    /// Display a carrier access-policy summary and Cloudflare binding budget usage.
    Show {
        /// Policy file to inspect.
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum IssuerCommand {
    /// Trust an `ed25519:...` issuer public key.
    Add { file: PathBuf, pubkey: CarrierPublicKey },
    /// Remove a trusted issuer public key.
    Remove { file: PathBuf, pubkey: CarrierPublicKey },
}

#[derive(Subcommand)]
enum KeyCommand {
    /// Add or update an authorized client public key and its granted scopes.
    Add {
        file: PathBuf,
        #[arg(long, value_name = "SUBJECT")]
        sub: Subject,
        #[arg(long, value_name = "PUBKEY")]
        pubkey: CarrierPublicKey,
        #[arg(long = "scope", value_name = "SCOPE", required = true)]
        scopes: Vec<CarrierScope>,
    },
    /// Remove authorized client key(s) by `--pubkey` or `--sub`.
    Remove {
        file: PathBuf,
        #[arg(long, value_name = "PUBKEY", required_unless_present = "sub", conflicts_with = "sub")]
        pubkey: Option<CarrierPublicKey>,
        #[arg(long, value_name = "SUBJECT")]
        sub: Option<Subject>,
    },
}

#[derive(Args)]
#[group(required = true, multiple = true)]
struct RevokeTarget {
    #[arg(long, value_name = "SUBJECT")]
    sub: Option<Subject>,
    #[arg(long, value_name = "TOKEN_ID")]
    jti: Option<TokenId>,
}

#[derive(Args)]
struct RevokeArgs {
    file: PathBuf,
    #[command(flatten)]
    target: RevokeTarget,
    /// Reject tokens issued before the current timestamp rather than permanently blocking `--sub`.
    #[arg(long, requires = "sub")]
    before_now: bool,
}

#[derive(Args)]
struct UnrevokeArgs {
    file: PathBuf,
    #[command(flatten)]
    target: RevokeTarget,
}

/// Manages declarative `--access-policy` JSON files cleanly and atomically.
pub fn run(args: PolicyArgs) -> anyhow::Result<()> {
    match args.command {
        PolicyCommand::Init { file, issuers, force } => run_init(&file, &issuers, force),
        PolicyCommand::Issuer { command } => match command {
            IssuerCommand::Add { file, pubkey } => update_policy(&file, |policy| {
                policy.add_issuer(pubkey)?;
                tracing::info!(path = %file.display(), "trusted token issuer updated");
                Ok(())
            }),
            IssuerCommand::Remove { file, pubkey } => update_policy(&file, |policy| {
                if !policy.remove_issuer(&pubkey)? {
                    tracing::warn!(%pubkey, "issuer public key was not present");
                }
                Ok(())
            }),
        },
        PolicyCommand::Key { command } => match command {
            KeyCommand::Add { file, sub, pubkey, scopes } => update_policy(&file, |policy| {
                policy.upsert_key(sub.clone(), pubkey.clone(), scopes)?;
                tracing::info!(path = %file.display(), %sub, kid = %pubkey.key_id(), "authorized client key updated");
                Ok(())
            }),
            KeyCommand::Remove { file, pubkey, sub } => update_policy(&file, |policy| {
                if let Some(pubkey) = &pubkey {
                    if !policy.remove_key_by_pubkey(pubkey)? {
                        tracing::warn!(%pubkey, "client public key was not present");
                    }
                } else if let Some(sub) = &sub {
                    let removed = policy.remove_keys_by_sub(sub)?;
                    tracing::info!(%sub, removed, "removed authorized client keys for subject");
                }
                Ok(())
            }),
        },
        PolicyCommand::Revoke(revoke) => run_revoke(&revoke),
        PolicyCommand::Unrevoke(unrevoke) => update_policy(&unrevoke.file, |policy| {
            if let Some(sub) = &unrevoke.target.sub {
                let _ = policy.unrevoke_sub(sub)?;
            }
            if let Some(jti) = &unrevoke.target.jti {
                let _ = policy.unrevoke_jti(jti)?;
            }
            tracing::info!(path = %unrevoke.file.display(), "cleared revocation entries");
            Ok(())
        }),
        PolicyCommand::Show { file } => {
            let policy = auth_options::read_access_policy(&file)?;
            // Why: the formatted policy table is the command's stdout data output.
            print!("{}", render_summary(&policy)?);
            Ok(())
        }
    }
}

fn run_init(file: &Path, issuers: &[CarrierPublicKey], force: bool) -> anyhow::Result<()> {
    if !force {
        ensure!(
            !file.try_exists()?,
            "refusing to overwrite existing policy file {}; pass --force to replace it",
            file.display()
        );
    }
    let mut policy = AccessPolicy::empty();
    for issuer in issuers {
        policy.add_issuer(issuer.clone())?;
    }
    write_policy(file, &policy)?;
    tracing::info!(path = %file.display(), issuers = policy.issuers.len(), "initialized carrier access policy");
    Ok(())
}

fn run_revoke(args: &RevokeArgs) -> anyhow::Result<()> {
    update_policy(&args.file, |policy| {
        if let Some(sub) = &args.target.sub {
            if args.before_now {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .context("system clock predates the Unix epoch")?
                    .as_secs();
                policy.revoke_sub_before(sub.clone(), now)?;
            } else {
                let _ = policy.revoke_sub(sub.clone())?;
            }
        }
        if let Some(jti) = &args.target.jti {
            let _ = policy.revoke_jti(jti.clone())?;
        }
        tracing::info!(path = %args.file.display(), "revocation updated in access policy");
        Ok(())
    })
}

fn update_policy(file: &Path, mutate: impl FnOnce(&mut AccessPolicy) -> anyhow::Result<()>) -> anyhow::Result<()> {
    let mut policy = auth_options::read_access_policy(file)?;
    mutate(&mut policy)?;
    write_policy(file, &policy)
}

fn write_policy(file: &Path, policy: &AccessPolicy) -> anyhow::Result<()> {
    policy.validate()?;
    let mut bytes = serde_json::to_vec_pretty(policy)?;
    bytes.push(b'\n');
    platform::write_atomic(file, &bytes, false)
}

fn render_summary(policy: &AccessPolicy) -> anyhow::Result<String> {
    let worker_bytes = policy.to_worker_binding_json()?.as_str().len();
    let mut out = String::new();
    writeln!(out, "VERSION\t{}", policy.version)?;
    writeln!(out, "WORKER BINDING\t{worker_bytes} / {MAX_WORKER_POLICY_BYTES} bytes")?;
    writeln!(out, "ISSUERS\t{}", policy.issuers.len())?;
    for issuer in &policy.issuers {
        writeln!(out, "  {}\t{issuer}", issuer.key_id())?;
    }
    writeln!(out, "KEYS\t{}", policy.keys.len())?;
    for key in &policy.keys {
        let scopes = key.scopes.iter().map(CarrierScope::to_string).collect::<Vec<_>>().join(",");
        writeln!(out, "  {}\t{}\t{}\t{scopes}", key.sub, key.pubkey.key_id(), key.pubkey)?;
    }
    let revoked_subs = if policy.revoked_subs.is_empty() {
        String::from("none")
    } else {
        policy.revoked_subs.iter().map(Subject::as_str).collect::<Vec<_>>().join(",")
    };
    let revoked_jtis = if policy.revoked_jtis.is_empty() {
        String::from("none")
    } else {
        policy.revoked_jtis.iter().map(TokenId::as_str).collect::<Vec<_>>().join(",")
    };
    writeln!(out, "REVOKED SUBS\t{revoked_subs}")?;
    writeln!(out, "REVOKED JTIS\t{revoked_jtis}")?;
    if !policy.sub_not_before.is_empty() {
        let cutoffs = policy.sub_not_before.iter().map(|(sub, ts)| format!("{sub}@{ts}")).collect::<Vec<_>>().join(",");
        writeln!(out, "SUB NOT BEFORE\t{cutoffs}")?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flareway_auth::carrier::CarrierSigningKey;

    #[test]
    fn policy_commands_manage_issuers_keys_revocations_and_summary() {
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("access.json");
        let issuer = CarrierSigningKey::generate().expect("issuer");
        let bob = CarrierSigningKey::generate().expect("bob");

        run_init(&file, &[issuer.public_key()], false).expect("init");
        assert!(run_init(&file, &[], false).is_err());

        run(PolicyArgs {
            command: PolicyCommand::Key {
                command: KeyCommand::Add {
                    file: file.clone(),
                    sub: "bob".parse().expect("sub"),
                    pubkey: bob.public_key(),
                    scopes: vec![CarrierScope::Ssh, CarrierScope::Tcp("pg".into())],
                },
            },
        })
        .expect("add bob");

        let jti: TokenId = "revoked-jti-1".parse().expect("jti");
        run_revoke(&RevokeArgs {
            file: file.clone(),
            target: RevokeTarget { sub: Some("alice".parse().expect("sub")), jti: Some(jti.clone()) },
            before_now: true,
        })
        .expect("revoke before now");

        let policy = auth_options::read_access_policy(&file).expect("read");
        assert_eq!(policy.issuers.len(), 1);
        assert_eq!(policy.keys.len(), 1);
        assert!(policy.revoked_subs.is_empty());
        assert!(policy.sub_not_before.contains_key(&"alice".parse().expect("sub")));
        assert!(policy.revoked_jtis.contains(&jti));

        let summary = render_summary(&policy).expect("summary");
        assert!(summary.contains("WORKER BINDING\t"));
        assert!(summary.contains("bob\t"));

        run(PolicyArgs {
            command: PolicyCommand::Unrevoke(UnrevokeArgs {
                file: file.clone(),
                target: RevokeTarget { sub: Some("alice".parse().expect("sub")), jti: Some(jti) },
            }),
        })
        .expect("unrevoke");
        let cleared = auth_options::read_access_policy(&file).expect("read cleared");
        assert!(cleared.sub_not_before.is_empty());
        assert!(cleared.revoked_jtis.is_empty());
    }
}
