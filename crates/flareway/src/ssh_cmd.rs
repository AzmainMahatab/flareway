use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};

use crate::auth_options::{CarrierAuthArgs, read_carrier_token, read_secret, read_signing_key};
use crate::platform;
use crate::ssh_config::{Alias, ConfigStore, Profile};
use crate::target::CarrierTarget;

#[derive(Args)]
pub struct SshArgs {
    #[command(subcommand)]
    command: SshCommand,
}

#[derive(Subcommand)]
enum SshCommand {
    /// Upsert an SSH alias, leaving the rest of the SSH config intact.
    Add(Box<AddArgs>),
    /// Remove a managed alias; repeated removal succeeds.
    Remove {
        alias: Alias,
        /// SSH config to edit; defaults to ~/.ssh/config.
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Args)]
struct AddArgs {
    alias: Alias,
    target: CarrierTarget,
    #[arg(long)]
    user: Option<String>,
    #[arg(long)]
    identity_file: Option<PathBuf>,
    #[command(flatten)]
    auth: CarrierAuthArgs,
    /// SSH config to edit; defaults to ~/.ssh/config.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Proxy executable; defaults to this flareway executable's absolute path.
    #[arg(long)]
    program: Option<PathBuf>,
}

pub fn run(args: SshArgs) -> anyhow::Result<()> {
    match args.command {
        SshCommand::Add(args) => {
            let AddArgs { alias, target, user, identity_file, auth, config, program } = *args;
            let config = resolve_config(config)?;
            let program = program.map_or_else(std::env::current_exe, Ok)?.canonicalize()?;
            anyhow::ensure!(program.is_file(), "proxy executable must be a regular file");
            let identity = identity_file.map(|path| platform::ssh_path_text(&path.canonicalize()?)).transpose()?;
            let secret_file =
                auth.tcp_secret.as_deref().map(|p| validated_path(p, |c| read_secret(c).map(|_| ()))).transpose()?;
            let token_file =
                auth.token.as_deref().map(|p| validated_path(p, |c| read_carrier_token(c).map(|_| ()))).transpose()?;
            let key_file =
                auth.key.as_deref().map(|p| validated_path(p, |c| read_signing_key(c).map(|_| ()))).transpose()?;
            let profile = Profile {
                target: target.0.to_string(),
                program: platform::ssh_path_text(&program)?,
                user,
                identity,
                secret_file,
                token_file,
                key_file,
                login: auth.login,
                no_auth: auth.no_auth,
                syntax: platform::command_syntax(),
            };
            ConfigStore::open(&config)?.add(&alias, profile)?;
            tracing::info!(%alias, config = %config.display(), "SSH alias saved");
        }
        SshCommand::Remove { alias, config } => {
            let config = resolve_config(config)?;
            ConfigStore::open(&config)?.remove(&alias)?;
            tracing::info!(%alias, "SSH alias removed");
        }
    }
    Ok(())
}

fn validated_path(path: &Path, check: impl FnOnce(&Path) -> anyhow::Result<()>) -> anyhow::Result<String> {
    let canonical = path.canonicalize()?;
    check(&canonical)?;
    platform::ssh_path_text(&canonical)
}

fn resolve_config(config: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    config.map_or_else(platform::ssh_config_path, Ok)
}
