use std::path::PathBuf;

use clap::{Args, Subcommand};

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
    Add {
        alias: Alias,
        target: CarrierTarget,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        identity_file: Option<PathBuf>,
        /// SSH config to edit; defaults to ~/.ssh/config.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Proxy executable; defaults to this flareway executable's absolute path.
        #[arg(long)]
        program: Option<PathBuf>,
    },
    /// Remove a managed alias; repeated removal succeeds.
    Remove {
        alias: Alias,
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

pub fn run(args: SshArgs) -> anyhow::Result<()> {
    match args.command {
        SshCommand::Add { alias, target, user, identity_file, config, program } => {
            let config = resolve_config(config)?;
            let program = program.map_or_else(std::env::current_exe, Ok)?.canonicalize()?;
            anyhow::ensure!(program.is_file(), "proxy executable must be a regular file");
            let identity = identity_file.map(|path| platform::ssh_path_text(&path.canonicalize()?)).transpose()?;
            let profile = Profile {
                target: target.0.to_string(),
                program: platform::ssh_path_text(&program)?,
                user,
                identity,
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

fn resolve_config(config: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    config.map_or_else(platform::ssh_config_path, Ok)
}
