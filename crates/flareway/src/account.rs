use std::path::PathBuf;

use anyhow::Context;
use clap::Args;
use flareway_relay::api::Credentials;
use uuid::Uuid;

#[derive(Args)]
pub struct AccountArgs {
    /// Cloudflare account ID (32 hexadecimal digits).
    #[arg(long, env = "CLOUDFLARE_ACCOUNT_ID", hide_env_values = true, value_parser = parse_account)]
    pub account_id: Uuid,
    /// Account API token with Workers Scripts: Edit permission; prefer environment or --api-token-file.
    #[arg(
        long,
        env = "CLOUDFLARE_API_TOKEN",
        hide_env_values = true,
        required_unless_present = "api_token_file",
        conflicts_with = "api_token_file"
    )]
    api_token: Option<String>,
    /// File containing only the API token, with an optional final newline.
    #[arg(long)]
    api_token_file: Option<PathBuf>,
}

impl AccountArgs {
    pub fn load(self) -> anyhow::Result<Credentials> {
        load_credentials(self.account_id, self.api_token, self.api_token_file)
    }
}

#[derive(Args, Default)]
pub struct ServeAccountArgs {
    /// Cloudflare account ID (32 hexadecimal digits).
    #[arg(long, env = "CLOUDFLARE_ACCOUNT_ID", hide_env_values = true, value_parser = parse_account)]
    pub account_id: Option<Uuid>,
    /// Account API token with Workers Scripts: Edit permission; prefer environment or --api-token-file.
    #[arg(long, env = "CLOUDFLARE_API_TOKEN", hide_env_values = true, conflicts_with = "api_token_file")]
    pub api_token: Option<String>,
    /// File containing only the API token, with an optional final newline.
    #[arg(long)]
    pub api_token_file: Option<PathBuf>,
}

impl ServeAccountArgs {
    pub fn resolve(
        self,
        config_account_id: Option<Uuid>,
        config_token_file: Option<PathBuf>,
    ) -> anyhow::Result<AccountArgs> {
        let account_id = self
            .account_id
            .or(config_account_id)
            .context("provide --account-id (or CLOUDFLARE_ACCOUNT_ID) or account_id in config")?;
        let (api_token, api_token_file) = if self.api_token.is_some() || self.api_token_file.is_some() {
            (self.api_token, self.api_token_file)
        } else {
            anyhow::ensure!(
                config_token_file.is_some(),
                "provide --api-token (or CLOUDFLARE_API_TOKEN), --api-token-file, or api_token_file in config"
            );
            (None, config_token_file)
        };
        Ok(AccountArgs { account_id, api_token, api_token_file })
    }
}

pub fn load_credentials(
    account_id: Uuid,
    api_token: Option<String>,
    api_token_file: Option<PathBuf>,
) -> anyhow::Result<Credentials> {
    let token = match (api_token, api_token_file) {
        (Some(token), None) => token,
        (None, Some(path)) => {
            std::fs::read_to_string(&path).with_context(|| format!("reading API token file {}", path.display()))?
        }
        _ => anyhow::bail!("provide exactly one API token source"),
    };
    let token = token.trim_end_matches(['\r', '\n']);
    anyhow::ensure!(
        !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic()),
        "API token must be nonempty ASCII without whitespace"
    );
    Ok(Credentials { account_id: account_id.simple().to_string(), api_token: token.to_owned() })
}

pub fn parse_account(input: &str) -> anyhow::Result<Uuid> {
    // Why: Cloudflare account IDs are UUID-sized hex strings, without UUID separators.
    anyhow::ensure!(input.len() == uuid::fmt::Simple::LENGTH, "account ID must contain 32 hexadecimal digits");
    Uuid::parse_str(input).context("account ID must contain 32 hexadecimal digits")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_plain_token_files_and_never_echoes_invalid_contents() {
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join("token");
        std::fs::write(&path, "test-token\r\n").expect("write");
        let args = || AccountArgs { account_id: Uuid::nil(), api_token: None, api_token_file: Some(path.clone()) };
        assert_eq!(args().load().expect("load").api_token, "test-token");
        for invalid in ["", "secret value", "secret\nvalue", " token"] {
            std::fs::write(&path, invalid).expect("write");
            let err = args().load().expect_err("invalid").to_string();
            assert!(!err.contains("secret"));
        }
    }

    #[test]
    fn account_ids_cannot_escape_the_state_directory() {
        assert!(parse_account("0123456789abcdef0123456789abcdef").is_ok());
        for input in ["../account", "", "01234567-89ab-cdef-0123-456789abcdef", "zz23456789abcdef0123456789abcdef"] {
            assert!(parse_account(input).is_err());
        }
    }
}
