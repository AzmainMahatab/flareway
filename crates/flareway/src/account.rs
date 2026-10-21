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
        let token = match (self.api_token, self.api_token_file) {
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
        Ok(Credentials { account_id: self.account_id.simple().to_string(), api_token: token.to_owned() })
    }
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
