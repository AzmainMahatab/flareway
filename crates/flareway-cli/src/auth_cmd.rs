//! `flareway auth`: prepares the accounts file of password sign-in.

use std::io::{IsTerminal, Read};

use anyhow::{Context, ensure};
use clap::{Args, Subcommand};
use flareway::PasswordHash;
use flareway_auth::carrier::Subject;
use flareway_auth::password::{MAX_PASSWORD_BYTES, PasswordAccounts};

#[derive(Args)]
pub struct AuthCommandArgs {
    #[command(subcommand)]
    command: AuthCommand,
}

#[derive(Subcommand)]
enum AuthCommand {
    /// Print a `NAME:HASH` line for an `--auth-password-file`, asking for the password or reading it from stdin.
    HashPassword {
        /// Account name to sign in with.
        name: Subject,
    },
}

pub fn run(args: AuthCommandArgs) -> anyhow::Result<()> {
    let AuthCommand::HashPassword { name } = args.command;
    ensure!(!name.as_str().contains(':'), "an account name must not contain a colon");
    let stdin = std::io::stdin();
    let password = if stdin.is_terminal() { ask()? } else { read_line(stdin.lock())? };
    // Why: the account line is the command's stdout data output, meant to be appended to a file.
    println!("{}", account_line(&name, &password)?);
    Ok(())
}

fn account_line(name: &Subject, password: &str) -> anyhow::Result<String> {
    let line = format!("{name}:{}", PasswordHash::new(password)?);
    line.parse::<PasswordAccounts>().context("checking the new account line")?;
    Ok(line)
}

fn ask() -> anyhow::Result<String> {
    let password = rpassword::prompt_password("Password (at least 15 characters): ").context("reading the password")?;
    let again = rpassword::prompt_password("Again: ").context("reading the password")?;
    ensure!(password == again, "the two passwords differ");
    Ok(password)
}

fn read_line(input: impl Read) -> anyhow::Result<String> {
    // Why: the longest accepted password plus a line ending; one byte more shows that the input is longer.
    let limit = u64::try_from(MAX_PASSWORD_BYTES + 3).expect("invariant: the limit is small");
    let mut text = String::new();
    input.take(limit).read_to_string(&mut text).context("reading the password from stdin")?;
    let password = crate::auth_options::strip_trailing_eol(&text);
    ensure!(!password.contains(['\n', '\r']), "the password on stdin must be a single line");
    Ok(password.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_piped_password_becomes_an_account_line_that_signs_in() {
        let password = read_line("a password with spaces \r\n".as_bytes()).expect("password");
        let line = account_line(&"alice".parse().expect("name"), &password).expect("line");
        let accounts: PasswordAccounts = line.parse().expect("accounts");
        assert!(accounts.verify("alice", "a password with spaces ").is_some());

        assert!(read_line("two lines of\npassword text".as_bytes()).is_err());
        let endless = read_line("x".repeat(5000).as_bytes()).expect("one line");
        assert!(account_line(&"alice".parse().expect("name"), &endless).is_err());
    }
}
