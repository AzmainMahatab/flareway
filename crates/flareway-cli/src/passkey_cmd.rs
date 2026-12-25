//! `flareway auth passkey`: invites people to add a passkey, and lists or revokes the stored ones.

use std::fmt::Write;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use clap::{Args, Subcommand};
use flareway::auth::carrier::Subject;
use flareway::{PasskeyBook, PasskeyId, PasskeyStore, passkey_invitation_url};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;

use crate::auth_options::parse_duration;
use crate::login_cmd::RelayHostTarget;
use crate::passkey_file::PasskeyFile;

#[derive(Args)]
pub struct PasskeyCommandArgs {
    #[command(subcommand)]
    command: PasskeyCommand,
}

#[derive(Subcommand)]
enum PasskeyCommand {
    /// Print a link with which one person adds one passkey. It works once, for whoever has it.
    Invite {
        /// Name the person signs in as; invite the same name again for a further passkey.
        name: Subject,
        /// Relay hostname (`NAME.SUB.workers.dev`) or `https://...` URL.
        target: RelayHostTarget,
        #[command(flatten)]
        file: FileArg,
        /// How long the link works (e.g. `15m`, `24h`).
        #[arg(long, value_name = "DURATION", default_value = "1h", value_parser = parse_duration)]
        expires: Duration,
    },
    /// List the stored passkeys and the open invitations.
    List {
        #[command(flatten)]
        file: FileArg,
    },
    /// Remove a passkey. A running `serve` ends its sessions and streams within seconds.
    Revoke {
        /// ID shown by `flareway auth passkey list`.
        id: PasskeyId,
        #[command(flatten)]
        file: FileArg,
    },
}

#[derive(Args)]
struct FileArg {
    /// The `--auth-passkey-file` of the tunnel; created when missing.
    #[arg(long = "file", value_name = "PATH")]
    path: PathBuf,
}

impl FileArg {
    fn open(self) -> PasskeyFile {
        PasskeyFile::new(self.path)
    }
}

pub fn run(args: PasskeyCommandArgs) -> anyhow::Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).context("system clock predates the Unix epoch")?.as_secs();
    let output = match args.command {
        PasskeyCommand::Invite { name, target, file, expires } => {
            format!("{}\n", invite(&file.open(), &name, &target.origin, expires, now)?)
        }
        PasskeyCommand::List { file } => listing(&file.open().load()?, now)?,
        PasskeyCommand::Revoke { id, file } => {
            revoke(&file.open(), id)?;
            format!("Revoked passkey {id}\n")
        }
    };
    // Why: the link, list or confirmation is the command's own data output on stdout.
    print!("{output}");
    Ok(())
}

fn invite(store: &dyn PasskeyStore, name: &Subject, origin: &Url, lifetime: Duration, now: u64) -> anyhow::Result<Url> {
    anyhow::ensure!(!lifetime.is_zero(), "the link must work for at least a second");
    let expires = now.checked_add(lifetime.as_secs()).context("the link's lifetime is too long")?;
    timestamp(expires).context("the link's lifetime is too long")?;
    let mut secret = None;
    store.update(&mut |book| {
        secret = Some(book.invite(name.clone(), expires, now)?);
        Ok(())
    })?;
    let secret = secret.expect("invariant: a successful update ran its change");
    Ok(passkey_invitation_url(origin, &secret)?)
}

fn revoke(store: &dyn PasskeyStore, id: PasskeyId) -> anyhow::Result<()> {
    let mut revoked = false;
    store.update(&mut |book| {
        revoked = book.revoke(id);
        Ok(())
    })?;
    anyhow::ensure!(revoked, "no passkey has the ID {id}");
    Ok(())
}

fn listing(book: &PasskeyBook, now: u64) -> anyhow::Result<String> {
    let mut text = String::new();
    for passkey in book.passkeys() {
        let used = passkey.last_used.map(timestamp).transpose()?.unwrap_or_else(|| "never".to_owned());
        let added = timestamp(passkey.created)?;
        writeln!(
            text,
            "{}  {}  {:?}  added {added}  last used {used}",
            passkey.id,
            passkey.user,
            passkey.label.to_string()
        )?;
    }
    for invite in book.invites().iter().filter(|invite| now < invite.expires) {
        writeln!(text, "open invitation  {}  until {}", invite.user, timestamp(invite.expires)?)?;
    }
    Ok(if text.is_empty() { "No passkeys\n".to_owned() } else { text })
}

fn timestamp(unix_seconds: u64) -> anyhow::Result<String> {
    let seconds = i64::try_from(unix_seconds).context("time out of range")?;
    Ok(OffsetDateTime::from_unix_timestamp(seconds)?.format(&Rfc3339)?)
}

#[cfg(test)]
mod tests {
    use flareway::MemoryPasskeyStore;
    use flareway::auth::Secret;

    use super::*;

    #[test]
    fn an_invitation_link_carries_the_only_copy_of_its_secret() {
        let store = MemoryPasskeyStore::default();
        let target: RelayHostTarget = "mybox.example.workers.dev".parse().expect("target");
        let alice: Subject = "alice".parse().expect("name");
        let url = invite(&store, &alice, &target.origin, Duration::from_hours(1), 1_000).expect("link");
        let (page, secret) = url.as_str().split_once("?invite=").expect("a secret");
        assert_eq!(page, "https://mybox.example.workers.dev/.flareway/auth/passkey/add");

        let book = store.load().expect("book");
        assert_eq!(book.invited(&Secret::nonce(secret).expect("secret"), 4_599).expect("open"), &alice);
        assert_eq!(listing(&book, 4_599).expect("list"), "open invitation  alice  until 1970-01-01T01:16:40Z\n");
        assert_eq!(listing(&book, 4_600).expect("list"), "No passkeys\n", "it has expired");
        assert!(!serde_json::to_string(&book).expect("JSON").contains(secret));
    }

    #[test]
    fn revoking_an_unknown_passkey_fails() {
        let id = "00000000-0000-4000-8000-000000000001".parse().expect("ID");
        assert!(revoke(&MemoryPasskeyStore::default(), id).is_err());
    }
}
