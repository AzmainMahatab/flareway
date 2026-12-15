//! Deterministic SSH profiles and an atomic filesystem adapter for their managed Include file.

use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::platform::PrivateFiles;
use crate::target::CarrierTarget;

const PROFILE_HEADER: &str = "# flareway profiles: ";
const INCLUDE_MARKER: &str = "# flareway managed include\n";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Alias(String);

impl FromStr for Alias {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        ensure!(
            value.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                && value
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_' | b'.')),
            "SSH alias must start with a lowercase letter or digit and contain only lowercase letters, digits, hyphens, underscores or dots"
        );
        Ok(Self(value.to_owned()))
    }
}

impl std::fmt::Display for Alias {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum CommandSyntax {
    Posix,
    Windows,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub target: String,
    pub program: String,
    pub user: Option<String>,
    pub identity: Option<String>,
    // Why: existing managed profiles omit optional auth paths/modes and must still render byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub login: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_auth: bool,
    pub syntax: CommandSyntax,
}

impl Profile {
    fn validate(&self) -> anyhow::Result<CarrierTarget> {
        let target = self.target.parse::<CarrierTarget>()?;
        validate_text(&self.program)?;
        if let Some(user) = &self.user {
            validate_text(user)?;
        }
        if let Some(identity) = &self.identity {
            validate_path_argument(identity)?;
        }
        let mut credentials = u8::from(self.login) + u8::from(self.no_auth);
        for field in [&self.secret_file, &self.token_file, &self.key_file].into_iter().flatten() {
            validate_path_argument(field)?;
            credentials += 1;
        }
        ensure!(credentials <= 1, "SSH profile may store at most one carrier auth option");
        Ok(target)
    }

    fn render(&self, alias: &Alias) -> anyhow::Result<String> {
        let target = self.validate()?;
        let host = target.0.host().context("carrier URL has no hostname")?;
        let mut text = format!("Host {alias}\n    HostName {}\n", config_argument(host, true)?);
        if let Some(user) = &self.user {
            writeln!(text, "    User {}", config_argument(user, false)?)?;
        }
        if let Some(identity) = &self.identity {
            writeln!(text, "    IdentityFile {}", config_argument(identity, true)?)?;
        }
        let program = command_argument(&self.program, self.syntax)?;
        let url = command_argument(&target.0.to_string(), self.syntax)?;
        // Why: OpenSSH expands percent tokens after reading the command; URL escapes and path percents are literal.
        let mut command = format!("{program} proxy {url}");
        if let Some(path) = &self.secret_file {
            write!(command, " --tcp-secret-file {}", command_argument(path, self.syntax)?)?;
        } else if let Some(path) = &self.token_file {
            write!(command, " --token-file {}", command_argument(path, self.syntax)?)?;
        } else if let Some(path) = &self.key_file {
            write!(command, " --key-file {}", command_argument(path, self.syntax)?)?;
        } else if self.login {
            command.push_str(" --login");
        } else if self.no_auth {
            command.push_str(" --no-auth");
        }
        let command = command.replace('%', "%%");
        writeln!(text, "    ProxyCommand {command}")?;
        Ok(text)
    }
}

fn validate_text(value: &str) -> anyhow::Result<()> {
    ensure!(
        !value.is_empty() && !value.chars().any(char::is_control),
        "SSH configuration values must be nonempty and contain no control characters"
    );
    Ok(())
}

fn validate_path_argument(value: &str) -> anyhow::Result<()> {
    validate_text(value)?;
    ensure!(!value.contains("${"), "SSH paths cannot contain OpenSSH environment expansions (${{...}})");
    Ok(())
}

fn config_argument(value: &str, expand_tokens: bool) -> anyhow::Result<String> {
    validate_text(value)?;
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    let escaped = if expand_tokens { escaped.replace('%', "%%") } else { escaped };
    Ok(format!("\"{escaped}\""))
}

fn command_argument(value: &str, syntax: CommandSyntax) -> anyhow::Result<String> {
    validate_text(value)?;
    match syntax {
        CommandSyntax::Posix => Ok(format!("'{}'", value.replace('\'', "'\\''"))),
        CommandSyntax::Windows => {
            // Why: Windows OpenSSH runs ProxyCommand via CreateProcessW (requiring double quotes), while
            // Git for Windows (MSYS) OpenSSH runs it through /bin/sh -c (which interprets $, `, \ and " inside
            // double quotes). Refusing those four characters keeps every argument identical across both clients.
            ensure!(
                !value.contains(['$', '`', '\\', '"']),
                "Windows SSH proxy arguments cannot contain '$', '`', '\\' or '\"' across Windows OpenSSH and Git for Windows OpenSSH"
            );
            Ok(format!("\"{value}\""))
        }
    }
}

type Profiles = BTreeMap<String, Profile>;

fn render_profiles(profiles: &Profiles) -> anyhow::Result<String> {
    let mut text = format!("{PROFILE_HEADER}{}\n", serde_json::to_string(profiles)?);
    for (alias, profile) in profiles {
        text.push_str(&profile.render(&alias.parse()?)?);
    }
    // Why: an Include shares the caller's parsing scope; restore defaults before the user's original first directive.
    text.push_str("Host *\n");
    Ok(text)
}

fn parse_profiles(text: &str) -> anyhow::Result<Profiles> {
    let metadata = text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix(PROFILE_HEADER))
        .context("SSH include file is not owned by flareway")?;
    let profiles: Profiles = serde_json::from_str(metadata).context("parsing managed SSH profiles")?;
    ensure!(
        text == render_profiles(&profiles)?,
        "managed SSH include was edited externally; preserve it before replacing its contents"
    );
    Ok(profiles)
}

fn msys_drive_path(path: &str) -> Option<String> {
    let &[drive, b':', b'/', ..] = path.as_bytes() else {
        return None;
    };
    drive.is_ascii_alphabetic().then(|| format!("/{}{}", char::from(drive).to_ascii_lowercase(), &path[2..]))
}

fn include_prefix(path: &Path) -> anyhow::Result<String> {
    include_prefix_for_text(&crate::platform::ssh_path_text(path)?)
}

fn include_prefix_for_text(path: &str) -> anyhow::Result<String> {
    validate_path_argument(path)?;
    ensure!(!path.contains(['*', '?', '[', ']']), "SSH include paths cannot contain glob characters");
    // Why: OpenSSH 9.5 treats Include percents literally, while newer releases expand tokens; neither encoding is portable.
    ensure!(
        !path.contains('%'),
        "SSH config paths cannot contain percent characters across supported OpenSSH versions"
    );
    let include = match msys_drive_path(path) {
        // Why: Windows OpenSSH requires drive letters while Git for Windows (MSYS) OpenSSH only reads `/drive/...`;
        // each skips the foreign syntax, so listing both loads the file once in every OpenSSH client.
        Some(msys) => format!("{} {}", config_argument(path, false)?, config_argument(&msys, false)?),
        None => config_argument(path, false)?,
    };
    Ok(format!("{INCLUDE_MARKER}Include {include}\n"))
}

fn original_config<'a>(text: &'a str, prefix: &str) -> anyhow::Result<&'a str> {
    ensure!(!text.starts_with('\u{feff}'), "SSH config must not start with a byte order mark");
    let original = text.strip_prefix(prefix).unwrap_or(text);
    ensure!(
        !original.contains(INCLUDE_MARKER.trim_end()),
        "managed Include marker was edited, duplicated or moved; restore it before continuing"
    );
    Ok(original)
}

pub struct ConfigStore {
    config: PathBuf,
    managed: PathBuf,
    _lock: File,
    permissions: PrivateFiles,
}

impl ConfigStore {
    pub fn open(config: &Path) -> anyhow::Result<Self> {
        let config = std::path::absolute(config)?;
        let parent = config.parent().context("SSH config has no parent directory")?;
        if !parent.try_exists()? {
            crate::platform::create_private_directory(parent)?;
        }
        let parent = parent.canonicalize()?;
        let filename = config.file_name().context("SSH config has no filename")?;
        let config = parent.join(filename);
        let mut managed_name = filename.to_os_string();
        managed_name.push(".flareway");
        let managed = parent.join(managed_name);
        let mut lock_name = managed.as_os_str().to_os_string();
        lock_name.push(".lock");
        let lock_path = PathBuf::from(lock_name);
        reject_symlink(&lock_path)?;
        let lock = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(lock_path)?;
        lock.try_lock().context("locking SSH configuration; another flareway command may be editing it")?;
        let permissions = PrivateFiles::resolve()?;
        Ok(Self { config, managed, _lock: lock, permissions })
    }

    pub fn add(&self, alias: &Alias, profile: Profile) -> anyhow::Result<()> {
        profile.validate()?;
        let config = read_optional(&self.config)?.unwrap_or_default();
        let prefix = include_prefix(&self.managed)?;
        let original = original_config(&config, &prefix)?;
        let mut profiles = self.load_profiles()?;
        profiles.insert(alias.to_string(), profile);
        // Why: create the Include target first; interruption leaves a recoverable orphan rather than a missing target.
        self.write(&self.managed, &render_profiles(&profiles)?)?;
        self.write(&self.config, &format!("{prefix}{original}"))
    }

    pub fn remove(&self, alias: &Alias) -> anyhow::Result<()> {
        let config = read_optional(&self.config)?.unwrap_or_default();
        let prefix = include_prefix(&self.managed)?;
        let original = original_config(&config, &prefix)?;
        let mut profiles = self.load_profiles()?;
        profiles.remove(&alias.to_string());
        if !profiles.is_empty() {
            return self.write(&self.managed, &render_profiles(&profiles)?);
        }
        // Why: remove the reference before its target; repeating after either write completes cleanup.
        if config.starts_with(&prefix) {
            self.write(&self.config, original)?;
        }
        remove_optional(&self.managed)
    }

    fn load_profiles(&self) -> anyhow::Result<Profiles> {
        match read_optional(&self.managed)? {
            Some(text) => parse_profiles(&text),
            None => Ok(Profiles::new()),
        }
    }

    fn write(&self, path: &Path, text: &str) -> anyhow::Result<()> {
        reject_symlink(path)?;
        let parent = path.parent().context("SSH config has no parent")?;
        let mut file = NamedTempFile::new_in(parent)?;
        self.permissions.protect(file.path())?;
        file.write_all(text.as_bytes())?;
        file.as_file().sync_all()?;
        file.persist(path).with_context(|| format!("replacing SSH config {}", path.display()))?;
        Ok(())
    }
}

fn reject_symlink(path: &Path) -> anyhow::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => ensure!(
            metadata.is_file() && !metadata.is_symlink(),
            "SSH config path must be a regular file, not a symlink: {}",
            path.display()
        ),
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err).with_context(|| format!("inspecting SSH config {}", path.display())),
    }
    Ok(())
}

fn read_optional(path: &Path) -> anyhow::Result<Option<String>> {
    reject_symlink(path)?;
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("reading SSH config {}", path.display())),
    }
}

fn remove_optional(path: &Path) -> anyhow::Result<()> {
    reject_symlink(path)?;
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).context("removing managed SSH include"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> Profile {
        Profile {
            target: "https://box.example.workers.dev/custom%2Fssh?q=%20".into(),
            program: "/space path/flareway".into(),
            user: Some("dev user".into()),
            identity: Some("/keys/my % key".into()),
            secret_file: None,
            token_file: None,
            key_file: None,
            login: false,
            no_auth: false,
            syntax: CommandSyntax::Posix,
        }
    }

    #[test]
    fn login_and_no_auth_profiles_roundtrip_preserve_legacy_json_and_reject_conflicts() {
        let mut login_profile = profile();
        login_profile.login = true;
        let mut no_auth_profile = profile();
        no_auth_profile.no_auth = true;
        let profiles = Profiles::from([("login-box".into(), login_profile), ("anon-box".into(), no_auth_profile)]);
        let text = render_profiles(&profiles).expect("render");
        assert!(text.contains("--login"));
        assert!(text.contains("--no-auth"));
        assert_eq!(render_profiles(&parse_profiles(&text).expect("parse")).expect("re-render"), text);

        // Legacy profile metadata lacking `login`/`no_auth` still deserializes cleanly.
        let legacy_json = r#"{"target":"https://box.example.workers.dev/.flareway/ssh","program":"/bin/flareway","user":null,"identity":null,"syntax":"Posix"}"#;
        let legacy: Profile = serde_json::from_str(legacy_json).expect("legacy profile");
        assert!(!legacy.login && !legacy.no_auth);

        let mut conflict = profile();
        conflict.login = true;
        conflict.no_auth = true;
        assert!(conflict.validate().is_err());

        let mut file_and_login = profile();
        file_and_login.login = true;
        file_and_login.secret_file = Some("/tmp/secret".into());
        assert!(file_and_login.validate().is_err());
    }

    #[test]
    fn profiles_roundtrip_in_alias_order_with_literal_percent_tokens() {
        let profiles = Profiles::from([("z-box".into(), profile()), ("a-box".into(), profile())]);
        let text = render_profiles(&profiles).expect("render");
        assert!(text.find("Host a-box").expect("a") < text.find("Host z-box").expect("z"));
        assert!(text.contains("custom%%2Fssh?q=%%20"));
        assert!(text.contains("IdentityFile \"/keys/my %% key\""));
        assert_eq!(render_profiles(&parse_profiles(&text).expect("parse")).expect("render"), text);
        assert!(parse_profiles(&(text + "# manual change\n")).is_err());
    }

    #[test]
    fn rejects_patterns_directive_injection_and_malformed_metadata() {
        for alias in ["", "*", "foo bar", "Foo", "-x", "x\nHost *", "x?", "x,y"] {
            assert!(alias.parse::<Alias>().is_err(), "{alias:?}");
        }
        let mut bad = profile();
        bad.user = Some("x\nProxyCommand evil".into());
        assert!(bad.render(&"box".parse().expect("alias")).is_err());
        bad = profile();
        bad.identity = Some("/keys/${MISSING}".into());
        assert!(bad.validate().is_err());
        assert!(parse_profiles("Host box\n").is_err());
        assert!(parse_profiles("# flareway profiles: {broken\n").is_err());
    }

    #[test]
    fn quotes_shell_metacharacters_for_both_command_grammars() {
        assert_eq!(command_argument("a'b;$HOME", CommandSyntax::Posix).expect("quote"), "'a'\\''b;$HOME'");
        assert_eq!(command_argument("a b ' & ;", CommandSyntax::Windows).expect("quote"), "\"a b ' & ;\"");
        for rejected in ["a$var", "a`id`", "a\\b", "a\"b"] {
            assert!(command_argument(rejected, CommandSyntax::Windows).is_err(), "{rejected}");
        }
    }

    #[test]
    fn include_prefix_pairs_windows_drive_paths_with_msys_paths() {
        assert_eq!(
            include_prefix_for_text("C:/Users/dev/.ssh/config with spaces.flareway").expect("drive"),
            "# flareway managed include\nInclude \"C:/Users/dev/.ssh/config with spaces.flareway\" \"/c/Users/dev/.ssh/config with spaces.flareway\"\n"
        );
        assert_eq!(
            include_prefix_for_text("D:/config.flareway").expect("drive root"),
            "# flareway managed include\nInclude \"D:/config.flareway\" \"/d/config.flareway\"\n"
        );
        assert_eq!(
            include_prefix_for_text("//server/share/config.flareway").expect("unc"),
            "# flareway managed include\nInclude \"//server/share/config.flareway\"\n"
        );
        assert_eq!(
            include_prefix_for_text("/home/dev/.ssh/config.flareway").expect("posix"),
            "# flareway managed include\nInclude \"/home/dev/.ssh/config.flareway\"\n"
        );
    }

    #[test]
    fn upsert_and_removal_preserve_original_bytes_and_are_repeatable() {
        let directory = tempfile::tempdir().expect("directory");
        let config = directory.path().join("config with spaces");
        let original = "# personal config\r\nUser default-user\r\nHost personal\r\n  HostName original.example\r\n";
        fs::write(&config, original).expect("original");
        let store = ConfigStore::open(&config).expect("store");
        let alias = "box".parse().expect("alias");
        store.add(&alias, profile()).expect("add");
        let first = fs::read(&config).expect("read");
        store.add(&alias, profile()).expect("repeat");
        assert_eq!(fs::read(&config).expect("read"), first);
        assert!(String::from_utf8(first).expect("UTF8").ends_with(original));
        let second = "second".parse().expect("alias");
        store.add(&second, profile()).expect("second");
        store.remove(&alias).expect("remove first");
        assert_eq!(store.load_profiles().expect("profiles").keys().collect::<Vec<_>>(), [&"second"]);
        store.remove(&second).expect("remove last");
        store.remove(&second).expect("repeat remove");
        assert_eq!(fs::read(&config).expect("read"), original.as_bytes());
        assert!(!store.managed.try_exists().expect("exists"));
        assert!(ConfigStore::open(&config).is_err());
    }

    #[test]
    fn partial_writes_recover_and_external_edits_are_preserved_on_refusal() {
        let directory = tempfile::tempdir().expect("directory");
        let config = directory.path().join("config");
        let store = ConfigStore::open(&config).expect("store");
        let alias = "box".parse().expect("alias");
        // Intention: reproduce interruption after the managed file is written, before installing Include.
        store
            .write(&store.managed, &render_profiles(&Profiles::from([("box".into(), profile())])).expect("render"))
            .expect("orphan");
        store.add(&alias, profile()).expect("resume add");
        assert!(fs::read_to_string(&config).expect("read").starts_with(INCLUDE_MARKER));
        fs::write(&store.managed, "unowned config\n").expect("external edit");
        let previous = fs::read(&config).expect("read");
        assert!(store.remove(&alias).is_err());
        assert_eq!(fs::read(&config).expect("read"), previous);
        assert_eq!(fs::read_to_string(&store.managed).expect("read"), "unowned config\n");
        store.write(&store.managed, &render_profiles(&Profiles::new()).expect("render")).expect("empty orphan");
        fs::write(&config, "# original\n").expect("reference already removed");
        store.remove(&alias).expect("resume remove");
        assert!(!store.managed.try_exists().expect("exists"));
    }

    #[test]
    fn moved_include_markers_are_not_silently_duplicated() {
        let prefix = "# flareway managed include\nInclude \"file\"\n";
        for text in [
            "# flareway managed include\nInclude \"wrong\"\n",
            "Host *\n# flareway managed include\nInclude \"file\"\n",
        ] {
            assert!(original_config(text, prefix).is_err());
        }
    }

    #[test]
    fn rejects_ambiguous_include_expansion_before_editing_files() {
        let directory = tempfile::tempdir().expect("directory");
        let config = directory.path().join("config % literal");
        fs::write(&config, "# original\n").expect("write");
        let store = ConfigStore::open(&config).expect("store");
        assert!(store.add(&"box".parse().expect("alias"), profile()).is_err());
        assert_eq!(fs::read_to_string(config).expect("read"), "# original\n");
        assert!(!store.managed.try_exists().expect("exists"));
    }
}
