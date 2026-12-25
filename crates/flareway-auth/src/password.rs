//! Password sign-in: salted hashes, the accounts that may sign in, and the brake on guessing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::{Duration, Instant};

use argon2::password_hash::phc;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{ARGON2ID_IDENT, Argon2, Params};
use sha2::{Digest, Sha256};

use crate::carrier::Subject;
use crate::{AuthError, Secret};

// Why: a guessed password is the whole protection, so the shortest one accepted follows NIST SP 800-63B-4 §3.1.1.2.
const MIN_PASSWORD_CHARS: usize = 15;
/// Longer input is refused before it is hashed, which bounds the work of one attempt.
pub const MAX_PASSWORD_BYTES: usize = 1024;
// Why: the cost of a hash is chosen by whoever wrote the file; these bounds keep a mistyped one from exhausting the
// machine at the first sign-in. The default costs 19 MiB and two passes.
const MAX_MEMORY_KIB: u32 = 256 * 1024;
const MAX_PASSES: u32 = 16;
const MAX_LANES: u32 = 16;
// Why: bounds what a wrongly named file can load; revise if an installation needs more people.
const MAX_ACCOUNTS: usize = 1000;

/// An Argon2id hash in PHC form (`$argon2id$v=19$…`).
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHash(phc::PasswordHash);

impl PasswordHash {
    /// Hashes a new password with a random salt.
    pub fn new(password: &str) -> Result<Self, AuthError> {
        if password.chars().count() < MIN_PASSWORD_CHARS || password.len() > MAX_PASSWORD_BYTES {
            return Err(AuthError::Invalid("a password must have at least 15 characters and at most 1024 bytes"));
        }
        let hash = Argon2::default()
            .hash_password(password.as_bytes())
            .map_err(|_| AuthError::Crypto("hashing the password failed"))?;
        Ok(Self(hash))
    }

    fn matches(&self, password: &str) -> bool {
        Argon2::default().verify_password(password.as_bytes(), &self.0).is_ok()
    }
}

impl FromStr for PasswordHash {
    type Err = AuthError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let hash = phc::PasswordHash::new(text).map_err(|_| AuthError::Invalid("malformed password hash"))?;
        if hash.algorithm != ARGON2ID_IDENT || hash.salt.is_none() || hash.hash.is_none() {
            return Err(AuthError::Invalid("a password hash must be a complete $argon2id$ hash"));
        }
        let params = Params::try_from(&hash).map_err(|_| AuthError::Invalid("invalid Argon2 parameters"))?;
        if params.m_cost() > MAX_MEMORY_KIB || params.t_cost() > MAX_PASSES || params.p_cost() > MAX_LANES {
            return Err(AuthError::Invalid("a password hash may cost at most 256 MiB, 16 passes and 16 lanes"));
        }
        Ok(Self(hash))
    }
}

impl fmt::Display for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasswordHash([redacted])")
    }
}

/// The people who may sign in with a password: one `name:hash` per line, with blank lines and `#` comments ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordAccounts(BTreeMap<Subject, PasswordHash>);

impl PasswordAccounts {
    pub fn new(accounts: impl IntoIterator<Item = (Subject, PasswordHash)>) -> Result<Self, AuthError> {
        let mut known = BTreeMap::new();
        for (name, hash) in accounts {
            // Why: HTTP Basic authentication ends the name at the first colon (RFC 7617).
            if name.as_str().contains(':') {
                return Err(AuthError::Invalid("an account name must not contain a colon"));
            }
            if known.insert(name, hash).is_some() {
                return Err(AuthError::Invalid("an account name occurs twice"));
            }
        }
        if known.is_empty() || known.len() > MAX_ACCOUNTS {
            return Err(AuthError::Invalid("password login needs 1 to 1000 accounts"));
        }
        Ok(Self(known))
    }

    /// The account that `name` and `password` belong to. This takes as long as the hash is expensive, for an unknown
    /// name too, so call it where blocking is allowed.
    ///
    /// # Panics
    /// Never in practice: construction refuses an empty set of accounts.
    #[must_use]
    pub fn verify(&self, name: &str, password: &str) -> Option<Subject> {
        if password.len() > MAX_PASSWORD_BYTES {
            return None;
        }
        let account = name.parse::<Subject>().ok().and_then(|name| self.0.get_key_value(&name));
        // Why: an unknown name costs one hash as well, so the response time does not tell which names exist.
        let decoy = self.0.values().next().expect("invariant: there is at least one account");
        let matches = account.map_or(decoy, |(_, hash)| hash).matches(password);
        account.filter(|_| matches).map(|(name, _)| name.clone())
    }
}

impl FromStr for PasswordAccounts {
    type Err = AuthError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let accounts = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                let (name, hash) =
                    line.split_once(':').ok_or(AuthError::Invalid("an account line must have the form name:hash"))?;
                Ok((name.parse()?, hash.parse()?))
            })
            .collect::<Result<Vec<_>, AuthError>>()?;
        Self::new(accounts)
    }
}

// Why: a person who mistypes a few times is not slowed down.
const FREE_ATTEMPTS: u32 = 5;
const FIRST_DELAY: Duration = Duration::from_secs(1);
// Why: leaves a guesser about a hundred attempts a day while a locked-out person can still wait it out.
const MAX_DELAY: Duration = Duration::from_mins(15);
// Why: bounds memory at a few hundred kilobytes; a guesser with more addresses than this only evicts its own.
const MAX_CLIENTS: usize = 4096;

/// Slows down guessing. Every client address may fail a few times, then waits twice as long after each failure.
#[derive(Debug, Default)]
pub struct AttemptLimiter(BTreeMap<Client, Failures>);

/// A client address, where all addresses of one IPv6 /64 count as one, since a single subscriber owns at least that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Client(IpAddr);

impl From<IpAddr> for Client {
    fn from(address: IpAddr) -> Self {
        match address.to_canonical() {
            IpAddr::V6(v6) => Self(IpAddr::V6((v6.to_bits() & !u128::from(u64::MAX)).into())),
            v4 @ IpAddr::V4(_) => Self(v4),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Failures {
    count: u32,
    last: Instant,
}

impl Failures {
    fn retry_at(self) -> Instant {
        let Some(delays) = self.count.checked_sub(FREE_ATTEMPTS) else { return self.last };
        self.last + FIRST_DELAY.saturating_mul(2_u32.saturating_pow(delays)).min(MAX_DELAY)
    }
}

impl AttemptLimiter {
    /// Admits an attempt from `client`, or says how long it has to wait. An admitted attempt counts as failed until
    /// [`Self::succeeded`], so attempts made at the same time cannot slip through together.
    pub fn admit(&mut self, client: IpAddr, now: Instant) -> Result<(), Duration> {
        self.0.retain(|_, failures| now < failures.last + 2 * MAX_DELAY);
        let client = Client::from(client);
        let count = self.0.get(&client).map_or(0, |failures| failures.count);
        if let Some(failures) = self.0.get(&client)
            && now < failures.retry_at()
        {
            return Err(failures.retry_at() - now);
        }
        if self.0.len() >= MAX_CLIENTS
            && !self.0.contains_key(&client)
            && let Some(oldest) = self.0.iter().min_by_key(|(_, failures)| failures.last).map(|(client, _)| *client)
        {
            self.0.remove(&oldest);
        }
        self.0.insert(client, Failures { count: count.saturating_add(1), last: now });
        Ok(())
    }

    pub fn succeeded(&mut self, client: IpAddr) {
        self.0.remove(&client.into());
    }
}

/// Credentials that already verified, so a client that sends them with every request is not charged a hash each time.
/// It holds salted digests only, and never more than there are accounts.
pub struct VerifiedCredentials {
    salt: Secret,
    known: BTreeSet<[u8; 32]>,
}

impl VerifiedCredentials {
    pub fn new() -> Result<Self, AuthError> {
        Ok(Self { salt: Secret::random()?, known: BTreeSet::new() })
    }

    #[must_use]
    pub fn contains(&self, name: &str, password: &str) -> bool {
        self.known.contains(&self.digest(name, password))
    }

    pub fn insert(&mut self, name: &str, password: &str) {
        self.known.insert(self.digest(name, password));
    }

    fn digest(&self, name: &str, password: &str) -> [u8; 32] {
        // Why the separator is safe: an account name never contains a colon.
        Sha256::new()
            .chain_update(self.salt.expose())
            .chain_update(name)
            .chain_update(":")
            .chain_update(password)
            .finalize()
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "correct horse battery";
    /// The hash of "password" with the salt "somesalt" from the reference implementation's `src/test.c`.
    const FOREIGN: &str = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";

    fn accounts() -> PasswordAccounts {
        format!("# people\n\nalice:{}\r\n bob:{FOREIGN} \n", PasswordHash::new(PASSWORD).expect("hash"))
            .parse()
            .expect("accounts")
    }

    #[test]
    fn only_the_right_password_of_a_known_account_signs_in() {
        let accounts = accounts();
        assert_eq!(accounts.verify("alice", PASSWORD).expect("signed in").as_str(), "alice");
        assert_eq!(accounts.verify("bob", "password").expect("a hash made elsewhere").as_str(), "bob");
        for (name, password) in [
            ("alice", "password"),
            ("bob", PASSWORD),
            ("carol", PASSWORD),
            ("Alice", PASSWORD),
            ("", ""),
            ("alice", ""),
        ] {
            assert_eq!(accounts.verify(name, password), None, "{name}/{password}");
        }
        assert_eq!(accounts.verify("alice", &"x".repeat(MAX_PASSWORD_BYTES + 1)), None);
    }

    #[test]
    fn hashes_are_salted_and_short_passwords_refused() {
        let hash = || PasswordHash::new(PASSWORD).expect("hash").to_string();
        assert_ne!(hash(), hash());
        assert!(PasswordHash::new("fourteen chars").is_err());
        assert!(PasswordHash::new("fifteen chars!!").is_ok());
    }

    #[test]
    fn unusable_account_files_are_refused() {
        for text in [
            "",
            "# nobody\n",
            "alice\n",
            "alice:correct horse battery\n",
            "alice:$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$wWKIMhR9lyDFvRz9YTZweHKfbftvj+qf+YFY4NeBbtA\n",
            "alice:$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ\n",
            "alice:$argon2id$v=19$m=4194304,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc\n",
            &format!("alice:{FOREIGN}\nalice:{FOREIGN}\n"),
            &format!(":{FOREIGN}\n"),
        ] {
            assert!(text.parse::<PasswordAccounts>().is_err(), "{text}");
        }
    }

    #[test]
    fn repeated_failures_wait_longer_each_time_until_a_success() {
        let mut limiter = AttemptLimiter::default();
        let client: IpAddr = "192.0.2.1".parse().expect("address");
        let mut now = Instant::now();
        for _ in 0..5 {
            limiter.admit(client, now).expect("free attempt");
        }
        for seconds in [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 900, 900] {
            let wait = Duration::from_secs(seconds);
            assert_eq!(limiter.admit(client, now), Err(wait));
            limiter.admit("192.0.2.2".parse().expect("address"), now).ok();
            now += wait;
            limiter.admit(client, now).expect("the wait is over");
        }
        limiter.succeeded(client);
        limiter.admit(client, now).expect("a success clears the failures");
    }

    #[test]
    fn one_subscriber_cannot_rotate_ipv6_addresses_and_others_are_not_blocked() {
        let mut limiter = AttemptLimiter::default();
        let now = Instant::now();
        for host in 0..5 {
            limiter.admit(format!("2001:db8:0:1::{host}").parse().expect("address"), now).expect("free attempt");
        }
        assert!(limiter.admit("2001:db8:0:1:ffff::1".parse().expect("address"), now).is_err());
        limiter.admit("2001:db8:0:2::1".parse().expect("address"), now).expect("another network");
    }
}
