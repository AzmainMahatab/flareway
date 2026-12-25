//! Checking passwords that arrive over the network: one at a time, off the async threads, and slower for guessers.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flareway_auth::AuthError;
use flareway_auth::carrier::Subject;
use flareway_auth::password::{AttemptLimiter, PasswordAccounts, VerifiedCredentials};
use http::{HeaderMap, header};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::audit::AUDIT_TARGET;

/// Password sign-in for the people in `accounts`.
#[derive(Debug, Clone)]
pub struct PasswordOptions {
    pub accounts: PasswordAccounts,
    /// Also accept the password as HTTP Basic authentication, for clients without a browser such as `WebDAV` ones.
    pub basic: bool,
}

/// Why a password was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    Wrong,
    /// Too many wrong attempts from this address; nothing was checked.
    Wait(Duration),
}

pub(super) struct PasswordLogin {
    accounts: Arc<PasswordAccounts>,
    basic: bool,
    attempts: Mutex<AttemptLimiter>,
    verified: Mutex<VerifiedCredentials>,
    // Why one at a time: a hash is expensive on purpose, so parallel sign-ins could otherwise exhaust the machine.
    hashing: Arc<Semaphore>,
}

impl PasswordLogin {
    pub(super) fn new(options: PasswordOptions) -> Result<Self, AuthError> {
        Ok(Self {
            accounts: Arc::new(options.accounts),
            basic: options.basic,
            attempts: Mutex::default(),
            verified: Mutex::new(VerifiedCredentials::new()?),
            hashing: Arc::new(Semaphore::new(1)),
        })
    }

    pub(super) const fn accepts_basic(&self) -> bool {
        self.basic
    }

    pub(super) async fn verify(&self, client: IpAddr, name: String, password: String) -> Result<Subject, Refusal> {
        let turn = self.turn().await;
        self.verify_in(turn, client, name, password).await
    }

    /// Like [`Self::verify`], but credentials that were right before are not hashed again.
    pub(super) async fn verify_repeated(&self, client: IpAddr, credentials: Credentials) -> Result<(), Refusal> {
        let Credentials { name, password } = credentials;
        if self.is_verified(&name, &password) {
            return Ok(());
        }
        let turn = self.turn().await;
        // Why again: a client opens several connections at once, and the first of them has verified by now.
        if self.is_verified(&name, &password) {
            return Ok(());
        }
        self.verify_in(turn, client, name.clone(), password.clone()).await?;
        self.verified.lock().expect("invariant: verified credentials mutex is not poisoned").insert(&name, &password);
        Ok(())
    }

    fn is_verified(&self, name: &str, password: &str) -> bool {
        self.verified.lock().expect("invariant: verified credentials mutex is not poisoned").contains(name, password)
    }

    async fn turn(&self) -> OwnedSemaphorePermit {
        Arc::clone(&self.hashing).acquire_owned().await.expect("invariant: the hashing semaphore is never closed")
    }

    async fn verify_in(
        &self,
        turn: OwnedSemaphorePermit,
        client: IpAddr,
        name: String,
        password: String,
    ) -> Result<Subject, Refusal> {
        let admitted = {
            let mut attempts = self.attempts.lock().expect("invariant: attempt limiter mutex is not poisoned");
            attempts.admit(client, Instant::now())
        };
        if let Err(wait) = admitted {
            tracing::info!(
                target: AUDIT_TARGET, event = "login_refused", auth = "password", %client, wait_secs = wait.as_secs(),
                "too many password attempts"
            );
            return Err(Refusal::Wait(wait));
        }
        let accounts = Arc::clone(&self.accounts);
        let subject = tokio::task::spawn_blocking(move || {
            // Why it moves in: a caller that goes away must not let the next hash start beside this one.
            let _turn = turn;
            accounts.verify(&name, &password)
        })
        .await
        .expect("invariant: verifying a password neither panics nor is aborted");
        let Some(subject) = subject else {
            // Why the name is not recorded: people type their password into the name field by mistake.
            tracing::info!(
                target: AUDIT_TARGET, event = "login_refused", auth = "password", %client, "wrong name or password"
            );
            return Err(Refusal::Wrong);
        };
        self.attempts.lock().expect("invariant: attempt limiter mutex is not poisoned").succeeded(client);
        tracing::info!(target: AUDIT_TARGET, event = "login", auth = "password", sub = %subject, %client, "signed in");
        Ok(subject)
    }
}

pub(super) struct Credentials {
    name: String,
    password: String,
}

impl Credentials {
    /// The HTTP Basic credentials of a request; `None` when it carries none, or none that can be read.
    pub(super) fn from_headers(headers: &HeaderMap) -> Option<Self> {
        let (scheme, encoded) = headers.get(header::AUTHORIZATION)?.to_str().ok()?.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
        let (name, password) = decoded.split_once(':')?;
        Some(Self { name: name.to_owned(), password: password.to_owned() })
    }
}
