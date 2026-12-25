//! Signing in with a passkey and adding one by invitation, on top of a store that others may change meanwhile.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use flareway_auth::carrier::Subject;
use flareway_auth::passkey::{
    Enrollment, PasskeyBook, PasskeyChallenge, PasskeyId, PasskeyLabel, PasskeyUse, RelyingParty,
};
use flareway_auth::secret::SecretKey;
use flareway_auth::{AuthError, Secret};

use super::audit::AUDIT_TARGET;
use super::guarded_ingress::PublicOrigin;
use super::sign_in::unix_seconds;

// Why: long enough to find a security key or a phone; reloading the page starts over.
const ENROLLMENT_TTL: Duration = Duration::from_mins(10);

/// Where a tunnel's passkeys are kept. Calls may block; they are made off the async threads.
pub trait PasskeyStore: std::fmt::Debug + Send + Sync {
    fn load(&self) -> Result<PasskeyBook, AuthError>;

    /// Applies `change` to the newest book and stores the result, unless `change` fails. No other change, from this or
    /// another process, may come in between.
    fn update(&self, change: &mut dyn FnMut(&mut PasskeyBook) -> Result<(), AuthError>) -> Result<(), AuthError>;
}

/// Passkeys that last as long as the process, for hosts that keep them elsewhere and for tests.
#[derive(Debug)]
pub struct MemoryPasskeyStore(Mutex<PasskeyBook>);

impl MemoryPasskeyStore {
    #[must_use]
    pub const fn new(book: PasskeyBook) -> Self {
        Self(Mutex::new(book))
    }
}

impl Default for MemoryPasskeyStore {
    fn default() -> Self {
        Self::new(PasskeyBook::empty())
    }
}

impl PasskeyStore for MemoryPasskeyStore {
    fn load(&self) -> Result<PasskeyBook, AuthError> {
        Ok(self.0.lock().expect("invariant: passkey mutex is not poisoned").clone())
    }

    fn update(&self, change: &mut dyn FnMut(&mut PasskeyBook) -> Result<(), AuthError>) -> Result<(), AuthError> {
        let mut book = self.0.lock().expect("invariant: passkey mutex is not poisoned");
        let mut changed = book.clone();
        change(&mut changed)?;
        *book = changed;
        Ok(())
    }
}

struct OpenEnrollment {
    enrollment: Enrollment,
    deadline: Instant,
}

pub(super) struct PasskeyLogin {
    party: RelyingParty,
    store: Arc<dyn PasskeyStore>,
    /// By invitation, so an invited person has one at a time and strangers have none.
    enrollments: Mutex<BTreeMap<SecretKey, OpenEnrollment>>,
}

/// The page to show an invited person.
pub(super) struct Invitation {
    pub(super) user: Subject,
    pub(super) options: String,
}

impl PasskeyLogin {
    pub(super) fn new(origin: &PublicOrigin, store: Arc<dyn PasskeyStore>) -> Result<Self, AuthError> {
        Ok(Self { party: RelyingParty::new(origin.url())?, store, enrollments: Mutex::default() })
    }

    pub(super) fn begin(&self) -> Result<(String, PasskeyChallenge), AuthError> {
        self.party.begin_login()
    }

    pub(super) async fn load(&self) -> Result<PasskeyBook, AuthError> {
        let store = Arc::clone(&self.store);
        blocking(move || store.load()).await
    }

    /// Verifies the browser's answer to `challenge` and records the use of its passkey.
    pub(super) async fn finish(
        &self,
        challenge: PasskeyChallenge,
        answer: &str,
    ) -> Result<(PasskeyId, Subject), AuthError> {
        let login = self.party.finish_login(challenge, answer, &self.load().await?)?;
        let (id, user) = (login.id, login.user.clone());
        self.record(login).await?;
        Ok((id, user))
    }

    async fn record(&self, login: PasskeyUse) -> Result<(), AuthError> {
        let now = unix_seconds()?;
        self.update(move |book| book.record_use(&login, now)).await
    }

    pub(super) async fn open_invitation(&self, invite: &Secret) -> Result<Invitation, AuthError> {
        let book = self.load().await?;
        let user = book.invited(invite, unix_seconds()?)?.clone();
        let (options, enrollment) = self.party.begin_enrollment(&book, &user)?;
        let deadline = Instant::now() + ENROLLMENT_TTL;
        self.enrollments().insert(invite.key(), OpenEnrollment { enrollment, deadline });
        Ok(Invitation { user, options })
    }

    /// Stores the passkey in `answer`. Returns false if the page it comes from is no longer open.
    pub(super) async fn enroll(&self, invite: Secret, label: PasskeyLabel, answer: &str) -> Result<bool, AuthError> {
        let Some(open) = self.enrollments().remove(&invite.key()) else { return Ok(false) };
        let passkey = self.party.finish_enrollment(open.enrollment, answer)?;
        let user = passkey.user().clone();
        let now = unix_seconds()?;
        // Why an option: the store takes a change it could repeat, but this one happens once.
        let mut passkey = Some(passkey);
        self.update(move |book| {
            let passkey = passkey.take().ok_or(AuthError::Invite)?;
            let id = book.enroll(&invite, passkey, label.clone(), now)?;
            tracing::info!(target: AUDIT_TARGET, event = "passkey_added", sub = %user, passkey = %id, "passkey added");
            Ok(())
        })
        .await?;
        Ok(true)
    }

    async fn update(
        &self,
        mut change: impl FnMut(&mut PasskeyBook) -> Result<(), AuthError> + Send + 'static,
    ) -> Result<(), AuthError> {
        let store = Arc::clone(&self.store);
        blocking(move || store.update(&mut change)).await
    }

    fn enrollments(&self) -> MutexGuard<'_, BTreeMap<SecretKey, OpenEnrollment>> {
        let mut enrollments = self.enrollments.lock().expect("invariant: enrollment mutex is not poisoned");
        let now = Instant::now();
        enrollments.retain(|_, open| now < open.deadline);
        enrollments
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, AuthError> + Send + 'static,
) -> Result<T, AuthError> {
    tokio::task::spawn_blocking(work).await.expect("invariant: a passkey store does not panic")
}

#[cfg(test)]
#[path = "passkey_login_tests.rs"]
mod tests;
