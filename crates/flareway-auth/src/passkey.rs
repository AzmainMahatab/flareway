//! Passkeys (`WebAuthn`): who may sign in with one, invitations to add one, and the two browser ceremonies.
//!
//! [`PasskeyBook`] is the data to store. [`RelyingParty`] runs the ceremonies for one tunnel address.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    AuthenticationResult, CredentialID, DiscoverableAuthentication, DiscoverableKey, Passkey, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, WebauthnError,
};
use webauthn_rs::{Webauthn, WebauthnBuilder};
use webauthn_rs_proto::ResidentKeyRequirement;

use crate::carrier::Subject;
use crate::secret::SecretKey;
use crate::{AuthError, ENROLL_PASSKEY_PATH, Secret};

const BOOK_VERSION: u32 = 1;
// Why: bounds the work of one lookup and the size of the stored file; revise if an installation needs more people.
const MAX_PASSKEYS: usize = 1000;
const MAX_INVITES: usize = 100;
const MAX_LABEL_CHARS: usize = 64;
// Why: quick tunnels get a new name here on every start, and a passkey never works under another name.
const CHANGING_ADDRESSES: &str = ".trycloudflare.com";

/// Names one stored passkey, for listing and revoking it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PasskeyId(Uuid);

impl fmt::Display for PasskeyId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl FromStr for PasskeyId {
    type Err = AuthError;

    fn from_str(text: &str) -> Result<Self, AuthError> {
        text.parse().map(Self).map_err(|_| AuthError::Invalid("a passkey ID is a UUID"))
    }
}

/// What a person calls a passkey, such as the device that holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PasskeyLabel(String);

impl TryFrom<String> for PasskeyLabel {
    type Error = AuthError;

    fn try_from(text: String) -> Result<Self, AuthError> {
        let label = text.trim();
        if label.is_empty() || label.chars().count() > MAX_LABEL_CHARS || label.chars().any(char::is_control) {
            return Err(AuthError::Invalid("a passkey label has 1 to 64 characters and no control characters"));
        }
        Ok(Self(label.to_owned()))
    }
}

impl From<PasskeyLabel> for String {
    fn from(label: PasskeyLabel) -> Self {
        label.0
    }
}

impl fmt::Display for PasskeyLabel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A passkey that may sign in. It holds no secret: the private key never leaves its owner's authenticator.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredPasskey {
    pub id: PasskeyId,
    pub user: Subject,
    pub label: PasskeyLabel,
    /// Unix seconds.
    pub created: u64,
    /// Unix seconds.
    pub last_used: Option<u64>,
    /// The same for all passkeys of a user, so that an authenticator keeps one of them per user.
    handle: Uuid,
    credential: Passkey,
}

/// Permission to add one passkey for `user`. Only a digest of its secret is stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    pub user: Subject,
    /// Unix seconds.
    pub expires: u64,
    secret: SecretKey,
}

/// Everyone's passkeys and the open invitations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "BookData", into = "BookData")]
pub struct PasskeyBook {
    passkeys: Vec<StoredPasskey>,
    invites: Vec<Invite>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BookData {
    version: u32,
    passkeys: Vec<StoredPasskey>,
    invites: Vec<Invite>,
}

impl TryFrom<BookData> for PasskeyBook {
    type Error = AuthError;

    fn try_from(data: BookData) -> Result<Self, AuthError> {
        if data.version != BOOK_VERSION {
            return Err(AuthError::Invalid("unsupported version of the passkey file"));
        }
        if data.passkeys.len() > MAX_PASSKEYS || data.invites.len() > MAX_INVITES {
            return Err(AuthError::Invalid("the passkey file holds too many entries"));
        }
        Ok(Self { passkeys: data.passkeys, invites: data.invites })
    }
}

impl From<PasskeyBook> for BookData {
    fn from(book: PasskeyBook) -> Self {
        Self { version: BOOK_VERSION, passkeys: book.passkeys, invites: book.invites }
    }
}

impl PasskeyBook {
    #[must_use]
    pub const fn empty() -> Self {
        Self { passkeys: Vec::new(), invites: Vec::new() }
    }

    #[must_use]
    pub fn passkeys(&self) -> &[StoredPasskey] {
        &self.passkeys
    }

    #[must_use]
    pub fn invites(&self) -> &[Invite] {
        &self.invites
    }

    /// Lets the holder of the returned secret add one passkey for `user` before `expires`.
    pub fn invite(&mut self, user: Subject, expires: u64, now: u64) -> Result<Secret, AuthError> {
        self.invites.retain(|invite| now < invite.expires);
        if self.invites.len() >= MAX_INVITES {
            return Err(AuthError::Invalid("too many open invitations"));
        }
        let secret = Secret::random()?;
        self.invites.push(Invite { user, expires, secret: secret.key() });
        Ok(secret)
    }

    /// The user that `secret` invites, while the invitation is open.
    pub fn invited(&self, secret: &Secret, now: u64) -> Result<&Subject, AuthError> {
        let key = secret.key();
        let invite = self.invites.iter().find(|invite| invite.secret == key && now < invite.expires);
        invite.map(|invite| &invite.user).ok_or(AuthError::Invite)
    }

    /// Uses up the invitation behind `secret` to store `passkey`.
    pub fn enroll(
        &mut self,
        secret: &Secret,
        passkey: NewPasskey,
        label: PasskeyLabel,
        now: u64,
    ) -> Result<PasskeyId, AuthError> {
        if self.invited(secret, now)? != &passkey.user {
            return Err(AuthError::Invite);
        }
        if self.passkeys.len() >= MAX_PASSKEYS {
            return Err(AuthError::Capacity);
        }
        if self.passkeys.iter().any(|stored| stored.credential.cred_id() == passkey.credential.cred_id()) {
            return Err(AuthError::Invalid("this passkey is already stored"));
        }
        let key = secret.key();
        self.invites.retain(|invite| invite.secret != key);
        let id = PasskeyId(random_uuid()?);
        self.passkeys.push(StoredPasskey {
            id,
            user: passkey.user,
            label,
            created: now,
            last_used: None,
            handle: passkey.handle,
            credential: passkey.credential,
        });
        Ok(id)
    }

    #[must_use]
    pub fn contains(&self, id: PasskeyId) -> bool {
        self.passkeys.iter().any(|passkey| passkey.id == id)
    }

    /// Removes the passkey `id`, and tells whether it was there.
    pub fn revoke(&mut self, id: PasskeyId) -> bool {
        let before = self.passkeys.len();
        self.passkeys.retain(|passkey| passkey.id != id);
        self.passkeys.len() < before
    }

    /// Records a login. A passkey that was revoked meanwhile is refused.
    pub fn record_use(&mut self, usage: &PasskeyUse, now: u64) -> Result<(), AuthError> {
        let passkey = self.passkeys.iter_mut().find(|passkey| passkey.id == usage.id).ok_or(AuthError::Passkey)?;
        passkey.credential.update_credential(&usage.result);
        passkey.last_used = Some(now);
        Ok(())
    }

    /// The handle authenticators know `user` by.
    fn handle_of(&self, user: &Subject) -> Result<Uuid, AuthError> {
        let known = self.passkeys.iter().find(|passkey| passkey.user == *user);
        known.map_or_else(random_uuid, |passkey| Ok(passkey.handle))
    }
}

/// The page on the tunnel at `origin` where the holder of `invite` adds a passkey.
pub fn passkey_invitation_url(origin: &Url, invite: &Secret) -> Result<Url, AuthError> {
    let mut url = origin.join(ENROLL_PASSKEY_PATH).map_err(|_| AuthError::Invalid("invalid tunnel address"))?;
    url.query_pairs_mut().append_pair("invite", invite.expose());
    Ok(url)
}

/// A verified new passkey, not stored yet.
#[derive(Debug)]
pub struct NewPasskey {
    user: Subject,
    handle: Uuid,
    credential: Passkey,
}

impl NewPasskey {
    #[must_use]
    pub const fn user(&self) -> &Subject {
        &self.user
    }
}

/// A verified login, whose counters are still to be stored with [`PasskeyBook::record_use`].
#[derive(Debug)]
pub struct PasskeyUse {
    pub id: PasskeyId,
    pub user: Subject,
    result: AuthenticationResult,
}

/// An enrollment that waits for the browser. Its challenge is good for one answer.
pub struct Enrollment {
    user: Subject,
    handle: Uuid,
    state: PasskeyRegistration,
}

/// A login that waits for the browser. Its challenge is good for one answer.
pub struct PasskeyChallenge(DiscoverableAuthentication);

/// Runs the ceremonies for passkeys that belong to one address.
pub struct RelyingParty(Webauthn);

impl RelyingParty {
    /// `origin` is the tunnel's `https://` address. Its host becomes the `WebAuthn` RP ID, so a passkey never works at
    /// another address, not even at a sibling subdomain.
    pub fn new(origin: &Url) -> Result<Self, AuthError> {
        let host = origin.host_str().ok_or(AuthError::Invalid("passkeys need an address with a host name"))?;
        if host.ends_with(CHANGING_ADDRESSES) {
            return Err(AuthError::Invalid("passkeys need a permanent address, which a quick tunnel does not have"));
        }
        Ok(Self(WebauthnBuilder::new(host, origin)?.rp_name(host).build()?))
    }

    /// Starts adding a passkey for `user`. The JSON is for `navigator.credentials.create`.
    ///
    /// # Panics
    /// Never in practice: `webauthn-rs` always states the criteria that this adjusts.
    pub fn begin_enrollment(&self, book: &PasskeyBook, user: &Subject) -> Result<(String, Enrollment), AuthError> {
        let handle = book.handle_of(user)?;
        let known: Vec<CredentialID> = book
            .passkeys
            .iter()
            .filter(|passkey| passkey.user == *user)
            .map(|passkey| passkey.credential.cred_id().clone())
            .collect();
        let (mut options, state) =
            self.0.start_passkey_registration(handle, user.as_str(), user.as_str(), Some(known))?;
        // Why: the login page asks for no name, so the authenticator has to be able to find the passkey on its own.
        let selection = options
            .public_key
            .authenticator_selection
            .as_mut()
            .expect("invariant: webauthn-rs always states its selection criteria");
        selection.resident_key = Some(ResidentKeyRequirement::Required);
        selection.require_resident_key = true;
        Ok((serde_json::to_string(&options.public_key)?, Enrollment { user: user.clone(), handle, state }))
    }

    pub fn finish_enrollment(&self, enrollment: Enrollment, answer: &str) -> Result<NewPasskey, AuthError> {
        let answer: RegisterPublicKeyCredential = parse_answer(answer)?;
        let credential = self.0.finish_passkey_registration(&answer, &enrollment.state)?;
        Ok(NewPasskey { user: enrollment.user, handle: enrollment.handle, credential })
    }

    /// Starts a login by any passkey of this address. The JSON is for `navigator.credentials.get`.
    pub fn begin_login(&self) -> Result<(String, PasskeyChallenge), AuthError> {
        let (options, state) = self.0.start_discoverable_authentication()?;
        Ok((serde_json::to_string(&options.public_key)?, PasskeyChallenge(state)))
    }

    pub fn finish_login(
        &self,
        challenge: PasskeyChallenge,
        answer: &str,
        book: &PasskeyBook,
    ) -> Result<PasskeyUse, AuthError> {
        let answer: PublicKeyCredential = parse_answer(answer)?;
        let (handle, credential_id) = self.0.identify_discoverable_authentication(&answer)?;
        let stored = book
            .passkeys
            .iter()
            .find(|passkey| passkey.handle == handle && passkey.credential.cred_id().as_slice() == credential_id)
            .ok_or(AuthError::Passkey)?;
        let key = DiscoverableKey::from(&stored.credential);
        let result = self.0.finish_discoverable_authentication_v2(&answer, challenge.0, &key)?;
        Ok(PasskeyUse { id: stored.id, user: stored.user.clone(), result })
    }
}

fn parse_answer<T: for<'de> Deserialize<'de>>(answer: &str) -> Result<T, AuthError> {
    serde_json::from_str(answer).map_err(AuthError::PasskeyAnswer)
}

fn random_uuid() -> Result<Uuid, AuthError> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes)?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}

impl From<WebauthnError> for AuthError {
    fn from(error: WebauthnError) -> Self {
        Self::Webauthn(Box::new(error))
    }
}
