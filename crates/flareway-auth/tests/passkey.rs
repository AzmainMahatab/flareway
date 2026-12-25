//! Passkey ceremonies against 1Password's software authenticator, an implementation independent of the verifier.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flareway_auth::AuthError;
use flareway_auth::carrier::Subject;
use flareway_auth::passkey::{PasskeyBook, PasskeyChallenge, PasskeyId, RelyingParty};
use passkey::authenticator::{Authenticator, UiHint, UserCheck, UserValidationMethod};
use passkey::client::{Client, DefaultClientData, WebauthnError};
use passkey::crypto::AvailableBackend;
use passkey::types::Passkey as SoftwarePasskey;
use passkey::types::ctap2::{Aaguid, Ctap2Error};
use passkey::types::webauthn::{CredentialCreationOptions, CredentialRequestOptions};
use public_suffix::PublicSuffixList;
use serde_json::{Value, json};
use url::Url;
use webauthn_rs::prelude::WebauthnError as VerifierError;

const ORIGIN: &str = "https://mybox.example.workers.dev/";
const NOW: u64 = 1_800_000_000;
const HOUR: u64 = 3600;

/// A person at their device, who is verified unless `verified` says otherwise.
struct Person {
    verified: bool,
}

#[async_trait::async_trait]
impl UserValidationMethod for Person {
    type PasskeyItem = passkey::types::Passkey;

    async fn check_user<'a>(
        &self,
        _: UiHint<'a, Self::PasskeyItem>,
        presence: bool,
        _: bool,
    ) -> Result<UserCheck, Ctap2Error> {
        Ok(UserCheck { presence, verification: self.verified })
    }

    fn is_presence_enabled(&self) -> bool {
        true
    }

    fn is_verification_enabled(&self) -> Option<bool> {
        Some(true)
    }
}

// Why an option as the store: the library's map finds no passkey for a request that names none, as a login does.
type SoftwareClient = Client<Option<SoftwarePasskey>, Person, AvailableBackend, PublicSuffixList, ()>;

/// A browser with an authenticator that keeps one passkey.
struct Browser {
    origin: Url,
    client: SoftwareClient,
}

impl Browser {
    fn at(origin: &str) -> Self {
        Self { origin: origin.parse().expect("origin"), client: client(None, true) }
    }

    async fn create(&mut self, options: &str) -> String {
        let options: Value = serde_json::from_str(options).expect("JSON");
        let request: CredentialCreationOptions =
            serde_json::from_value(json!({ "publicKey": options })).expect("standard creation options");
        let created = self.client.register(&self.origin, request, DefaultClientData).await.expect("a new passkey");
        serde_json::to_string(&created).expect("JSON")
    }

    async fn get(&mut self, options: &str) -> Result<String, WebauthnError> {
        let options: Value = serde_json::from_str(options).expect("JSON");
        let request: CredentialRequestOptions =
            serde_json::from_value(json!({ "publicKey": options })).expect("standard request options");
        let used = self.client.authenticate(&self.origin, request, DefaultClientData).await?;
        Ok(serde_json::to_string(&used).expect("JSON"))
    }
}

fn client(passkey: Option<SoftwarePasskey>, verified: bool) -> SoftwareClient {
    Client::new(Authenticator::new(Aaguid::new_empty(), passkey, Person { verified }, AvailableBackend))
}

fn relying_party() -> RelyingParty {
    RelyingParty::new(&ORIGIN.parse().expect("origin")).expect("relying party")
}

fn alice() -> Subject {
    "alice".parse().expect("name")
}

/// Stores one passkey for alice and returns it with the browser that holds it.
async fn enrolled(party: &RelyingParty) -> (PasskeyBook, PasskeyId, Browser) {
    let mut book = PasskeyBook::empty();
    let invite = book.invite(alice(), NOW + HOUR, NOW).expect("invite");
    let user = book.invited(&invite, NOW).expect("open invitation").clone();
    let (options, enrollment) = party.begin_enrollment(&book, &user).expect("options");
    let mut browser = Browser::at(ORIGIN);
    let answer = browser.create(&options).await;
    let passkey = party.finish_enrollment(enrollment, &answer).expect("verified");
    let label = || "Laptop".to_owned().try_into().expect("label");
    let id = book.enroll(&invite, passkey, label(), NOW).expect("stored");
    (book, id, browser)
}

async fn login(party: &RelyingParty, browser: &mut Browser) -> (PasskeyChallenge, String) {
    let (options, challenge) = party.begin_login().expect("options");
    (challenge, browser.get(&options).await.expect("an assertion"))
}

#[tokio::test]
async fn an_invited_person_adds_a_passkey_once_and_signs_in_without_giving_a_name() {
    let party = relying_party();
    let (book, id, mut browser) = enrolled(&party).await;
    assert!(book.invites().is_empty(), "an invitation works once");
    assert_eq!(book.passkeys()[0].label.to_string(), "Laptop");

    // The book has to survive its file.
    let mut book: PasskeyBook =
        serde_json::from_str(&serde_json::to_string(&book).expect("JSON")).expect("a stored book");
    let (challenge, answer) = login(&party, &mut browser).await;
    let used = party.finish_login(challenge, &answer, &book).expect("signed in");
    assert_eq!((used.id, used.user.as_str()), (id, "alice"));
    book.record_use(&used, NOW + 1).expect("recorded");
    assert_eq!(book.passkeys()[0].last_used, Some(NOW + 1));
}

#[tokio::test]
async fn an_answer_is_good_for_its_own_challenge_only() {
    let party = relying_party();
    let (book, _, mut browser) = enrolled(&party).await;
    let (_, answer) = login(&party, &mut browser).await;
    let (_, other_challenge) = party.begin_login().expect("options");
    assert!(matches!(party.finish_login(other_challenge, &answer, &book), Err(AuthError::Webauthn(_))));
}

#[tokio::test]
async fn a_changed_signature_or_an_unverified_person_is_refused() {
    let party = relying_party();
    let (book, _, mut browser) = enrolled(&party).await;
    let (challenge, answer) = login(&party, &mut browser).await;
    let mut forged: Value = serde_json::from_str(&answer).expect("JSON");
    // The same signature form, made by another key over other data.
    forged["response"]["signature"] = json!("MAYCAQECAQE");
    assert!(matches!(party.finish_login(challenge, &forged.to_string(), &book), Err(AuthError::Webauthn(_))));

    browser.client = client(browser.client.authenticator().store().clone(), false);
    let (options, _) = party.begin_login().expect("options");
    let refused = browser.get(&options).await;
    assert!(refused.is_err(), "the options demand that the authenticator verifies its user");
}

#[tokio::test]
async fn a_passkey_answers_for_its_own_address_only() {
    let party = relying_party();
    let (book, _, mut browser) = enrolled(&party).await;
    let (challenge, answer) = login(&party, &mut browser).await;
    let mut phished: Value = serde_json::from_str(&answer).expect("JSON");
    let seen = phished["response"]["clientDataJSON"].as_str().expect("client data");
    let mut seen: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(seen).expect("base64url")).expect("JSON");
    seen["origin"] = json!("https://evil.example.workers.dev");
    phished["response"]["clientDataJSON"] = json!(URL_SAFE_NO_PAD.encode(seen.to_string()));
    let refused = party.finish_login(challenge, &phished.to_string(), &book).map(drop);
    assert!(matches!(refused, Err(AuthError::Webauthn(error)) if matches!(*error, VerifierError::InvalidRPOrigin)));

    let elsewhere = RelyingParty::new(&"https://other.example.workers.dev/".parse().expect("origin")).expect("party");
    let (options, _) = elsewhere.begin_login().expect("options");
    let options: Value = serde_json::from_str(&options).expect("JSON");
    assert_eq!(options["rpId"], "other.example.workers.dev", "the exact host, never the shared parent domain");

    let quick = "https://some-random-words.trycloudflare.com/".parse().expect("origin");
    assert!(matches!(RelyingParty::new(&quick), Err(AuthError::Invalid(_))), "its address changes on every start");
}

#[tokio::test]
async fn a_revoked_passkey_cannot_finish_a_login_that_is_under_way() {
    let party = relying_party();
    let (mut book, id, mut browser) = enrolled(&party).await;
    let (challenge, answer) = login(&party, &mut browser).await;
    let verified = party.finish_login(challenge, &answer, &book).expect("still valid");
    assert!(book.revoke(id));
    assert!(!book.revoke(id));
    assert!(matches!(book.record_use(&verified, NOW), Err(AuthError::Passkey)));

    let (challenge, answer) = login(&party, &mut browser).await;
    assert!(matches!(party.finish_login(challenge, &answer, &book), Err(AuthError::Passkey)));
}

#[tokio::test]
async fn invitations_expire_and_name_one_person() {
    let party = relying_party();
    let mut book = PasskeyBook::empty();
    let invite = book.invite(alice(), NOW + HOUR, NOW).expect("invite");
    assert!(book.invited(&invite, NOW + HOUR - 1).is_ok());
    assert!(matches!(book.invited(&invite, NOW + HOUR), Err(AuthError::Invite)));

    let bob = "bob".parse().expect("name");
    let (options, enrollment) = party.begin_enrollment(&book, &bob).expect("options");
    let answer = Browser::at(ORIGIN).create(&options).await;
    let passkey = party.finish_enrollment(enrollment, &answer).expect("verified");
    let label = "Phone".to_owned().try_into().expect("label");
    assert!(matches!(book.enroll(&invite, passkey, label, NOW), Err(AuthError::Invite)));

    let stored = serde_json::to_string(&book).expect("JSON");
    assert!(!stored.contains(invite.expose()), "the file does not reveal open invitations");
}
