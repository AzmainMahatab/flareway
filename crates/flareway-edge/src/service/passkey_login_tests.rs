use flareway_auth::carrier::{CarrierAuthKind, CarrierIdentity, CarrierRoute, CarrierSigningKey, effective_policy};
use flareway_auth::pkce::{CliExchangeResponse, CodeVerifier};
use flareway_auth::{ENROLL_PASSKEY_PATH, LOGIN_PASSKEY_PATH, SESSION_COOKIE};
use http::{Method, StatusCode, header};
use passkey::authenticator::{Authenticator, UiHint, UserCheck, UserValidationMethod};
use passkey::client::{Client, DefaultClientData};
use passkey::crypto::AvailableBackend;
use passkey::types::ctap2::{Aaguid, Ctap2Error};
use public_suffix::PublicSuffixList;
use serde_json::{Value, json};
use url::Url;

use super::super::guarded_ingress::tests::{guard_with_sign_in, relay_origin};
use super::super::sign_in::tests::{Answer, Browser, accounts};
use super::*;
use crate::service::{CarrierGuardConfig, PasswordOptions, SessionRegistry, SignIn, SignInOptions};

/// A person who confirms every request on their device.
struct Person;

#[async_trait::async_trait]
impl UserValidationMethod for Person {
    type PasskeyItem = passkey::types::Passkey;

    async fn check_user<'a>(
        &self,
        _: UiHint<'a, Self::PasskeyItem>,
        presence: bool,
        verification: bool,
    ) -> Result<UserCheck, Ctap2Error> {
        Ok(UserCheck { presence, verification })
    }

    fn is_presence_enabled(&self) -> bool {
        true
    }

    fn is_verification_enabled(&self) -> Option<bool> {
        Some(true)
    }
}

/// 1Password's software authenticator, which reads the options from the served page as the page's script does.
///
/// Its store is an option, because the library's map finds no passkey for a request that names none, as a login does.
struct Device(Client<Option<passkey::types::Passkey>, Person, AvailableBackend, PublicSuffixList, ()>);

impl Device {
    fn new() -> Self {
        Self(Client::new(Authenticator::new(Aaguid::new_empty(), None, Person, AvailableBackend)))
    }

    async fn add(&mut self, page: &Answer) -> String {
        let created = self.0.register(&origin(), options_of(page), DefaultClientData).await.expect("a passkey");
        serde_json::to_string(&created).expect("JSON")
    }

    async fn sign(&mut self, page: &Answer) -> String {
        let used = self.0.authenticate(&origin(), options_of(page), DefaultClientData).await.expect("an assertion");
        serde_json::to_string(&used).expect("JSON")
    }
}

fn origin() -> Url {
    relay_origin().url().clone()
}

fn options_of<T: serde::de::DeserializeOwned>(page: &Answer) -> T {
    let (_, rest) = page.body.split_once("id=options>").expect("a page with options");
    let (options, _) = rest.split_once("</script>").expect("a closed element");
    let options: Value = serde_json::from_str(options).expect("JSON");
    serde_json::from_value(json!({ "publicKey": options })).expect("standard options")
}

struct Tunnel {
    store: Arc<MemoryPasskeyStore>,
    guard: crate::service::GuardedIngress,
    sessions: SessionRegistry,
}

impl Tunnel {
    fn new(password: bool) -> Self {
        let store = Arc::new(MemoryPasskeyStore::default());
        let issuer = CarrierSigningKey::generate().expect("issuer");
        let policy = effective_policy(None, Some(&issuer.public_key())).expect("policy");
        let sessions = SessionRegistry::new(policy, true);
        let options = SignInOptions {
            password: password.then(|| PasswordOptions { accounts: accounts(), basic: false }),
            passkeys: Some(store.clone()),
            token_issuer: Some(Arc::new(issuer)),
            ..SignInOptions::default()
        };
        let sign_in = SignIn::new(relay_origin(), options).expect("sign-in");
        let carrier = CarrierGuardConfig { sessions: Some(sessions.clone()), ..CarrierGuardConfig::default() };
        Self { store, guard: guard_with_sign_in(true, Some(sign_in), carrier), sessions }
    }

    fn invite(&self, user: &str) -> Secret {
        let now = unix_seconds().expect("time");
        let mut invite = None;
        self.store
            .update(&mut |book| {
                invite = Some(book.invite(user.parse()?, now + 60, now)?);
                Ok(())
            })
            .expect("invited");
        invite.expect("invited")
    }

    async fn add_passkey(&self, device: &mut Device) -> PasskeyId {
        let invite = self.invite("alice");
        let mut browser = Browser::new(&self.guard);
        let page = browser.get(&format!("{ENROLL_PASSKEY_PATH}?invite={}", invite.expose())).await;
        let answer = device.add(&page).await;
        let form = [("invite", invite.expose()), ("label", "Laptop"), ("answer", &answer)];
        assert_eq!(browser.send(Method::POST, ENROLL_PASSKEY_PATH, &form).await.status, StatusCode::OK);
        self.store.load().expect("book").passkeys().last().expect("stored").id
    }

    fn revoke(&self, id: PasskeyId) {
        self.store
            .update(&mut |book| {
                assert!(book.revoke(id));
                Ok(())
            })
            .expect("revoked");
    }
}

async fn sign_in(browser: &mut Browser, device: &mut Device, path: &str) -> Answer {
    let state = browser.begin(path).await;
    let page = browser.get(&format!("/.flareway/auth/login?state={state}")).await;
    let answer = device.sign(&page).await;
    browser.send(Method::POST, LOGIN_PASSKEY_PATH, &[("state", &state), ("answer", &answer)]).await
}

#[tokio::test]
async fn an_invited_person_adds_a_passkey_and_signs_in_until_it_is_revoked() {
    let tunnel = Tunnel::new(false);
    let mut device = Device::new();
    let id = tunnel.add_passkey(&mut device).await;

    let mut browser = Browser::new(&tunnel.guard);
    let signed_in = sign_in(&mut browser, &mut device, "/files?sort=name").await;
    assert_eq!((signed_in.status, signed_in.location.as_deref()), (StatusCode::FOUND, Some("/files?sort=name")));
    assert_eq!(browser.get("/").await.status, StatusCode::ACCEPTED);
    assert!(tunnel.store.load().expect("book").passkeys()[0].last_used.is_some());

    tunnel.revoke(id);
    tokio::time::timeout(Duration::from_secs(10), async {
        while browser.get("/").await.status == StatusCode::ACCEPTED {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the open session ends");
    let refused = sign_in(&mut browser, &mut device, "/").await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert!(refused.body.contains("This passkey does not work here."));
}

#[tokio::test]
async fn an_invitation_adds_one_passkey_and_needs_its_secret() {
    let tunnel = Tunnel::new(false);
    let mut browser = Browser::new(&tunnel.guard);
    let stranger = Secret::random().expect("secret");
    let page = browser.get(&format!("{ENROLL_PASSKEY_PATH}?invite={}", stranger.expose())).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);

    let invite = tunnel.invite("<b>alice</b>");
    let path = format!("{ENROLL_PASSKEY_PATH}?invite={}", invite.expose());
    let page = browser.get(&path).await;
    assert!(!page.body.contains("<b>alice"), "a name is text, not markup");
    assert!(page.header("content-security-policy").expect("policy").contains("script-src 'nonce-"));
    let answer = Device::new().add(&page).await;
    let form = [("invite", invite.expose()), ("label", "Phone"), ("answer", &answer)];
    assert_eq!(browser.send(Method::POST, ENROLL_PASSKEY_PATH, &form).await.status, StatusCode::OK);
    let again = browser.send(Method::POST, ENROLL_PASSKEY_PATH, &form).await;
    assert_eq!(again.location.as_deref(), Some(path.as_str()), "the invitation's page tells what is wrong");
    assert_eq!(browser.get(&path).await.status, StatusCode::FORBIDDEN);
    assert_eq!(tunnel.store.load().expect("book").passkeys().len(), 1);
}

#[tokio::test]
async fn an_answer_cannot_be_replayed_into_another_login() {
    let tunnel = Tunnel::new(false);
    let mut device = Device::new();
    tunnel.add_passkey(&mut device).await;
    let mut victim = Browser::new(&tunnel.guard);
    let state = victim.begin("/").await;
    let page = victim.get(&format!("/.flareway/auth/login?state={state}")).await;
    let answer = device.sign(&page).await;

    let mut thief = Browser::new(&tunnel.guard);
    let own_state = thief.begin("/").await;
    thief.get(&format!("/.flareway/auth/login?state={own_state}")).await;
    let refused = thief.send(Method::POST, LOGIN_PASSKEY_PATH, &[("state", &own_state), ("answer", &answer)]).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert!(!thief.cookies.iter().any(|(name, _)| name == SESSION_COOKIE));
}

#[tokio::test]
async fn revoking_a_passkey_ends_the_streams_of_its_command_line_login() {
    let tunnel = Tunnel::new(false);
    let mut device = Device::new();
    let id = tunnel.add_passkey(&mut device).await;

    let verifier = CodeVerifier::generate().expect("verifier");
    let challenge = verifier.challenge();
    let cli_state = Secret::random().expect("state");
    let start =
        format!("/.flareway/auth/cli/start?port=40000&challenge={}&state={}", challenge.as_str(), cli_state.expose());
    let mut browser = Browser::new(&tunnel.guard);
    let callback: Url =
        sign_in(&mut browser, &mut device, &start).await.location.expect("callback").parse().expect("URL");
    let code = callback.query_pairs().find(|(name, _)| name == "code").expect("code").1.into_owned();
    let body = json!({ "code": code, "code_verifier": verifier.expose() }).to_string();
    let issued = browser.send_as("application/json", "/.flareway/auth/cli/exchange", body).await;
    let issued: CliExchangeResponse = serde_json::from_str(&issued.body).expect("token");
    assert_eq!(issued.sub.as_str(), "alice");

    let route = CarrierRoute::Ssh;
    let identity = tunnel
        .sessions
        .verify_token(issued.token.expose(), relay_origin().host(), &route, unix_seconds().expect("time"))
        .expect("a valid token");
    assert_eq!(identity.auth, CarrierAuthKind::Token);
    let (_stream, ended) = tunnel.sessions.register_if_permitted(route.clone(), identity.clone()).expect("a stream");

    tunnel.revoke(id);
    tokio::time::timeout(Duration::from_secs(10), ended.cancelled()).await.expect("the open stream ends");
    assert!(tunnel.sessions.register_if_permitted(route, identity).is_err(), "and no new one starts");
    assert!(tunnel.sessions.register_if_permitted(CarrierRoute::Ssh, CarrierIdentity::public()).is_err());
}

#[tokio::test]
async fn the_page_offers_every_configured_method() {
    let mut browser = Browser::new(&Tunnel::new(true).guard);
    let state = browser.begin("/").await;
    let page = browser.get(&format!("/.flareway/auth/login?state={state}")).await;
    assert!(page.body.contains("Use a passkey") && page.body.contains("autocomplete=current-password"));
    let signed_in = browser.submit(&state, "alice", super::super::sign_in::tests::PASSWORD).await;
    assert_eq!(signed_in.status, StatusCode::FOUND);

    let mut browser = Browser::new(&Tunnel::new(false).guard);
    let state = browser.begin("/").await;
    let page = browser.get(&format!("/.flareway/auth/login?state={state}")).await;
    assert!(page.body.contains("Use a passkey") && !page.body.contains("current-password"));
    assert_eq!(page.header(header::CACHE_CONTROL.as_str()), Some("no-store"));
}
