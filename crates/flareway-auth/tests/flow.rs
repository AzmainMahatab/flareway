use std::time::{Duration, Instant};

use flareway_auth::broker::Identity;
use flareway_auth::flow::{Flow, PENDING_TTL, SESSION_TTL, TICKET_TTL};
use flareway_auth::{AuthError, Secret};

fn secret() -> Secret {
    Secret::random().expect("random test nonce")
}

struct Login {
    state: Secret,
    browser: Secret,
    ticket: Secret,
}

fn login(flow: &mut Flow, now: Instant, identity_exp: u64) -> Login {
    let login = Login { state: secret(), browser: secret(), ticket: secret() };
    flow.begin("/project?q=%2F".parse().expect("path"), &login.state, login.browser.clone(), now).expect("begin");
    flow.accept_callback(&login.state, &login.ticket, Identity { expires_at: identity_exp }, now).expect("callback");
    login
}

#[test]
fn wrong_browser_cannot_consume_a_ticket_and_success_is_single_use() {
    let now = Instant::now();
    let mut flow = Flow::default();
    let login = login(&mut flow, now, 10_000);
    assert!(matches!(flow.finish(&login.ticket, secret().expose(), &secret(), now, 100), Err(AuthError::Browser)));
    assert!(flow.awaiting_callback(&login.state, now).is_err());
    let session = secret();
    let finished = flow.finish(&login.ticket, login.browser.expose(), &session, now, 100).expect("finish");
    assert_eq!(finished.return_path.as_str(), "/project?q=%2F");
    assert_eq!(finished.lifetime, 9_900);
    assert!(flow.authenticated(session.expose(), now));
    assert!(flow.finish(&login.ticket, login.browser.expose(), &secret(), now, 100).is_err());
    assert!(flow.accept_callback(&login.state, &secret(), Identity { expires_at: 10_000 }, now).is_err());
}

#[test]
fn parallel_logins_have_independent_browser_bindings() {
    let now = Instant::now();
    let mut flow = Flow::default();
    let first = login(&mut flow, now, 10_000);
    let second = login(&mut flow, now, 10_000);
    assert!(matches!(
        flow.finish(&first.ticket, second.browser.expose(), &secret(), now, 100),
        Err(AuthError::Browser)
    ));
    flow.finish(&first.ticket, first.browser.expose(), &secret(), now, 100).expect("first");
    flow.finish(&second.ticket, second.browser.expose(), &secret(), now, 100).expect("second");
}

#[test]
fn session_lifetime_is_capped_by_both_identity_and_four_hours() {
    let now = Instant::now();
    for (identity_exp, expected) in [(130, 30), (100_000, SESSION_TTL.as_secs())] {
        let mut flow = Flow::default();
        let login = login(&mut flow, now, identity_exp);
        let session = secret();
        let finished = flow.finish(&login.ticket, login.browser.expose(), &session, now, 100).expect("finish");
        assert_eq!(finished.lifetime, expected);
        assert!(flow.authenticated(session.expose(), now + Duration::from_secs(expected - 1)));
        assert!(!flow.authenticated(session.expose(), now + Duration::from_secs(expected)));
        flow.expire(now + Duration::from_secs(expected));
        assert!(!flow.authenticated(session.expose(), now));
    }
}

#[test]
fn pending_ticket_and_identity_expiry_are_strict_boundaries() {
    let now = Instant::now();
    let mut flow = Flow::default();
    let state = secret();
    flow.begin("/".parse().expect("path"), &state, secret(), now).expect("begin");
    let just_before_expiry =
        (now + PENDING_TTL).checked_sub(Duration::from_secs(1)).expect("pending lifetime exceeds one second");
    assert!(flow.awaiting_callback(&state, just_before_expiry).is_ok());
    assert!(flow.awaiting_callback(&state, now + PENDING_TTL).is_err());
    let login = login(&mut flow, now, 100);
    assert!(flow.finish_state(&login.ticket, now + TICKET_TTL).is_err());
    assert!(flow.finish(&login.ticket, login.browser.expose(), &secret(), now, 100).is_err());
    flow.expire(now + PENDING_TTL);
    assert!(flow.awaiting_callback(&state, now).is_err());
}

#[test]
fn return_paths_cannot_redirect_to_another_authority() {
    for path in ["//other.example/path", "/\\other.example", "https://other.example/path"] {
        let mut flow = Flow::default();
        if let Ok(path) = path.parse() {
            assert!(flow.begin(path, &secret(), secret(), Instant::now()).is_err());
        }
    }
    let mut flow = Flow::default();
    flow.begin("/a%2Fb?next=https://other.example".parse().expect("path"), &secret(), secret(), Instant::now())
        .expect("local path");
}

#[test]
fn pruning_keeps_live_entries_and_drops_each_entry_at_its_deadline() {
    let t0 = Instant::now();
    let second = Duration::from_secs(1);
    let mut flow = Flow::default();
    let early = login(&mut flow, t0, 100_000);
    flow.expire(t0 + TICKET_TTL.checked_sub(second).expect("ticket lifetime exceeds one second"));
    assert!(flow.finish_state(&early.ticket, t0).is_ok(), "a live ticket survives pruning");
    flow.expire(t0 + TICKET_TTL);
    assert!(matches!(flow.finish_state(&early.ticket, t0), Err(AuthError::Ticket)), "a ticket ends at its deadline");
    assert!(flow.awaiting_callback(&early.state, t0).is_ok(), "its live login survives pruning");

    // Why: a ticket issued late in a login outlives the login; pruning the login must take the ticket with it.
    let state = secret();
    let ticket = secret();
    let late = t0 + PENDING_TTL.checked_sub(Duration::from_secs(30)).expect("login lifetime exceeds 30 s");
    flow.begin("/".parse().expect("path"), &state, secret(), t0).expect("begin");
    flow.accept_callback(&state, &ticket, Identity { expires_at: 100_000 }, late).expect("callback");
    flow.expire(t0 + PENDING_TTL);
    assert!(matches!(flow.finish_state(&ticket, late), Err(AuthError::Ticket)));

    let mut flow = Flow::default();
    let login = login(&mut flow, t0, 130);
    let session = secret();
    let lifetime = flow.finish(&login.ticket, login.browser.expose(), &session, t0, 100).expect("finish").lifetime;
    flow.expire(t0 + Duration::from_secs(lifetime).checked_sub(second).expect("session outlives one second"));
    assert!(flow.authenticated(session.expose(), t0), "a live session survives pruning");
}
