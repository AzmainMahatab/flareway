use std::time::{Duration, Instant};

use flareway_auth::broker::Identity;
use flareway_auth::carrier::CarrierScope;
use flareway_auth::flow::{CliGrant, Finished, Flow, LoginKind, PENDING_TTL, SESSION_TTL, TICKET_TTL};
use flareway_auth::pkce::{CLI_CODE_TTL, CliLoginRequest, CodeVerifier};
use flareway_auth::{AuthError, Secret};

fn secret() -> Secret {
    Secret::random().expect("random test nonce")
}

struct Login {
    state: Secret,
    browser: Secret,
    ticket: Secret,
}

fn identity(expires_at: u64) -> Identity {
    Identity { email: "dev@example.com".into(), expires_at }
}

fn login(flow: &mut Flow, now: Instant, identity_exp: u64) -> Login {
    let login = Login { state: secret(), browser: secret(), ticket: secret() };
    flow.begin("/project?q=%2F".parse().expect("path"), &login.state, login.browser.clone(), now).expect("begin");
    assert_eq!(flow.awaiting_callback(&login.state, now).expect("awaiting"), LoginKind::Http);
    flow.accept_callback(&login.state, &login.ticket, identity(identity_exp), now).expect("callback");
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
    let Finished::Http { return_path, lifetime, .. } = finished else {
        panic!("expected Finished::Http");
    };
    assert_eq!(return_path.as_str(), "/project?q=%2F");
    assert_eq!(lifetime, SESSION_TTL.as_secs());
    assert!(flow.authenticated(session.expose(), now));
    assert!(flow.finish(&login.ticket, login.browser.expose(), &secret(), now, 100).is_err());
    assert!(flow.accept_callback(&login.state, &secret(), identity(10_000), now).is_err());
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
fn session_lifetime_uses_full_four_hours_even_with_short_broker_identity() {
    let now = Instant::now();
    // Why: Cloudflare's broker currently issues ~5 s identity_exp values (cloudflare/cloudflared#1752);
    // once verified at callback, local sessions last SESSION_TTL regardless of identity_exp.
    for identity_exp in [105, 130, 100_000] {
        let mut flow = Flow::default();
        let login = login(&mut flow, now, identity_exp);
        let session = secret();
        let Finished::Http { lifetime, .. } =
            flow.finish(&login.ticket, login.browser.expose(), &session, now, 100).expect("finish")
        else {
            panic!("expected Finished::Http");
        };
        assert_eq!(lifetime, SESSION_TTL.as_secs());
        assert!(flow.authenticated(session.expose(), now + Duration::from_secs(lifetime - 1)));
        assert!(!flow.authenticated(session.expose(), now + Duration::from_secs(lifetime)));
        flow.expire(now + Duration::from_secs(lifetime));
        assert!(!flow.authenticated(session.expose(), now));
    }
}

#[test]
fn pending_and_ticket_expiry_are_strict_boundaries() {
    let now = Instant::now();
    let mut flow = Flow::default();
    let state = secret();
    flow.begin("/".parse().expect("path"), &state, secret(), now).expect("begin");
    let just_before_expiry =
        (now + PENDING_TTL).checked_sub(Duration::from_secs(1)).expect("pending lifetime exceeds one second");
    assert!(flow.awaiting_callback(&state, just_before_expiry).is_ok());
    assert!(flow.awaiting_callback(&state, now + PENDING_TTL).is_err());
    let login = login(&mut flow, now, 105);
    assert!(flow.finish_state(&login.ticket, now + TICKET_TTL).is_err());
    assert!(flow.finish(&login.ticket, login.browser.expose(), &secret(), now + TICKET_TTL, 160).is_err());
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
    flow.accept_callback(&state, &ticket, identity(100_000), late).expect("callback");
    flow.expire(t0 + PENDING_TTL);
    assert!(matches!(flow.finish_state(&ticket, late), Err(AuthError::Ticket)));

    let mut flow = Flow::default();
    let login = login(&mut flow, t0, 130);
    let session = secret();
    let Finished::Http { lifetime, .. } =
        flow.finish(&login.ticket, login.browser.expose(), &session, t0, 100).expect("finish")
    else {
        panic!("expected Finished::Http");
    };
    flow.expire(t0 + Duration::from_secs(lifetime).checked_sub(second).expect("session outlives one second"));
    assert!(flow.authenticated(session.expose(), t0), "a live session survives pruning");
}

#[test]
fn cli_pkce_flow_issues_single_use_code_rejects_wrong_verifier_and_creates_no_http_session() {
    let t0 = Instant::now();
    let unix_now = 1_000;
    let verifier = CodeVerifier::generate().expect("verifier");
    let wrong_verifier = CodeVerifier::generate().expect("wrong verifier");
    let cli_state = secret();
    let state = secret();
    let browser = secret();
    let ticket = secret();
    let code_secret = secret();

    let mut flow = Flow::default();
    assert!(
        flow.begin_cli(
            CliLoginRequest {
                loopback_port: 80,
                code_challenge: verifier.challenge(),
                cli_state: cli_state.clone(),
                scope: CarrierScope::Tcp("pg".into()),
            },
            &state,
            browser.clone(),
            t0,
        )
        .is_err()
    );

    flow.begin_cli(
        CliLoginRequest {
            loopback_port: 41234,
            code_challenge: verifier.challenge(),
            cli_state: cli_state.clone(),
            scope: CarrierScope::Tcp("pg".into()),
        },
        &state,
        browser.clone(),
        t0,
    )
    .expect("begin_cli");
    assert_eq!(flow.awaiting_callback(&state, t0).expect("kind"), LoginKind::Cli);
    flow.accept_callback(&state, &ticket, identity(unix_now + 20_000), t0).expect("callback");

    let Finished::Cli { loopback_port, cli_state: finished_cli_state, code, lifetime, .. } =
        flow.finish(&ticket, browser.expose(), &code_secret, t0, unix_now).expect("finish cli")
    else {
        panic!("expected Finished::Cli");
    };
    assert_eq!(loopback_port, 41234);
    assert_eq!(finished_cli_state, cli_state);
    assert_eq!(lifetime, SESSION_TTL.as_secs());
    assert!(!flow.authenticated(code.expose(), t0), "CLI login must never register an HTTP session cookie");

    // Wrong verifier burns the single-use code so even the real verifier cannot replay it afterwards.
    assert!(flow.exchange_cli_code(&code, &wrong_verifier, t0, unix_now).is_err());
    assert!(matches!(flow.exchange_cli_code(&code, &verifier, t0, unix_now), Err(AuthError::Ticket)));

    // Happy exchange + CLI_CODE_TTL deadline boundary.
    let state2 = secret();
    let browser2 = secret();
    let ticket2 = secret();
    let code2 = secret();
    flow.begin_cli(
        CliLoginRequest {
            loopback_port: 41235,
            code_challenge: verifier.challenge(),
            cli_state: secret(),
            scope: CarrierScope::All,
        },
        &state2,
        browser2.clone(),
        t0,
    )
    .expect("begin_cli 2");
    flow.accept_callback(&state2, &ticket2, identity(unix_now + 5), t0).expect("callback 2");
    flow.finish(&ticket2, browser2.expose(), &code2, t0, unix_now).expect("finish 2");
    let grant = flow.exchange_cli_code(&code2, &verifier, t0, unix_now).expect("exchange");
    assert_eq!(
        grant,
        CliGrant {
            email: "dev@example.com".into(),
            scope: CarrierScope::All,
            expires_at: unix_now + SESSION_TTL.as_secs(),
        }
    );
    assert!(flow.exchange_cli_code(&code2, &verifier, t0, unix_now).is_err());

    // Expired code is rejected at CLI_CODE_TTL.
    let state3 = secret();
    let browser3 = secret();
    let ticket3 = secret();
    let code3 = secret();
    flow.begin_cli(
        CliLoginRequest {
            loopback_port: 41236,
            code_challenge: verifier.challenge(),
            cli_state: secret(),
            scope: CarrierScope::Ssh,
        },
        &state3,
        browser3.clone(),
        t0,
    )
    .expect("begin_cli 3");
    flow.accept_callback(&state3, &ticket3, identity(unix_now + 600), t0).expect("callback 3");
    flow.finish(&ticket3, browser3.expose(), &code3, t0, unix_now).expect("finish 3");
    assert!(matches!(
        flow.exchange_cli_code(&code3, &verifier, t0 + CLI_CODE_TTL, unix_now + 60),
        Err(AuthError::Ticket)
    ));
}
