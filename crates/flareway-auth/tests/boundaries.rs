use cookie::{Cookie, SameSite};
use flareway_auth::recipient::parse_address;
use flareway_auth::{FINISH_PATH, MailRule, SESSION_COOKIE, Secret, cookies};
use http::{HeaderMap, HeaderValue, header};

#[test]
fn mail_policy_normalizes_exact_addresses_and_only_matches_the_exact_domain() {
    let exact: MailRule = "  Dev@EXAMPLE.com ".parse().expect("rule");
    assert!(exact.allows(&parse_address("dev@example.com").expect("email")));
    assert!(!exact.allows(&parse_address("other@example.com").expect("email")));
    let domain: MailRule = "*@example.com".parse().expect("domain");
    assert!(domain.allows(&parse_address("other@example.com").expect("email")));
    assert!(!domain.allows(&parse_address("dev@sub.example.com").expect("email")));
    for bad in [
        "",
        "*@",
        "*dev@example.com",
        "dev@*.example.com",
        "Name <dev@example.com>",
        "dev@[127.0.0.1]",
        "dé v@example.com",
    ] {
        assert!(bad.parse::<MailRule>().is_err(), "{bad:?}");
    }
}

#[test]
fn secret_boundaries_and_debug_output_do_not_disclose_the_value() {
    let secret = Secret::random().expect("secret");
    assert!(secret.matches(secret.expose()));
    assert!(!secret.matches(""));
    assert!(!format!("{secret:?}").contains(secret.expose()));
    assert_eq!(Secret::nonce(secret.expose()).expect("nonce"), secret);
    let other = Secret::random().expect("other secret");
    assert_ne!(other, secret);
    // Why: lookup maps are keyed by digest; equal values must meet at one key and distinct values must not.
    assert!(Secret::nonce(secret.expose()).expect("nonce").key() == secret.key());
    assert!(other.key() != secret.key());
    for bad in ["x".repeat(31), "x".repeat(257), "x ".repeat(32), "x\n".repeat(32)] {
        assert!(bad.parse::<Secret>().is_err());
    }
    assert!(Secret::nonce(&format!("{}=", secret.expose())).is_err());
    // Why: the canonical unpadded encoding of 16 zero bytes decodes cleanly but carries only 128 bits.
    assert!(Secret::nonce("AAAAAAAAAAAAAAAAAAAAAA").is_err());
    assert!(serde_json::from_str::<Secret>("\"short\"").is_err());
}

#[test]
fn cookies_are_host_bound_secure_and_duplicates_are_refused() {
    let state = Secret::random().expect("state");
    let binding = Secret::random().expect("binding");
    let session = Cookie::parse(cookies::session_cookie(&binding, 30)).expect("cookie");
    assert_eq!(session.name(), SESSION_COOKIE);
    assert_eq!(session.path(), Some("/"));
    assert_eq!(session.domain(), None);
    assert_eq!(session.secure(), Some(true));
    assert_eq!(session.http_only(), Some(true));
    assert_eq!(session.same_site(), Some(SameSite::Lax));
    assert_eq!(session.max_age().expect("max age").whole_seconds(), 30);
    let pending = Cookie::parse(cookies::pending_cookie(&state, &binding, 60)).expect("pending");
    assert_eq!(pending.path(), Some(FINISH_PATH));
    let mut headers = HeaderMap::new();
    headers.append(
        header::COOKIE,
        HeaderValue::from_str(&format!("theme=dark; {SESSION_COOKIE}={}", binding.expose())).expect("header"),
    );
    headers.append(header::COOKIE, HeaderValue::from_str(&format!("{SESSION_COOKIE}=different")).expect("header"));
    assert!(cookies::find(&headers, SESSION_COOKIE).is_err());
    cookies::strip_authentication(&mut headers).expect("strip");
    assert_eq!(headers[header::COOKIE], "theme=dark");
    assert!(cookies::find(&headers, SESSION_COOKIE).expect("find").is_none());
}
