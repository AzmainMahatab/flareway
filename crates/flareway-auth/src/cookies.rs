use cookie::{Cookie, SameSite};
use http::{HeaderMap, HeaderValue, header};

use crate::{AUTH_PATH_PREFIX, AuthError, PENDING_COOKIE_PREFIX, SESSION_COOKIE, Secret};

#[must_use]
pub fn pending_name(state: &Secret) -> String {
    format!("{PENDING_COOKIE_PREFIX}{}", state.expose())
}

#[must_use]
pub fn pending_cookie(state: &Secret, binding: &Secret, lifetime: u64) -> String {
    secure_cookie(pending_name(state), binding.expose(), AUTH_PATH_PREFIX, lifetime)
}

#[must_use]
pub fn clear_pending(state: &Secret) -> String {
    secure_cookie(pending_name(state), "", AUTH_PATH_PREFIX, 0)
}

#[must_use]
pub fn session_cookie(session: &Secret, lifetime: u64) -> String {
    secure_cookie(SESSION_COOKIE.to_owned(), session.expose(), "/", lifetime)
}

#[must_use]
pub fn clear_session() -> String {
    secure_cookie(SESSION_COOKIE.to_owned(), "", "/", 0)
}

fn secure_cookie(name: String, value: &str, path: &'static str, lifetime: u64) -> String {
    Cookie::build((name, value.to_owned()))
        .path(path)
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(cookie::time::Duration::seconds(
            i64::try_from(lifetime).expect("invariant: cookie lifetimes are bounded to 30 days"),
        ))
        .build()
        .to_string()
}

pub fn find(headers: &HeaderMap, name: &str) -> Result<Option<String>, AuthError> {
    let mut found = None;
    for header in headers.get_all(header::COOKIE) {
        let text = header.to_str().map_err(|_| AuthError::Invalid("invalid cookie header"))?;
        for cookie in Cookie::split_parse(text) {
            let cookie = cookie.map_err(|_| AuthError::Invalid("invalid cookie header"))?;
            if cookie.name() != name {
                continue;
            }
            if found.is_some() {
                return Err(AuthError::Invalid("duplicate authentication cookie"));
            }
            found = Some(cookie.value().to_owned());
        }
    }
    Ok(found)
}

pub fn strip_authentication(headers: &mut HeaderMap) -> Result<(), AuthError> {
    let mut kept = Vec::new();
    for header in headers.get_all(header::COOKIE) {
        let text = header.to_str().map_err(|_| AuthError::Invalid("invalid cookie header"))?;
        for cookie in Cookie::split_parse(text) {
            let cookie = cookie.map_err(|_| AuthError::Invalid("invalid cookie header"))?;
            if cookie.name() != SESSION_COOKIE && !cookie.name().starts_with(PENDING_COOKIE_PREFIX) {
                kept.push(cookie.to_string());
            }
        }
    }
    headers.remove(header::COOKIE);
    if !kept.is_empty() {
        let value = HeaderValue::from_str(&kept.join("; "))
            .map_err(|_| AuthError::Invalid("invalid remaining cookie header"))?;
        headers.insert(header::COOKIE, value);
    }
    Ok(())
}
