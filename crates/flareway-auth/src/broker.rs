use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation, decode, decode_header};
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::recipient::parse_address;
use crate::{AuthError, MailRule, Secret};

pub const ISSUER: &str = "https://login.trycloudflare.com";
pub const AUTHORIZE_URL: &str = "https://login.trycloudflare.com/authorize";
pub const JWKS_URL: &str = "https://login.trycloudflare.com/.well-known/jwks.json";
const AUDIENCE: &str = "cloudflared-quick-tunnel";
// Why: these assertion/key budgets match the current cloudflared broker profile.
const ASSERTION_TTL: u64 = 120;
const CLOCK_SKEW: u64 = 30;
const KEY_ID_BYTES: usize = 128;
const MAX_JWKS_BYTES: usize = 1024 * 1024;
const KEYS_TTL: Duration = Duration::from_hours(24);
const REFRESH_COOLDOWN: Duration = Duration::from_mins(1);
pub const BROKER_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub email: String,
    pub expires_at: u64,
}

pub struct BrokerAssertion {
    claims: Claims,
}

impl BrokerAssertion {
    pub fn validate(
        &self,
        hostname: &str,
        state: &Secret,
        rules: &[MailRule],
        unix_seconds: u64,
    ) -> Result<Identity, AuthError> {
        validate_claims(&self.claims, hostname, state, rules, unix_seconds)
    }
}

#[derive(Deserialize)]
struct Claims {
    exp: u64,
    iat: u64,
    nbf: Option<u64>,
    identity_exp: u64,
    #[serde(rename = "type")]
    assertion_type: String,
    email: String,
    callback_host: String,
    state: String,
}

impl Claims {
    fn lifetime_error(&self, now: u64) -> Option<&'static str> {
        // Why: symmetric CLOCK_SKEW protects single-use callbacks against small fast-clock drift when
        // Cloudflare's broker issues ~5-6 s assertions (cloudflare/cloudflared#1752).
        let earliest_end = now.saturating_sub(CLOCK_SKEW);
        let latest_start = now.saturating_add(CLOCK_SKEW);
        if self.exp <= earliest_end {
            Some("it has expired")
        } else if self.iat > latest_start || self.nbf.is_some_and(|time| time > latest_start) {
            Some("it is not valid yet")
        } else if self.iat > self.exp || self.exp - self.iat > ASSERTION_TTL {
            Some("its lifetime is out of bounds")
        } else if self.identity_exp <= earliest_end {
            Some("the Access identity has expired")
        } else if self.exp > self.identity_exp {
            Some("it outlives the Access identity")
        } else {
            None
        }
    }
}

/// `time` in seconds from `now`, negative when it has passed.
fn offset(time: u64, now: u64) -> i64 {
    // Only a claim billions of years ahead does not fit.
    time.checked_signed_diff(now).unwrap_or(i64::MAX)
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<BrokerKey>,
}

#[derive(Deserialize)]
struct BrokerKey {
    kty: String,
    crv: String,
    x: String,
    y: String,
    alg: String,
    #[serde(rename = "use")]
    key_use: String,
    kid: String,
    d: Option<String>,
}

#[derive(Default)]
struct Cache {
    keys: BTreeMap<String, DecodingKey>,
    expires: Option<Instant>,
    last_attempt: Option<Instant>,
}

pub struct Broker {
    http: reqwest::Client,
    // Why: one refresh owns the cache lock; simultaneous callbacks share its result and bounded cooldown.
    cache: Mutex<Cache>,
}

impl Broker {
    pub fn new() -> Result<Self, AuthError> {
        let http = crate::http_client_builder()?
            .user_agent(concat!("flareway/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(BROKER_TIMEOUT)
            .build()?;
        Ok(Self { http, cache: Mutex::new(Cache::default()) })
    }

    /// Resolves broker keys before reading the cache; failed refreshes never extend stale keys.
    async fn resolve_key(&self, kid: &str) -> Result<(), AuthError> {
        let mut cache = self.cache.lock().await;
        let now = Instant::now();
        if cache.expires.is_some_and(|deadline| now < deadline) && cache.keys.contains_key(kid) {
            return Ok(());
        }
        if cache.last_attempt.is_some_and(|last| now.saturating_duration_since(last) < REFRESH_COOLDOWN) {
            return Err(AuthError::Key);
        }
        cache.last_attempt = Some(now);
        let response = self.http.get(JWKS_URL).send().await?.error_for_status()?;
        let bytes = bounded_response(response, MAX_JWKS_BYTES).await?;
        let keys = parse_keys(&bytes)?;
        cache.keys = keys;
        cache.expires = Some(now + KEYS_TTL);
        if !cache.keys.contains_key(kid) {
            return Err(AuthError::Key);
        }
        Ok(())
    }

    /// Refreshes verification keys and verifies the signature without reading a stale pre-IO clock.
    ///
    /// # Panics
    /// If header validation ever accepts an assertion without its required key ID.
    pub async fn resolve(&self, assertion: &str) -> Result<BrokerAssertion, AuthError> {
        let header = assertion_header(assertion)?;
        let kid = header.kid.as_deref().expect("invariant: assertion_header requires a key ID");
        self.resolve_key(kid).await?;
        let key = {
            let cache = self.cache.lock().await;
            cache.keys.get(kid).cloned().ok_or(AuthError::Key)?
        };
        Ok(BrokerAssertion { claims: decode_claims(assertion, &key)? })
    }
}

async fn bounded_response(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, AuthError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Err(AuthError::Invalid("broker key response is too large"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn assertion_header(assertion: &str) -> Result<Header, AuthError> {
    let header = decode_header(assertion)?;
    if header.alg != Algorithm::ES256
        || header.typ.as_deref() != Some("JWT")
        || header.jwk.is_some()
        || header.jku.is_some()
        || header.crit.is_some()
    {
        return Err(AuthError::Invalid("unsupported broker assertion header"));
    }
    validate_key_id(header.kid.as_deref().ok_or(AuthError::Invalid("missing broker key ID"))?)?;
    Ok(header)
}

fn validate_key_id(kid: &str) -> Result<(), AuthError> {
    if kid.is_empty() || kid.len() > KEY_ID_BYTES || kid.trim() != kid || kid.chars().any(char::is_control) {
        return Err(AuthError::Invalid("invalid broker key ID"));
    }
    Ok(())
}

fn parse_keys(bytes: &[u8]) -> Result<BTreeMap<String, DecodingKey>, AuthError> {
    let set: KeySet = serde_json::from_slice(bytes)?;
    if set.keys.is_empty() {
        return Err(AuthError::Invalid("broker returned no verification keys"));
    }
    let mut keys = BTreeMap::new();
    for key in set.keys {
        validate_key_id(&key.kid)?;
        if key.kty != "EC" || key.crv != "P-256" || key.alg != "ES256" || key.key_use != "sig" || key.d.is_some() {
            return Err(AuthError::Invalid("unsupported broker verification key"));
        }
        for coordinate in [&key.x, &key.y] {
            let bytes = URL_SAFE_NO_PAD.decode(coordinate).map_err(|_| AuthError::Invalid("invalid key coordinate"))?;
            if bytes.len() != 32 {
                return Err(AuthError::Invalid("invalid P-256 key coordinate size"));
            }
        }
        let decoded = DecodingKey::from_ec_components(&key.x, &key.y)?;
        if keys.insert(key.kid, decoded).is_some() {
            return Err(AuthError::Invalid("duplicate broker key ID"));
        }
    }
    Ok(keys)
}

fn decode_claims(assertion: &str, key: &DecodingKey) -> Result<Claims, AuthError> {
    assertion_header(assertion)?;
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[AUDIENCE]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    // Why: time comes from the adapter so claim boundaries can be tested with a controlled clock.
    validation.validate_exp = false;
    crate::backend::prepare_jwt();
    Ok(decode::<Claims>(assertion, key, &validation)?.claims)
}

fn validate_claims(
    claims: &Claims,
    hostname: &str,
    state: &Secret,
    rules: &[MailRule],
    now: u64,
) -> Result<Identity, AuthError> {
    if let Some(reason) = claims.lifetime_error(now) {
        return Err(AuthError::Lifetime {
            reason,
            issued: offset(claims.iat, now),
            expires: offset(claims.exp, now),
            identity_expires: offset(claims.identity_exp, now),
        });
    }
    if claims.assertion_type != "quick_tunnel_auth"
        || claims.callback_host != hostname
        || !state.matches(&claims.state)
        || Secret::nonce(&claims.state).is_err()
    {
        return Err(AuthError::Invalid("broker assertion does not match this login"));
    }
    let email = parse_address(&claims.email.trim().to_ascii_lowercase())?;
    if !rules.iter().any(|rule| rule.allows(&email)) {
        return Err(AuthError::Recipient);
    }
    Ok(Identity { email: email.as_str().to_owned(), expires_at: claims.identity_exp })
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, encode};
    use serde_json::{Value, json};
    use std::sync::LazyLock;

    // Why rcgen: it generates P-256 keys on whichever crypto backend the tests run with.
    fn signing_key() -> &'static rcgen::KeyPair {
        static KEY: LazyLock<rcgen::KeyPair> = LazyLock::new(|| {
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("test P-256 key pair")
        });
        &KEY
    }

    fn jwk() -> Value {
        let point = signing_key().public_key_raw();
        json!({"kty":"EC", "crv":"P-256", "alg":"ES256", "use":"sig", "kid":"test-key",
            "x":URL_SAFE_NO_PAD.encode(&point[1..33]), "y":URL_SAFE_NO_PAD.encode(&point[33..65])})
    }

    fn claims(state: &Secret) -> Value {
        json!({"iss":ISSUER, "aud":AUDIENCE, "exp":1_100, "iat":1_000, "identity_exp":20_000,
            "type":"quick_tunnel_auth", "email":"Dev@Example.com", "callback_host":"test.trycloudflare.com",
            "state":state.expose()})
    }

    fn token(claims: &Value, header: &Header) -> String {
        crate::backend::prepare_jwt();
        encode(header, claims, &EncodingKey::from_ec_der(&signing_key().serialize_der())).expect("sign")
    }

    fn verify(claims: &Value, header: &Header, state: &Secret, now: u64) -> Result<Identity, AuthError> {
        let keys = parse_keys(&serde_json::to_vec(&json!({"keys":[jwk()]})).expect("JSON"))?;
        let assertion = decode_claims(&token(claims, header), &keys["test-key"])?;
        validate_claims(&assertion, "test.trycloudflare.com", state, &["dev@example.com".parse()?], now)
    }

    fn header() -> Header {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("test-key".into());
        header
    }

    #[test]
    fn verifies_real_es256_signatures_and_rejects_tampering() {
        let state = Secret::random().expect("state");
        let id = verify(&claims(&state), &header(), &state, 1_000).expect("verified");
        assert_eq!(id.email, "dev@example.com");
        assert_eq!(id.expires_at, 20_000);
        let mut key = jwk();
        let different_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
        let different = different_pair.public_key_raw();
        key["x"] = URL_SAFE_NO_PAD.encode(&different[1..33]).into();
        key["y"] = URL_SAFE_NO_PAD.encode(&different[33..65]).into();
        let keys = parse_keys(&serde_json::to_vec(&json!({"keys":[key]})).expect("JSON")).expect("keys");
        assert!(decode_claims(&token(&claims(&state), &header()), &keys["test-key"]).is_err());
    }

    #[test]
    fn rejects_wrong_identity_state_host_type_issuer_and_audience() {
        let state = Secret::random().expect("state");
        for (field, value) in [
            ("email", "other@example.com"),
            ("state", "wrong-state"),
            ("callback_host", "other.trycloudflare.com"),
            ("type", "other"),
            ("iss", "https://other.example"),
            ("aud", "other"),
        ] {
            let mut claims = claims(&state);
            claims[field] = value.into();
            assert!(verify(&claims, &header(), &state, 1_000).is_err(), "{field}");
        }
    }

    #[test]
    fn rejects_expired_future_overlong_and_missing_lifetimes() {
        let state = Secret::random().expect("state");
        for (field, value, reason) in [
            ("exp", 970, "it has expired"),
            ("exp", 1_121, "its lifetime is out of bounds"),
            ("iat", 1_031, "it is not valid yet"),
            ("nbf", 1_031, "it is not valid yet"),
            ("identity_exp", 970, "the Access identity has expired"),
            ("identity_exp", 1_099, "it outlives the Access identity"),
        ] {
            let mut claims = claims(&state);
            claims[field] = value.into();
            let refusal = verify(&claims, &header(), &state, 1_000).expect_err("outside its lifetime").to_string();
            assert!(refusal.contains(reason), "{field}={value}: {refusal}");
        }
        // A ~6 s broker assertion (cloudflare/cloudflared#1752) survives a clock up to 29 s fast,
        // while an assertion at or beyond the 30 s skew boundary is still refused.
        let mut short_lived = claims(&state);
        short_lived["iat"] = 993.into();
        short_lived["exp"] = 999.into();
        short_lived["identity_exp"] = 999.into();
        assert!(verify(&short_lived, &header(), &state, 1_000).is_ok());
        assert!(verify(&short_lived, &header(), &state, 1_028).is_ok());
        assert!(verify(&short_lived, &header(), &state, 1_029).is_err());

        for field in ["exp", "iat", "identity_exp"] {
            let mut claims = claims(&state);
            claims.as_object_mut().expect("object").remove(field);
            assert!(verify(&claims, &header(), &state, 1_000).is_err());
        }
        assert!(verify(&claims(&state), &header(), &state, 1_129).is_ok());
        assert!(verify(&claims(&state), &header(), &state, 1_130).is_err());
    }

    #[test]
    fn rejects_untrusted_header_keys_and_wrong_algorithms() {
        let state = Secret::random().expect("state");
        let mut untrusted = header();
        untrusted.jku = Some("https://attacker.example/keys".into());
        assert!(verify(&claims(&state), &untrusted, &state, 1_000).is_err());
        for kid in [None, Some(" ".into()), Some("x".repeat(129))] {
            let mut invalid = header();
            invalid.kid = kid;
            assert!(verify(&claims(&state), &invalid, &state, 1_000).is_err());
        }
        let mut symmetric = Header::new(Algorithm::HS256);
        symmetric.kid = Some("test-key".into());
        let assertion = format!("{}.e30.c2ln", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&symmetric).expect("JSON")));
        assert!(assertion_header(&assertion).is_err());
    }

    #[test]
    fn key_sets_require_unique_public_p256_signing_keys() {
        let valid = jwk();
        for keys in [json!([]), json!([valid, valid])] {
            assert!(parse_keys(&serde_json::to_vec(&json!({"keys":keys})).expect("JSON")).is_err());
        }
        for (field, value) in [("d", "private"), ("alg", "ES384"), ("crv", "P-384"), ("use", "enc"), ("x", "short")] {
            let mut key = jwk();
            key[field] = value.into();
            assert!(parse_keys(&serde_json::to_vec(&json!({"keys":[key]})).expect("JSON")).is_err(), "{field}");
        }
        assert!(parse_keys(&serde_json::to_vec(&json!({"keys":[jwk()]})).expect("JSON")).is_ok());
    }
}
