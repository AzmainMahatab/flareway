//! Ed25519 capability tokens, client proof-of-possession, carrier access policy and Worker bindings.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::backend::{self, Ed25519Pair};
use crate::{
    AuthError, CLIENT_AUTH_HEADER, CLIENT_IAT_HEADER, CLIENT_JTI_HEADER, CLIENT_KID_HEADER, CLIENT_SUB_HEADER,
};

pub const TOKEN_ISSUER: &str = "flareway";
pub const TOKEN_TYP: &str = "flareway-cap+jwt";
pub const POP_VERSION: &str = "v1";
pub const POP_DOMAIN: &str = "flareway-pop-v1";
pub const SSH_PATH: &str = "/.flareway/ssh";
pub const TCP_PATH_PREFIX: &str = "/.flareway/tcp";

// Why: TCP route names form a single DNS-label-like URL path segment under /.flareway/tcp/<name>.
pub const MAX_TCP_NAME_BYTES: usize = 63;
// Why: matches broker assertion clock skew tolerance across connector, client and Cloudflare edge isolates.
pub const CARRIER_CLOCK_SKEW_SECS: u64 = 30;
// Why: caps carrier capability token lifetime to one year while allowing long-lived automation tokens.
pub const MAX_TOKEN_TTL_SECS: u64 = 365 * 24 * 60 * 60;
// Why: bounds header-borne token payloads well below Cloudflare request header limits.
pub const MAX_TOKEN_BYTES: usize = 4096;
// Why: Cloudflare Workers secret/plain-text bindings are limited to 5 KB per binding.
pub const MAX_WORKER_POLICY_BYTES: usize = 5000;
pub const POLICY_VERSION: u32 = 1;

const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";
const PEM_LINE_LEN: usize = 64;
const MAX_PEM_BYTES: usize = 4096;
const PUBLIC_KEY_BYTES: usize = 32;
const KEY_ID_HASH_BYTES: usize = 8;
const POP_NONCE_BYTES: usize = 16;
const SIGNATURE_BYTES: usize = 64;
// Why: matches MailRule's 320-byte email cap in recipient.rs so verified emails fit as capability token subjects.
const MAX_SUBJECT_BYTES: usize = 320;
const MIN_TOKEN_ID_BYTES: usize = 8;
const MAX_TOKEN_ID_BYTES: usize = 64;
const SHARED_SECRET_SUBJECT: &str = "shared-secret";

/// Validates a named generic TCP route segment (`1-63` lowercase letters, digits, inner hyphens).
pub fn validate_tcp_name(input: &str) -> Result<(), AuthError> {
    let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    let valid = !input.is_empty()
        && input.len() <= MAX_TCP_NAME_BYTES
        && input.chars().all(allowed)
        && !input.starts_with('-')
        && !input.ends_with('-');
    if !valid {
        return Err(AuthError::Invalid("TCP route name must be 1-63 lowercase letters, digits and inner hyphens"));
    }
    Ok(())
}

/// Normalizes a relay host (or `host[:port]`) to match JavaScript `URL.host` (lowercase, omits `:443`).
pub fn normalize_authority(input: &str) -> Result<String, AuthError> {
    if input.is_empty() || input.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err(AuthError::Invalid("host must not be empty or contain whitespace"));
    }
    if input.contains(['/', '?', '#', '@']) {
        return Err(AuthError::Invalid("host must not contain userinfo, scheme, path or query"));
    }
    let authority: http::uri::Authority = input.parse().map_err(|_| AuthError::Invalid("invalid carrier host"))?;
    let host = authority.host().to_ascii_lowercase();
    if host.is_empty() {
        return Err(AuthError::Invalid("host must not be empty"));
    }
    match authority.port_u16() {
        None | Some(443) => Ok(host),
        Some(port) => Ok(format!("{host}:{port}")),
    }
}

/// Normalizes a URI host component with an optional port into canonical lowercase `host[:port]`.
pub fn normalize_host_port(host: &str, port: Option<u16>) -> Result<String, AuthError> {
    match port {
        None | Some(443) => normalize_authority(host),
        Some(port) => normalize_authority(&format!("{host}:{port}")),
    }
}

/// Ed25519 public verification key formatted as `ed25519:<43-char base64url>`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CarrierPublicKey([u8; PUBLIC_KEY_BYTES]);

impl CarrierPublicKey {
    /// Constructs from 32 raw Ed25519 public-key bytes, refusing bytes that encode no curve point.
    pub fn from_raw_bytes(raw: [u8; PUBLIC_KEY_BYTES]) -> Result<Self, AuthError> {
        if !backend::is_ed25519_public_key(&raw) {
            return Err(AuthError::Crypto("invalid Ed25519 public key"));
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub const fn raw_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.0
    }

    #[must_use]
    pub fn base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// Deterministic 11-character key identifier derived from the first 8 bytes of `SHA-256(raw_pubkey)`.
    #[must_use]
    pub fn key_id(&self) -> String {
        let digest = Sha256::digest(self.0);
        URL_SAFE_NO_PAD.encode(&digest[..KEY_ID_HASH_BYTES])
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), AuthError> {
        if signature.len() != SIGNATURE_BYTES {
            return Err(AuthError::Crypto("invalid Ed25519 signature length"));
        }
        backend::verify_ed25519(&self.0, message, signature)
            .map_err(|_| AuthError::Crypto("Ed25519 signature verification failed"))
    }
}

impl FromStr for CarrierPublicKey {
    type Err = AuthError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let encoded =
            input.strip_prefix("ed25519:").ok_or(AuthError::Invalid("public key must start with ed25519:"))?;
        let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| AuthError::Invalid("invalid public key encoding"))?;
        let raw: [u8; PUBLIC_KEY_BYTES] =
            bytes.try_into().map_err(|_| AuthError::Invalid("ed25519 public key must decode to 32 bytes"))?;
        if URL_SAFE_NO_PAD.encode(raw) != encoded {
            return Err(AuthError::Invalid("non-canonical base64url in ed25519 public key"));
        }
        Self::from_raw_bytes(raw)
    }
}

impl fmt::Display for CarrierPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ed25519:{}", URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl fmt::Debug for CarrierPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CarrierPublicKey({self})")
    }
}

impl Serialize for CarrierPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for CarrierPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

/// Private Ed25519 signing key stored in PKCS#8 PEM files and kept redacted in logs.
pub struct CarrierSigningKey(Ed25519Pair);

impl CarrierSigningKey {
    pub fn generate() -> Result<Self, AuthError> {
        let pair = Ed25519Pair::generate().map_err(|_| AuthError::Crypto("failed to generate Ed25519 key pair"))?;
        Ok(Self(pair))
    }

    /// Returns the matching Ed25519 public verification key.
    ///
    /// # Panics
    /// Never in practice: both crypto backends return a 32-byte Ed25519 public key.
    #[must_use]
    pub fn public_key(&self) -> CarrierPublicKey {
        let raw: [u8; PUBLIC_KEY_BYTES] =
            self.0.public_key().try_into().expect("invariant: Ed25519 public key is 32 bytes");
        CarrierPublicKey(raw)
    }

    pub fn pkcs8_der(&self) -> Result<Vec<u8>, AuthError> {
        self.0.pkcs8_der().map_err(|_| AuthError::Crypto("failed to serialize Ed25519 PKCS#8 key"))
    }

    /// Serializes the private key as an RFC 7468 PKCS#8 PEM document.
    ///
    /// # Panics
    /// Never in practice: base64 encoding produces pure ASCII bytes.
    pub fn to_pem(&self) -> Result<String, AuthError> {
        let der = self.pkcs8_der()?;
        Ok(encode_pkcs8_pem(&der))
    }

    pub fn from_pem(text: &str) -> Result<Self, AuthError> {
        let der = decode_pkcs8_pem(text)?;
        Self::from_pkcs8_der(&der)
    }

    pub(crate) fn from_pkcs8_der(der: &[u8]) -> Result<Self, AuthError> {
        let pair = Ed25519Pair::from_pkcs8(der)
            .map_err(|_| AuthError::Invalid("PKCS#8 private key is not a valid Ed25519 key"))?;
        Ok(Self(pair))
    }

    /// Signs an arbitrary message byte slice with Ed25519.
    ///
    /// # Panics
    /// Never in practice: both crypto backends return a 64-byte Ed25519 signature.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_BYTES] {
        self.0.sign(message).as_ref().try_into().expect("invariant: Ed25519 signature is 64 bytes")
    }
}

impl fmt::Debug for CarrierSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CarrierSigningKey([redacted])")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PemParseState {
    Before,
    Inside,
    After,
}

pub(crate) fn encode_pkcs8_pem(der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut pem = String::from(PEM_BEGIN);
    pem.push('\n');
    for chunk in b64.as_bytes().chunks(PEM_LINE_LEN) {
        let line = std::str::from_utf8(chunk).expect("invariant: base64 bytes are ASCII");
        pem.push_str(line);
        pem.push('\n');
    }
    pem.push_str(PEM_END);
    pem.push('\n');
    pem
}

pub(crate) fn decode_pkcs8_pem(text: &str) -> Result<Vec<u8>, AuthError> {
    if text.len() > MAX_PEM_BYTES {
        return Err(AuthError::Invalid("PEM signing key exceeds maximum size"));
    }
    let mut state = PemParseState::Before;
    let mut body = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        match state {
            PemParseState::Before => {
                if line.is_empty() {
                    continue;
                }
                if line != PEM_BEGIN {
                    return Err(AuthError::Invalid("signing key must be a PKCS#8 BEGIN PRIVATE KEY PEM block"));
                }
                state = PemParseState::Inside;
            }
            PemParseState::Inside => {
                if line == PEM_END {
                    state = PemParseState::After;
                } else if line.is_empty() {
                    return Err(AuthError::Invalid("signing key PEM contains blank interior lines"));
                } else {
                    body.push_str(line);
                }
            }
            PemParseState::After => {
                if !line.is_empty() {
                    return Err(AuthError::Invalid("unexpected trailing data after PEM END PRIVATE KEY block"));
                }
            }
        }
    }
    if state != PemParseState::After || body.is_empty() {
        return Err(AuthError::Invalid("incomplete PKCS#8 PEM private key"));
    }
    STANDARD.decode(body).map_err(|_| AuthError::Invalid("invalid base64 inside signing key PEM"))
}

/// Validated identity subject label (`1..=128` printable ASCII non-whitespace characters).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Subject(String);

impl Subject {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Subject {
    type Err = AuthError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        if input.is_empty() || input.len() > MAX_SUBJECT_BYTES || !input.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(AuthError::Invalid("subject must contain 1 to 320 visible ASCII characters"));
        }
        Ok(Self(input.to_owned()))
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Subject({:?})", self.0)
    }
}

impl Serialize for Subject {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Subject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

/// Validated JWT token ID (`jti`) used for per-token revocation and audit correlation.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TokenId(String);

impl TokenId {
    pub fn random() -> Result<Self, AuthError> {
        let mut bytes = [0u8; POP_NONCE_BYTES];
        getrandom::fill(&mut bytes)?;
        Ok(Self(URL_SAFE_NO_PAD.encode(bytes)))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for TokenId {
    type Err = AuthError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let valid = (MIN_TOKEN_ID_BYTES..=MAX_TOKEN_ID_BYTES).contains(&input.len())
            && input.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
        if !valid {
            return Err(AuthError::Invalid("token ID (jti) must contain 8 to 64 URL-safe ASCII characters"));
        }
        Ok(Self(input.to_owned()))
    }
}

impl fmt::Display for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenId({:?})", self.0)
    }
}

impl Serialize for TokenId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for TokenId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

/// Redacted compact capability JWS string presented in `x-flareway-carrier-token`.
#[derive(Clone)]
pub struct CarrierToken(String);

impl CarrierToken {
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl FromStr for CarrierToken {
    type Err = AuthError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        if input.is_empty() || input.len() > MAX_TOKEN_BYTES || !input.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(AuthError::Invalid("carrier token must be 1 to 4096 visible ASCII bytes"));
        }
        let mut parts = input.split('.');
        let valid = matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), Some(c), None) if !a.is_empty() && !b.is_empty() && !c.is_empty()
        );
        if !valid {
            return Err(AuthError::Invalid("carrier token must be a compact three-part JWS"));
        }
        Ok(Self(input.to_owned()))
    }
}

impl fmt::Debug for CarrierToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CarrierToken([redacted])")
    }
}

impl Serialize for CarrierToken {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for CarrierToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

/// A concrete local carrier route exposed through SSH or `--tcp NAME=ADDR`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CarrierRoute {
    Ssh,
    Tcp(String),
}

impl CarrierRoute {
    /// Extracts a named carrier route from a URL path (`/.flareway/ssh` or `/.flareway/tcp/<name>`).
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        if path == SSH_PATH || path.starts_with(&format!("{SSH_PATH}/")) {
            return Some(Self::Ssh);
        }
        let rest = path.strip_prefix(TCP_PATH_PREFIX)?.strip_prefix('/')?;
        let segment = rest.split('/').next()?;
        if validate_tcp_name(segment).is_ok() { Some(Self::Tcp(segment.to_owned())) } else { None }
    }

    #[must_use]
    pub fn is_tcp_namespace(path: &str) -> bool {
        path == TCP_PATH_PREFIX || path.starts_with(&format!("{TCP_PATH_PREFIX}/"))
    }

    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Ssh => String::from("ssh"),
            Self::Tcp(name) => format!("tcp:{name}"),
        }
    }
}

/// Authorization scope on capability tokens and authorized client keys.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CarrierScope {
    Ssh,
    Tcp(String),
    TcpAll,
    All,
}

impl CarrierScope {
    #[must_use]
    pub fn matches_route(&self, route: &CarrierRoute) -> bool {
        match (self, route) {
            (Self::All, _) | (Self::Ssh, CarrierRoute::Ssh) | (Self::TcpAll, CarrierRoute::Tcp(_)) => true,
            (Self::Tcp(expected), CarrierRoute::Tcp(actual)) => expected == actual,
            (Self::Ssh, CarrierRoute::Tcp(_)) | (Self::TcpAll | Self::Tcp(_), CarrierRoute::Ssh) => false,
        }
    }
}

impl FromStr for CarrierScope {
    type Err = AuthError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input {
            "ssh" => Ok(Self::Ssh),
            "tcp:*" => Ok(Self::TcpAll),
            "*" => Ok(Self::All),
            _ => {
                let name = input
                    .strip_prefix("tcp:")
                    .ok_or(AuthError::Invalid("scope must be ssh, tcp:<name>, tcp:* or *"))?;
                validate_tcp_name(name)?;
                Ok(Self::Tcp(name.to_owned()))
            }
        }
    }
}

impl fmt::Display for CarrierScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ssh => f.write_str("ssh"),
            Self::Tcp(name) => write!(f, "tcp:{name}"),
            Self::TcpAll => f.write_str("tcp:*"),
            Self::All => f.write_str("*"),
        }
    }
}

impl Serialize for CarrierScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for CarrierScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

/// Authentication mechanism that admitted a carrier session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierAuthKind {
    Public,
    SharedSecret,
    Token,
    Pubkey,
}

impl CarrierAuthKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::SharedSecret => "shared-secret",
            Self::Token => "token",
            Self::Pubkey => "pubkey",
        }
    }
}

impl FromStr for CarrierAuthKind {
    type Err = AuthError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input {
            "public" => Ok(Self::Public),
            "shared-secret" => Ok(Self::SharedSecret),
            "token" => Ok(Self::Token),
            "pubkey" => Ok(Self::Pubkey),
            _ => Err(AuthError::Invalid("unknown carrier auth kind")),
        }
    }
}

/// Verified caller identity forwarded by the relay Worker and tracked by active connector sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierIdentity {
    pub sub: Option<Subject>,
    pub auth: CarrierAuthKind,
    pub jti: Option<TokenId>,
    pub kid: Option<String>,
    pub iat: Option<u64>,
}

impl CarrierIdentity {
    #[must_use]
    pub const fn public() -> Self {
        Self { sub: None, auth: CarrierAuthKind::Public, jti: None, kid: None, iat: None }
    }

    #[must_use]
    pub fn sub_label(&self) -> &str {
        self.sub.as_ref().map_or("anonymous", Subject::as_str)
    }

    /// A client that presented a shared secret, which names nobody.
    ///
    /// # Panics
    /// Never: the fixed subject is valid.
    #[must_use]
    pub fn shared_secret() -> Self {
        let sub = SHARED_SECRET_SUBJECT.parse().expect("invariant: the fixed subject is valid");
        Self { sub: Some(sub), auth: CarrierAuthKind::SharedSecret, jti: None, kid: None, iat: None }
    }

    /// Parses trusted `x-flareway-client-*` headers injected by the Worker after proof validation.
    pub fn from_relay_headers(headers: &HeaderMap) -> Result<Option<Self>, AuthError> {
        let sub = single_header(headers, CLIENT_SUB_HEADER)?;
        let auth = single_header(headers, CLIENT_AUTH_HEADER)?;
        let jti = single_header(headers, CLIENT_JTI_HEADER)?;
        let kid = single_header(headers, CLIENT_KID_HEADER)?;
        let iat = single_header(headers, CLIENT_IAT_HEADER)?;

        if [sub, auth, jti, kid, iat].iter().all(Option::is_none) {
            return Ok(None);
        }
        let auth_kind: CarrierAuthKind = auth.ok_or(AuthError::Invalid("missing client auth kind"))?.parse()?;
        match auth_kind {
            CarrierAuthKind::SharedSecret => {
                if sub != Some(SHARED_SECRET_SUBJECT) || jti.is_some() || kid.is_some() || iat.is_some() {
                    return Err(AuthError::Invalid("invalid shared-secret identity headers"));
                }
                Ok(Some(Self::shared_secret()))
            }
            CarrierAuthKind::Token => {
                let sub = sub.ok_or(AuthError::Invalid("missing token subject header"))?.parse()?;
                let jti = jti.ok_or(AuthError::Invalid("missing token jti header"))?.parse()?;
                let kid = validate_kid(kid.ok_or(AuthError::Invalid("missing token kid header"))?)?.to_owned();
                let iat = iat
                    .ok_or(AuthError::Invalid("missing token iat header"))?
                    .parse::<u64>()
                    .map_err(|_| AuthError::Invalid("invalid token iat header"))?;
                Ok(Some(Self { sub: Some(sub), auth: auth_kind, jti: Some(jti), kid: Some(kid), iat: Some(iat) }))
            }
            CarrierAuthKind::Pubkey => {
                if jti.is_some() || iat.is_some() {
                    return Err(AuthError::Invalid("unexpected token claims on pubkey identity"));
                }
                let sub = sub.ok_or(AuthError::Invalid("missing pubkey subject header"))?.parse()?;
                let kid = validate_kid(kid.ok_or(AuthError::Invalid("missing pubkey kid header"))?)?.to_owned();
                Ok(Some(Self { sub: Some(sub), auth: auth_kind, jti: None, kid: Some(kid), iat: None }))
            }
            CarrierAuthKind::Public => Err(AuthError::Invalid("unexpected public client auth header")),
        }
    }
}

fn single_header<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<Option<&'a str>, AuthError> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(AuthError::Invalid("duplicate client identity header"));
    }
    let text = HeaderValue::to_str(first).map_err(|_| AuthError::Invalid("non-ASCII client identity header"))?;
    Ok(Some(text))
}

fn validate_kid(kid: &str) -> Result<&str, AuthError> {
    let valid = !kid.is_empty()
        && kid.len() <= 64
        && kid.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if !valid {
        return Err(AuthError::Invalid("invalid key ID"));
    }
    Ok(kid)
}

/// Authorized client public key and its granted carrier scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedKey {
    pub sub: Subject,
    pub pubkey: CarrierPublicKey,
    pub scopes: Vec<CarrierScope>,
}

/// Validated compact policy JSON bounded to Cloudflare Workers' 5 KB `secret_text` binding limit.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct WorkerPolicyJson(String);

impl WorkerPolicyJson {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for WorkerPolicyJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WorkerPolicyJson([redacted, {} bytes])", self.0.len())
    }
}

#[derive(Serialize)]
struct WorkerKeyEntry<'a> {
    s: &'a str,
    p: String,
    c: Vec<String>,
}

#[derive(Serialize)]
struct WorkerPolicyPayload<'a> {
    v: u32,
    i: BTreeMap<String, String>,
    k: BTreeMap<String, WorkerKeyEntry<'a>>,
    rs: &'a BTreeSet<Subject>,
    rj: &'a BTreeSet<TokenId>,
    nb: &'a BTreeMap<Subject, u64>,
}

/// Portable declarative carrier access policy (`--access-policy PATH`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessPolicy {
    pub version: u32,
    #[serde(default)]
    pub issuers: Vec<CarrierPublicKey>,
    #[serde(default)]
    pub keys: Vec<AuthorizedKey>,
    #[serde(default)]
    pub revoked_subs: BTreeSet<Subject>,
    #[serde(default)]
    pub revoked_jtis: BTreeSet<TokenId>,
    #[serde(default)]
    pub sub_not_before: BTreeMap<Subject, u64>,
}

impl AccessPolicy {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            version: POLICY_VERSION,
            issuers: Vec::new(),
            keys: Vec::new(),
            revoked_subs: BTreeSet::new(),
            revoked_jtis: BTreeSet::new(),
            sub_not_before: BTreeMap::new(),
        }
    }

    /// Validates structure, uniqueness, non-empty scopes and the 5 KB Worker binding limit.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.version != POLICY_VERSION {
            return Err(AuthError::Invalid("unsupported access policy version (expected 1)"));
        }
        let mut issuer_kids = BTreeSet::new();
        for issuer in &self.issuers {
            if !issuer_kids.insert(issuer.key_id()) {
                return Err(AuthError::Invalid("duplicate or colliding issuer public key in access policy"));
            }
        }
        let mut client_kids = BTreeSet::new();
        for entry in &self.keys {
            if entry.scopes.is_empty() {
                return Err(AuthError::Invalid("authorized client key must declare at least one scope"));
            }
            if !client_kids.insert(entry.pubkey.key_id()) {
                return Err(AuthError::Invalid("duplicate or colliding client public key in access policy"));
            }
        }
        let _ = self.to_worker_binding_json()?;
        Ok(())
    }

    /// Encodes a deterministic compact representation for Cloudflare Worker `ACCESS_POLICY` binding.
    pub fn to_worker_binding_json(&self) -> Result<WorkerPolicyJson, AuthError> {
        let mut issuers = BTreeMap::new();
        for issuer in &self.issuers {
            issuers.insert(issuer.key_id(), issuer.base64url());
        }
        let mut keys = BTreeMap::new();
        for entry in &self.keys {
            let scopes = entry.scopes.iter().map(CarrierScope::to_string).collect::<BTreeSet<_>>();
            keys.insert(
                entry.pubkey.key_id(),
                WorkerKeyEntry { s: entry.sub.as_str(), p: entry.pubkey.base64url(), c: scopes.into_iter().collect() },
            );
        }
        let payload = WorkerPolicyPayload {
            v: self.version,
            i: issuers,
            k: keys,
            rs: &self.revoked_subs,
            rj: &self.revoked_jtis,
            nb: &self.sub_not_before,
        };
        let json = serde_json::to_string(&payload)?;
        if json.len() > MAX_WORKER_POLICY_BYTES {
            return Err(AuthError::Invalid("access policy exceeds Cloudflare Workers 5000-byte secret binding limit"));
        }
        Ok(WorkerPolicyJson(json))
    }

    /// Checks whether a previously admitted or newly arriving session identity remains permitted under this policy.
    #[must_use]
    pub fn permits_active_identity(&self, id: &CarrierIdentity, route: &CarrierRoute) -> bool {
        match id.auth {
            CarrierAuthKind::Public | CarrierAuthKind::SharedSecret => true,
            CarrierAuthKind::Token => {
                let (Some(sub), Some(jti), Some(kid), Some(iat)) = (&id.sub, &id.jti, &id.kid, id.iat) else {
                    return false;
                };
                if self.revoked_subs.contains(sub) || self.revoked_jtis.contains(jti) {
                    return false;
                }
                if self.sub_not_before.get(sub).is_some_and(|cutoff| iat < *cutoff) {
                    return false;
                }
                self.issuers.iter().any(|issuer| issuer.key_id() == *kid)
            }
            CarrierAuthKind::Pubkey => {
                let (Some(sub), Some(kid)) = (&id.sub, &id.kid) else {
                    return false;
                };
                if self.revoked_subs.contains(sub) {
                    return false;
                }
                self.keys.iter().any(|entry| {
                    entry.pubkey.key_id() == *kid
                        && entry.sub == *sub
                        && entry.scopes.iter().any(|scope| scope.matches_route(route))
                })
            }
        }
    }

    pub fn add_issuer(&mut self, pubkey: CarrierPublicKey) -> Result<(), AuthError> {
        if self.issuers.iter().any(|existing| existing == &pubkey) {
            return Ok(());
        }
        self.issuers.push(pubkey);
        self.issuers.sort();
        self.validate()
    }

    pub fn remove_issuer(&mut self, pubkey: &CarrierPublicKey) -> Result<bool, AuthError> {
        let before = self.issuers.len();
        self.issuers.retain(|existing| existing != pubkey);
        let removed = self.issuers.len() != before;
        self.validate()?;
        Ok(removed)
    }

    pub fn upsert_key(
        &mut self,
        sub: Subject,
        pubkey: CarrierPublicKey,
        scopes: Vec<CarrierScope>,
    ) -> Result<(), AuthError> {
        let scopes: Vec<CarrierScope> = scopes.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
        if let Some(existing) = self.keys.iter_mut().find(|entry| entry.pubkey == pubkey) {
            existing.sub = sub;
            existing.scopes = scopes;
        } else {
            self.keys.push(AuthorizedKey { sub, pubkey, scopes });
        }
        self.keys.sort_by(|a, b| (&a.sub, &a.pubkey).cmp(&(&b.sub, &b.pubkey)));
        self.validate()
    }

    pub fn remove_key_by_pubkey(&mut self, pubkey: &CarrierPublicKey) -> Result<bool, AuthError> {
        let before = self.keys.len();
        self.keys.retain(|entry| &entry.pubkey != pubkey);
        let removed = self.keys.len() != before;
        self.validate()?;
        Ok(removed)
    }

    pub fn remove_keys_by_sub(&mut self, sub: &Subject) -> Result<usize, AuthError> {
        let before = self.keys.len();
        self.keys.retain(|entry| &entry.sub != sub);
        let removed = before - self.keys.len();
        self.validate()?;
        Ok(removed)
    }

    pub fn revoke_sub(&mut self, sub: Subject) -> Result<bool, AuthError> {
        let inserted = self.revoked_subs.insert(sub);
        self.validate()?;
        Ok(inserted)
    }

    pub fn revoke_sub_before(&mut self, sub: Subject, unix_secs: u64) -> Result<(), AuthError> {
        self.sub_not_before.insert(sub, unix_secs);
        self.validate()
    }

    pub fn revoke_jti(&mut self, jti: TokenId) -> Result<bool, AuthError> {
        let inserted = self.revoked_jtis.insert(jti);
        self.validate()?;
        Ok(inserted)
    }

    pub fn unrevoke_sub(&mut self, sub: &Subject) -> Result<bool, AuthError> {
        let removed_sub = self.revoked_subs.remove(sub);
        let removed_nb = self.sub_not_before.remove(sub).is_some();
        self.validate()?;
        Ok(removed_sub || removed_nb)
    }

    pub fn unrevoke_jti(&mut self, jti: &TokenId) -> Result<bool, AuthError> {
        let removed = self.revoked_jtis.remove(jti);
        self.validate()?;
        Ok(removed)
    }
}

/// Combines an optional declarative `AccessPolicy` with an optional runtime issuer public key (e.g. CLI OTP).
pub fn effective_policy(
    base: Option<&AccessPolicy>,
    extra_issuer: Option<&CarrierPublicKey>,
) -> Result<Option<AccessPolicy>, AuthError> {
    if base.is_none() && extra_issuer.is_none() {
        return Ok(None);
    }
    let mut combined = match base {
        Some(policy) => {
            policy.validate()?;
            policy.clone()
        }
        None => AccessPolicy::empty(),
    };
    if let Some(issuer) = extra_issuer {
        combined.add_issuer(issuer.clone())?;
    }
    Ok(Some(combined))
}

/// JWT claims embedded in a signed carrier capability token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenClaims {
    pub iss: String,
    pub aud: String,
    pub sub: Subject,
    pub jti: TokenId,
    pub scopes: Vec<CarrierScope>,
    pub iat: u64,
    pub exp: u64,
}

/// Mints a compact `EdDSA` JWS capability token signed with `signing_key`.
pub fn mint_token(signing_key: &CarrierSigningKey, claims: &TokenClaims) -> Result<CarrierToken, AuthError> {
    if claims.iss != TOKEN_ISSUER {
        return Err(AuthError::Invalid("token issuer must be flareway"));
    }
    let normalized_aud = normalize_authority(&claims.aud)?;
    if normalized_aud != claims.aud {
        return Err(AuthError::Invalid("token audience must be normalized lowercase host[:port]"));
    }
    if claims.scopes.is_empty() {
        return Err(AuthError::Invalid("capability token must include at least one scope"));
    }
    if claims.exp <= claims.iat || claims.exp - claims.iat > MAX_TOKEN_TTL_SECS {
        return Err(AuthError::Invalid("token expiry must exceed iat and not exceed 365 days"));
    }
    let mut header = Header::new(Algorithm::EdDSA);
    header.typ = Some(TOKEN_TYP.to_owned());
    header.kid = Some(signing_key.public_key().key_id());
    let der = signing_key.pkcs8_der()?;
    backend::prepare_jwt();
    let encoded = encode(&header, claims, &EncodingKey::from_ed_der(&der))?;
    encoded.parse()
}

/// Verifies a compact `EdDSA` capability token against `expected_host`, `route`, `policy` and `unix_seconds`.
pub fn verify_token(
    token: &str,
    expected_host: &str,
    route: &CarrierRoute,
    policy: &AccessPolicy,
    unix_seconds: u64,
) -> Result<CarrierIdentity, AuthError> {
    let parsed: CarrierToken = token.parse()?;
    let header = decode_header(parsed.expose())?;
    if header.alg != Algorithm::EdDSA
        || header.typ.as_deref() != Some(TOKEN_TYP)
        || header.jwk.is_some()
        || header.jku.is_some()
        || header.crit.is_some()
    {
        return Err(AuthError::Invalid("unsupported carrier token header"));
    }
    let kid = validate_kid(header.kid.as_deref().ok_or(AuthError::Invalid("missing carrier token kid"))?)?;
    let issuer = policy
        .issuers
        .iter()
        .find(|key| key.key_id() == kid)
        .ok_or(AuthError::Invalid("unknown carrier token issuer key ID"))?;

    let normalized_host = normalize_authority(expected_host)?;
    let decoding_key = DecodingKey::from_ed_components(&issuer.base64url())?;
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[TOKEN_ISSUER]);
    validation.set_audience(&[normalized_host.as_str()]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub", "jti", "iat"]);
    // Why: clock enters explicitly so boundary tests remain deterministic without wall-clock sleeps.
    validation.validate_exp = false;
    backend::prepare_jwt();
    let claims = decode::<TokenClaims>(parsed.expose(), &decoding_key, &validation)?.claims;

    if claims.exp <= unix_seconds
        || claims.iat > unix_seconds.saturating_add(CARRIER_CLOCK_SKEW_SECS)
        || claims.iat >= claims.exp
        || claims.exp - claims.iat > MAX_TOKEN_TTL_SECS
    {
        return Err(AuthError::Invalid("carrier token expired or invalid validity window"));
    }
    if claims.scopes.is_empty() || !claims.scopes.iter().any(|scope| scope.matches_route(route)) {
        return Err(AuthError::Invalid("carrier token lacks scope for target route"));
    }
    if policy.revoked_subs.contains(&claims.sub) || policy.revoked_jtis.contains(&claims.jti) {
        return Err(AuthError::Invalid("carrier token has been revoked"));
    }
    if policy.sub_not_before.get(&claims.sub).is_some_and(|cutoff| claims.iat < *cutoff) {
        return Err(AuthError::Invalid("carrier token predates subject revocation timestamp"));
    }
    Ok(CarrierIdentity {
        sub: Some(claims.sub),
        auth: CarrierAuthKind::Token,
        jti: Some(claims.jti),
        kid: Some(kid.to_owned()),
        iat: Some(claims.iat),
    })
}

/// Canonical proof-of-possession signing input shared by Rust clients and the Cloudflare Worker.
#[must_use]
pub fn pop_signing_message(host: &str, path: &str, unix_seconds: u64, nonce_b64: &str) -> String {
    format!("{POP_DOMAIN}\nGET\n{host}\n{path}\n{unix_seconds}\n{nonce_b64}")
}

/// Signs a fresh `x-flareway-carrier-pop` header value (`v1.<kid>.<ts>.<nonce>.<sig>`).
pub fn sign_pop_header(
    signing_key: &CarrierSigningKey,
    host: &str,
    path: &str,
    unix_seconds: u64,
) -> Result<String, AuthError> {
    let mut nonce = [0u8; POP_NONCE_BYTES];
    getrandom::fill(&mut nonce)?;
    sign_pop_header_with_nonce(signing_key, host, path, unix_seconds, &nonce)
}

/// Deterministic proof-of-possession header constructor accepting an explicit 16-byte nonce.
pub fn sign_pop_header_with_nonce(
    signing_key: &CarrierSigningKey,
    host: &str,
    path: &str,
    unix_seconds: u64,
    nonce: &[u8; POP_NONCE_BYTES],
) -> Result<String, AuthError> {
    if !path.starts_with('/') {
        return Err(AuthError::Invalid("carrier path must start with '/'"));
    }
    let normalized_host = normalize_authority(host)?;
    let kid = signing_key.public_key().key_id();
    let nonce_b64 = URL_SAFE_NO_PAD.encode(nonce);
    let message = pop_signing_message(&normalized_host, path, unix_seconds, &nonce_b64);
    let sig = signing_key.sign(message.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    Ok(format!("{POP_VERSION}.{kid}.{unix_seconds}.{nonce_b64}.{sig_b64}"))
}

/// The proofs of possession accepted recently, so that none is accepted twice.
#[derive(Debug, Default)]
pub struct SeenProofs {
    /// The last second at which each nonce's timestamp is still accepted.
    valid_until: BTreeMap<String, u64>,
}

impl SeenProofs {
    /// Remembers `nonce`, or refuses it if it was used before.
    fn accept(&mut self, nonce: &str, valid_until: u64, now: u64) -> Result<(), AuthError> {
        self.valid_until.retain(|_, valid_until| now <= *valid_until);
        if self.valid_until.contains_key(nonce) {
            return Err(AuthError::Invalid("proof-of-possession was used before"));
        }
        self.valid_until.insert(nonce.to_owned(), valid_until);
        Ok(())
    }
}

/// Verifies an `x-flareway-carrier-pop` header against `expected_host`, `path`, `route`, `policy` and `unix_seconds`,
/// and records it in `seen`.
pub fn verify_pop_header(
    header: &str,
    expected_host: &str,
    path: &str,
    route: &CarrierRoute,
    policy: &AccessPolicy,
    seen: &mut SeenProofs,
    unix_seconds: u64,
) -> Result<CarrierIdentity, AuthError> {
    let mut parts = header.split('.');
    let (Some(version), Some(kid), Some(ts_text), Some(nonce_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AuthError::Invalid("malformed proof-of-possession header"));
    };
    if version != POP_VERSION {
        return Err(AuthError::Invalid("unsupported proof-of-possession version"));
    }
    let kid = validate_kid(kid)?;
    let ts: u64 = ts_text.parse().map_err(|_| AuthError::Invalid("invalid proof-of-possession timestamp"))?;
    if unix_seconds.abs_diff(ts) > CARRIER_CLOCK_SKEW_SECS {
        return Err(AuthError::Invalid("proof-of-possession timestamp outside clock window"));
    }
    let nonce_bytes =
        URL_SAFE_NO_PAD.decode(nonce_b64).map_err(|_| AuthError::Invalid("invalid proof-of-possession nonce"))?;
    if nonce_bytes.len() != POP_NONCE_BYTES || URL_SAFE_NO_PAD.encode(&nonce_bytes) != nonce_b64 {
        return Err(AuthError::Invalid("non-canonical proof-of-possession nonce"));
    }
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| AuthError::Invalid("invalid proof-of-possession signature encoding"))?;
    if sig_bytes.len() != SIGNATURE_BYTES || URL_SAFE_NO_PAD.encode(&sig_bytes) != sig_b64 {
        return Err(AuthError::Invalid("non-canonical proof-of-possession signature"));
    }

    let entry = policy
        .keys
        .iter()
        .find(|entry| entry.pubkey.key_id() == kid)
        .ok_or(AuthError::Invalid("unknown client public key"))?;
    if policy.revoked_subs.contains(&entry.sub) {
        return Err(AuthError::Invalid("client subject has been revoked"));
    }
    if !entry.scopes.iter().any(|scope| scope.matches_route(route)) {
        return Err(AuthError::Invalid("client key lacks scope for target route"));
    }
    let normalized_host = normalize_authority(expected_host)?;
    let message = pop_signing_message(&normalized_host, path, ts, nonce_b64);
    entry.pubkey.verify(message.as_bytes(), &sig_bytes)?;
    // Why only now: a proof that anyone could have made up must not take memory or use up a nonce.
    seen.accept(nonce_b64, ts.saturating_add(CARRIER_CLOCK_SKEW_SECS), unix_seconds)?;

    Ok(CarrierIdentity {
        sub: Some(entry.sub.clone()),
        auth: CarrierAuthKind::Pubkey,
        jti: None,
        kid: Some(kid.to_owned()),
        iat: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_claims(host: &str, scopes: Vec<CarrierScope>, iat: u64, exp: u64) -> TokenClaims {
        TokenClaims {
            iss: TOKEN_ISSUER.into(),
            aud: host.into(),
            sub: "alice".parse().expect("sub"),
            jti: TokenId::random().expect("jti"),
            scopes,
            iat,
            exp,
        }
    }

    #[test]
    fn keygen_pem_roundtrip_signs_and_rejects_corrupted_inputs() {
        let key = CarrierSigningKey::generate().expect("keygen");
        assert!(format!("{key:?}").contains("[redacted]"));
        let pem = key.to_pem().expect("pem");
        assert!(pem.starts_with(PEM_BEGIN));
        let restored = CarrierSigningKey::from_pem(&pem).expect("parse pem");
        assert_eq!(restored.public_key(), key.public_key());

        let sig = restored.sign(b"hello");
        key.public_key().verify(b"hello", &sig).expect("verifies");
        assert!(key.public_key().verify(b"tampered", &sig).is_err());

        let pub_text = key.public_key().to_string();
        assert!(pub_text.starts_with("ed25519:"));
        assert_eq!(pub_text.parse::<CarrierPublicKey>().expect("parse"), key.public_key());

        for bad_pem in [
            "",
            "not pem",
            &format!("{pem}trailing"),
            "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
        ] {
            assert!(CarrierSigningKey::from_pem(bad_pem).is_err());
        }
        for bad_pub in ["ssh-ed25519 AAAA", "ed25519:short", "ed25519:invalid*base64!"] {
            assert!(bad_pub.parse::<CarrierPublicKey>().is_err());
        }
    }

    #[test]
    fn normalizes_hosts_and_matches_scopes_on_routes() {
        assert_eq!(normalize_authority("BOX.Example.Workers.Dev:443").expect("host"), "box.example.workers.dev");
        assert_eq!(normalize_host_port("[::1]", Some(8443)).expect("v6"), "[::1]:8443");
        assert_eq!(normalize_host_port("127.0.0.1", Some(443)).expect("443"), "127.0.0.1");
        assert!(normalize_authority("https://box.example.com").is_err());
        assert!(normalize_authority("user@box.example.com").is_err());

        assert_eq!(CarrierRoute::from_path("/.flareway/ssh"), Some(CarrierRoute::Ssh));
        assert_eq!(CarrierRoute::from_path("/.flareway/tcp/pg"), Some(CarrierRoute::Tcp("pg".into())));
        assert_eq!(CarrierRoute::from_path("/.flareway/tcp"), None);
        assert_eq!(CarrierRoute::from_path("/.flareway/tcp/BAD"), None);

        assert!(CarrierScope::Ssh.matches_route(&CarrierRoute::Ssh));
        assert!(!CarrierScope::Ssh.matches_route(&CarrierRoute::Tcp("pg".into())));
        assert!(CarrierScope::Tcp("pg".into()).matches_route(&CarrierRoute::Tcp("pg".into())));
        assert!(!CarrierScope::Tcp("pg".into()).matches_route(&CarrierRoute::Tcp("redis".into())));
        assert!(CarrierScope::TcpAll.matches_route(&CarrierRoute::Tcp("redis".into())));
        assert!(!CarrierScope::TcpAll.matches_route(&CarrierRoute::Ssh));
        assert!(CarrierScope::All.matches_route(&CarrierRoute::Ssh));
        assert!(CarrierScope::All.matches_route(&CarrierRoute::Tcp("pg".into())));
    }

    #[test]
    fn capability_tokens_verify_scopes_lifetimes_headers_and_revocations() {
        let issuer = CarrierSigningKey::generate().expect("issuer");
        let other = CarrierSigningKey::generate().expect("other");
        let mut policy = AccessPolicy::empty();
        policy.add_issuer(issuer.public_key()).expect("add issuer");

        let claims = test_claims("box.acct.workers.dev", vec![CarrierScope::Tcp("pg".into())], 1_000, 2_000);
        let token = mint_token(&issuer, &claims).expect("mint");
        assert!(format!("{token:?}").contains("[redacted]"));

        let id =
            verify_token(token.expose(), "BOX.acct.workers.dev:443", &CarrierRoute::Tcp("pg".into()), &policy, 1_000)
                .expect("verified");
        assert_eq!(id.auth, CarrierAuthKind::Token);
        assert_eq!(id.sub.as_ref().map(Subject::as_str), Some("alice"));
        assert_eq!(id.jti.as_ref(), Some(&claims.jti));
        assert_eq!(id.kid.as_deref(), Some(issuer.public_key().key_id().as_str()));
        assert_eq!(id.iat, Some(1_000));

        // Scope, audience and time window checks.
        assert!(verify_token(token.expose(), "box.acct.workers.dev", &CarrierRoute::Ssh, &policy, 1_000).is_err());
        assert!(
            verify_token(token.expose(), "other.acct.workers.dev", &CarrierRoute::Tcp("pg".into()), &policy, 1_000)
                .is_err()
        );
        assert!(
            verify_token(token.expose(), "box.acct.workers.dev", &CarrierRoute::Tcp("pg".into()), &policy, 2_000)
                .is_err()
        );
        assert!(
            verify_token(token.expose(), "box.acct.workers.dev", &CarrierRoute::Tcp("pg".into()), &policy, 969)
                .is_err()
        );

        // Tampered signature and wrong issuer.
        let mut tampered = token.expose().to_owned();
        let last = tampered.pop().expect("sig char");
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(
            verify_token(&tampered, "box.acct.workers.dev", &CarrierRoute::Tcp("pg".into()), &policy, 1_000).is_err()
        );
        let unaccepted = mint_token(&other, &claims).expect("mint other");
        assert!(
            verify_token(unaccepted.expose(), "box.acct.workers.dev", &CarrierRoute::Tcp("pg".into()), &policy, 1_000)
                .is_err()
        );

        // Revocation by jti, not-before, and sub.
        let mut jti_revoked = policy.clone();
        jti_revoked.revoke_jti(claims.jti).expect("revoke jti");
        assert!(
            verify_token(token.expose(), "box.acct.workers.dev", &CarrierRoute::Tcp("pg".into()), &jti_revoked, 1_000)
                .is_err()
        );
        let mut nb_revoked = policy.clone();
        nb_revoked.revoke_sub_before("alice".parse().expect("sub"), 1_001).expect("not before");
        assert!(
            verify_token(token.expose(), "box.acct.workers.dev", &CarrierRoute::Tcp("pg".into()), &nb_revoked, 1_000)
                .is_err()
        );
        let mut sub_revoked = policy.clone();
        sub_revoked.revoke_sub("alice".parse().expect("sub")).expect("revoke sub");
        assert!(
            verify_token(token.expose(), "box.acct.workers.dev", &CarrierRoute::Tcp("pg".into()), &sub_revoked, 1_000)
                .is_err()
        );
    }

    #[test]
    fn a_proof_is_accepted_once() {
        let client = CarrierSigningKey::generate().expect("client");
        let mut policy = AccessPolicy::empty();
        policy.upsert_key("bob".parse().expect("sub"), client.public_key(), vec![CarrierScope::Ssh]).expect("upsert");
        let ssh_header = sign_pop_header(&client, "box.acct.workers.dev", "/.flareway/ssh", 5_000).expect("ssh pop");
        let mut seen = SeenProofs::default();
        let mut verify = |header: &str, now| {
            verify_pop_header(
                header,
                "box.acct.workers.dev",
                "/.flareway/ssh",
                &CarrierRoute::Ssh,
                &policy,
                &mut seen,
                now,
            )
        };
        verify(&ssh_header, 4_970).expect("first use");
        assert!(verify(&ssh_header, 5_030).is_err(), "replayed at the end of its validity");
        // The signature covers the number, not its spelling.
        assert!(verify(&ssh_header.replacen(".5000.", ".05000.", 1), 5_000).is_err(), "replayed in another spelling");
        let next = sign_pop_header(&client, "box.acct.workers.dev", "/.flareway/ssh", 5_000).expect("ssh pop");
        verify(&next, 5_000).expect("another proof of the same second");
    }

    #[test]
    fn pop_headers_verify_clock_host_path_scope_and_revocation() {
        let client = CarrierSigningKey::generate().expect("client");
        let mut policy = AccessPolicy::empty();
        policy
            .upsert_key(
                "bob".parse().expect("sub"),
                client.public_key(),
                vec![CarrierScope::Ssh, CarrierScope::Tcp("pg".into())],
            )
            .expect("upsert");

        let header = sign_pop_header_with_nonce(
            &client,
            "box.acct.workers.dev",
            "/.flareway/tcp/pg",
            5_000,
            &[7u8; POP_NONCE_BYTES],
        )
        .expect("sign pop");

        let id = verify_pop_header(
            &header,
            "box.acct.workers.dev",
            "/.flareway/tcp/pg",
            &CarrierRoute::Tcp("pg".into()),
            &policy,
            &mut SeenProofs::default(),
            5_030,
        )
        .expect("verified within skew");
        assert_eq!(id.auth, CarrierAuthKind::Pubkey);
        assert_eq!(id.sub.as_ref().map(Subject::as_str), Some("bob"));

        assert!(
            verify_pop_header(
                &header,
                "box.acct.workers.dev",
                "/.flareway/tcp/pg",
                &CarrierRoute::Tcp("pg".into()),
                &policy,
                &mut SeenProofs::default(),
                5_031,
            )
            .is_err()
        );
        assert!(
            verify_pop_header(
                &header,
                "other.acct.workers.dev",
                "/.flareway/tcp/pg",
                &CarrierRoute::Tcp("pg".into()),
                &policy,
                &mut SeenProofs::default(),
                5_000,
            )
            .is_err()
        );
        assert!(
            verify_pop_header(
                &header,
                "box.acct.workers.dev",
                "/.flareway/ssh",
                &CarrierRoute::Ssh,
                &policy,
                &mut SeenProofs::default(),
                5_000,
            )
            .is_err()
        );

        let ssh_header = sign_pop_header(&client, "box.acct.workers.dev", "/.flareway/ssh", 5_000).expect("ssh pop");
        verify_pop_header(
            &ssh_header,
            "box.acct.workers.dev",
            "/.flareway/ssh",
            &CarrierRoute::Ssh,
            &policy,
            &mut SeenProofs::default(),
            5_000,
        )
        .expect("ssh allowed");

        policy.revoke_sub("bob".parse().expect("sub")).expect("revoke");
        assert!(
            verify_pop_header(
                &header,
                "box.acct.workers.dev",
                "/.flareway/tcp/pg",
                &CarrierRoute::Tcp("pg".into()),
                &policy,
                &mut SeenProofs::default(),
                5_000,
            )
            .is_err()
        );
    }

    #[test]
    fn worker_binding_enforces_5000_byte_budget_and_active_session_checks() {
        let issuer = CarrierSigningKey::generate().expect("issuer");
        let bob = CarrierSigningKey::generate().expect("bob");
        let mut policy = AccessPolicy::empty();
        policy.add_issuer(issuer.public_key()).expect("issuer");
        policy
            .upsert_key("bob".parse().expect("sub"), bob.public_key(), vec![CarrierScope::Tcp("pg".into())])
            .expect("bob");
        let compact = policy.to_worker_binding_json().expect("compact json");
        assert!(compact.as_str().len() <= MAX_WORKER_POLICY_BYTES);
        assert!(format!("{compact:?}").contains("[redacted"));

        let jti = TokenId::random().expect("jti");
        let token_id = CarrierIdentity {
            sub: Some("alice".parse().expect("sub")),
            auth: CarrierAuthKind::Token,
            jti: Some(jti),
            kid: Some(issuer.public_key().key_id()),
            iat: Some(100),
        };
        let pubkey_id = CarrierIdentity {
            sub: Some("bob".parse().expect("sub")),
            auth: CarrierAuthKind::Pubkey,
            jti: None,
            kid: Some(bob.public_key().key_id()),
            iat: None,
        };
        let pg = CarrierRoute::Tcp("pg".into());
        assert!(policy.permits_active_identity(&token_id, &pg));
        assert!(policy.permits_active_identity(&pubkey_id, &pg));
        assert!(!policy.permits_active_identity(&pubkey_id, &CarrierRoute::Ssh));

        let mut oversized = AccessPolicy::empty();
        for n in 0..80 {
            let key = CarrierSigningKey::generate().expect("k");
            let sub: Subject = format!("user-{n:03}").parse().expect("sub");
            if oversized.upsert_key(sub, key.public_key(), vec![CarrierScope::Ssh, CarrierScope::TcpAll]).is_err() {
                return;
            }
        }
        panic!("80 entries must exceed 5000-byte Worker binding limit");
    }

    #[test]
    fn parses_trusted_relay_headers_strictly() {
        assert_eq!(CarrierIdentity::from_relay_headers(&HeaderMap::new()).expect("empty"), None);

        let mut headers = HeaderMap::new();
        headers.insert(CLIENT_SUB_HEADER, HeaderValue::from_static("alice"));
        headers.insert(CLIENT_AUTH_HEADER, HeaderValue::from_static("token"));
        headers.insert(CLIENT_JTI_HEADER, HeaderValue::from_static("abcdefghij1234"));
        headers.insert(CLIENT_KID_HEADER, HeaderValue::from_static("keyid123456"));
        headers.insert(CLIENT_IAT_HEADER, HeaderValue::from_static("1700000000"));
        let parsed = CarrierIdentity::from_relay_headers(&headers).expect("token headers").expect("present");
        assert_eq!(parsed.auth, CarrierAuthKind::Token);
        assert_eq!(parsed.iat, Some(1_700_000_000));

        let mut partial = HeaderMap::new();
        partial.insert(CLIENT_SUB_HEADER, HeaderValue::from_static("alice"));
        assert!(CarrierIdentity::from_relay_headers(&partial).is_err());

        let mut dup = headers;
        dup.append(CLIENT_SUB_HEADER, HeaderValue::from_static("bob"));
        assert!(CarrierIdentity::from_relay_headers(&dup).is_err());
    }

    #[test]
    fn a_public_key_must_encode_a_curve_point() {
        // RFC 8032 5.1.3: y = 2 has no matching x, so these 32 bytes are no key.
        let mut no_point = [0; 32];
        no_point[0] = 2;
        assert!(CarrierPublicKey::from_raw_bytes(no_point).is_err());
    }

    #[test]
    fn rfc8032_vector_matches_webcrypto_pub_and_signature() {
        // RFC 8032 test vector 1 (identical seed/key checked in flareway-relay Miniflare/workerd tests).
        let pkcs8_der: [u8; 48] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20, 0x9d, 0x61,
            0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69,
            0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
        ];
        let pem = format!("{PEM_BEGIN}\n{}\n{PEM_END}\n", STANDARD.encode(pkcs8_der));
        let key = CarrierSigningKey::from_pem(&pem).expect("rfc8032 pem");
        assert_eq!(key.public_key().base64url(), "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
        let sig = key.sign(b"");
        let expected_empty_sig: [u8; 64] = [
            0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a, 0x84, 0x87,
            0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15,
            0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b,
            0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
        ];
        assert_eq!(sig, expected_empty_sig);
        let expected_kid = URL_SAFE_NO_PAD.encode(&Sha256::digest(key.public_key().raw_bytes())[..8]);
        assert_eq!(key.public_key().key_id(), expected_kid);
    }

    #[test]
    fn subjects_accept_320_byte_emails_and_carrier_tokens_roundtrip_serde() {
        let long_local = "a".repeat(64);
        let long_domain = format!("{}.{}.example.com", "d".repeat(63), "e".repeat(63));
        let email_254 = format!("{long_local}@{long_domain}");
        assert!(email_254.len() <= 254);
        let sub_254: Subject = email_254.parse().expect("254-byte email subject");
        assert_eq!(sub_254.as_str(), email_254);

        let sub_320: Subject = format!("{}@example.com", "u".repeat(308)).parse().expect("320-byte subject");
        assert_eq!(sub_320.as_str().len(), 320);
        assert!("x".repeat(321).parse::<Subject>().is_err());

        let token: CarrierToken = "header.payload.signature".parse().expect("token");
        let encoded = serde_json::to_string(&token).expect("serialize");
        assert_eq!(encoded, "\"header.payload.signature\"");
        let decoded: CarrierToken = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded.expose(), token.expose());
        assert!(serde_json::from_str::<CarrierToken>("\"bad\"").is_err());
    }

    #[test]
    fn effective_policy_merges_extra_issuer_deduplicates_and_enforces_worker_budget() {
        assert_eq!(effective_policy(None, None).expect("empty"), None);

        let extra = CarrierSigningKey::generate().expect("extra").public_key();
        let only_extra = effective_policy(None, Some(&extra)).expect("only extra").expect("some");
        assert_eq!(only_extra.issuers, vec![extra.clone()]);

        let base_only = effective_policy(Some(&only_extra), None).expect("base only").expect("some");
        assert_eq!(base_only, only_extra);

        let deduped = effective_policy(Some(&only_extra), Some(&extra)).expect("deduped").expect("some");
        assert_eq!(deduped.issuers, vec![extra.clone()]);

        // Adding an extra issuer past a nearly full 5000-byte policy must fail explicitly.
        let mut near_full = AccessPolicy::empty();
        for n in 0..80 {
            let key = CarrierSigningKey::generate().expect("k");
            let mut next = near_full.clone();
            let sub: Subject = format!("user-{n:03}").parse().expect("sub");
            if next.upsert_key(sub, key.public_key(), vec![CarrierScope::Ssh, CarrierScope::TcpAll]).is_err() {
                break;
            }
            near_full = next;
        }
        assert!(effective_policy(Some(&near_full), Some(&extra)).is_err());
    }
}
