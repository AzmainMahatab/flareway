//! Authentication decisions independent of the edge transport and browser runtime.

#![forbid(unsafe_code)]

mod backend;
pub mod broker;
pub mod carrier;
pub mod cookies;
pub mod flow;
pub mod noise;
pub mod passkey;
pub mod password;
pub mod pkce;
pub mod recipient;
pub mod secret;
mod tls;

pub use backend::tls_provider;
pub use recipient::MailRule;
pub use secret::Secret;
pub use tls::{client_tls_config, http_client_builder};

pub const CALLBACK_PATH: &str = "/.cloudflared/qt-auth/callback";
/// Everything a sign-in serves on the tunnel's own origin; the browser binding cookie is limited to it.
pub const AUTH_PATH_PREFIX: &str = "/.flareway/auth/";
pub const LOGIN_PATH: &str = "/.flareway/auth/login";
/// Continues an open login with a mailed code.
pub const LOGIN_EMAIL_PATH: &str = "/.flareway/auth/email";
/// Continues an open login with a passkey.
pub const LOGIN_PASSKEY_PATH: &str = "/.flareway/auth/passkey";
/// Adds a passkey for whoever holds an invitation.
pub const ENROLL_PASSKEY_PATH: &str = "/.flareway/auth/passkey/add";
pub const LOGOUT_PATH: &str = "/.flareway/auth/logout";
pub const FINISH_PATH: &str = "/.flareway/auth/finish";
pub const CLI_START_PATH: &str = "/.flareway/auth/cli/start";
pub const CLI_EXCHANGE_PATH: &str = "/.flareway/auth/cli/exchange";
pub const SESSION_COOKIE: &str = "__Host-flareway-session";
pub const PENDING_COOKIE_PREFIX: &str = "__Secure-flareway-pending-";
pub const RELAY_SECRET_HEADER: &str = "x-flareway-relay-secret";
pub const RELAY_HOST_HEADER: &str = "x-flareway-relay-host";
pub const TCP_SECRET_HEADER: &str = "x-flareway-tcp-secret";
pub const CARRIER_TOKEN_HEADER: &str = "x-flareway-carrier-token";
pub const CARRIER_POP_HEADER: &str = "x-flareway-carrier-pop";
pub const CLIENT_SUB_HEADER: &str = "x-flareway-client-sub";
pub const CLIENT_AUTH_HEADER: &str = "x-flareway-client-auth";
pub const CLIENT_JTI_HEADER: &str = "x-flareway-client-jti";
pub const CLIENT_KID_HEADER: &str = "x-flareway-client-kid";
pub const CLIENT_IAT_HEADER: &str = "x-flareway-client-iat";
pub const CLIENT_IP_HEADER: &str = "x-flareway-client-ip";
/// Asks a relay for a link that survives lost connections, and carries the ticket to dial it again.
pub const LINK_HEADER: &str = "x-flareway-link";

/// Relay and carrier authentication headers that must never reach proxied local origins.
pub const STRIPPED_ORIGIN_HEADERS: &[&str] = &[
    RELAY_SECRET_HEADER,
    RELAY_HOST_HEADER,
    TCP_SECRET_HEADER,
    CARRIER_TOKEN_HEADER,
    CARRIER_POP_HEADER,
    CLIENT_SUB_HEADER,
    CLIENT_AUTH_HEADER,
    CLIENT_JTI_HEADER,
    CLIENT_KID_HEADER,
    CLIENT_IAT_HEADER,
    LINK_HEADER,
];

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid authentication input: {0}")]
    Invalid(&'static str),
    #[error("cryptographic operation failed: {0}")]
    Crypto(&'static str),
    #[error("unknown or expired login attempt")]
    Pending,
    #[error("unknown, expired or already used login ticket")]
    Ticket,
    #[error("login must finish in the browser that started it")]
    Browser,
    #[error("authentication capacity reached")]
    Capacity,
    #[error("email address is not allowed")]
    Recipient,
    #[error("broker assertion verification failed: {0}")]
    Assertion(#[from] jsonwebtoken::errors::Error),
    /// The times are seconds from this machine's clock, which tells a wrong clock from a stale login.
    #[error(
        "broker assertion refused: {reason} (seconds from now: issued {issued}, expires {expires}, identity expires {identity_expires})"
    )]
    Lifetime { reason: &'static str, issued: i64, expires: i64, identity_expires: i64 },
    #[error("unknown, expired or already used passkey invitation")]
    Invite,
    #[error("unknown or revoked passkey")]
    Passkey,
    #[error("cannot use the stored passkeys: {0}")]
    PasskeyStore(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("the browser's passkey answer cannot be read: {0}")]
    PasskeyAnswer(#[source] serde_json::Error),
    #[error("passkey verification failed: {0}")]
    Webauthn(#[source] Box<webauthn_rs::prelude::WebauthnError>),
    #[error("broker verification key is unavailable")]
    Key,
    #[error("broker request failed: {0}")]
    Network(#[from] reqwest::Error),
    #[error("invalid broker response: {0}")]
    Json(#[from] serde_json::Error),
    #[error("the platform's TLS trust store cannot be used: {0}")]
    Tls(#[from] rustls::Error),
    #[error("randomness unavailable: {0}")]
    Random(#[from] getrandom::Error),
    #[error("authentication request body is too large")]
    BodyTooLarge,
    #[error("authentication transport failed: {0}")]
    Io(#[from] std::io::Error),
}
