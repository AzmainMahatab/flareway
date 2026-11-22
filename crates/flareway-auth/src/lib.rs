//! Authentication decisions independent of the edge transport and browser runtime.

#![forbid(unsafe_code)]

pub mod broker;
pub mod cookies;
pub mod flow;
pub mod recipient;
pub mod secret;

pub use recipient::MailRule;
pub use secret::Secret;

pub const CALLBACK_PATH: &str = "/.cloudflared/qt-auth/callback";
pub const FINISH_PATH: &str = "/.flareway/auth/finish";
pub const SESSION_COOKIE: &str = "__Host-flareway-session";
pub const PENDING_COOKIE_PREFIX: &str = "__Secure-flareway-pending-";
pub const RELAY_SECRET_HEADER: &str = "x-flareway-relay-secret";
pub const RELAY_HOST_HEADER: &str = "x-flareway-relay-host";
pub const SSH_SECRET_HEADER: &str = "x-flareway-ssh-secret";

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid authentication input: {0}")]
    Invalid(&'static str),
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
    #[error("broker verification key is unavailable")]
    Key,
    #[error("broker request failed: {0}")]
    Network(#[from] reqwest::Error),
    #[error("invalid broker response: {0}")]
    Json(#[from] serde_json::Error),
    #[error("randomness unavailable: {0}")]
    Random(#[from] getrandom::Error),
    #[error("authentication request body is too large")]
    BodyTooLarge,
    #[error("authentication transport failed: {0}")]
    Io(#[from] std::io::Error),
}
