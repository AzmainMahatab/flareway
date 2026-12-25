//! The fixed-URL relay: a small Worker on `<name>.<account>.workers.dev` that forwards to the current tunnel
//! hostname, deployed through the Cloudflare REST API with an account API token (Workers Scripts: Edit).

#![forbid(unsafe_code)]

pub mod api;
pub mod named_tunnel;
pub mod worker;
pub mod zone;
