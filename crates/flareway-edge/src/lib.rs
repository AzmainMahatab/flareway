//! Native Cloudflare Tunnel connector.
//!
//! Speaks the `cloudflared` edge protocol directly: SRV edge discovery, TLS to the edge with the Cloudflare Origin CA
//! roots, QUIC with custom metadata or HTTP/2 in which the connector plays the server role, Cap'n Proto registration
//! RPC on the control stream, and proxying of edge streams to local origin services.

#![forbid(unsafe_code)]

pub mod carrier;
mod connection;
pub mod credentials;
pub mod discovery;
mod error;
mod h2io;
mod headers;
pub mod ingress;
mod quic_connection;
mod quic_wire;
pub mod quick;
mod registration;
mod request;
mod rpc;
pub mod service;
mod tls;
pub mod transport;
pub mod tunnel;

pub use error::EdgeError;
