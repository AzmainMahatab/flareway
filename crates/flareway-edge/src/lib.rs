//! Native Cloudflare Tunnel connector.
//!
//! Drives [`flareway_protocol`] over real connections: SRV edge discovery, TLS to the edge with the Cloudflare Origin
//! CA roots, QUIC or HTTP/2 transport, supervised reconnects, and proxying of edge streams to local origin services.

#![forbid(unsafe_code)]

pub mod carrier;
mod connection;
pub mod discovery;
mod error;
pub mod ingress;
pub mod object_relay;
mod object_web;
mod private_http;
mod quic_connection;
pub mod quick;
pub mod reach;
pub mod service;
pub mod tls;
pub mod transport;
pub mod tunnel;

pub use error::EdgeError;
pub use flareway_protocol::{ProtocolError, credentials};
