//! Cloudflare Tunnel's edge protocol, without IO.
//!
//! A host connects to the edge and hands the stream to [`http2::Http2Connection`] (or frames QUIC streams with
//! [`quic_wire`]); this crate says what each stream means and encodes the answers. The host owns everything that
//! needs an environment: sockets, TLS, DNS, tasks, timeouts, the clock and random identifiers. Streams are any
//! [`tokio::io::AsyncRead`] and [`tokio::io::AsyncWrite`]; no Tokio runtime is needed.

#![forbid(unsafe_code)]

pub mod credentials;
pub mod endpoint;
mod error;
pub mod h2io;
pub mod headers;
pub mod http2;
pub mod quic_wire;
pub mod quick;
pub mod registration;
pub mod request;
mod rpc;

pub use error::ProtocolError;
