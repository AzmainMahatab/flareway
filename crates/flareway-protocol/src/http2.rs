//! One HTTP/2 connection with the edge (`cloudflared` `connection/http2.go`).
//!
//! The connector dials out, then plays the HTTP/2 *server*: the edge opens every stream. The first stream is the
//! control stream for [`crate::registration`]; the rest are eyeball requests and configuration pushes.

use bytes::Bytes;
use h2::RecvStream;
use h2::server::{Connection, SendResponse};
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, warn};

use crate::ProtocolError;
use crate::h2io::{EdgeBody, H2Duplex, duplex};
use crate::headers::{connector_response, origin_response};
use crate::request::{Exchange, StreamKind, classify};

// Why: Go's HTTP/2 server windows, which cloudflared inherits (1 MiB per stream and per connection upload buffer).
const STREAM_WINDOW: u32 = 1 << 20;
const CONNECTION_WINDOW: u32 = 1 << 20;
// Why: configuration pushes are small JSON documents; the cap only stops a runaway body.
const MAX_CONFIGURATION_BYTES: usize = 1 << 20;

/// A stream the edge opened that the host has work for.
pub enum EdgeStream {
    /// Registers the connection; opened once, before any request. See [`crate::registration::Registrar`].
    Control(H2Duplex),
    Configuration(ConfigurationPush),
    Request(EyeballRequest),
    /// A TCP flow from the account's private network, such as a Workers VPC binding.
    Tcp(H2Duplex),
}

/// One eyeball request. Answer it with [`crate::headers::origin_response`] as the head.
pub struct EyeballRequest {
    pub exchange: Exchange,
    pub request: Request<RecvStream>,
    pub respond: SendResponse<Bytes>,
}

pub struct Http2Connection<T> {
    h2: Connection<T, Bytes>,
    control_opened: bool,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Http2Connection<T> {
    /// Exchanges the HTTP/2 prefaces over an established TLS stream.
    pub async fn handshake(io: T) -> Result<Self, ProtocolError> {
        let h2 = h2::server::Builder::new()
            .max_concurrent_streams(u32::MAX)
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            // Why 0: h2 would read the clock to forget a stream it has reset, which a host without one cannot do. A late
            // frame of such a stream is then answered with another reset instead of being ignored.
            .max_concurrent_reset_streams(0)
            .handshake::<_, Bytes>(io)
            .await?;
        Ok(Self { h2, control_opened: false })
    }

    /// Whether the edge has opened the control stream.
    #[must_use]
    pub const fn control_opened(&self) -> bool {
        self.control_opened
    }

    /// The next stream to work on, or `None` once the edge ended the connection. Polling it also moves the bytes of
    /// every open stream, so the host keeps calling it while streams are being served. Cancel-safe.
    pub async fn accept(&mut self) -> Option<Result<EdgeStream, ProtocolError>> {
        loop {
            let (request, respond) = match self.h2.accept().await? {
                Ok(stream) => stream,
                Err(err) => return Some(Err(err.into())),
            };
            let kind = classify(request.headers());
            debug!(?kind, path = request.uri().path(), "edge opened a stream");
            let exchange = match kind {
                StreamKind::Control if self.control_opened => {
                    refuse(respond, StatusCode::BAD_REQUEST);
                    continue;
                }
                StreamKind::Control => {
                    self.control_opened = true;
                    return Some(open_control(request, respond));
                }
                StreamKind::ConfigurationUpdate => {
                    return Some(Ok(EdgeStream::Configuration(ConfigurationPush { request, respond })));
                }
                StreamKind::Tcp => return Some(accept_tcp(request, respond)),
                StreamKind::WebSocket => Exchange::WebSocket,
                StreamKind::Http => Exchange::Http,
            };
            return Some(Ok(EdgeStream::Request(EyeballRequest { exchange, request, respond })));
        }
    }
}

fn open_control(request: Request<RecvStream>, mut respond: SendResponse<Bytes>) -> Result<EdgeStream, ProtocolError> {
    let send = respond.send_response(Response::new(()), false)?;
    Ok(EdgeStream::Control(duplex(request.into_body(), send)))
}

fn accept_tcp(request: Request<RecvStream>, mut respond: SendResponse<Bytes>) -> Result<EdgeStream, ProtocolError> {
    // Why: cloudflared acknowledges a TCP flow as an upgrade (`connection/connection.go` `AckConnection`).
    let head = origin_response(StatusCode::SWITCHING_PROTOCOLS, &HeaderMap::new());
    let send = respond.send_response(head, false)?;
    Ok(EdgeStream::Tcp(duplex(request.into_body(), send)))
}

fn refuse(mut respond: SendResponse<Bytes>, status: StatusCode) {
    if let Err(err) = respond.send_response(connector_response(status), true) {
        debug!(%err, "edge stream closed before the status response");
    }
}

/// A remote configuration push (`update-configuration`), which a connector with local ingress only acknowledges.
pub struct ConfigurationPush {
    request: Request<RecvStream>,
    respond: SendResponse<Bytes>,
}

/// The body `{version, config}` of a push.
#[derive(Deserialize)]
struct ConfigurationUpdate {
    version: i32,
    config: Box<serde_json::value::RawValue>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigurationAck {
    last_applied_version: i32,
    err: Option<String>,
}

impl ConfigurationPush {
    /// Acknowledges the push without applying it: ingress is always defined locally by the connector.
    ///
    /// # Panics
    ///
    /// Only if the acknowledgement stops being plain serializable data.
    pub async fn acknowledge(self) {
        let Self { request, mut respond } = self;
        let body = match Limited::new(EdgeBody::new(request.into_body()), MAX_CONFIGURATION_BYTES).collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(err) => {
                warn!(%err, "could not read a configuration push");
                return refuse(respond, StatusCode::BAD_REQUEST);
            }
        };
        let update: ConfigurationUpdate = match serde_json::from_slice(&body) {
            Ok(update) => update,
            Err(err) => {
                warn!(%err, "malformed configuration push");
                return refuse(respond, StatusCode::BAD_REQUEST);
            }
        };
        debug!(version = update.version, config = %update.config, "edge pushed a remote configuration; local ingress stays authoritative");
        let ack = serde_json::to_vec(&ConfigurationAck { last_applied_version: update.version, err: None })
            .expect("invariant: the acknowledgement is plain serializable data");
        let mut head = Response::new(());
        head.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let result = respond.send_response(head, false).and_then(|mut send| send.send_data(Bytes::from(ack), true));
        if let Err(err) = result {
            debug!(%err, "edge left before the configuration acknowledgement");
        }
    }
}

#[cfg(test)]
#[path = "http2_tests.rs"]
mod tests;
