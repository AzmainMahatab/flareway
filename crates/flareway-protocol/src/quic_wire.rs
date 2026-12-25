//! Cloudflare's QUIC stream preambles and bounded Cap'n Proto metadata (not HTTP/3).

use capnp::message::{Builder, Reader, ReaderOptions};
use capnp::serialize::OwnedSegments;
use flareway_proto::quic_metadata_protocol_capnp::{ConnectionType, connect_request, connect_response};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::ProtocolError;
use crate::request::Exchange;
pub use crate::rpc::serve_configuration;

pub const DATA_SIGNATURE: [u8; 6] = [0x0a, 0x36, 0xcd, 0x12, 0xa1, 0x3e];
pub const RPC_SIGNATURE: [u8; 6] = [0x52, 0xbb, 0x82, 0x5c, 0xdb, 0x65];
const VERSION: &[u8; 2] = b"01";
// Why: matches capnp's segment-table limit; metadata gets a stricter 1 MiB allocation/traversal budget.
const MAX_SEGMENTS: usize = 512;
const MAX_METADATA_BYTES: usize = 1 << 20;
const WORD_BYTES: usize = 8;

pub enum StreamKind {
    Data,
    Rpc,
}

pub enum Connect {
    Http {
        exchange: Exchange,
        request: Box<Request<()>>,
    },
    /// A TCP flow from the account's private network, such as a Workers VPC binding.
    Tcp,
}

pub async fn stream_kind(reader: &mut (impl AsyncRead + Unpin)) -> Result<StreamKind, ProtocolError> {
    let mut signature = [0; 6];
    reader.read_exact(&mut signature).await?;
    match signature {
        DATA_SIGNATURE => Ok(StreamKind::Data),
        RPC_SIGNATURE => Ok(StreamKind::Rpc),
        _ => Err(ProtocolError::QuicProtocol("unknown stream signature")),
    }
}

pub async fn read_connect(reader: &mut (impl AsyncRead + Unpin)) -> Result<Connect, ProtocolError> {
    let mut version = [0; 2];
    reader.read_exact(&mut version).await?;
    if &version != VERSION {
        return Err(ProtocolError::QuicProtocol("unsupported metadata version"));
    }
    let message = read_metadata(reader).await?;
    parse_connect(message.get_root()?)
}

async fn read_metadata(reader: &mut (impl AsyncRead + Unpin)) -> Result<Reader<OwnedSegments>, ProtocolError> {
    let count = reader.read_u32_le().await?;
    let segments = usize::try_from(count)
        .map_err(|_| ProtocolError::QuicProtocol("segment count overflow"))?
        .checked_add(1)
        .ok_or(ProtocolError::QuicProtocol("segment count overflow"))?;
    if segments > MAX_SEGMENTS {
        return Err(ProtocolError::QuicProtocol("metadata segment table too large"));
    }
    let table_bytes = (1 + segments).next_multiple_of(2) * 4;
    let mut bytes = vec![0; table_bytes];
    bytes[..4].copy_from_slice(&count.to_le_bytes());
    reader.read_exact(&mut bytes[4..]).await?;
    let mut payload_bytes = 0usize;
    for size in bytes[4..4 + segments * 4].as_chunks::<4>().0 {
        let words = usize::try_from(u32::from_le_bytes(*size))
            .map_err(|_| ProtocolError::QuicProtocol("metadata size overflow"))?;
        payload_bytes = words
            .checked_mul(WORD_BYTES)
            .and_then(|size| payload_bytes.checked_add(size))
            .ok_or(ProtocolError::QuicProtocol("metadata size overflow"))?;
        if payload_bytes > MAX_METADATA_BYTES - table_bytes {
            return Err(ProtocolError::QuicProtocol("metadata exceeds 1 MiB"));
        }
    }
    bytes.resize(table_bytes + payload_bytes, 0);
    reader.read_exact(&mut bytes[table_bytes..]).await?;
    let mut options = ReaderOptions::new();
    options.traversal_limit_in_words(Some(MAX_METADATA_BYTES / WORD_BYTES));
    Ok(capnp::serialize::read_message(&bytes[..], options)?)
}

fn parse_connect(root: connect_request::Reader<'_>) -> Result<Connect, ProtocolError> {
    let exchange = match root.get_type().map_err(capnp::Error::from)? {
        ConnectionType::Http => Exchange::Http,
        ConnectionType::Websocket => Exchange::WebSocket,
        ConnectionType::Tcp => return Ok(Connect::Tcp),
    };
    let destination: Uri =
        root.get_dest()?.to_str()?.parse().map_err(|_| ProtocolError::QuicProtocol("invalid request destination"))?;
    if !matches!(destination.scheme_str(), Some("http" | "https")) || destination.authority().is_none() {
        return Err(ProtocolError::QuicProtocol("request destination must be an absolute HTTP URL"));
    }
    let mut method = None;
    let mut host = None;
    let mut headers = HeaderMap::new();
    for entry in root.get_metadata()? {
        let key = entry.get_key()?.to_str()?;
        let value = entry.get_val()?;
        match key {
            "HttpMethod" => set_once(&mut method, value.to_str()?)?,
            "HttpHost" => set_once(&mut host, value.to_str()?)?,
            _ => {
                if let Some(name) = key.strip_prefix("HttpHeader:") {
                    let name = header::HeaderName::from_bytes(name.as_bytes())
                        .map_err(|_| ProtocolError::QuicProtocol("invalid HTTP header name"))?;
                    let value = HeaderValue::from_bytes(value.as_bytes())
                        .map_err(|_| ProtocolError::QuicProtocol("invalid HTTP header value"))?;
                    headers.append(name, value);
                }
            }
        }
    }
    let method = Method::from_bytes(method.ok_or(ProtocolError::QuicProtocol("missing HttpMethod"))?.as_bytes())
        .map_err(|_| ProtocolError::QuicProtocol("invalid HTTP method"))?;
    let host: http::uri::Authority = host
        .ok_or(ProtocolError::QuicProtocol("missing HttpHost"))?
        .parse()
        .map_err(|_| ProtocolError::QuicProtocol("invalid HTTP host"))?;
    let host_url =
        url::Url::parse(&format!("https://{host}")).map_err(|_| ProtocolError::QuicProtocol("invalid HTTP host"))?;
    if !host_url.username().is_empty() || host_url.password().is_some() {
        return Err(ProtocolError::QuicProtocol("HTTP host contains user information"));
    }
    validate_content_length(&headers)?;
    headers.insert(
        header::HOST,
        HeaderValue::from_str(host.as_str()).map_err(|_| ProtocolError::QuicProtocol("invalid HTTP host header"))?,
    );
    // Why: Hyper constructs transfer framing for the local connection; it cannot reuse the eyeball's framing.
    headers.remove(header::TRANSFER_ENCODING);
    let mut request = Request::new(());
    *request.method_mut() = method;
    *request.uri_mut() = destination;
    *request.headers_mut() = headers;
    Ok(Connect::Http { exchange, request: Box::new(request) })
}

fn set_once<'a>(field: &mut Option<&'a str>, value: &'a str) -> Result<(), ProtocolError> {
    if field.replace(value).is_some() {
        return Err(ProtocolError::QuicProtocol("duplicate request metadata field"));
    }
    Ok(())
}

fn validate_content_length(headers: &HeaderMap) -> Result<(), ProtocolError> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(length) = values.next() else { return Ok(()) };
    let decimal = !length.as_bytes().is_empty() && length.as_bytes().iter().all(u8::is_ascii_digit);
    if values.next().is_some()
        || !decimal
        || length.to_str().ok().and_then(|length| length.parse::<u64>().ok()).is_none()
    {
        return Err(ProtocolError::QuicProtocol("invalid Content-Length"));
    }
    Ok(())
}

pub fn response(status: StatusCode, headers: &HeaderMap) -> Result<Vec<u8>, ProtocolError> {
    let mut message = Builder::new_default();
    let mut root = message.init_root::<connect_response::Builder<'_>>();
    root.set_error("");
    let count =
        u32::try_from(headers.len() + 1).map_err(|_| ProtocolError::QuicProtocol("too many response headers"))?;
    let mut metadata = root.init_metadata(count);
    {
        let mut entry = metadata.reborrow().get(0);
        entry.set_key("HttpStatus");
        entry.set_val(status.as_str());
    }
    for ((name, value), index) in headers.iter().zip(1..count) {
        let mut entry = metadata.reborrow().get(index);
        entry.set_key(format!("HttpHeader:{name}").as_str());
        // Why: cloudflared stores HTTP values in Text as raw Go string bytes; preserve HTTP obs-text too.
        entry.set_val(capnp::text::Reader(value.as_bytes()));
    }
    encode_response(&message)
}

/// Accepts a [`Connect::Tcp`] stream; its raw bytes follow in both directions.
pub fn accept_tcp() -> Result<Vec<u8>, ProtocolError> {
    let mut message = Builder::new_default();
    let mut root = message.init_root::<connect_response::Builder<'_>>();
    root.set_error("");
    root.init_metadata(0);
    encode_response(&message)
}

fn encode_response(message: &Builder<capnp::message::HeapAllocator>) -> Result<Vec<u8>, ProtocolError> {
    let payload = capnp::serialize::write_message_to_words(message);
    if payload.len() > MAX_METADATA_BYTES {
        return Err(ProtocolError::QuicProtocol("response metadata exceeds 1 MiB"));
    }
    let mut bytes = Vec::with_capacity(DATA_SIGNATURE.len() + VERSION.len() + payload.len());
    bytes.extend_from_slice(&DATA_SIGNATURE);
    bytes.extend_from_slice(VERSION);
    bytes.extend_from_slice(&payload);
    Ok(bytes)
}

#[cfg(test)]
#[path = "quic_wire_tests.rs"]
mod tests;
