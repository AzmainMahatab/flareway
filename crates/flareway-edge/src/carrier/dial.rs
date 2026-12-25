//! Opening a WebSocket to a relay, and the link that carries a carrier session through a Durable Object.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flareway_auth::carrier::{normalize_host_port, sign_pop_header};
use flareway_auth::{AuthError, CARRIER_POP_HEADER, CARRIER_TOKEN_HEADER, LINK_HEADER, TCP_SECRET_HEADER};
use flareway_link::{Dial, DialError, LinkStream};
use http::uri::PathAndQuery;
use http::{HeaderMap, HeaderName, HeaderValue, Uri, header};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::ProtocolError;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{self, handshake};
use tokio_util::either::Either;

use super::{CarrierAuth, CarrierError};
use crate::tls::crypto_provider;

const HTTPS_PORT: u16 = 443;
/// Asks a relay for a link instead of a socket of its own.
const NEW_LINK: HeaderValue = HeaderValue::from_static("new");
const LINK_PATH: &str = "/.flareway/link";
// Why: the relay offers a link as long as it believes in the connector's socket, which it does for a while after the
// connector's machine died. A living connector answers within a few round trips, or after one lost connection.
const CONNECTOR_ANSWER_LIMIT: Duration = Duration::from_secs(30);

/// What carries a client's carrier WebSocket: a connection to the relay, or a link that outlives such connections.
pub type CarrierTransport = Either<TlsStream<TcpStream>, LinkStream>;

/// Connected TLS-backed client carrier WebSocket stream.
pub type CarrierSocket = WebSocketStream<CarrierTransport>;

/// A WebSocket that a relay accepted, with the headers it answered.
pub(crate) struct Accepted {
    pub(crate) socket: CarrierSocket,
    pub(crate) headers: HeaderMap,
    pub(crate) peer: SocketAddr,
}

/// Opens a WebSocket to an `https://` URL.
pub(crate) async fn open_websocket(
    url: &Uri,
    headers: HeaderMap,
    tls: Arc<ClientConfig>,
) -> Result<Accepted, CarrierError> {
    let invalid = || CarrierError::InvalidUrl(url.to_string());
    let request = upgrade_request(url, headers)?;
    let host = url.host().ok_or_else(invalid)?;
    let port = url.port_u16().unwrap_or(HTTPS_PORT);
    let server_name = ServerName::try_from(host.to_owned()).map_err(|_| invalid())?;

    let tcp = TcpStream::connect((host, port)).await?;
    tcp.set_nodelay(true)?;
    let peer = tcp.peer_addr()?;
    let tls = TlsConnector::from(tls).connect(server_name, tcp).await?;
    let (socket, response) = upgrade(request, Either::Left(tls)).await?;
    Ok(Accepted { socket, headers: response.into_parts().0.headers, peer })
}

/// Opens a carrier WebSocket, inside a link if the relay offers one.
pub(crate) async fn connect_with_tls(
    url: &Uri,
    auth: &CarrierAuth,
    subprotocol: Option<&str>,
    tls: Arc<ClientConfig>,
) -> Result<CarrierSocket, CarrierError> {
    let mut headers = carrier_headers(url, auth, subprotocol, unix_seconds()?)?;
    headers.insert(LINK_HEADER, NEW_LINK);
    let Accepted { socket, headers: answered, .. } = open_websocket(url, headers, Arc::clone(&tls)).await?;
    let Some(ticket) = answered.get(LINK_HEADER) else {
        return Ok(socket);
    };
    let mut ticket = ticket.clone();
    ticket.set_sensitive(true);
    let link = LinkStream::start(Some(socket), RedialLink { url: at_path(url, LINK_PATH)?, ticket, tls });
    // Why new headers: a signed proof of possession is accepted once, and the relay has seen the first.
    let headers = carrier_headers(url, auth, subprotocol, unix_seconds()?)?;
    let request = upgrade_request(url, headers)?;
    let (socket, _) = tokio::time::timeout(CONNECTOR_ANSWER_LIMIT, upgrade(request, Either::Right(link)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the relay is up, but its connector did not answer"))??;
    Ok(socket)
}

/// Performs the WebSocket handshake, which fails unless the answer agrees to an offered subprotocol.
async fn upgrade(
    request: handshake::client::Request,
    transport: CarrierTransport,
) -> Result<(CarrierSocket, handshake::client::Response), CarrierError> {
    // Why: the relay passes a message on in one frame, and a larger one would end everything on the connection. Frames get
    // the limit that whole messages have.
    let whole = WebSocketConfig::default().max_message_size;
    let config = WebSocketConfig::default().max_frame_size(whole);
    tokio_tungstenite::client_async_with_config(request, transport, Some(config)).await.map_err(|err| match err {
        // Why: the only subprotocol a client offers is the encrypted one.
        tungstenite::Error::Protocol(ProtocolError::SecWebSocketSubProtocolError(_)) => {
            CarrierError::E2e("server did not negotiate E2E encryption on this route")
        }
        err => err.into(),
    })
}

/// Dials a client's end of a link again.
struct RedialLink {
    url: Uri,
    ticket: HeaderValue,
    tls: Arc<ClientConfig>,
}

impl Dial for RedialLink {
    type Transport = CarrierTransport;

    async fn dial(&mut self) -> Result<CarrierSocket, DialError> {
        let headers = HeaderMap::from_iter([(HeaderName::from_static(LINK_HEADER), self.ticket.clone())]);
        match open_websocket(&self.url, headers, Arc::clone(&self.tls)).await {
            Ok(accepted) => Ok(accepted.socket),
            Err(err) if err.is_auth_rejected() => Err(DialError::Refused(Box::new(err))),
            Err(err) => Err(DialError::Unreachable(Box::new(err))),
        }
    }
}

/// `path` on the server of `url`.
pub(crate) fn at_path(url: &Uri, path: &str) -> Result<Uri, CarrierError> {
    let mut parts = url.clone().into_parts();
    parts.path_and_query = Some(PathAndQuery::try_from(path).map_err(|_| CarrierError::InvalidUrl(path.to_owned()))?);
    Uri::from_parts(parts).map_err(|_| CarrierError::InvalidUrl(url.to_string()))
}

fn unix_seconds() -> Result<u64, CarrierError> {
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| io::Error::other("system clock predates the Unix epoch"))?;
    Ok(since_epoch.as_secs())
}

/// The client's credential for `url` and the subprotocol it offers.
pub(super) fn carrier_headers(
    url: &Uri,
    auth: &CarrierAuth,
    subprotocol: Option<&str>,
    unix_secs: u64,
) -> Result<HeaderMap, CarrierError> {
    let credential = match auth {
        CarrierAuth::None => None,
        CarrierAuth::SharedSecret(secret) => Some((TCP_SECRET_HEADER, secret.expose().to_owned())),
        CarrierAuth::Token(token) => Some((CARRIER_TOKEN_HEADER, token.expose().to_owned())),
        CarrierAuth::SigningKey(key) => {
            let host = url.host().ok_or_else(|| CarrierError::InvalidUrl(url.to_string()))?;
            let host = normalize_host_port(host, url.port_u16())?;
            Some((CARRIER_POP_HEADER, sign_pop_header(key, &host, url.path(), unix_secs)?))
        }
    };
    let mut headers = HeaderMap::new();
    if let Some((name, value)) = credential {
        let mut value = HeaderValue::from_str(&value).map_err(|_| AuthError::Invalid("invalid credential header"))?;
        value.set_sensitive(true);
        headers.insert(name, value);
    }
    if let Some(subprotocol) = subprotocol {
        let value =
            HeaderValue::from_str(subprotocol).map_err(|_| CarrierError::E2e("invalid WebSocket subprotocol"))?;
        headers.insert(header::SEC_WEBSOCKET_PROTOCOL, value);
    }
    Ok(headers)
}

fn upgrade_request(url: &Uri, headers: HeaderMap) -> Result<handshake::client::Request, CarrierError> {
    let invalid = || CarrierError::InvalidUrl(url.to_string());
    if url.scheme_str() != Some("https") {
        return Err(invalid());
    }
    let url = Uri::builder()
        .scheme("wss")
        .authority(url.authority().ok_or_else(invalid)?.clone())
        .path_and_query(url.path_and_query().map_or("/", PathAndQuery::as_str))
        .build()
        .map_err(|_| invalid())?;
    let mut request = url.into_client_request()?;
    request.headers_mut().extend(headers);
    Ok(request)
}

pub(crate) fn public_tls_config() -> Arc<ClientConfig> {
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let config = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("invariant: the crypto backend supports default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

#[cfg(test)]
mod tests {
    use flareway_auth::Secret;
    use flareway_auth::carrier::{CarrierSigningKey, CarrierToken};

    use super::*;

    #[test]
    fn credentials_travel_only_in_sensitive_headers_with_fresh_pop_nonces() {
        let url: Uri = "https://relay.example/.flareway/ssh".parse().expect("URL");
        let headers = |auth: &CarrierAuth, subprotocol| carrier_headers(&url, auth, subprotocol, 500).expect("headers");

        let secret = Secret::random().expect("secret");
        let with_secret = headers(&CarrierAuth::SharedSecret(secret.clone()), None);
        assert_eq!(with_secret[TCP_SECRET_HEADER].to_str().expect("header"), secret.expose());
        assert!(with_secret[TCP_SECRET_HEADER].is_sensitive());
        assert!(!with_secret.contains_key(header::SEC_WEBSOCKET_PROTOCOL));
        assert!(!format!("{with_secret:?}").contains(secret.expose()));

        let token: CarrierToken = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.c2ln".parse().expect("token");
        let with_token = headers(&CarrierAuth::Token(token.clone()), Some("flareway-e2e-noise-nk-v1"));
        assert_eq!(with_token[CARRIER_TOKEN_HEADER].to_str().expect("header"), token.expose());
        assert!(with_token[CARRIER_TOKEN_HEADER].is_sensitive());
        assert_eq!(with_token[header::SEC_WEBSOCKET_PROTOCOL], "flareway-e2e-noise-nk-v1");
        assert!(!format!("{with_token:?}").contains(token.expose()));

        let key = CarrierAuth::SigningKey(Arc::new(CarrierSigningKey::generate().expect("key")));
        let (first, second) = (headers(&key, None), headers(&key, None));
        assert!(first[CARRIER_POP_HEADER].is_sensitive());
        assert_ne!(first[CARRIER_POP_HEADER], second[CARRIER_POP_HEADER], "each handshake mints a fresh nonce");
        assert!(!format!("{key:?}").contains("BEGIN"));
    }

    #[test]
    fn another_path_keeps_the_server_and_drops_the_query() {
        let url: Uri = "https://relay.example:8443/.flareway/ssh?x=1".parse().expect("URL");
        assert_eq!(at_path(&url, LINK_PATH).expect("URL"), "https://relay.example:8443/.flareway/link");
    }
}
