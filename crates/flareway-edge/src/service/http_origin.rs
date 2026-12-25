use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use flareway_auth::{AuthError, STRIPPED_ORIGIN_HEADERS, cookies};
use http::uri::{Authority, PathAndQuery};
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri, header, request};
use http_body_util::{BodyExt, Either, Empty};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_util::task::AbortOnDropHandle;
use tower_service::Service as TowerService;
use tracing::{debug, warn};

use super::{CONNECT_TIMEOUT, EdgeRequest, Exchange, respond_with_status};
use crate::EdgeError;
use crate::ingress::PathPrefix;
use crate::transport::{EdgeBody, EdgeResponder, duplex};
use flareway_protocol::request::INTERNAL_UPGRADE;

type OriginBody = Either<EdgeBody, Empty<Bytes>>;
const FORWARDED_PREFIX_HEADER: header::HeaderName = header::HeaderName::from_static("x-forwarded-prefix");

/// TLS settings for a local `https://` origin.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OriginTlsConfig {
    /// Disable TLS certificate verification (explicit opt-in for self-signed local dev certificates).
    pub no_tls_verify: bool,
    /// Override TLS SNI server name (defaults to the origin authority's host).
    pub server_name: Option<String>,
    /// Custom PEM CA certificate bundle to trust instead of the OS root store (on Android, the public web roots).
    pub ca_pem: Option<Vec<u8>>,
}

/// Validates a TLS server name (DNS hostname or IP literal) for an HTTPS origin SNI override.
pub fn validate_origin_server_name(input: &str) -> Result<(), EdgeError> {
    let raw = input.trim_start_matches('[').trim_end_matches(']');
    if raw.is_empty() {
        return Err(EdgeError::InvalidConfig("HTTPS origin server name must not be empty"));
    }
    ServerName::try_from(raw.to_owned())
        .map(|_| ())
        .map_err(|_| EdgeError::InvalidConfig("HTTPS origin server name is not a valid DNS name or IP address"))
}

/// Optional settings for [`HttpOrigin`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpOriginOptions {
    pub strip_prefix: Option<PathPrefix>,
    pub host_header: Option<HeaderValue>,
    pub tls: Option<OriginTlsConfig>,
}

/// A local HTTP, HTTPS, or Unix domain socket server, reached over HTTP/1.1 (with WebSocket upgrade pass-through).
#[derive(Clone)]
pub struct HttpOrigin {
    authority: Authority,
    unix_path: Option<PathBuf>,
    is_https: bool,
    strip_prefix: Option<PathPrefix>,
    host_header: Option<HeaderValue>,
    connector: OriginConnector,
    client: Client<OriginConnector, OriginBody>,
}

impl std::fmt::Debug for HttpOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpOrigin")
            .field("authority", &self.authority)
            .field("unix_path", &self.unix_path)
            .field("is_https", &self.is_https)
            .field("strip_prefix", &self.strip_prefix)
            .field("host_header", &self.host_header)
            .finish_non_exhaustive()
    }
}

impl HttpOrigin {
    #[must_use]
    pub fn new(authority: Authority) -> Self {
        let connector = OriginConnector::tcp_plain();
        let client = Client::builder(TokioExecutor::new()).build(connector.clone());
        Self { authority, unix_path: None, is_https: false, strip_prefix: None, host_header: None, connector, client }
    }

    pub fn with_options(authority: Authority, options: HttpOriginOptions) -> Result<Self, EdgeError> {
        let strip_prefix = options.strip_prefix.filter(|prefix| !prefix.is_root());
        let (is_https, connector) = match options.tls {
            None => (false, OriginConnector::tcp_plain()),
            Some(tls) => (true, OriginConnector::tcp_https(&authority, &tls)?),
        };
        let client = Client::builder(TokioExecutor::new()).build(connector.clone());
        let host_header = options.host_header;
        Ok(Self { authority, unix_path: None, is_https, strip_prefix, host_header, connector, client })
    }

    // Why: the Unix implementation consumes both arguments by value; non-Unix builds return an unsupported-platform error.
    #[cfg_attr(not(unix), allow(clippy::needless_pass_by_value))]
    pub fn with_unix_options(socket_path: PathBuf, options: HttpOriginOptions) -> Result<Self, EdgeError> {
        if socket_path.as_os_str().is_empty() {
            return Err(EdgeError::InvalidConfig("Unix domain socket origin path must not be empty"));
        }
        #[cfg(not(unix))]
        {
            let _ = options;
            Err(EdgeError::InvalidConfig("Unix domain socket origins are only supported on Unix (Linux/macOS)"))
        }
        #[cfg(unix)]
        {
            let strip_prefix = options.strip_prefix.filter(|prefix| !prefix.is_root());
            let (is_https, connector) = match options.tls {
                None => (false, OriginConnector::unix_plain(socket_path.clone())),
                Some(tls) => (true, OriginConnector::unix_tls(socket_path.clone(), &tls)?),
            };
            let client = Client::builder(TokioExecutor::new()).build(connector.clone());
            Ok(Self {
                // Why: Hyper requires a syntactically valid URI authority for its internal pool; each HttpOrigin
                // owns a dedicated Client, and origin_request sets the wire Host header from the eyeball or host_header.
                authority: Authority::from_static("localhost"),
                unix_path: Some(socket_path),
                is_https,
                strip_prefix,
                host_header: options.host_header,
                connector,
                client,
            })
        }
    }

    #[must_use]
    pub fn with_strip_prefix(mut self, prefix: PathPrefix) -> Self {
        self.strip_prefix = (!prefix.is_root()).then_some(prefix);
        self
    }

    #[must_use]
    pub fn strip_prefix(&self) -> Option<&PathPrefix> {
        self.strip_prefix.as_ref()
    }

    #[must_use]
    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    #[must_use]
    pub fn unix_path(&self) -> Option<&Path> {
        self.unix_path.as_deref()
    }

    #[must_use]
    pub fn is_https(&self) -> bool {
        self.is_https
    }

    #[must_use]
    pub fn host_header(&self) -> Option<&HeaderValue> {
        self.host_header.as_ref()
    }

    fn display_target(&self) -> String {
        if let Some(path) = &self.unix_path {
            let scheme = if self.is_https { "unix+tls" } else { "unix" };
            return format!("{scheme}:{}", path.display());
        }
        if self.is_https { format!("https://{}", self.authority) } else { self.authority.to_string() }
    }

    pub(super) async fn serve(&self, req: EdgeRequest) {
        let (parts, recv) = req.request.into_parts();
        match req.exchange {
            Exchange::Http => self.proxy_http(&parts, recv, req.respond).await,
            Exchange::WebSocket => self.proxy_websocket(&parts, recv, req.respond).await,
        }
    }

    async fn proxy_http(&self, parts: &request::Parts, recv: EdgeBody, respond: EdgeResponder) {
        let has_upload =
            !hyper::body::Body::is_end_stream(&recv) && !matches!(parts.method, Method::GET | Method::HEAD);
        let request = match self.origin_request(parts, Either::Left(recv), Exchange::Http) {
            Ok(request) => request,
            Err(err) => return refuse_invalid_request(respond, &err).await,
        };
        if has_upload {
            return self.proxy_upload(request, respond).await;
        }
        let Some(response) = self.round_trip(request).await else {
            return respond_with_status(respond, StatusCode::BAD_GATEWAY).await;
        };
        forward_response(response, respond).await;
    }

    /// Sends a request with a body on a connection of its own, which closes if the eyeball leaves.
    ///
    /// Why not from the pool: a pooled connection has a task of its own. While the origin does not read, that task waits
    /// to write and does not notice that the request was given up, so the origin would keep an upload that nobody waits for.
    async fn proxy_upload(&self, request: Request<OriginBody>, respond: EdgeResponder) {
        let (response, connection) = match self.send_upload(request).await {
            Ok(sent) => sent,
            Err(err) => {
                warn!(%err, origin = %self.display_target(), "origin unreachable");
                return respond_with_status(respond, StatusCode::BAD_GATEWAY).await;
            }
        };
        if forward_response(response, respond).await {
            // Why: the origin may answer first and read the rest of the upload afterwards.
            connection.detach();
        }
    }

    async fn send_upload(
        &self,
        mut request: Request<OriginBody>,
    ) -> Result<(Response<Incoming>, AbortOnDropHandle<()>), Box<dyn std::error::Error + Send + Sync>> {
        let stream = self.connector.clone().call(request.uri().clone()).await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(stream).await?;
        let connection = AbortOnDropHandle::new(tokio::spawn(async move {
            if let Err(err) = connection.await {
                debug!(%err, "an upload's connection to the origin ended");
            }
        }));
        // Why: an origin expects only the path here, and the host in its header.
        let host = HeaderValue::from_str(self.authority.as_str())?;
        request.headers_mut().entry(header::HOST).or_insert(host);
        let path = request.uri().path_and_query().cloned().unwrap_or_else(|| PathAndQuery::from_static("/"));
        *request.uri_mut() = path.into();
        Ok((sender.send_request(request).await?, connection))
    }

    async fn proxy_websocket(&self, parts: &request::Parts, recv: EdgeBody, respond: EdgeResponder) {
        let request = match self.origin_request(parts, Either::Right(Empty::new()), Exchange::WebSocket) {
            Ok(request) => request,
            Err(err) => return refuse_invalid_request(respond, &err).await,
        };
        let Some(mut response) = self.round_trip(request).await else {
            return respond_with_status(respond, StatusCode::BAD_GATEWAY).await;
        };
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            forward_response(response, respond).await;
            return;
        }
        let send = match respond.send_origin(response.status(), response.headers(), false).await {
            Ok(send) => send,
            Err(err) => return debug!(%err, "eyeball left before the WebSocket upgrade"),
        };
        let upgraded = match hyper::upgrade::on(&mut response).await {
            Ok(upgraded) => upgraded,
            Err(err) => {
                return warn!(%err, origin = %self.display_target(), "origin WebSocket upgrade failed");
            }
        };
        let mut origin = TokioIo::new(upgraded);
        let mut eyeball = duplex(recv, send);
        if let Err(err) = tokio::io::copy_bidirectional(&mut eyeball, &mut origin).await {
            debug!(%err, "WebSocket relay ended with an error");
        }
    }

    async fn round_trip(&self, request: Request<OriginBody>) -> Option<Response<Incoming>> {
        match self.client.request(request).await {
            Ok(response) => Some(response),
            Err(err) => {
                warn!(%err, origin = %self.display_target(), "origin unreachable");
                None
            }
        }
    }

    fn origin_request(
        &self,
        parts: &request::Parts,
        body: OriginBody,
        exchange: Exchange,
    ) -> Result<Request<OriginBody>, AuthError> {
        let path = rewrite_path_and_query(parts.uri.path_and_query(), self.strip_prefix.as_ref())?;
        let uri = Uri::builder()
            .scheme(if self.is_https { "https" } else { "http" })
            .authority(self.authority.clone())
            .path_and_query(path)
            .build()
            .map_err(|_| AuthError::Invalid("invalid origin request URI"))?;
        let mut request = Request::new(body);
        *request.method_mut() = parts.method.clone();
        *request.uri_mut() = uri;
        let headers = request.headers_mut();
        headers.clone_from(&parts.headers);
        headers.remove(INTERNAL_UPGRADE);
        // Why: cookies and previous relay bindings or carrier identity claims can outlive a switch back to public mode.
        for name in STRIPPED_ORIGIN_HEADERS {
            headers.remove(*name);
        }
        cookies::strip_authentication(headers)?;
        if let Some(prefix) = &self.strip_prefix {
            headers.insert(
                FORWARDED_PREFIX_HEADER,
                HeaderValue::from_str(prefix.as_str()).expect("invariant: PathPrefix contains only visible ASCII"),
            );
        }
        // Why: by default the origin sees the public hostname the eyeball asked for; an explicit host_header
        // overrides it for local dev servers with strict Host allowlists (e.g. Vite, Django, Rails).
        if let Some(host_override) = &self.host_header {
            headers.insert(header::HOST, host_override.clone());
        } else if let Some(host) = parts.uri.authority().and_then(|a| HeaderValue::from_str(a.as_str()).ok()) {
            headers.entry(header::HOST).or_insert(host);
        }
        if exchange == Exchange::WebSocket {
            headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
            headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
            headers.insert(header::SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
        }
        Ok(request)
    }
}

fn is_dot_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    let mut dots = 0u8;
    let mut i = 0;
    while i < bytes.len() {
        if i + 2 < bytes.len() && bytes[i] == b'%' && bytes[i + 1] == b'2' && bytes[i + 2].eq_ignore_ascii_case(&b'e') {
            i += 3;
        } else if bytes[i] == b'.' {
            i += 1;
        } else {
            return false;
        }
        dots += 1;
        if dots > 2 {
            return false;
        }
    }
    matches!(dots, 1 | 2)
}

fn has_dot_segment(path: &str) -> bool {
    path.split('/').any(is_dot_segment)
}

fn rewrite_path_and_query(
    path_and_query: Option<&PathAndQuery>,
    strip_prefix: Option<&PathPrefix>,
) -> Result<PathAndQuery, AuthError> {
    let Some(prefix) = strip_prefix else {
        return Ok(path_and_query.cloned().unwrap_or_else(|| PathAndQuery::from_static("/")));
    };
    let raw_path = path_and_query.map_or("/", PathAndQuery::path);
    if has_dot_segment(raw_path) {
        return Err(AuthError::Invalid("request path cannot contain dot segments on a stripped HTTP route"));
    }
    let rest = raw_path
        .strip_prefix(prefix.as_str())
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
        .ok_or(AuthError::Invalid("request path does not match stripped HTTP prefix"))?;
    let rewritten_path = if rest.is_empty() { "/" } else { rest };
    let target = match path_and_query.and_then(PathAndQuery::query) {
        Some(query) => format!("{rewritten_path}?{query}"),
        None => rewritten_path.to_owned(),
    };
    PathAndQuery::try_from(target).map_err(|_| AuthError::Invalid("invalid rewritten HTTP path"))
}

async fn refuse_invalid_request(respond: EdgeResponder, error: &AuthError) {
    debug!(%error, "invalid HTTP origin request");
    respond_with_status(respond, StatusCode::BAD_REQUEST).await;
}

/// Passes an origin's answer on, and returns whether the eyeball got all of it.
async fn forward_response(response: Response<Incoming>, respond: EdgeResponder) -> bool {
    let (parts, mut body) = response.into_parts();
    let empty = hyper::body::Body::is_end_stream(&body);
    let mut writer = match respond.send_origin(parts.status, &parts.headers, empty).await {
        Ok(send) => send,
        Err(err) => {
            debug!(%err, "eyeball left before the response head");
            return false;
        }
    };
    if empty {
        return true;
    }
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(frame) => frame,
            Err(err) => {
                debug!(%err, "origin response body failed");
                return false;
            }
        };
        let outcome = match frame.into_data() {
            Ok(data) => writer.send_bytes(data).await,
            Err(frame) => match frame.into_trailers() {
                Ok(trailers) => return is_sent(writer.send_trailers(trailers).await),
                Err(_) => Ok(()),
            },
        };
        if let Err(err) = outcome {
            debug!(%err, "eyeball left during the response body");
            return false;
        }
    }
    is_sent(writer.shutdown().await)
}

fn is_sent(result: io::Result<()>) -> bool {
    result.inspect_err(|err| debug!(%err, "could not finish the response stream")).is_ok()
}

#[derive(Clone)]
enum OriginDial {
    TcpPlain,
    TcpTls {
        connector: TlsConnector,
        server_name: ServerName<'static>,
    },
    #[cfg(unix)]
    UnixPlain {
        path: Arc<PathBuf>,
    },
    #[cfg(unix)]
    UnixTls {
        path: Arc<PathBuf>,
        connector: TlsConnector,
        server_name: ServerName<'static>,
    },
}

#[derive(Clone)]
struct OriginConnector {
    dial: OriginDial,
}

impl OriginConnector {
    fn tcp_plain() -> Self {
        Self { dial: OriginDial::TcpPlain }
    }

    fn tcp_https(authority: &Authority, tls: &OriginTlsConfig) -> Result<Self, EdgeError> {
        let server_name = resolve_origin_server_name(tls.server_name.as_deref(), authority.host())?;
        let config = build_origin_tls_config(tls)?;
        Ok(Self { dial: OriginDial::TcpTls { connector: TlsConnector::from(Arc::new(config)), server_name } })
    }

    #[cfg(unix)]
    fn unix_plain(path: PathBuf) -> Self {
        Self { dial: OriginDial::UnixPlain { path: Arc::new(path) } }
    }

    #[cfg(unix)]
    fn unix_tls(path: PathBuf, tls: &OriginTlsConfig) -> Result<Self, EdgeError> {
        let server_name = resolve_origin_server_name(tls.server_name.as_deref(), "localhost")?;
        let config = build_origin_tls_config(tls)?;
        Ok(Self {
            dial: OriginDial::UnixTls {
                path: Arc::new(path),
                connector: TlsConnector::from(Arc::new(config)),
                server_name,
            },
        })
    }
}

fn resolve_origin_server_name(
    override_name: Option<&str>,
    fallback_host: &str,
) -> Result<ServerName<'static>, EdgeError> {
    if let Some(name) = override_name {
        let raw = name.trim_start_matches('[').trim_end_matches(']');
        ServerName::try_from(raw.to_owned())
            .map_err(|_| EdgeError::InvalidConfig("HTTPS origin server name is not a valid DNS name or IP address"))
    } else {
        let raw_host = fallback_host.trim_start_matches('[').trim_end_matches(']');
        ServerName::try_from(raw_host.to_owned())
            .map_err(|_| EdgeError::InvalidConfig("HTTPS origin host is not a valid TLS server name"))
    }
}

fn build_origin_tls_config(tls: &OriginTlsConfig) -> Result<ClientConfig, EdgeError> {
    if tls.no_tls_verify && tls.ca_pem.is_some() {
        return Err(EdgeError::InvalidConfig("no_tls_verify and ca_pem cannot both be set for an HTTPS origin"));
    }
    let provider = crate::tls::crypto_provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("invariant: the crypto backend supports default TLS versions");
    let mut config = if tls.no_tls_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureOriginVerifier::new(provider)))
            .with_no_client_auth()
    } else if let Some(pem) = &tls.ca_pem {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| EdgeError::InvalidConfig("HTTPS origin CA file contains invalid PEM"))?;
        if certs.is_empty() {
            return Err(EdgeError::InvalidConfig("HTTPS origin CA file contains no certificates"));
        }
        let mut roots = RootCertStore::empty();
        let (added, _) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(EdgeError::InvalidConfig("HTTPS origin CA file contains no usable X.509 certificates"));
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        flareway_auth::client_tls_config().map_err(EdgeError::OriginTrust)?
    };
    // Why: HttpOrigin proxies HTTP/1.1 (including WebSocket upgrades); advertising only http/1.1 avoids h2 ALPN mismatch.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[derive(Debug)]
struct InsecureOriginVerifier {
    provider: Arc<CryptoProvider>,
}

impl InsecureOriginVerifier {
    fn new(provider: Arc<CryptoProvider>) -> Self {
        Self { provider }
    }
}

impl ServerCertVerifier for InsecureOriginVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Why: explicitly opted in via `no_tls_verify` for self-signed local development servers.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

enum OriginStream {
    TcpPlain(TcpStream),
    TcpTls(Box<TlsStream<TcpStream>>),
    #[cfg(unix)]
    UnixPlain(tokio::net::UnixStream),
    #[cfg(unix)]
    UnixTls(Box<TlsStream<tokio::net::UnixStream>>),
}

impl AsyncRead for OriginStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::TcpPlain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::TcpTls(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Self::UnixPlain(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Self::UnixTls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for OriginStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::TcpPlain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::TcpTls(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Self::UnixPlain(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Self::UnixTls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::TcpPlain(stream) => Pin::new(stream).poll_flush(cx),
            Self::TcpTls(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Self::UnixPlain(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Self::UnixTls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::TcpPlain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::TcpTls(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Self::UnixPlain(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Self::UnixTls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

impl Connection for OriginStream {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

async fn connect_tcp_origin(uri: &Uri, tls: Option<(TlsConnector, ServerName<'static>)>) -> io::Result<OriginStream> {
    let host = uri
        .host()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "origin URI has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let default_port = if tls.is_some() { 443 } else { 80 };
    let port = uri.port_u16().unwrap_or(default_port);
    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out connecting to origin"))??;
    tcp.set_nodelay(true)?;
    match tls {
        None => Ok(OriginStream::TcpPlain(tcp)),
        Some((connector, server_name)) => {
            let stream = timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out during origin TLS handshake"))??;
            Ok(OriginStream::TcpTls(Box::new(stream)))
        }
    }
}

#[cfg(unix)]
async fn connect_unix_origin(
    path: &Path,
    tls: Option<(TlsConnector, ServerName<'static>)>,
) -> io::Result<OriginStream> {
    let unix = timeout(CONNECT_TIMEOUT, tokio::net::UnixStream::connect(path))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out connecting to Unix socket origin"))??;
    match tls {
        None => Ok(OriginStream::UnixPlain(unix)),
        Some((connector, server_name)) => {
            let stream = timeout(CONNECT_TIMEOUT, connector.connect(server_name, unix))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out during origin TLS handshake"))??;
            Ok(OriginStream::UnixTls(Box::new(stream)))
        }
    }
}

impl TowerService<Uri> for OriginConnector {
    type Response = TokioIo<OriginStream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let dial = self.dial.clone();
        Box::pin(async move {
            let stream = match dial {
                OriginDial::TcpPlain => connect_tcp_origin(&uri, None).await?,
                OriginDial::TcpTls { connector, server_name } => {
                    connect_tcp_origin(&uri, Some((connector, server_name))).await?
                }
                #[cfg(unix)]
                OriginDial::UnixPlain { path } => connect_unix_origin(path.as_ref(), None).await?,
                #[cfg(unix)]
                OriginDial::UnixTls { path, connector, server_name } => {
                    connect_unix_origin(path.as_ref(), Some((connector, server_name))).await?
                }
            };
            Ok(TokioIo::new(stream))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingress::Ingress;
    use crate::service::Service;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::task::JoinSet;

    fn req_parts(uri: &str) -> request::Parts {
        Request::builder().uri(uri).body(()).expect("request").into_parts().0
    }

    async fn call_service(service: &Service, request: Request<Bytes>, exchange: Exchange) -> Response<Bytes> {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let service = service.clone();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut connection = h2::server::handshake(server).await.expect("server");
            if let Some(Ok((request, respond))) = connection.accept().await {
                let request = request.map(EdgeBody::http2);
                let respond = EdgeResponder::Http2(respond);
                service.serve(EdgeRequest { exchange, request, respond, tunnel: "test".into() }).await;
            }
            while let Some(next) = connection.accept().await {
                next.expect("stream");
            }
        });
        let (mut sender, connection) = h2::client::handshake(client).await.expect("client");
        tasks.spawn(async move {
            connection.await.expect("connection");
        });
        let (parts, data) = request.into_parts();
        let (response, mut send) = sender.send_request(Request::from_parts(parts, ()), data.is_empty()).expect("send");
        if !data.is_empty() {
            send.send_data(data, true).expect("body");
        }
        let (parts, mut body) = response.await.expect("response").into_parts();
        let mut out = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("body chunk");
            body.flow_control().release_capacity(chunk.len()).expect("capacity");
            out.extend_from_slice(&chunk);
        }
        Response::from_parts(parts, Bytes::from(out))
    }

    async fn spawn_echo_http_origin(label: &'static str, tasks: &mut JoinSet<()>) -> Authority {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tasks.spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let mut filled = 0usize;
                let head_end = loop {
                    let n = stream.read(&mut buf[filled..]).await.expect("read");
                    if n == 0 {
                        break filled;
                    }
                    filled += n;
                    if let Some(pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]);
                let mut lines = head.split("\r\n");
                let target = lines.next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
                let forwarded_prefix = lines
                    .find_map(|line| {
                        let (name, val) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("x-forwarded-prefix").then(|| val.trim().to_owned())
                    })
                    .unwrap_or_else(|| "-".to_owned());
                let body = format!("{label} {target} prefix={forwarded_prefix}");
                let response =
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        format!("127.0.0.1:{}", addr.port()).parse().expect("authority")
    }

    #[test]
    fn http_and_websocket_origins_receive_no_authentication_data_in_public_mode() {
        use flareway_auth::{
            CARRIER_POP_HEADER, CARRIER_TOKEN_HEADER, CLIENT_AUTH_HEADER, CLIENT_IAT_HEADER, CLIENT_JTI_HEADER,
            CLIENT_KID_HEADER, CLIENT_SUB_HEADER, RELAY_HOST_HEADER, RELAY_SECRET_HEADER, TCP_SECRET_HEADER,
        };
        let origin = HttpOrigin::new("127.0.0.1:8080".parse().expect("authority"));
        let (mut parts, ()) = Request::builder()
            .uri("https://relay.example/project?q=1")
            .header(RELAY_SECRET_HEADER, "old-relay-proof")
            .header(RELAY_HOST_HEADER, "relay.example")
            .header(TCP_SECRET_HEADER, "client-key")
            .header(CARRIER_TOKEN_HEADER, "a.b.c")
            .header(CARRIER_POP_HEADER, "v1.kid.1.nonce.sig")
            .header(CLIENT_SUB_HEADER, "alice")
            .header(CLIENT_AUTH_HEADER, "token")
            .header(CLIENT_JTI_HEADER, "jti-123456")
            .header(CLIENT_KID_HEADER, "kid-123456")
            .header(CLIENT_IAT_HEADER, "1000")
            .header(
                header::COOKIE,
                "theme=dark; __Host-flareway-session=old-session; __Secure-flareway-pending-old=old-binding",
            )
            .body(())
            .expect("request")
            .into_parts();
        parts.headers.insert(FORWARDED_PREFIX_HEADER, HeaderValue::from_static("/existing"));
        for exchange in [Exchange::Http, Exchange::WebSocket] {
            let request = origin.origin_request(&parts, Either::Right(Empty::new()), exchange).expect("origin request");
            for name in STRIPPED_ORIGIN_HEADERS {
                assert!(!request.headers().contains_key(*name), "{name}");
            }
            assert_eq!(request.headers()[header::COOKIE], "theme=dark");
            assert_eq!(request.uri().path_and_query().expect("pq").as_str(), "/project?q=1");
            // Preserved routes do not inject x-forwarded-prefix (and keep caller headers untouched).
            assert_eq!(request.headers()[FORWARDED_PREFIX_HEADER], "/existing");
        }
        let plain = req_parts("https://relay.example/project?q=1");
        let built = origin.origin_request(&plain, Either::Right(Empty::new()), Exchange::Http).expect("plain");
        assert!(!built.headers().contains_key(FORWARDED_PREFIX_HEADER));
    }

    #[test]
    fn stripped_http_origin_rewrites_paths_sets_forwarded_prefix_and_blocks_dot_segments() {
        let origin = HttpOrigin::new("127.0.0.1:8080".parse().expect("authority"))
            .with_strip_prefix(PathPrefix::new("/api").expect("prefix"));
        for (input, expected) in [
            ("https://relay.example/api", "/"),
            ("https://relay.example/api?a=1", "/?a=1"),
            ("https://relay.example/api/v1/items?a=1", "/v1/items?a=1"),
            ("https://relay.example/api/items/group%2Fproj", "/items/group%2Fproj"),
        ] {
            for exchange in [Exchange::Http, Exchange::WebSocket] {
                let mut parts = req_parts(input);
                parts.headers.insert(FORWARDED_PREFIX_HEADER, HeaderValue::from_static("/spoofed"));
                parts.headers.insert(header::COOKIE, HeaderValue::from_static("__Host-flareway-session=s; keep=1"));
                let request = origin.origin_request(&parts, Either::Right(Empty::new()), exchange).expect("rewrite");
                assert_eq!(request.uri().path_and_query().expect("pq").as_str(), expected, "{input}");
                assert_eq!(request.headers()[FORWARDED_PREFIX_HEADER], "/api");
                assert_eq!(request.headers()[header::COOKIE], "keep=1");
            }
        }
        for rejected in [
            "https://relay.example/api/../secret",
            "https://relay.example/api/./x",
            "https://relay.example/api/%2e%2e/secret",
            "https://relay.example/api/%2E/x",
            "https://relay.example/api/.%2E/x",
            "https://relay.example/other/x",
        ] {
            let parts = req_parts(rejected);
            assert!(origin.origin_request(&parts, Either::Right(Empty::new()), Exchange::Http).is_err(), "{rejected}");
        }
    }

    #[tokio::test]
    async fn ingress_routes_multiple_http_origins_with_longest_prefix_and_optional_stripping() {
        let mut tasks = JoinSet::new();
        let root_addr = spawn_echo_http_origin("root", &mut tasks).await;
        let api_addr = spawn_echo_http_origin("api", &mut tasks).await;
        let docs_addr = spawn_echo_http_origin("docs", &mut tasks).await;

        let with_root = Ingress::default()
            .fallback(Service::Http(HttpOrigin::new(root_addr)))
            .route(PathPrefix::new("/api").expect("api"), Service::Http(HttpOrigin::new(api_addr.clone())))
            .route(
                PathPrefix::new("/docs").expect("docs"),
                Service::Http(
                    HttpOrigin::new(docs_addr.clone()).with_strip_prefix(PathPrefix::new("/docs").expect("p")),
                ),
            );

        for (path, expected_status, expected_body) in [
            ("/", StatusCode::OK, "root / prefix=-"),
            ("/api2/check", StatusCode::OK, "root /api2/check prefix=-"),
            ("/api/items?k=v", StatusCode::OK, "api /api/items?k=v prefix=-"),
            ("/docs/guide?p=2", StatusCode::OK, "docs /guide?p=2 prefix=/docs"),
            ("/docs", StatusCode::OK, "docs / prefix=/docs"),
            ("/docs/%2e%2e/secret", StatusCode::BAD_REQUEST, ""),
        ] {
            let req = Request::builder()
                .uri(format!("https://relay.example{path}"))
                .method(Method::GET)
                .body(Bytes::new())
                .expect("req");
            let resp = call_service(with_root.resolve(path), req, Exchange::Http).await;
            assert_eq!(resp.status(), expected_status, "{path}");
            assert_eq!(resp.body().as_ref(), expected_body.as_bytes(), "{path}");
        }

        // Without a root `/` route, unmatched paths fall through to 404.
        let prefix_only =
            Ingress::default().route(PathPrefix::new("/api").expect("api"), Service::Http(HttpOrigin::new(api_addr)));
        let root_req =
            Request::builder().uri("https://relay.example/").method(Method::GET).body(Bytes::new()).expect("req");
        let root_resp = call_service(prefix_only.resolve("/"), root_req, Exchange::Http).await;
        assert_eq!(root_resp.status(), StatusCode::NOT_FOUND);
    }

    fn test_tls_acceptor(san: &str) -> (tokio_rustls::TlsAcceptor, Vec<u8>) {
        let cert = rcgen::generate_simple_self_signed(vec![san.to_owned()]).expect("self-signed cert");
        let cert_der = cert.cert.der().clone();
        let cert_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, cert_der.as_ref());
        let cert_pem = format!("-----BEGIN CERTIFICATE-----\n{cert_b64}\n-----END CERTIFICATE-----\n").into_bytes();
        let key_der = rustls_pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("key der");

        let server_cfg = rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("server cert");
        (tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg)), cert_pem)
    }

    async fn serve_host_echo<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(mut io: S, label: &str) {
        let mut buf = vec![0u8; 4096];
        let mut filled = 0usize;
        let head_end = loop {
            let Ok(n) = io.read(&mut buf[filled..]).await else { return };
            if n == 0 {
                break filled;
            }
            filled += n;
            if let Some(pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]);
        let host = head
            .split("\r\n")
            .find_map(|line| {
                let (name, val) = line.split_once(':')?;
                name.eq_ignore_ascii_case("host").then(|| val.trim().to_owned())
            })
            .unwrap_or_else(|| "-".to_owned());
        let body = format!("{label} host={host}");
        let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = io.write_all(response.as_bytes()).await;
        let _ = io.shutdown().await;
    }

    #[tokio::test]
    async fn https_origin_verifies_tls_supports_custom_ca_sni_no_tls_verify_and_host_header_override() {
        let (acceptor, cert_pem) = test_tls_acceptor("app.local");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let authority: Authority = format!("127.0.0.1:{}", addr.port()).parse().expect("authority");

        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        serve_host_echo(tls, "tls-ok").await;
                    }
                });
            }
        });

        let make_req = || {
            Request::builder()
                .uri("https://public.workers.dev/hello")
                .method(Method::GET)
                .body(Bytes::new())
                .expect("req")
        };

        // 1. Default verified HTTPS rejects untrusted self-signed certificates with 502.
        let strict = HttpOrigin::with_options(
            authority.clone(),
            HttpOriginOptions {
                strip_prefix: None,
                host_header: None,
                tls: Some(OriginTlsConfig {
                    no_tls_verify: false,
                    server_name: Some("app.local".to_owned()),
                    ca_pem: None,
                }),
            },
        )
        .expect("strict origin");
        assert!(strict.is_https());
        assert_eq!(
            call_service(&Service::Http(strict), make_req(), Exchange::Http).await.status(),
            StatusCode::BAD_GATEWAY
        );

        // 2. Custom CA PEM + SNI override + Host header override succeeds and delivers overridden Host.
        let custom_ca = HttpOrigin::with_options(
            authority.clone(),
            HttpOriginOptions {
                strip_prefix: None,
                host_header: Some(HeaderValue::from_static("internal.local:8443")),
                tls: Some(OriginTlsConfig {
                    no_tls_verify: false,
                    server_name: Some("app.local".to_owned()),
                    ca_pem: Some(cert_pem.clone()),
                }),
            },
        )
        .expect("custom ca origin");
        assert_eq!(custom_ca.host_header().map(HeaderValue::as_bytes), Some(&b"internal.local:8443"[..]));
        let ca_resp = call_service(&Service::Http(custom_ca), make_req(), Exchange::Http).await;
        assert_eq!(ca_resp.status(), StatusCode::OK);
        assert_eq!(ca_resp.body().as_ref(), b"tls-ok host=internal.local:8443");

        // 3. Explicit no_tls_verify succeeds against the self-signed cert and keeps default public Host when unset.
        let insecure = HttpOrigin::with_options(
            authority.clone(),
            HttpOriginOptions {
                strip_prefix: None,
                host_header: None,
                tls: Some(OriginTlsConfig { no_tls_verify: true, server_name: None, ca_pem: None }),
            },
        )
        .expect("no_tls_verify origin");
        let insecure_resp = call_service(&Service::Http(insecure), make_req(), Exchange::Http).await;
        assert_eq!(insecure_resp.status(), StatusCode::OK);
        assert_eq!(insecure_resp.body().as_ref(), b"tls-ok host=public.workers.dev");

        // 4. Invalid TLS configurations fail fast at construction time.
        for bad_tls in [
            OriginTlsConfig { no_tls_verify: true, server_name: None, ca_pem: Some(cert_pem) },
            OriginTlsConfig { no_tls_verify: false, server_name: None, ca_pem: Some(Vec::new()) },
            OriginTlsConfig { no_tls_verify: false, server_name: None, ca_pem: Some(b"not pem".to_vec()) },
            OriginTlsConfig { no_tls_verify: false, server_name: Some("bad host!".to_owned()), ca_pem: None },
        ] {
            let opts = HttpOriginOptions { strip_prefix: None, host_header: None, tls: Some(bad_tls) };
            assert!(HttpOrigin::with_options(authority.clone(), opts).is_err());
        }
    }

    #[test]
    fn unix_socket_origin_rejects_empty_path_and_unsupported_platforms() {
        assert!(HttpOrigin::with_unix_options(PathBuf::new(), HttpOriginOptions::default()).is_err());
        #[cfg(not(unix))]
        {
            let err = HttpOrigin::with_unix_options(PathBuf::from("/run/app.sock"), HttpOriginOptions::default())
                .expect_err("non-unix platforms must refuse unix socket origins");
            assert!(err.to_string().contains("Unix"), "{err}");
        }
    }

    #[cfg(unix)]
    struct TempSocketGuard(PathBuf);

    #[cfg(unix)]
    impl Drop for TempSocketGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[cfg(unix)]
    fn make_unix_test_req() -> Request<Bytes> {
        Request::builder().uri("https://public.workers.dev/hello").method(Method::GET).body(Bytes::new()).expect("req")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_origin_proxies_plain_http_and_host_override() {
        let plain_path = std::env::temp_dir().join(format!("fw-u-{:x}.sock", fastrand::u32(..)));
        let _plain_guard = TempSocketGuard(plain_path.clone());
        let plain_listener = tokio::net::UnixListener::bind(&plain_path).expect("bind unix plain");

        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            while let Ok((stream, _)) = plain_listener.accept().await {
                tokio::spawn(async move { serve_host_echo(stream, "unix-plain").await });
            }
        });

        let plain =
            HttpOrigin::with_unix_options(plain_path.clone(), HttpOriginOptions::default()).expect("plain unix");
        assert_eq!(plain.unix_path(), Some(plain_path.as_path()));
        assert!(!plain.is_https());
        let plain_resp = call_service(&Service::Http(plain), make_unix_test_req(), Exchange::Http).await;
        assert_eq!(plain_resp.status(), StatusCode::OK);
        assert_eq!(plain_resp.body().as_ref(), b"unix-plain host=public.workers.dev");

        let plain_override = HttpOrigin::with_unix_options(
            plain_path,
            HttpOriginOptions {
                strip_prefix: None,
                host_header: Some(HeaderValue::from_static("sock.internal")),
                tls: None,
            },
        )
        .expect("plain override");
        let override_resp = call_service(&Service::Http(plain_override), make_unix_test_req(), Exchange::Http).await;
        assert_eq!(override_resp.status(), StatusCode::OK);
        assert_eq!(override_resp.body().as_ref(), b"unix-plain host=sock.internal");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_tls_socket_origin_verifies_ca_and_no_tls_verify() {
        let tls_path = std::env::temp_dir().join(format!("fw-ut-{:x}.sock", fastrand::u32(..)));
        let _tls_guard = TempSocketGuard(tls_path.clone());
        let tls_listener = tokio::net::UnixListener::bind(&tls_path).expect("bind unix tls");
        let (acceptor, cert_pem) = test_tls_acceptor("localhost");

        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            while let Ok((stream, _)) = tls_listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(stream).await {
                        serve_host_echo(tls, "unix-tls").await;
                    }
                });
            }
        });

        let strict_tls = HttpOrigin::with_unix_options(
            tls_path.clone(),
            HttpOriginOptions { strip_prefix: None, host_header: None, tls: Some(OriginTlsConfig::default()) },
        )
        .expect("strict unix tls");
        assert!(strict_tls.is_https());
        assert_eq!(
            call_service(&Service::Http(strict_tls), make_unix_test_req(), Exchange::Http).await.status(),
            StatusCode::BAD_GATEWAY
        );

        let ca_tls = HttpOrigin::with_unix_options(
            tls_path.clone(),
            HttpOriginOptions {
                strip_prefix: None,
                host_header: Some(HeaderValue::from_static("tls.internal")),
                tls: Some(OriginTlsConfig { no_tls_verify: false, server_name: None, ca_pem: Some(cert_pem) }),
            },
        )
        .expect("ca unix tls");
        let ca_resp = call_service(&Service::Http(ca_tls), make_unix_test_req(), Exchange::Http).await;
        assert_eq!(ca_resp.status(), StatusCode::OK);
        assert_eq!(ca_resp.body().as_ref(), b"unix-tls host=tls.internal");

        let insecure_tls = HttpOrigin::with_unix_options(
            tls_path,
            HttpOriginOptions {
                strip_prefix: None,
                host_header: None,
                tls: Some(OriginTlsConfig { no_tls_verify: true, server_name: None, ca_pem: None }),
            },
        )
        .expect("insecure unix tls");
        let insecure_resp = call_service(&Service::Http(insecure_tls), make_unix_test_req(), Exchange::Http).await;
        assert_eq!(insecure_resp.status(), StatusCode::OK);
        assert_eq!(insecure_resp.body().as_ref(), b"unix-tls host=public.workers.dev");
    }
}
