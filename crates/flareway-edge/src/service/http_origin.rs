use bytes::Bytes;
use flareway_auth::{AuthError, STRIPPED_ORIGIN_HEADERS, cookies};
use http::uri::{Authority, PathAndQuery};
use http::{HeaderValue, Request, Response, StatusCode, Uri, header, request};
use http_body_util::{BodyExt, Either, Empty};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::AsyncWriteExt;
use tracing::{debug, warn};

use super::{CONNECT_TIMEOUT, EdgeRequest, Exchange, respond_with_status};
use crate::ingress::PathPrefix;
use crate::request::INTERNAL_UPGRADE;
use crate::transport::{EdgeBody, EdgeResponder, duplex};

type OriginBody = Either<EdgeBody, Empty<Bytes>>;
const FORWARDED_PREFIX_HEADER: header::HeaderName = header::HeaderName::from_static("x-forwarded-prefix");

/// A local HTTP server, reached over HTTP/1.1.
#[derive(Clone)]
pub struct HttpOrigin {
    authority: Authority,
    strip_prefix: Option<PathPrefix>,
    client: Client<HttpConnector, OriginBody>,
}

impl std::fmt::Debug for HttpOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpOrigin")
            .field("authority", &self.authority)
            .field("strip_prefix", &self.strip_prefix)
            .finish_non_exhaustive()
    }
}

impl HttpOrigin {
    #[must_use]
    pub fn new(authority: Authority) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let client = Client::builder(TokioExecutor::new()).build(connector);
        Self { authority, strip_prefix: None, client }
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

    pub(super) async fn serve(&self, req: EdgeRequest) {
        let (parts, recv) = req.request.into_parts();
        match req.exchange {
            Exchange::Http => self.proxy_http(&parts, recv, req.respond).await,
            Exchange::WebSocket => self.proxy_websocket(&parts, recv, req.respond).await,
        }
    }

    async fn proxy_http(&self, parts: &request::Parts, recv: EdgeBody, respond: EdgeResponder) {
        let request = match self.origin_request(parts, Either::Left(recv), Exchange::Http) {
            Ok(request) => request,
            Err(err) => return refuse_invalid_request(respond, &err).await,
        };
        let Some(response) = self.round_trip(request).await else {
            return respond_with_status(respond, StatusCode::BAD_GATEWAY).await;
        };
        forward_response(response, respond).await;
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
            return forward_response(response, respond).await;
        }
        let send = match respond.send_origin(response.status(), response.headers(), false).await {
            Ok(send) => send,
            Err(err) => return debug!(%err, "eyeball left before the WebSocket upgrade"),
        };
        let upgraded = match hyper::upgrade::on(&mut response).await {
            Ok(upgraded) => upgraded,
            Err(err) => {
                return warn!(%err, origin = %self.authority, "origin WebSocket upgrade failed");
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
                warn!(%err, origin = %self.authority, "origin unreachable");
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
            .scheme("http")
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
        // Why: like cloudflared, the origin sees the public hostname the eyeball asked for, not our dial address.
        if let Some(host) = parts.uri.authority().and_then(|a| HeaderValue::from_str(a.as_str()).ok()) {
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

async fn forward_response(response: Response<Incoming>, respond: EdgeResponder) {
    let (parts, mut body) = response.into_parts();
    let empty = hyper::body::Body::is_end_stream(&body);
    let mut writer = match respond.send_origin(parts.status, &parts.headers, empty).await {
        Ok(send) => send,
        Err(err) => return debug!(%err, "eyeball left before the response head"),
    };
    if empty {
        return;
    }
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(frame) => frame,
            Err(err) => return debug!(%err, "origin response body failed"),
        };
        let outcome = match frame.into_data() {
            Ok(data) => writer.send_bytes(data).await,
            Err(frame) => match frame.into_trailers() {
                Ok(trailers) => return log_send(writer.send_trailers(trailers).await),
                Err(_) => Ok(()),
            },
        };
        if let Err(err) = outcome {
            return debug!(%err, "eyeball left during the response body");
        }
    }
    log_send(writer.shutdown().await);
}

fn log_send(result: std::io::Result<()>) {
    if let Err(err) = result {
        debug!(%err, "could not finish the response stream");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingress::Ingress;
    use crate::service::Service;
    use http::Method;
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
                service.serve(EdgeRequest { exchange, request, respond }).await;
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
}
