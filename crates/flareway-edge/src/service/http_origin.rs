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
use crate::request::INTERNAL_UPGRADE;
use crate::transport::{EdgeBody, EdgeResponder, duplex};

type OriginBody = Either<EdgeBody, Empty<Bytes>>;

/// A local HTTP server, reached over HTTP/1.1.
#[derive(Clone)]
pub struct HttpOrigin {
    authority: Authority,
    client: Client<HttpConnector, OriginBody>,
}

impl std::fmt::Debug for HttpOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpOrigin").field("authority", &self.authority).finish_non_exhaustive()
    }
}

impl HttpOrigin {
    #[must_use]
    pub fn new(authority: Authority) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let client = Client::builder(TokioExecutor::new()).build(connector);
        Self { authority, client }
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
        let path = parts.uri.path_and_query().cloned().unwrap_or_else(|| PathAndQuery::from_static("/"));
        let uri = Uri::builder()
            .scheme("http")
            .authority(self.authority.clone())
            .path_and_query(path)
            .build()
            .expect("invariant: scheme, authority and path come from already-parsed URI parts");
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

    #[test]
    fn http_and_websocket_origins_receive_no_authentication_data_in_public_mode() {
        use flareway_auth::{
            CARRIER_POP_HEADER, CARRIER_TOKEN_HEADER, CLIENT_AUTH_HEADER, CLIENT_IAT_HEADER, CLIENT_JTI_HEADER,
            CLIENT_KID_HEADER, CLIENT_SUB_HEADER, RELAY_HOST_HEADER, RELAY_SECRET_HEADER, TCP_SECRET_HEADER,
        };
        let origin = HttpOrigin::new("127.0.0.1:8080".parse().expect("authority"));
        let (parts, ()) = Request::builder()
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
        for exchange in [Exchange::Http, Exchange::WebSocket] {
            let request = origin.origin_request(&parts, Either::Right(Empty::new()), exchange).expect("origin request");
            for name in STRIPPED_ORIGIN_HEADERS {
                assert!(!request.headers().contains_key(*name), "{name}");
            }
            assert_eq!(request.headers()[header::COOKIE], "theme=dark");
        }
    }
}
