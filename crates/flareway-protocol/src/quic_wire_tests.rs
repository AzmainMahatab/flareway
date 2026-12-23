use super::*;

fn request_frame(kind: ConnectionType, metadata: &[(&str, &str)]) -> Vec<u8> {
    let mut message = Builder::new_default();
    let mut root = message.init_root::<connect_request::Builder<'_>>();
    root.set_dest("https://public.example/upload?q=%2F");
    root.set_type(kind);
    let mut entries = root.init_metadata(u32::try_from(metadata.len()).expect("small metadata"));
    for ((key, value), index) in metadata.iter().zip(0..) {
        let mut entry = entries.reborrow().get(index);
        entry.set_key(*key);
        entry.set_val(*value);
    }
    let mut frame = VERSION.to_vec();
    frame.extend(capnp::serialize::write_message_to_words(&message));
    frame
}

#[tokio::test]
async fn metadata_decoding_preserves_body_bytes_and_repeated_headers() {
    let mut frame = request_frame(
        ConnectionType::Http,
        &[
            ("HttpMethod", "POST"),
            ("HttpHost", "relay.example"),
            ("HttpHeader:Content-Length", "4"),
            ("HttpHeader:X-Test", "one"),
            ("HttpHeader:X-Test", "two"),
        ],
    );
    frame.extend_from_slice(b"body");
    let mut bytes = &frame[..];
    let Connect::Http { request, exchange } = read_connect(&mut bytes).await.expect("request") else { panic!("HTTP") };
    assert_eq!(exchange, Exchange::Http);
    assert_eq!(request.method(), Method::POST);
    assert_eq!(request.uri().path_and_query().expect("path"), "/upload?q=%2F");
    assert_eq!(request.headers()[header::HOST], "relay.example");
    assert_eq!(request.headers().get_all("x-test").iter().collect::<Vec<_>>(), ["one", "two"]);
    assert_eq!(bytes, b"body");
}

#[tokio::test]
async fn refuses_invalid_metadata_before_dispatch() {
    for metadata in [
        vec![("HttpHost", "relay.example")],
        vec![("HttpMethod", "GET"), ("HttpMethod", "POST"), ("HttpHost", "relay.example")],
        vec![("HttpMethod", "GET"), ("HttpHost", "relay.example"), ("HttpHeader:bad:name", "x")],
        vec![("HttpMethod", "GET"), ("HttpHost", "relay.example"), ("HttpHeader:Content-Length", "-1")],
        vec![("HttpMethod", "GET"), ("HttpHost", "relay.example"), ("HttpHeader:Content-Length", "+1")],
        vec![
            ("HttpMethod", "GET"),
            ("HttpHost", "relay.example"),
            ("HttpHeader:Content-Length", "0"),
            ("HttpHeader:Content-Length", "0"),
        ],
    ] {
        let frame = request_frame(ConnectionType::Http, &metadata);
        assert!(read_connect(&mut &frame[..]).await.is_err());
    }
}

#[tokio::test]
async fn rejects_unknown_preambles_versions_and_oversized_messages() {
    assert!(stream_kind(&mut &[0u8; 6][..]).await.is_err());
    assert!(read_connect(&mut &b"02"[..]).await.is_err());
    let mut frame = VERSION.to_vec();
    frame.extend_from_slice(&0u32.to_le_bytes());
    frame.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(read_connect(&mut &frame[..]).await, Err(ProtocolError::QuicProtocol("metadata exceeds 1 MiB"))));
    frame.truncate(2);
    frame.extend_from_slice(&512u32.to_le_bytes());
    assert!(matches!(
        read_connect(&mut &frame[..]).await,
        Err(ProtocolError::QuicProtocol("metadata segment table too large"))
    ));
}

#[test]
fn response_uses_native_metadata_and_keeps_upgrade_and_cookie_fields() {
    let mut headers = HeaderMap::new();
    headers.append(header::SET_COOKIE, HeaderValue::from_static("a=1"));
    headers.append(header::SET_COOKIE, HeaderValue::from_static("b=2"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    let bytes = response(StatusCode::SWITCHING_PROTOCOLS, &headers).expect("encoded");
    assert_eq!(&bytes[..6], &DATA_SIGNATURE);
    assert_eq!(&bytes[6..8], VERSION);
    let message = capnp::serialize::read_message(&bytes[8..], ReaderOptions::new()).expect("decode");
    let root: connect_response::Reader<'_> = message.get_root().expect("response");
    assert_eq!(root.get_error().expect("error").to_str().expect("text"), "");
    let fields: Vec<_> = root
        .get_metadata()
        .expect("metadata")
        .iter()
        .map(|entry| {
            (
                entry.get_key().expect("key").to_str().expect("text").to_owned(),
                entry.get_val().expect("value").to_str().expect("text").to_owned(),
            )
        })
        .collect();
    assert_eq!(
        fields,
        [
            ("HttpStatus".into(), "101".into()),
            ("HttpHeader:set-cookie".into(), "a=1".into()),
            ("HttpHeader:set-cookie".into(), "b=2".into()),
            ("HttpHeader:upgrade".into(), "websocket".into()),
        ]
    );
}

#[tokio::test]
async fn preserves_non_utf8_http_header_values_in_both_directions() {
    let value = HeaderValue::from_bytes(b"opaque-\xff").expect("HTTP obs-text");
    let mut headers = HeaderMap::new();
    headers.insert("x-opaque", value.clone());
    let bytes = response(StatusCode::OK, &headers).expect("response");
    let message = capnp::serialize::read_message(&bytes[8..], ReaderOptions::new()).expect("frame");
    let root: connect_response::Reader<'_> = message.get_root().expect("response");
    assert_eq!(root.get_metadata().expect("metadata").get(1).get_val().expect("value").as_bytes(), value.as_bytes());

    let mut message = Builder::new_default();
    let mut root = message.init_root::<connect_request::Builder<'_>>();
    root.set_dest("https://public.example/");
    root.set_type(ConnectionType::Http);
    let mut entries = root.init_metadata(3);
    for ((key, value), index) in
        [("HttpMethod", &b"GET"[..]), ("HttpHost", &b"public.example"[..]), ("HttpHeader:x-opaque", value.as_bytes())]
            .into_iter()
            .zip(0..)
    {
        let mut entry = entries.reborrow().get(index);
        entry.set_key(key);
        entry.set_val(capnp::text::Reader(value));
    }
    let mut frame = VERSION.to_vec();
    frame.extend(capnp::serialize::write_message_to_words(&message));
    let Connect::Http { request, .. } = read_connect(&mut &frame[..]).await.expect("request") else { panic!("HTTP") };
    assert_eq!(request.headers()["x-opaque"], value);
}

#[test]
fn unsupported_tcp_flow_is_an_explicit_connect_failure() {
    let bytes = failure("private-network TCP routing is not supported").expect("failure response");
    let message = capnp::serialize::read_message(&bytes[8..], ReaderOptions::new()).expect("frame");
    let response: connect_response::Reader<'_> = message.get_root().expect("response");
    assert_eq!(
        response.get_error().expect("error").to_str().expect("text"),
        "private-network TCP routing is not supported"
    );
    assert!(response.get_metadata().expect("metadata").is_empty());
}
