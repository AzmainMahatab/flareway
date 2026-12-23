//! Reads the serialized response headers as the edge does (`cloudflared` `connection/header.go`).

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use flareway_protocol::headers::RESPONSE_USER_HEADERS;
use http::HeaderMap;

pub fn decode_user_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let text = |encoded: &str| String::from_utf8(STANDARD_NO_PAD.decode(encoded).expect("base64")).expect("utf-8");
    let serialized = headers[RESPONSE_USER_HEADERS].to_str().expect("ascii serialized headers");
    serialized
        .split(';')
        .map(|pair| pair.split_once(':').expect("name:value"))
        .map(|(n, v)| (text(n), text(v)))
        .collect()
}
