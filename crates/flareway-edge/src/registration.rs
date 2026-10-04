//! `RegistrationServer` calls on the control stream (`cloudflared` `tunnelrpc/registration_client.go`).

use std::net::IpAddr;
use std::time::Duration;

use capnp::traits::HasTypeId;
use flareway_proto::tunnelrpc_capnp::{connection_response, registration_server};
use tokio::io::{AsyncRead, AsyncWrite};
use uuid::Uuid;

use crate::EdgeError;
use crate::credentials::TunnelCredentials;
use crate::rpc::{ImportId, RpcConn};
use crate::tunnel::Protocol;

const REGISTER_CONNECTION: u16 = 0;
const UNREGISTER_CONNECTION: u16 = 1;

/// Features shared by both transports. Datagram features are never advertised.
pub const FEATURES: &[&str] = &["allow_remote_config", "serialized_headers"];
const QUIC_FEATURES: &[&str] = &["allow_remote_config", "serialized_headers", "support_quic_eof"];

/// How this connector introduces itself; one identity per process, shared by all its connections.
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    pub client_id: Uuid,
    pub version: String,
    pub arch: String,
    pub protocol: Protocol,
}

impl ClientIdentity {
    #[must_use]
    pub fn for_this_process(protocol: Protocol) -> Self {
        Self {
            client_id: Uuid::new_v4(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            arch: format!("{}_{}", std::env::consts::OS, std::env::consts::ARCH),
            protocol,
        }
    }
}

pub struct RegistrationRequest<'a> {
    pub credentials: &'a TunnelCredentials,
    pub conn_index: u8,
    pub identity: &'a ClientIdentity,
    pub origin_local_ip: IpAddr,
    pub previous_attempts: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionDetails {
    pub uuid: Uuid,
    pub location: String,
    pub remotely_managed: bool,
}

pub async fn register<S: AsyncRead + AsyncWrite + Unpin>(
    rpc: &mut RpcConn<S>,
    registrar: ImportId,
    request: &RegistrationRequest<'_>,
) -> Result<ConnectionDetails, EdgeError> {
    let answer = rpc
        .call(registrar, registration_server::Client::TYPE_ID, REGISTER_CONNECTION, |params| {
            fill_register_params(params.init_as(), request);
            Ok(())
        })
        .await?;
    let results: registration_server::register_connection_results::Reader<'_> =
        answer.payload()?.get_content().get_as()?;
    parse_connection_response(results.get_result()?)
}

pub async fn unregister<S: AsyncRead + AsyncWrite + Unpin>(
    rpc: &mut RpcConn<S>,
    registrar: ImportId,
) -> Result<(), EdgeError> {
    rpc.call(registrar, registration_server::Client::TYPE_ID, UNREGISTER_CONNECTION, |params| {
        params.init_as::<registration_server::unregister_connection_params::Builder<'_>>();
        Ok(())
    })
    .await?;
    Ok(())
}

fn fill_register_params(
    mut params: registration_server::register_connection_params::Builder<'_>,
    request: &RegistrationRequest<'_>,
) {
    let creds = request.credentials;
    {
        let mut auth = params.reborrow().init_auth();
        auth.set_account_tag(creds.account_tag.as_str());
        auth.set_tunnel_secret(&creds.secret);
    }
    params.set_tunnel_id(creds.tunnel_id.as_bytes());
    params.set_conn_index(request.conn_index);

    let mut options = params.init_options();
    {
        let mut client = options.reborrow().init_client();
        client.set_client_id(request.identity.client_id.as_bytes());
        client.set_version(request.identity.version.as_str());
        client.set_arch(request.identity.arch.as_str());
        let advertised = match request.identity.protocol {
            Protocol::Http2 => FEATURES,
            Protocol::Quic => QUIC_FEATURES,
        };
        let count = u32::try_from(advertised.len()).expect("invariant: the feature list is tiny");
        let mut features = client.init_features(count);
        for (slot, feature) in (0..count).zip(advertised) {
            features.set(slot, *feature);
        }
    }
    let local_ip = match request.origin_local_ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    options.set_origin_local_ip(&local_ip);
    options.set_replace_existing(false);
    options.set_compression_quality(0);
    options.set_num_previous_attempts(request.previous_attempts);
}

fn parse_connection_response(response: connection_response::Reader<'_>) -> Result<ConnectionDetails, EdgeError> {
    match response.get_result().which().map_err(capnp::Error::from)? {
        connection_response::result::Error(err) => {
            let err = err?;
            let retry_ns = u64::try_from(err.get_retry_after()).unwrap_or(0);
            Err(EdgeError::Registration {
                cause: err.get_cause()?.to_string()?,
                retry_after: (retry_ns > 0).then(|| Duration::from_nanos(retry_ns)),
                should_retry: err.get_should_retry(),
            })
        }
        connection_response::result::ConnectionDetails(details) => {
            let details = details?;
            let uuid = Uuid::from_slice(details.get_uuid()?)
                .map_err(|_| EdgeError::RpcProtocol("connection uuid is not 16 bytes".into()))?;
            Ok(ConnectionDetails {
                uuid,
                location: details.get_location_name()?.to_string()?,
                remotely_managed: details.get_tunnel_is_remotely_managed(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use capnp::message::Builder;

    fn identity() -> ClientIdentity {
        ClientIdentity {
            client_id: Uuid::from_u128(1),
            version: "0.1.0".into(),
            arch: "linux_x86_64".into(),
            protocol: Protocol::Http2,
        }
    }

    #[test]
    fn encodes_registration_parameters() {
        let creds =
            TunnelCredentials { account_tag: "acct".into(), tunnel_id: Uuid::from_u128(9), secret: vec![1, 2, 3] };
        let identity = identity();
        let request = RegistrationRequest {
            credentials: &creds,
            conn_index: 2,
            identity: &identity,
            origin_local_ip: IpAddr::from([10, 0, 0, 5]),
            previous_attempts: 3,
        };
        let mut builder = Builder::new_default();
        fill_register_params(builder.init_root(), &request);

        let params: registration_server::register_connection_params::Reader<'_> =
            builder.get_root_as_reader().expect("readable");
        let auth = params.get_auth().expect("auth");
        assert_eq!(auth.get_account_tag().expect("tag").to_str().expect("utf-8"), "acct");
        assert_eq!(auth.get_tunnel_secret().expect("secret"), [1, 2, 3]);
        assert_eq!(params.get_tunnel_id().expect("id"), Uuid::from_u128(9).as_bytes());
        assert_eq!(params.get_conn_index(), 2);
        let options = params.get_options().expect("options");
        assert_eq!(options.get_origin_local_ip().expect("ip"), [10, 0, 0, 5]);
        assert_eq!(options.get_num_previous_attempts(), 3);
        let client = options.get_client().expect("client");
        let features: Vec<&str> = client
            .get_features()
            .expect("features")
            .iter()
            .map(|f| f.expect("text").to_str().expect("utf-8"))
            .collect();
        assert_eq!(features, FEATURES);
        assert_eq!(client.get_arch().expect("arch").to_str().expect("utf-8"), "linux_x86_64");
    }

    #[test]
    fn decodes_connection_details() {
        let mut builder = Builder::new_default();
        {
            let root = builder.init_root::<connection_response::Builder<'_>>();
            let mut details = root.init_result().init_connection_details();
            details.set_uuid(Uuid::from_u128(5).as_bytes());
            details.set_location_name("dac02");
            details.set_tunnel_is_remotely_managed(true);
        }
        let parsed = parse_connection_response(builder.get_root_as_reader().expect("readable")).expect("details");
        assert_eq!(
            parsed,
            ConnectionDetails { uuid: Uuid::from_u128(5), location: "dac02".into(), remotely_managed: true }
        );
    }

    #[test]
    fn only_quic_advertises_request_eof_and_neither_transport_advertises_datagrams() {
        let credentials =
            TunnelCredentials { account_tag: "acct".into(), tunnel_id: Uuid::from_u128(9), secret: vec![1] };
        for protocol in [Protocol::Http2, Protocol::Quic] {
            let identity = ClientIdentity::for_this_process(protocol);
            let request = RegistrationRequest {
                credentials: &credentials,
                conn_index: 0,
                identity: &identity,
                origin_local_ip: IpAddr::from([127, 0, 0, 1]),
                previous_attempts: 0,
            };
            let mut message = Builder::new_default();
            fill_register_params(message.init_root(), &request);
            let params: registration_server::register_connection_params::Reader<'_> =
                message.get_root_as_reader().expect("params");
            let client = params.get_options().expect("options").get_client().expect("client");
            let features: Vec<_> = client
                .get_features()
                .expect("features")
                .iter()
                .map(|value| value.expect("value").to_str().expect("text"))
                .collect();
            assert_eq!(features.contains(&"support_quic_eof"), protocol == Protocol::Quic);
            assert!(features.iter().all(|feature| !feature.starts_with("support_datagram")));
        }
    }

    #[test]
    fn decodes_a_refusal_with_retry_hint() {
        let mut builder = Builder::new_default();
        {
            let root = builder.init_root::<connection_response::Builder<'_>>();
            let mut err = root.init_result().init_error();
            err.set_cause("Unauthorized: Tunnel not found");
            err.set_retry_after(2_000_000_000);
            err.set_should_retry(false);
        }
        let err = parse_connection_response(builder.get_root_as_reader().expect("readable")).expect_err("refused");
        assert!(!err.is_retryable());
        let EdgeError::Registration { cause, retry_after, .. } = err else { panic!("registration error") };
        assert_eq!(cause, "Unauthorized: Tunnel not found");
        assert_eq!(retry_after, Some(Duration::from_secs(2)));
    }

    #[test]
    fn missing_tunnel_refusals_honor_the_edges_retry_decision() {
        for should_retry in [true, false] {
            let mut builder = Builder::new_default();
            {
                let root = builder.init_root::<connection_response::Builder<'_>>();
                let mut error = root.init_result().init_error();
                error.set_cause("Unauthorized: Tunnel not found");
                error.set_should_retry(should_retry);
            }
            let error = parse_connection_response(builder.get_root_as_reader().expect("readable"))
                .expect_err("registration refused");
            // Why: live edges requested retries for 31 s before returning the same cause as a terminal refusal.
            assert_eq!(error.is_retryable(), should_retry);
        }
    }
}
