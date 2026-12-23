//! `RegistrationServer` calls on the control stream (`cloudflared` `tunnelrpc/registration_client.go`).

use std::net::IpAddr;
use std::time::Duration;

use capnp::traits::HasTypeId;
use flareway_proto::tunnelrpc_capnp::{connection_response, registration_server};
use tokio::io::{AsyncRead, AsyncWrite};
use uuid::Uuid;

use crate::ProtocolError;
use crate::credentials::TunnelCredentials;
use crate::rpc::{ImportId, RpcConn};

const REGISTER_CONNECTION: u16 = 0;
const UNREGISTER_CONNECTION: u16 = 1;

/// How this connector introduces itself; one identity per process, shared by all its connections.
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    pub client_id: Uuid,
    pub version: String,
    pub arch: String,
}

impl ClientIdentity {
    /// `client_id` is random per process; `arch` names the host as `<os>_<architecture>`.
    #[must_use]
    pub fn new(client_id: Uuid, arch: String) -> Self {
        Self { client_id, version: env!("CARGO_PKG_VERSION").to_owned(), arch }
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

/// A registered connection's control stream: held while the connection serves, then used to unregister it.
pub struct Registrar<S> {
    rpc: RpcConn<S>,
    capability: ImportId,
    details: ConnectionDetails,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Registrar<S> {
    /// Registers the connection whose control stream is `stream`.
    pub async fn register(stream: S, request: &RegistrationRequest<'_>) -> Result<Self, ProtocolError> {
        let mut rpc = RpcConn::new(stream);
        let capability = rpc.bootstrap().await?;
        let details = register(&mut rpc, capability, request).await?;
        Ok(Self { rpc, capability, details })
    }

    #[must_use]
    pub const fn details(&self) -> &ConnectionDetails {
        &self.details
    }

    /// Answers the edge until `stop` completes; fails if the edge ends the registration first.
    pub async fn serve_until(&mut self, stop: impl Future<Output = ()>) -> Result<(), ProtocolError> {
        self.rpc.serve_until(stop).await
    }

    pub async fn unregister(&mut self) -> Result<(), ProtocolError> {
        match unregister(&mut self.rpc, self.capability).await {
            // Why: the edge answers unregister with GOAWAY and may close the stream before the RPC return arrives.
            Err(ProtocolError::EdgeClosed(_)) => Ok(()),
            result => result,
        }
    }
}

async fn register<S: AsyncRead + AsyncWrite + Unpin>(
    rpc: &mut RpcConn<S>,
    registrar: ImportId,
    request: &RegistrationRequest<'_>,
) -> Result<ConnectionDetails, ProtocolError> {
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

async fn unregister<S: AsyncRead + AsyncWrite + Unpin>(
    rpc: &mut RpcConn<S>,
    registrar: ImportId,
) -> Result<(), ProtocolError> {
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
        // Why: cloudflared TUN-10904 (2026.11.1) stopped advertising serialized_headers, allow_remote_config,
        // and support_quic_eof because the edge universally enables them; datagrams remain unadvertised.
        client.init_features(0);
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

fn parse_connection_response(response: connection_response::Reader<'_>) -> Result<ConnectionDetails, ProtocolError> {
    match response.get_result().which().map_err(capnp::Error::from)? {
        connection_response::result::Error(err) => {
            let err = err?;
            let cause = err.get_cause()?.to_string()?;
            // Why: cloudflared treats EDUPCONN as a retryable duplicate-connection error before checking shouldRetry,
            // so the supervisor rotates to another edge IP instead of aborting the tunnel.
            if cause == "EDUPCONN" {
                return Err(ProtocolError::DuplicateConnection);
            }
            let retry_ns = u64::try_from(err.get_retry_after()).unwrap_or(0);
            Err(ProtocolError::Registration {
                cause,
                retry_after: (retry_ns > 0).then(|| Duration::from_nanos(retry_ns)),
                should_retry: err.get_should_retry(),
            })
        }
        connection_response::result::ConnectionDetails(details) => {
            let details = details?;
            let uuid = Uuid::from_slice(details.get_uuid()?)
                .map_err(|_| ProtocolError::RpcProtocol("connection uuid is not 16 bytes".into()))?;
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
        ClientIdentity { client_id: Uuid::from_u128(1), version: "0.1.0".into(), arch: "linux_x86_64".into() }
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
        assert_eq!(features, [] as [&str; 0]);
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
    fn encodes_no_deprecated_legacy_or_datagram_features() {
        let credentials =
            TunnelCredentials { account_tag: "acct".into(), tunnel_id: Uuid::from_u128(9), secret: vec![1] };
        let identity = identity();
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
        assert_eq!(client.get_features().expect("features").len(), 0);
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
        let ProtocolError::Registration { cause, retry_after, .. } = err else { panic!("registration error") };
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

    #[test]
    fn duplicate_connection_is_retryable_even_when_edge_clears_should_retry() {
        let mut builder = Builder::new_default();
        {
            let root = builder.init_root::<connection_response::Builder<'_>>();
            let mut err = root.init_result().init_error();
            err.set_cause("EDUPCONN");
            err.set_should_retry(false);
        }
        let err = parse_connection_response(builder.get_root_as_reader().expect("readable")).expect_err("duplicate");
        assert!(matches!(err, ProtocolError::DuplicateConnection));
        assert!(err.is_retryable());
    }
}
