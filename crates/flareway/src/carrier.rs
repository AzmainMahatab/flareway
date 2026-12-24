//! High-level carrier client dialer and local TCP port forwarder.

use std::fmt::Display;
use std::net::SocketAddr;
use std::sync::Arc;

use flareway_auth::Secret;
use flareway_auth::carrier::{CarrierRoute, CarrierSigningKey, CarrierToken};
use flareway_auth::noise::{E2E_SUBPROTOCOL, NoisePublicKey, NoiseTransport};
use flareway_edge::carrier::{self, CarrierAuth, CarrierClient, CarrierSocket, CarrierStream, PipeStats};
use http::Uri;
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::error::{Error, Result};
use crate::origin::OriginAddr;
use crate::target::{CarrierTarget, ForwardTarget};

/// Builder for connecting to a flareway SSH or TCP carrier WebSocket endpoint.
#[derive(Clone)]
pub struct CarrierDialer {
    target: Uri,
    auth: CarrierAuth,
    e2e_pubkey: Option<NoisePublicKey>,
    tls: Option<Arc<ClientConfig>>,
}

impl CarrierDialer {
    /// Creates a dialer from `HOST` (implies `/.flareway/ssh`) or a full `https://` carrier URL.
    pub fn parse(target: &str) -> Result<Self> {
        let parsed: CarrierTarget = target.parse()?;
        Ok(Self::from_uri(parsed.0))
    }

    /// Creates a dialer directly from a validated `https://` carrier [`Uri`].
    #[must_use]
    pub const fn from_uri(target: Uri) -> Self {
        Self { target, auth: CarrierAuth::None, e2e_pubkey: None, tls: None }
    }

    #[must_use]
    pub fn auth(mut self, auth: CarrierAuth) -> Self {
        self.auth = auth;
        self
    }

    #[must_use]
    pub fn shared_secret(mut self, secret: Secret) -> Self {
        self.auth = CarrierAuth::SharedSecret(secret);
        self
    }

    #[must_use]
    pub fn token(mut self, token: CarrierToken) -> Self {
        self.auth = CarrierAuth::Token(token);
        self
    }

    #[must_use]
    pub fn signing_key(mut self, key: CarrierSigningKey) -> Self {
        self.auth = CarrierAuth::SigningKey(Arc::new(key));
        self
    }

    /// Requires Noise NK end-to-end encryption pinned to the server's X25519 public key (`--tcp` routes only).
    #[must_use]
    pub const fn e2e_pubkey(mut self, pubkey: NoisePublicKey) -> Self {
        self.e2e_pubkey = Some(pubkey);
        self
    }

    /// Verifies the relay's certificate with `tls` instead of the built-in public web roots.
    ///
    /// The carrier is an HTTP/1.1 WebSocket upgrade, so `tls` must not offer `h2` in its ALPN protocols.
    #[must_use]
    pub fn tls_config(mut self, tls: Arc<ClientConfig>) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Validates E2E route compatibility and opens the authenticated carrier connection.
    pub async fn connect(&self, shutdown: CancellationToken) -> Result<CarrierConnection> {
        let e2e = resolve_e2e_route(&self.target, self.e2e_pubkey.as_ref())?;
        let client = carrier_client(self.tls.clone());
        let subprotocol = e2e.as_ref().map(|_| E2E_SUBPROTOCOL);
        let mut socket = client.connect_with_auth_and_subprotocol(&self.target, &self.auth, subprotocol).await?;
        if let Some((pubkey, route)) = e2e {
            let transport = carrier::handshake_e2e_client(&mut socket, &pubkey, &route, shutdown).await?;
            return Ok(CarrierConnection { socket, transport: Some(transport) });
        }
        Ok(CarrierConnection { socket, transport: None })
    }
}

/// An established flareway carrier WebSocket connection (plain or Noise-encrypted).
pub struct CarrierConnection {
    socket: CarrierSocket,
    transport: Option<NoiseTransport>,
}

impl CarrierConnection {
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.transport.is_some()
    }

    /// Pipes `read` and `write` bidirectionally over this carrier connection until EOF or cancellation.
    pub async fn pipe<R, W>(self, read: R, write: W, shutdown: CancellationToken) -> Result<PipeStats>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        match self.transport {
            Some(transport) => {
                Ok(carrier::pipe_cancellable_encrypted(self.socket, transport, read, write, shutdown).await?)
            }
            None => Ok(carrier::pipe_cancellable(self.socket, read, write, shutdown).await?),
        }
    }

    /// Turns this connection into an in-process byte stream, without a local listener.
    ///
    /// See [`CarrierStream`] for how it closes, fails and reacts to `shutdown`.
    ///
    /// # Panics
    /// Outside a Tokio runtime, which the stream's background task needs.
    #[must_use]
    pub fn into_io(self, shutdown: CancellationToken) -> CarrierStream {
        match self.transport {
            Some(transport) => CarrierStream::encrypted(self.socket, transport, shutdown),
            None => CarrierStream::plain(self.socket, shutdown),
        }
    }
}

/// Builder for a local TCP listener forwarding each accepted connection over a flareway TCP carrier route.
pub struct TcpForwarderBuilder {
    target: Uri,
    listen: OriginAddr,
    auth: CarrierAuth,
    e2e_pubkey: Option<NoisePublicKey>,
    tls: Option<Arc<ClientConfig>>,
}

impl TcpForwarderBuilder {
    /// Creates a forwarder from `HOST/NAME` (implies `https://HOST/.flareway/tcp/NAME`) or a full `https://` URL.
    pub fn parse(target: &str) -> Result<Self> {
        let parsed: ForwardTarget = target.parse()?;
        Ok(Self::from_uri(parsed.0))
    }

    /// Creates a forwarder directly from a validated `https://` carrier [`Uri`].
    #[must_use]
    pub fn from_uri(target: Uri) -> Self {
        Self { target, listen: OriginAddr::loopback(0), auth: CarrierAuth::None, e2e_pubkey: None, tls: None }
    }

    /// Sets the local listen address (`PORT` binds `127.0.0.1:PORT`, or `HOST:PORT`; defaults to `127.0.0.1:0`).
    pub fn listen(mut self, addr: &str) -> Result<Self> {
        self.listen = addr.parse()?;
        Ok(self)
    }

    /// Sets the local listen address from a parsed [`OriginAddr`].
    #[must_use]
    pub fn listen_addr(mut self, addr: OriginAddr) -> Self {
        self.listen = addr;
        self
    }

    #[must_use]
    pub fn auth(mut self, auth: CarrierAuth) -> Self {
        self.auth = auth;
        self
    }

    #[must_use]
    pub fn shared_secret(mut self, secret: Secret) -> Self {
        self.auth = CarrierAuth::SharedSecret(secret);
        self
    }

    #[must_use]
    pub fn token(mut self, token: CarrierToken) -> Self {
        self.auth = CarrierAuth::Token(token);
        self
    }

    #[must_use]
    pub fn signing_key(mut self, key: CarrierSigningKey) -> Self {
        self.auth = CarrierAuth::SigningKey(Arc::new(key));
        self
    }

    /// Requires Noise NK end-to-end encryption pinned to the server's X25519 public key.
    #[must_use]
    pub const fn e2e_pubkey(mut self, pubkey: NoisePublicKey) -> Self {
        self.e2e_pubkey = Some(pubkey);
        self
    }

    /// Verifies the relay's certificate with `tls` instead of the built-in public web roots.
    ///
    /// The carrier is an HTTP/1.1 WebSocket upgrade, so `tls` must not offer `h2` in its ALPN protocols.
    #[must_use]
    pub fn tls_config(mut self, tls: Arc<ClientConfig>) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Binds the local TCP listener and starts forwarding accepted connections until `shutdown` is cancelled.
    pub async fn start(self, shutdown: CancellationToken) -> Result<TcpForwarder> {
        let e2e = resolve_e2e_route(&self.target, self.e2e_pubkey.as_ref())?;
        let listener = TcpListener::bind(self.listen.socket_address()).await?;
        let local_addr = listener.local_addr()?;
        let stop = shutdown.child_token();
        let target = self.target;
        let auth = self.auth;
        let client = carrier_client(self.tls);
        let task_stop = stop.clone();
        let task_target = target.clone();
        info!(listen = %local_addr, target = %target, e2e = e2e.is_some(), "forwarding TCP connections");
        let task = tokio::spawn(async move {
            serve_listener(listener, task_stop, move |tcp, conn_stop| {
                let client = client.clone();
                let auth = auth.clone();
                let url = task_target.clone();
                let e2e = e2e.clone();
                async move {
                    tokio::select! {
                        biased;
                        () = conn_stop.cancelled() => Ok(()),
                        result = forward_one(&client, &auth, &url, e2e.as_ref(), tcp, conn_stop.clone()) => result,
                    }
                }
            })
            .await
        });
        Ok(TcpForwarder { local_addr, target, stop, task })
    }
}

/// A running local TCP forwarder; call [`Self::shutdown`] or [`Self::wait`] to stop and join it cleanly.
pub struct TcpForwarder {
    local_addr: SocketAddr,
    target: Uri,
    stop: CancellationToken,
    task: JoinHandle<Result<()>>,
}

impl TcpForwarder {
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub const fn target(&self) -> &Uri {
        &self.target
    }

    pub fn cancel(&self) {
        self.stop.cancel();
    }

    /// Cancels the listener and active forwarded connections and awaits clean teardown.
    pub async fn shutdown(self) -> Result<()> {
        self.stop.cancel();
        self.wait().await
    }

    /// Waits for the forwarder task to exit (normally on cancellation).
    pub async fn wait(self) -> Result<()> {
        match self.task.await {
            Ok(outcome) => outcome,
            Err(err) => Err(Error::InvalidConfig(format!("TCP forwarder task panicked: {err}"))),
        }
    }
}

/// Validates that an optional Noise E2E public key targets a standard `/.flareway/tcp/<name>` path.
pub fn resolve_e2e_route(url: &Uri, pubkey: Option<&NoisePublicKey>) -> Result<Option<(NoisePublicKey, CarrierRoute)>> {
    let Some(key) = pubkey else { return Ok(None) };
    let route = CarrierRoute::from_path(url.path()).ok_or_else(|| {
        Error::InvalidConfig(format!(
            "E2E encryption requires a standard /.flareway/tcp/<name> route URL, got {}",
            url.path()
        ))
    })?;
    if !matches!(route, CarrierRoute::Tcp(_)) {
        return Err(Error::InvalidConfig(format!("E2E encryption only supports TCP routes, not {}", route.label())));
    }
    Ok(Some((key.clone(), route)))
}

fn carrier_client(tls: Option<Arc<ClientConfig>>) -> CarrierClient {
    match tls {
        Some(tls) => CarrierClient::with_tls_config(CarrierAuth::None, tls),
        None => CarrierClient::new(CarrierAuth::None),
    }
}

async fn forward_one(
    client: &CarrierClient,
    auth: &CarrierAuth,
    url: &Uri,
    e2e: Option<&(NoisePublicKey, CarrierRoute)>,
    tcp: TcpStream,
    stop: CancellationToken,
) -> Result<()> {
    let subprotocol = e2e.map(|_| E2E_SUBPROTOCOL);
    let mut socket = client.connect_with_auth_and_subprotocol(url, auth, subprotocol).await?;
    if let Some((pubkey, route)) = e2e {
        let transport = carrier::handshake_e2e_client(&mut socket, pubkey, route, stop.clone()).await?;
        let (read, write) = tcp.into_split();
        carrier::pipe_cancellable_encrypted(socket, transport, read, write, stop).await?;
        return Ok(());
    }
    let (read, write) = tcp.into_split();
    carrier::pipe_cancellable(socket, read, write, stop).await?;
    Ok(())
}

/// Accepts local TCP connections on `listener` and runs `handle` concurrently until `shutdown` is cancelled.
pub async fn serve_listener<E, F, Fut>(listener: TcpListener, shutdown: CancellationToken, handle: F) -> Result<()>
where
    E: Display + Send + 'static,
    F: Fn(TcpStream, CancellationToken) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = std::result::Result<(), E>> + Send + 'static,
{
    let handle = Arc::new(handle);
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            Some(finished) = connections.join_next(), if !connections.is_empty() => handle_join(finished),
            accepted = listener.accept() => {
                let (tcp, peer) = accepted?;
                if let Err(err) = tcp.set_nodelay(true) {
                    debug!(%peer, %err, "could not disable Nagle on forwarded socket");
                }
                let handle = Arc::clone(&handle);
                let stop = shutdown.clone();
                connections.spawn(async move {
                    if let Err(err) = handle(tcp, stop).await {
                        warn!(%peer, %err, "forwarded TCP connection failed");
                    }
                });
            }
        }
    }
    while let Some(finished) = connections.join_next().await {
        handle_join(finished);
    }
    Ok(())
}

fn handle_join(outcome: std::result::Result<(), JoinError>) {
    if let Err(err) = outcome
        && err.is_panic()
    {
        warn!(%err, "forwarded TCP connection task panicked");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flareway_auth::noise::NoisePrivateKey;

    #[test]
    fn resolve_e2e_route_accepts_tcp_and_rejects_ssh_or_custom_paths() {
        let pubkey = NoisePrivateKey::generate().expect("key").public_key();
        let tcp: Uri = "https://box.example.workers.dev/.flareway/tcp/pg".parse().expect("tcp uri");
        let resolved = resolve_e2e_route(&tcp, Some(&pubkey)).expect("valid tcp").expect("some");
        assert_eq!(resolved.0, pubkey);
        assert_eq!(resolved.1, CarrierRoute::Tcp("pg".into()));

        let ssh: Uri = "https://box.example.workers.dev/.flareway/ssh".parse().expect("ssh uri");
        assert!(resolve_e2e_route(&ssh, Some(&pubkey)).is_err());

        let custom: Uri = "https://box.example.workers.dev/custom/tcp".parse().expect("custom uri");
        assert!(resolve_e2e_route(&custom, Some(&pubkey)).is_err());
    }

    #[tokio::test]
    async fn tcp_forwarder_binds_ephemeral_port_and_shuts_down_cleanly() {
        let stop = CancellationToken::new();
        let forwarder =
            TcpForwarderBuilder::parse("box.example.workers.dev/pg").expect("target").start(stop).await.expect("bind");
        assert_ne!(forwarder.local_addr().port(), 0);
        assert_eq!(forwarder.target().to_string(), "https://box.example.workers.dev/.flareway/tcp/pg");
        forwarder.shutdown().await.expect("clean shutdown");
    }
}
