//! A carrier session as an in-process byte stream, with no local listener in between.

use std::error::Error;
use std::fmt;
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, ready};

use flareway_auth::noise::NoiseTransport;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite;
use tokio_util::sync::{CancellationToken, DropGuard, WaitForCancellationFutureOwned};

use super::{CANCEL_CLOSE_TIMEOUT, CarrierError, FrameCodec, READ_CHUNK, pipe_with_codec};

// Why: one chunk in flight while the next one fills, per direction; a full buffer holds back the sender.
const BUFFER_BYTES: usize = 2 * READ_CHUNK;

/// A carrier session readable and writable as one byte stream, plain or Noise-encrypted.
///
/// A background task owned by this value carries the bytes, so WebSocket pings are sent and answered while nobody
/// reads or writes. Each direction buffers at most 64 KiB plus one message; beyond that the sender is held back, and
/// a peer's ping queued behind unread data is answered once that data is read.
///
/// - **Reading** yields end of file only after the peer closed the WebSocket. A transport, protocol or decryption
///   failure, and cancellation, is an [`io::Error`] whose [`source`](Error::source) is the [`CarrierError`]; bytes
///   received before it are delivered first.
/// - **Writing** hands bytes to the background task. `flush` does not wait for the network; `shutdown` does.
/// - **`shutdown`** sends everything written, then the WebSocket close frame, and returns once both are flushed. A
///   WebSocket has no half-close: the peer answers by closing too, so only what it had already sent can still be
///   read, followed by end of file. Protocols that signal "request complete" by half-closing need their own framing.
/// - **Dropping** starts the same close in the background without reporting its result, and ends the task after at
///   most two seconds. Await `shutdown` first when the last bytes matter.
/// - **Cancelling** the token closes the WebSocket and ends the task within the same bound.
pub struct CarrierStream {
    app: DuplexStream,
    failure: Arc<OnceLock<Arc<CarrierError>>>,
    close_sent: Pin<Box<WaitForCancellationFutureOwned>>,
    _dropped: DropGuard,
}

impl CarrierStream {
    /// Carries bytes over `socket` as plain binary messages until closed, dropped or `cancel`led.
    ///
    /// # Panics
    /// Outside a Tokio runtime, which the background task needs.
    #[must_use]
    pub fn plain<S>(socket: WebSocketStream<S>, cancel: CancellationToken) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn(socket, FrameCodec::Plain, cancel)
    }

    /// Carries bytes over `socket` as Noise-encrypted messages until closed, dropped or `cancel`led.
    ///
    /// # Panics
    /// Outside a Tokio runtime, which the background task needs.
    #[must_use]
    pub fn encrypted<S>(socket: WebSocketStream<S>, transport: NoiseTransport, cancel: CancellationToken) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn(socket, FrameCodec::Noise(Arc::new(Mutex::new(transport))), cancel)
    }

    fn spawn<S>(socket: WebSocketStream<S>, codec: FrameCodec, cancel: CancellationToken) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (app, carrier_end) = tokio::io::duplex(BUFFER_BYTES);
        let failure = Arc::new(OnceLock::new());
        let close_sent = CancellationToken::new();
        let dropped = CancellationToken::new();
        let outcome = Outcome { failure: Arc::clone(&failure), close_sent: close_sent.clone(), clean: false };
        tokio::spawn(carry(socket, codec, carrier_end, outcome, cancel, dropped.clone()));
        Self { app, failure, close_sent: Box::pin(close_sent.cancelled_owned()), _dropped: dropped.drop_guard() }
    }

    fn check_failure(&self) -> io::Result<()> {
        self.failure.get().map_or(Ok(()), |cause| Err(SessionFailure(Arc::clone(cause)).into()))
    }
}

impl fmt::Debug for CarrierStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierStream").field("failure", &self.failure.get()).finish_non_exhaustive()
    }
}

impl AsyncRead for CarrierStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let filled_before = buf.filled().len();
        ready!(Pin::new(&mut self.app).poll_read(cx, buf))?;
        let end_of_stream = buf.filled().len() == filled_before && buf.remaining() > 0;
        Poll::Ready(if end_of_stream { self.check_failure() } else { Ok(()) })
    }
}

impl AsyncWrite for CarrierStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.check_failure()?;
        let written = ready!(Pin::new(&mut self.app).poll_write(cx, buf));
        if written.is_err() {
            // Why: the session may have failed since the check above; its cause says more than a broken pipe.
            self.check_failure()?;
        }
        Poll::Ready(written)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_failure()?;
        Pin::new(&mut self.app).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.app).poll_shutdown(cx))?;
        ready!(self.close_sent.as_mut().poll(cx));
        Poll::Ready(self.check_failure())
    }
}

/// How the session ended, published before the stream's buffers close.
///
/// Dropping it unfinished (a cancelled session, or a runtime that shut down mid-session) records a cancellation, so
/// a truncated stream never reads as a clean end of file.
struct Outcome {
    failure: Arc<OnceLock<Arc<CarrierError>>>,
    close_sent: CancellationToken,
    clean: bool,
}

impl Outcome {
    fn fail(&self, err: CarrierError) {
        // Why: the first failure is the cause; anything after it is a consequence of tearing the session down.
        let _ = self.failure.set(Arc::new(err));
    }
}

impl Drop for Outcome {
    fn drop(&mut self) {
        if !self.clean {
            self.fail(CarrierError::Cancelled);
        }
        self.close_sent.cancel();
    }
}

async fn carry<S>(
    socket: WebSocketStream<S>,
    codec: FrameCodec,
    mut carrier_end: DuplexStream,
    outcome: Outcome,
    cancel: CancellationToken,
    dropped: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Why: locals drop before parameters, so the outcome is published before `carrier_end` closes and wakes the reader.
    let mut outcome = outcome;
    let stop = CancellationToken::new();
    // Why: the pipe only borrows `carrier_end`; if it owned it, a failing pipe would close it before the failure is
    // published.
    let (read, write) = tokio::io::split(&mut carrier_end);
    let mut pipe = pin!(pipe_with_codec(socket, read, write, codec, stop.clone(), outcome.close_sent.clone()));
    tokio::select! {
        biased;
        result = &mut pipe => match result {
            Ok(_) => outcome.clean = true,
            Err(err) => outcome.fail(err),
        },
        () = cancel.cancelled() => {
            outcome.fail(CarrierError::Cancelled);
            stop.cancel();
            // Why: the cancellation is already the recorded outcome, and the pipe bounds how long it takes to stop.
            let _ = pipe.await;
        }
        () = dropped.cancelled() => {
            if let Ok(Err(err)) = tokio::time::timeout(CANCEL_CLOSE_TIMEOUT, pipe).await {
                tracing::debug!(%err, "dropped carrier stream did not close cleanly");
            }
        }
    }
}

/// Makes one session failure reportable from every later read and write.
#[derive(Debug)]
struct SessionFailure(Arc<CarrierError>);

impl fmt::Display for SessionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("carrier session failed")
    }
}

impl Error for SessionFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

impl From<SessionFailure> for io::Error {
    fn from(failure: SessionFailure) -> Self {
        let kind = match failure.0.as_ref() {
            CarrierError::Io(err) | CarrierError::WebSocket(tungstenite::Error::Io(err)) => err.kind(),
            CarrierError::WebSocket(tungstenite::Error::Protocol(
                tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
            )) => io::ErrorKind::ConnectionReset,
            CarrierError::Cancelled => io::ErrorKind::ConnectionAborted,
            CarrierError::WebSocket(_) | CarrierError::InvalidUrl(_) | CarrierError::Auth(_) | CarrierError::E2e(_) => {
                io::ErrorKind::InvalidData
            }
        };
        Self::new(kind, failure)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use flareway_auth::carrier::CarrierRoute;
    use flareway_auth::noise::NoisePrivateKey;
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::protocol::Role;

    use super::*;
    use crate::carrier::{handshake_e2e_client, handshake_e2e_server};

    const DEADLINE: Duration = Duration::from_secs(10);

    type Socket = WebSocketStream<DuplexStream>;

    async fn within<F: Future>(step: F) -> F::Output {
        tokio::time::timeout(DEADLINE, step).await.expect("step finishes before its deadline")
    }

    async fn socket_pair() -> (Socket, Socket) {
        let (client, server) = duplex(16 * 1024);
        (
            WebSocketStream::from_raw_socket(client, Role::Client, None).await,
            WebSocketStream::from_raw_socket(server, Role::Server, None).await,
        )
    }

    async fn noise_handshake(client: &mut Socket, server: &mut Socket) -> (NoiseTransport, NoiseTransport) {
        let key = NoisePrivateKey::generate().expect("key");
        let public = key.public_key();
        let route = CarrierRoute::Tcp("pg".into());
        let (initiator, responder) = within(async {
            tokio::join!(
                handshake_e2e_client(client, &public, &route, CancellationToken::new()),
                handshake_e2e_server(server, &key, &route, CancellationToken::new()),
            )
        })
        .await;
        (initiator.expect("client handshake"), responder.expect("server handshake"))
    }

    fn cause(err: &io::Error) -> &CarrierError {
        err.source().and_then(<dyn Error>::downcast_ref).expect("the carrier error is the source")
    }

    /// Full-duplex transfer larger than every buffer in the path, then a close started by the client.
    async fn exchanges_and_closes(mut client: CarrierStream, mut server: CarrierStream) {
        let request: Vec<u8> = (0..300_000u32).map(|i| u8::try_from(i % 251).expect("below 256")).collect();
        let response: Vec<u8> = (0..300_000u32).map(|i| u8::try_from(i % 241).expect("below 256")).collect();
        let (mut at_server, mut at_client) = (vec![0; 300_000], vec![0; 300_000]);
        {
            let (mut client_read, mut client_write) = tokio::io::split(&mut client);
            let (mut server_read, mut server_write) = tokio::io::split(&mut server);
            within(async {
                tokio::try_join!(
                    client_write.write_all(&request),
                    server_write.write_all(&response),
                    server_read.read_exact(&mut at_server),
                    client_read.read_exact(&mut at_client),
                )
            })
            .await
            .expect("both directions flow");
        }
        assert!(at_server == request && at_client == response, "bytes arrive unchanged and in order");

        client.write_all(b"last words").await.expect("write");
        within(client.shutdown()).await.expect("close is sent");
        let mut rest = Vec::new();
        within(server.read_to_end(&mut rest)).await.expect("server sees a clean end");
        assert_eq!(rest, b"last words");
        rest.clear();
        within(client.read_to_end(&mut rest)).await.expect("client sees a clean end");
        assert_eq!(rest, b"");
    }

    #[tokio::test]
    async fn plain_stream_exchanges_and_closes() {
        let (client, server) = socket_pair().await;
        exchanges_and_closes(
            CarrierStream::plain(client, CancellationToken::new()),
            CarrierStream::plain(server, CancellationToken::new()),
        )
        .await;
    }

    #[tokio::test]
    async fn encrypted_stream_exchanges_and_closes() {
        let (mut client, mut server) = socket_pair().await;
        let (initiator, responder) = noise_handshake(&mut client, &mut server).await;
        exchanges_and_closes(
            CarrierStream::encrypted(client, initiator, CancellationToken::new()),
            CarrierStream::encrypted(server, responder, CancellationToken::new()),
        )
        .await;
    }

    #[tokio::test]
    async fn answers_pings_while_nobody_polls_the_stream() {
        let (client, mut peer) = socket_pair().await;
        let _idle = CarrierStream::plain(client, CancellationToken::new());
        peer.send(Message::Ping(Bytes::from_static(b"alive?"))).await.expect("ping");
        let answer = within(peer.next()).await.expect("open").expect("message");
        assert_eq!(answer, Message::Pong(Bytes::from_static(b"alive?")));
    }

    #[tokio::test]
    async fn cancelling_closes_the_websocket_and_fails_the_pending_read() {
        let (client, mut peer) = socket_pair().await;
        let cancel = CancellationToken::new();
        let mut stream = CarrierStream::plain(client, cancel.clone());
        let mut buf = [0; 8];
        let err = within(async {
            let cancel_then_expect_close = async {
                cancel.cancel();
                peer.next().await
            };
            // `join!` polls in order, so the read is pending before the cancellation.
            let (read, closed) = tokio::join!(biased; stream.read(&mut buf), cancel_then_expect_close);
            assert!(matches!(closed, Some(Ok(Message::Close(_)))), "{closed:?}");
            read
        })
        .await
        .expect_err("cancellation is not an end of file");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(matches!(cause(&err), CarrierError::Cancelled));
        assert!(stream.write_all(b"late").await.is_err());
    }

    #[tokio::test]
    async fn a_connection_lost_without_a_close_fails_the_read_after_the_received_bytes() {
        let (client, mut peer) = socket_pair().await;
        let mut stream = CarrierStream::plain(client, CancellationToken::new());
        peer.send(Message::Binary(Bytes::from_static(b"partial"))).await.expect("sent");
        drop(peer);

        let mut received = Vec::new();
        let err = within(stream.read_to_end(&mut received)).await.expect_err("truncation is not an end of file");
        assert_eq!(received, b"partial");
        assert!(matches!(cause(&err), CarrierError::WebSocket(_)), "{err:?}");
    }

    #[tokio::test]
    async fn a_message_that_does_not_decrypt_fails_reads_and_writes() {
        let (mut client, mut peer) = socket_pair().await;
        let (initiator, _responder) = noise_handshake(&mut client, &mut peer).await;
        let mut stream = CarrierStream::encrypted(client, initiator, CancellationToken::new());
        peer.send(Message::Binary(Bytes::from_static(&[7; 64]))).await.expect("sent");

        let err = within(stream.read_u8()).await.expect_err("forged data is not an end of file");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(matches!(cause(&err), CarrierError::Auth(_)), "{err:?}");
        let err = within(stream.write_all(b"more")).await.expect_err("the session is over");
        assert!(matches!(cause(&err), CarrierError::Auth(_)), "{err:?}");
    }

    #[tokio::test]
    async fn dropping_sends_written_bytes_and_releases_the_transport_without_a_close_reply() {
        let (carrier_io, mut silent_peer) = duplex(16 * 1024);
        // Why: only the server role sends unmasked frames, whose bytes can be spelled out below.
        let socket = WebSocketStream::from_raw_socket(carrier_io, Role::Server, None).await;
        let mut stream = CarrierStream::plain(socket, CancellationToken::new());
        stream.write_all(b"bye").await.expect("write");
        drop(stream);

        let mut wire = Vec::new();
        within(silent_peer.read_to_end(&mut wire)).await.expect("the transport is released");
        // RFC 6455 §5.2: a final binary frame of 3 bytes, then an empty close frame.
        assert_eq!(wire, b"\x82\x03bye\x88\x00");
    }
}
