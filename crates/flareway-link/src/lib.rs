//! A byte stream over WebSocket connections that survives the loss of any of them.
//!
//! Two ends that can only dial out meet at a relay which passes WebSocket messages on. Each end numbers the bytes it sends
//! and keeps them until the other end confirms them, so either end can lose its socket, dial again and go on where the
//! other stopped receiving.
//!
//! The wire contract is the section "Link messages" of `docs/adr/022-durable-object-relay.md`.

#![forbid(unsafe_code)]

mod driver;
mod engine;
mod error;
mod message;

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::WebSocketStream;

use driver::{Shared, Waiting};
pub use error::{DialError, LinkError};
pub use message::Malformed;

/// Opens this end's socket to the relay, for the first time or again.
///
/// A dial that takes longer than 20 seconds is dropped and counts as [`DialError::Unreachable`].
pub trait Dial: Send + 'static {
    type Transport: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn dial(&mut self) -> impl Future<Output = Result<WebSocketStream<Self::Transport>, DialError>> + Send;
}

/// One end of a link, readable and writable as one byte stream.
///
/// A background task carries the bytes and dials again whenever the socket is lost. The two directions end separately.
///
/// - **Reading** yields end of file only after the other end finished sending. When the link fails, reading first yields
///   the bytes received before that, then an [`io::Error`] that carries the [`LinkError`]. At most 4 MiB wait for a slow
///   reader; beyond that the other end is held back.
/// - **Writing** accepts bytes while less than 4 MiB are unconfirmed, also while there is no socket. They leave at once;
///   `flush` has nothing to wait for.
/// - **`shutdown`** ends the outgoing direction and returns once the other end received everything, though its
///   application may not have read it yet. Reading goes on.
/// - **Dropping** ends the outgoing direction and throws away what still arrives. The task goes on delivering for at most
///   10 seconds, then resets the link if it is not finished, and takes at most 2 more seconds to close the socket.
///
/// An end that is finished, but cannot know whether its last confirmation arrived, stays in the background until the
/// other end closes the link or was silent for 65 seconds. Nothing waits for that, and a process may exit meanwhile.
///
/// The link fails when nothing came from the other end for 10 minutes, when a dial is [refused](DialError::Refused), or
/// when the other end resets it, leaves early or has lost its state.
#[derive(Debug)]
pub struct LinkStream {
    shared: Arc<Shared>,
}

impl LinkStream {
    /// Starts one end of a link on `first`, or on a socket from `dial` if there is none yet.
    ///
    /// # Panics
    /// Outside a Tokio runtime, which the background task needs.
    #[must_use]
    pub fn start<D: Dial>(first: Option<WebSocketStream<D::Transport>>, dial: D) -> Self {
        let shared = Arc::new(Shared::new());
        driver::spawn(Arc::clone(&shared), first, dial);
        Self { shared }
    }
}

impl Drop for LinkStream {
    fn drop(&mut self) {
        self.shared.abandon();
    }
}

impl AsyncRead for LinkStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        ready!(self.shared.call(Waiting::Reader(cx.waker()), |engine| engine.read(buf)))?;
        if self.shared.owes_the_peer() {
            self.shared.wake_driver();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for LinkStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let accepted = ready!(self.shared.call(Waiting::Writer(cx.waker()), |engine| engine.write(buf)))?;
        self.shared.wake_driver();
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.shared.flush())
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let confirmed = self.shared.call(Waiting::Writer(cx.waker()), engine::Engine::shutdown);
        self.shared.wake_driver();
        confirmed
    }
}
