//! Byte-stream adapters over HTTP/2 stream halves, with flow control handled at the boundary.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h2::{RecvStream, SendStream};
use http_body::{Frame, SizeHint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A full-duplex byte stream over one HTTP/2 stream: the control stream, WebSocket and TCP tunnels.
pub type H2Duplex = tokio::io::Join<H2Reader, H2Writer>;

#[must_use]
pub fn duplex(recv: RecvStream, send: SendStream<Bytes>) -> H2Duplex {
    tokio::io::join(H2Reader::new(recv), H2Writer::new(send))
}

fn to_io_error(err: h2::Error) -> io::Error {
    if err.is_io() {
        return err.into_io().unwrap_or_else(|| io::Error::other("HTTP/2 i/o error"));
    }
    io::Error::other(err)
}

/// A stream reset with `NO_ERROR` is how HTTP/2 peers end a stream early without failing it.
fn is_graceful_reset(err: &h2::Error) -> bool {
    err.reason() == Some(h2::Reason::NO_ERROR)
}

pub struct H2Reader {
    recv: RecvStream,
    pending: Bytes,
    finished: bool,
}

impl H2Reader {
    #[must_use]
    pub fn new(recv: RecvStream) -> Self {
        Self { recv, pending: Bytes::new(), finished: false }
    }
}

impl AsyncRead for H2Reader {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.pending.is_empty() {
            if this.finished {
                return Poll::Ready(Ok(()));
            }
            match ready!(this.recv.poll_data(cx)) {
                Some(Ok(data)) => {
                    // Why: releasing on receipt keeps the peer's window open; at most one DATA frame is buffered here.
                    this.recv.flow_control().release_capacity(data.len()).map_err(to_io_error)?;
                    this.pending = data;
                }
                Some(Err(err)) if is_graceful_reset(&err) => this.finished = true,
                Some(Err(err)) => return Poll::Ready(Err(to_io_error(err))),
                None => this.finished = true,
            }
        }
        let n = this.pending.len().min(buf.remaining());
        buf.put_slice(&this.pending[..n]);
        this.pending.advance(n);
        Poll::Ready(Ok(()))
    }
}

pub struct H2Writer {
    send: SendStream<Bytes>,
    ended: bool,
}

impl H2Writer {
    #[must_use]
    pub fn new(send: SendStream<Bytes>) -> Self {
        Self { send, ended: false }
    }

    /// Sends `data` without copying, waiting for flow-control capacity as needed.
    pub async fn send_bytes(&mut self, mut data: Bytes) -> io::Result<()> {
        while !data.is_empty() {
            self.send.reserve_capacity(data.len());
            let granted = std::future::poll_fn(|cx| match self.send.poll_capacity(cx) {
                Poll::Ready(Some(Ok(n))) => Poll::Ready(Ok(n)),
                Poll::Ready(Some(Err(err))) => Poll::Ready(Err(to_io_error(err))),
                Poll::Ready(None) => Poll::Ready(Err(self.broken_pipe(cx))),
                Poll::Pending => Poll::Pending,
            })
            .await?;
            let chunk = data.split_to(granted.min(data.len()));
            self.send.send_data(chunk, false).map_err(to_io_error)?;
        }
        Ok(())
    }

    /// Ends the stream with trailers instead of an empty final DATA frame.
    pub fn send_trailers(&mut self, trailers: http::HeaderMap) -> io::Result<()> {
        self.ended = true;
        self.send.send_trailers(trailers).map_err(to_io_error)
    }

    fn broken_pipe(&mut self, cx: &mut Context<'_>) -> io::Error {
        match self.send.poll_reset(cx) {
            Poll::Ready(Ok(reason)) => io::Error::new(io::ErrorKind::BrokenPipe, format!("stream reset: {reason}")),
            Poll::Ready(Err(err)) => to_io_error(err),
            Poll::Pending => io::Error::new(io::ErrorKind::BrokenPipe, "HTTP/2 stream closed"),
        }
    }
}

impl AsyncWrite for H2Writer {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        this.send.reserve_capacity(buf.len());
        let granted = match ready!(this.send.poll_capacity(cx)) {
            Some(Ok(n)) => n,
            Some(Err(err)) => return Poll::Ready(Err(to_io_error(err))),
            None => return Poll::Ready(Err(this.broken_pipe(cx))),
        };
        let n = granted.min(buf.len());
        this.send.send_data(Bytes::copy_from_slice(&buf[..n]), false).map_err(to_io_error)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Why: frames are flushed by the task driving the HTTP/2 connection, not by stream handles.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.ended {
            this.ended = true;
            this.send.send_data(Bytes::new(), true).map_err(to_io_error)?;
        }
        Poll::Ready(Ok(()))
    }
}

/// A request body from the edge, fed to an origin HTTP client.
pub struct EdgeBody {
    recv: RecvStream,
    data_done: bool,
}

impl EdgeBody {
    #[must_use]
    pub fn new(recv: RecvStream) -> Self {
        Self { recv, data_done: false }
    }

    pub fn into_inner(self) -> RecvStream {
        self.recv
    }
}

impl http_body::Body for EdgeBody {
    type Data = Bytes;
    type Error = h2::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, h2::Error>>> {
        let this = &mut *self;
        if !this.data_done {
            match ready!(this.recv.poll_data(cx)) {
                Some(Ok(data)) => {
                    this.recv.flow_control().release_capacity(data.len())?;
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                Some(Err(err)) => return Poll::Ready(Some(Err(err))),
                None => this.data_done = true,
            }
        }
        match ready!(this.recv.poll_trailers(cx)) {
            Ok(Some(trailers)) => Poll::Ready(Some(Ok(Frame::trailers(trailers)))),
            Ok(None) => Poll::Ready(None),
            Err(err) => Poll::Ready(Some(Err(err))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.recv.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}
