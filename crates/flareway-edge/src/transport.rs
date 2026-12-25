//! Origin-facing streams, independent of the edge transport's framing.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use futures_util::TryStreamExt;
use futures_util::stream::MapErr;
use http::{HeaderMap, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyDataStream;
use hyper::body::Incoming;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf, WriteHalf};
use tokio_util::io::{StreamReader, poll_read_buf};

use flareway_protocol::h2io::{self, H2Reader, H2Writer};
use flareway_protocol::{headers, quic_wire};

use crate::private_http::{PrivateResponder, PrivateWriter};

// Why: matches 64 KiB socket/proxy streaming chunks so the stream can coalesce ready frames directly into
// BytesMut spare capacity without zero-initializing stack buffers or copying slices on every poll.
const BODY_READ_CHUNK: usize = 64 * 1024;

pub enum EdgeBody {
    Http2(h2io::EdgeBody),
    Quic(RawBody<quinn::RecvStream>),
    /// A request inside a private-network stream.
    Private(Incoming),
    /// What follows the WebSocket upgrade of such a request.
    Upgraded(RawBody<ReadHalf<DuplexStream>>),
}

/// A body without framing of its own: every byte until the stream ends.
pub struct RawBody<R> {
    recv: R,
    buf: BytesMut,
    finished: bool,
}

impl<R: AsyncRead + Unpin> RawBody<R> {
    fn new(recv: R) -> Self {
        Self { recv, buf: BytesMut::new(), finished: false }
    }

    fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        if self.finished {
            return Poll::Ready(None);
        }
        self.buf.reserve(BODY_READ_CHUNK);
        match std::task::ready!(poll_read_buf(Pin::new(&mut self.recv), cx, &mut self.buf)) {
            Err(err) => {
                self.finished = true;
                Poll::Ready(Some(Err(err)))
            }
            Ok(0) => {
                self.finished = true;
                Poll::Ready(None)
            }
            Ok(_) => Poll::Ready(Some(Ok(Frame::data(self.buf.split().freeze())))),
        }
    }
}

impl EdgeBody {
    #[must_use]
    pub fn http2(recv: h2::RecvStream) -> Self {
        Self::Http2(h2io::EdgeBody::new(recv))
    }

    #[must_use]
    pub fn quic(recv: quinn::RecvStream) -> Self {
        Self::Quic(RawBody::new(recv))
    }

    pub(crate) fn upgraded(recv: ReadHalf<DuplexStream>) -> Self {
        Self::Upgraded(RawBody::new(recv))
    }

    #[must_use]
    pub fn into_reader(self) -> EdgeReader {
        match self {
            Self::Http2(body) => EdgeReader::Http2(H2Reader::new(body.into_inner())),
            Self::Quic(body) => EdgeReader::Quic(body.recv),
            Self::Private(body) => {
                let data = BodyDataStream::new(body).map_err(io::Error::other as fn(hyper::Error) -> io::Error);
                EdgeReader::Private(StreamReader::new(data))
            }
            Self::Upgraded(body) => EdgeReader::Upgraded(body.recv),
        }
    }
}

impl Body for EdgeBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        match self.get_mut() {
            Self::Http2(body) => {
                Pin::new(body).poll_frame(cx).map(|frame| frame.map(|result| result.map_err(io::Error::other)))
            }
            Self::Quic(body) => body.poll_frame(cx),
            Self::Private(body) => {
                Pin::new(body).poll_frame(cx).map(|frame| frame.map(|result| result.map_err(io::Error::other)))
            }
            Self::Upgraded(body) => body.poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Http2(body) => body.is_end_stream(),
            Self::Quic(body) => body.finished,
            Self::Private(body) => body.is_end_stream(),
            Self::Upgraded(body) => body.finished,
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

/// The data of a request inside a private-network stream, with hyper's errors as IO errors.
type PrivateData = MapErr<BodyDataStream<Incoming>, fn(hyper::Error) -> io::Error>;

pub enum EdgeReader {
    Http2(H2Reader),
    Quic(quinn::RecvStream),
    Private(StreamReader<PrivateData, Bytes>),
    Upgraded(ReadHalf<DuplexStream>),
}

impl AsyncRead for EdgeReader {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http2(reader) => Pin::new(reader).poll_read(cx, buf),
            Self::Quic(reader) => Pin::new(reader).poll_read(cx, buf),
            Self::Private(reader) => Pin::new(reader).poll_read(cx, buf),
            Self::Upgraded(reader) => Pin::new(reader).poll_read(cx, buf),
        }
    }
}

pub enum EdgeWriter {
    Http2(H2Writer),
    Quic(QuicWriter),
    Private(PrivateWriter),
    Upgraded(WriteHalf<DuplexStream>),
}

pub struct QuicWriter {
    send: quinn::SendStream,
    finished: bool,
}

impl QuicWriter {
    pub(crate) fn new(send: quinn::SendStream) -> Self {
        Self { send, finished: false }
    }

    async fn send_bytes(&mut self, data: Bytes) -> io::Result<()> {
        // Why: `write_chunk` transfers `Bytes` ownership straight to Quinn without copying into a fresh buffer.
        self.send.write_chunk(data).await.map_err(io::Error::from)
    }
}

impl Drop for QuicWriter {
    fn drop(&mut self) {
        if !self.finished {
            // Why: quinn implicitly sends FIN on drop; an incomplete response must reset instead. A ClosedStream
            // result means the peer already terminated this stream, so no further cancellation is possible.
            let _ = self.send.reset(quinn::VarInt::from_u32(0));
        }
    }
}

impl AsyncWrite for QuicWriter {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.get_mut().send), cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let writer = self.get_mut();
        if writer.finished {
            return Poll::Ready(Ok(()));
        }
        std::task::ready!(Pin::new(&mut writer.send).poll_shutdown(cx))?;
        writer.finished = true;
        Poll::Ready(Ok(()))
    }
}

impl EdgeWriter {
    pub async fn send_bytes(&mut self, data: Bytes) -> io::Result<()> {
        match self {
            Self::Http2(writer) => writer.send_bytes(data).await,
            Self::Quic(writer) => writer.send_bytes(data).await,
            Self::Private(writer) => writer.send_bytes(data).await,
            Self::Upgraded(writer) => writer.write_all(&data).await,
        }
    }

    pub async fn send_trailers(&mut self, trailers: HeaderMap) -> io::Result<()> {
        match self {
            Self::Http2(writer) => writer.send_trailers(trailers),
            // Why: Cloudflare's QUIC metadata protocol has no trailer frame (quic_connection.go AddTrailer).
            Self::Quic(writer) => AsyncWriteExt::shutdown(writer).await,
            Self::Private(writer) => writer.send_trailers(trailers).await,
            // Why: an upgraded stream carries no HTTP message that trailers could end.
            Self::Upgraded(writer) => writer.shutdown().await,
        }
    }
}

impl AsyncWrite for EdgeWriter {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Http2(writer) => Pin::new(writer).poll_write(cx, buf),
            Self::Quic(writer) => AsyncWrite::poll_write(Pin::new(writer), cx, buf),
            Self::Private(writer) => Pin::new(writer).poll_write(cx, buf),
            Self::Upgraded(writer) => Pin::new(writer).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http2(writer) => Pin::new(writer).poll_flush(cx),
            Self::Quic(writer) => Pin::new(writer).poll_flush(cx),
            Self::Private(writer) => Pin::new(writer).poll_flush(cx),
            Self::Upgraded(writer) => Pin::new(writer).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http2(writer) => Pin::new(writer).poll_shutdown(cx),
            Self::Quic(writer) => Pin::new(writer).poll_shutdown(cx),
            Self::Private(writer) => Pin::new(writer).poll_shutdown(cx),
            Self::Upgraded(writer) => Pin::new(writer).poll_shutdown(cx),
        }
    }
}

pub enum EdgeResponder {
    Http2(h2::server::SendResponse<Bytes>),
    Quic(QuicWriter),
    Private(PrivateResponder),
}

impl EdgeResponder {
    #[must_use]
    pub fn quic(send: quinn::SendStream) -> Self {
        Self::Quic(QuicWriter::new(send))
    }
    pub async fn send_origin(self, status: StatusCode, headers: &HeaderMap, end: bool) -> io::Result<EdgeWriter> {
        self.send(status, headers, end, false).await
    }

    pub async fn send_status(self, status: StatusCode) -> io::Result<()> {
        self.send(status, &HeaderMap::new(), true, true).await?;
        Ok(())
    }

    async fn send(self, status: StatusCode, headers: &HeaderMap, end: bool, generated: bool) -> io::Result<EdgeWriter> {
        let mut writer = match self {
            Self::Http2(mut respond) => {
                let head = if generated {
                    headers::connector_response(status)
                } else {
                    headers::origin_response(status, headers)
                };
                let send = respond.send_response(head, end).map_err(io::Error::other)?;
                return Ok(EdgeWriter::Http2(H2Writer::new(send)));
            }
            Self::Quic(mut send) => {
                let head =
                    quic_wire::response(status, &headers::forwarded_headers(headers)).map_err(io::Error::other)?;
                AsyncWriteExt::write_all(&mut send, &head).await?;
                EdgeWriter::Quic(send)
            }
            Self::Private(respond) => return respond.send(status, headers, end),
        };
        if end {
            writer.shutdown().await?;
        }
        Ok(writer)
    }
}

#[must_use]
pub fn duplex(body: EdgeBody, writer: EdgeWriter) -> tokio::io::Join<EdgeReader, EdgeWriter> {
    tokio::io::join(body.into_reader(), writer)
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
