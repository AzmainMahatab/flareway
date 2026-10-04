//! A minimal Cap'n Proto RPC client for the tunnel control stream.
//!
//! The connector only ever calls methods on the edge's bootstrap capability, one call at a time, so this is a
//! sequential state machine (bootstrap, call, return, finish) rather than a general RPC system. Anything the edge
//! asks of us is answered with an exception or `unimplemented`, as the RPC spec requires.

use bytes::BytesMut;
use capnp::message::{Builder, HeapAllocator, Reader, ReaderOptions};
use capnp::serialize::OwnedSegments;
use capnp::traits::HasTypeId;
use flareway_proto::rpc_capnp::{cap_descriptor, exception, message, payload, return_};
use flareway_proto::tunnelrpc_capnp::configuration_manager;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, warn};

use crate::EdgeError;

// Why: matches capnp's own reader limits (`SEGMENTS_COUNT_LIMIT` and the default traversal limit of 8 Mi words);
// registration messages are a few hundred bytes, so anything near these is a corrupt or hostile stream.
const MAX_SEGMENTS: usize = 512;
const MAX_MESSAGE_WORDS: usize = 8 * 1024 * 1024;
const WORD_BYTES: usize = 8;

pub type ImportId = u32;

/// A received `Return.results`, kept alive so typed readers can borrow from it.
pub struct Answer {
    message: Reader<OwnedSegments>,
}

impl Answer {
    pub fn payload(&self) -> Result<payload::Reader<'_>, EdgeError> {
        let root: message::Reader<'_> = self.message.get_root()?;
        let message::Return(ret) = root.which().map_err(capnp::Error::from)? else {
            unreachable!("invariant: an Answer is only built from a Return message");
        };
        match ret?.which().map_err(capnp::Error::from)? {
            return_::Results(results) => Ok(results?),
            _ => unreachable!("invariant: an Answer is only built from a Return carrying results"),
        }
    }
}

/// What to do with one inbound message while waiting for a given answer.
enum Inbound {
    Answer,
    Failed(EdgeError),
    RefuseQuestion(u32),
    Unimplemented,
    Ignore,
}

pub struct RpcConn<S> {
    io: S,
    // Why: inbound bytes are buffered here, not in a read future, so `recv` stays cancel-safe inside `select!`.
    inbound: BytesMut,
    next_question: u32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> RpcConn<S> {
    pub fn new(io: S) -> Self {
        Self { io, inbound: BytesMut::new(), next_question: 0 }
    }

    /// Asks for the edge's bootstrap capability and returns its import id.
    pub async fn bootstrap(&mut self) -> Result<ImportId, EdgeError> {
        let question = self.allocate_question();
        let mut builder = Builder::new_default();
        builder.init_root::<message::Builder<'_>>().init_bootstrap().set_question_id(question);
        self.send(&builder).await?;
        let answer = self.await_answer(question).await?;
        bootstrap_import(&answer.payload()?)
    }

    /// Calls `interface.method` on an imported capability; `fill` writes the parameter struct.
    pub async fn call(
        &mut self,
        target: ImportId,
        interface: u64,
        method: u16,
        fill: impl FnOnce(capnp::any_pointer::Builder<'_>) -> capnp::Result<()>,
    ) -> Result<Answer, EdgeError> {
        let question = self.allocate_question();
        let mut builder = Builder::new_default();
        {
            let mut call = builder.init_root::<message::Builder<'_>>().init_call();
            call.set_question_id(question);
            call.set_interface_id(interface);
            call.set_method_id(method);
            call.reborrow().init_target().set_imported_cap(target);
            fill(call.init_params().init_content())?;
        }
        self.send(&builder).await?;
        self.await_answer(question).await
    }

    /// Answers edge-initiated messages until `stop` completes; fails if the edge closes the stream first.
    pub async fn serve_until(&mut self, stop: impl Future<Output = ()>) -> Result<(), EdgeError> {
        tokio::pin!(stop);
        loop {
            tokio::select! {
                () = &mut stop => return Ok(()),
                received = self.recv() => {
                    let msg = received?.ok_or(EdgeError::EdgeClosed("the tunnel was unregistered"))?;
                    match classify_inbound(&msg, None)? {
                        Inbound::Failed(err) => return Err(err),
                        other => {
                        let reply = reply_for(&other, &msg)?;
                        self.react(reply).await?;
                    }
                    }
                }
            }
        }
    }

    fn allocate_question(&mut self) -> u32 {
        let id = self.next_question;
        self.next_question += 1;
        id
    }

    async fn await_answer(&mut self, question: u32) -> Result<Answer, EdgeError> {
        loop {
            let msg = self.recv().await?.ok_or(EdgeError::EdgeClosed("answering an RPC call"))?;
            match classify_inbound(&msg, Some(question))? {
                Inbound::Answer => {
                    self.send(&finish(question)).await?;
                    return Ok(Answer { message: msg });
                }
                Inbound::Failed(err) => {
                    self.send(&finish(question)).await?;
                    return Err(err);
                }
                other => {
                    let reply = reply_for(&other, &msg)?;
                    self.react(reply).await?;
                }
            }
        }
    }

    async fn react(&mut self, reply: Option<Builder<HeapAllocator>>) -> Result<(), EdgeError> {
        match reply {
            Some(reply) => self.send(&reply).await,
            None => Ok(()),
        }
    }

    async fn send(&mut self, builder: &Builder<HeapAllocator>) -> Result<(), EdgeError> {
        let frame = capnp::serialize::write_message_to_words(builder);
        self.io.write_all(&frame).await?;
        self.io.flush().await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Reader<OwnedSegments>>, EdgeError> {
        loop {
            if let Some(frame) = take_frame(&mut self.inbound)? {
                return Ok(Some(capnp::serialize::read_message(&frame[..], ReaderOptions::new())?));
            }
            if self.io.read_buf(&mut self.inbound).await? == 0 {
                if self.inbound.is_empty() {
                    return Ok(None);
                }
                return Err(EdgeError::RpcProtocol("stream ended inside a message".into()));
            }
        }
    }
}

/// Serves the capability the QUIC edge bootstraps for remote configuration pushes.
pub(crate) async fn serve_configuration<S: AsyncRead + AsyncWrite + Unpin>(
    io: S,
    deadline: Duration,
) -> Result<(), EdgeError> {
    let mut rpc = RpcConn::new(io);
    let serving = async {
        while let Some(message) = rpc.recv().await? {
            if let Some(reply) = configuration_reply(&message)? {
                rpc.io.write_all(&reply).await?;
                rpc.io.flush().await?;
            }
        }
        rpc.io.shutdown().await?;
        Ok(())
    };
    tokio::time::timeout(deadline, serving).await.map_err(|_| EdgeError::Timeout("QUIC configuration RPC"))?
}

fn configuration_reply(original: &Reader<OwnedSegments>) -> Result<Option<Vec<u8>>, EdgeError> {
    let root: message::Reader<'_> = original.get_root()?;
    let mut reply = Builder::new_default();
    match root.which().map_err(capnp::Error::from)? {
        message::Bootstrap(bootstrap) => {
            return Ok(Some(configuration_bootstrap(bootstrap?.get_question_id())));
        }
        message::Call(call) => {
            let call = call?;
            if call.get_interface_id() != configuration_manager::Client::TYPE_ID || call.get_method_id() != 0 {
                return Ok(Some(capnp::serialize::write_message_to_words(&refusal(call.get_question_id()))));
            }
            let target = call.get_target()?.which().map_err(capnp::Error::from)?;
            if !matches!(target, flareway_proto::rpc_capnp::message_target::ImportedCap(0)) {
                return Ok(Some(capnp::serialize::write_message_to_words(&refusal(call.get_question_id()))));
            }
            let params: configuration_manager::update_configuration_params::Reader<'_> =
                call.get_params()?.get_content().get_as()?;
            if params.get_config()?.len() > 1 << 20 {
                return Err(EdgeError::QuicProtocol("configuration exceeds 1 MiB"));
            }
            let version = params.get_version();
            debug!(version, "edge pushed a remote configuration; local ingress stays authoritative");
            let mut result = reply.init_root::<message::Builder<'_>>().init_return();
            result.set_answer_id(call.get_question_id());
            let result: configuration_manager::update_configuration_results::Builder<'_> =
                result.init_results().init_content().init_as();
            let mut ack = result.init_result();
            ack.set_latest_applied_version(version);
            ack.set_err("");
        }
        message::Finish(_) | message::Release(_) => return Ok(None),
        message::Abort(exception) => return Err(EdgeError::RpcException(describe(exception?))),
        _ => return Ok(Some(capnp::serialize::write_message_to_words(&unimplemented(original)?))),
    }
    Ok(Some(capnp::serialize::write_message_to_words(&reply)))
}

fn configuration_bootstrap(question: u32) -> Vec<u8> {
    // Why: capnp's builder writes capability pointers only through runtime ClientHooks. This wire server owns
    // export 0 directly, so encode its fixed Return.results layout from rpc.capnp and the capability pointer
    // format (low bits 3, table index 0), without introducing a second RPC runtime.
    let struct_pointer = |data_words: u64, pointers: u64| (data_words << 32) | (pointers << 48);
    let words = [
        struct_pointer(1, 1), // Message
        3,                    // Message.return
        struct_pointer(2, 1), // Return
        u64::from(question),
        0,
        struct_pointer(0, 2),      // Payload
        3,                         // capability table index 0
        1 | (7 << 32) | (2 << 35), // inline-composite list, two element words
        4 | struct_pointer(1, 1),  // one CapDescriptor
        1,                         // CapDescriptor.senderHosted export 0
        0,
    ];
    let count = u32::try_from(words.len()).expect("invariant: the bootstrap frame has eleven words");
    let mut bytes = Vec::with_capacity((words.len() + 1) * WORD_BYTES);
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&count.to_le_bytes());
    for word in words {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes
}

fn classify_inbound(msg: &Reader<OwnedSegments>, awaiting: Option<u32>) -> Result<Inbound, EdgeError> {
    let root: message::Reader<'_> = msg.get_root()?;
    let Ok(which) = root.which() else {
        return Ok(Inbound::Unimplemented);
    };
    Ok(match which {
        message::Return(ret) => classify_return(ret?, awaiting)?,
        message::Abort(exc) => Inbound::Failed(EdgeError::RpcException(format!("edge aborted: {}", describe(exc?)))),
        message::Bootstrap(b) => Inbound::RefuseQuestion(b?.get_question_id()),
        message::Call(c) => Inbound::RefuseQuestion(c?.get_question_id()),
        message::Unimplemented(_) => {
            Inbound::Failed(EdgeError::RpcProtocol("the edge did not understand one of our messages".into()))
        }
        message::Finish(_) | message::Release(_) | message::Resolve(_) | message::Disembargo(_) => Inbound::Ignore,
        _ => Inbound::Unimplemented,
    })
}

/// The reply an inbound message needs, built synchronously so no reader borrow crosses an await.
fn reply_for(action: &Inbound, msg: &Reader<OwnedSegments>) -> Result<Option<Builder<HeapAllocator>>, EdgeError> {
    Ok(match action {
        Inbound::RefuseQuestion(question) => Some(refusal(*question)),
        Inbound::Unimplemented => Some(unimplemented(msg)?),
        Inbound::Ignore | Inbound::Answer | Inbound::Failed(_) => None,
    })
}

fn classify_return(ret: return_::Reader<'_>, awaiting: Option<u32>) -> Result<Inbound, EdgeError> {
    let answer_id = ret.get_answer_id();
    if awaiting != Some(answer_id) {
        warn!(answer_id, "ignoring an RPC return for a question that is not outstanding");
        return Ok(Inbound::Ignore);
    }
    Ok(match ret.which().map_err(capnp::Error::from)? {
        return_::Results(_) => Inbound::Answer,
        return_::Exception(exc) => Inbound::Failed(EdgeError::RpcException(describe(exc?))),
        _ => Inbound::Failed(EdgeError::RpcProtocol("unsupported RPC return variant".into())),
    })
}

fn describe(exc: exception::Reader<'_>) -> String {
    let reason = exc.get_reason().ok().and_then(|r| r.to_str().ok()).unwrap_or("<unreadable reason>");
    format!("{reason} ({:?})", exc.get_type())
}

fn bootstrap_import(results: &payload::Reader<'_>) -> Result<ImportId, EdgeError> {
    let table = results.get_cap_table()?;
    // Why: the capability pointer's table index is not readable without an RPC cap table; a bootstrap result
    // carries exactly one capability, so its single descriptor is the one the content points at.
    if table.len() != 1 {
        return Err(EdgeError::RpcProtocol(format!("bootstrap returned {} capabilities, expected 1", table.len())));
    }
    match table.get(0).which().map_err(capnp::Error::from)? {
        cap_descriptor::SenderHosted(id) | cap_descriptor::SenderPromise(id) => {
            debug!(import_id = id, "bootstrap capability received");
            Ok(id)
        }
        _ => Err(EdgeError::RpcProtocol("bootstrap capability is not hosted by the edge".into())),
    }
}

fn finish(question: u32) -> Builder<HeapAllocator> {
    let mut builder = Builder::new_default();
    let mut fin = builder.init_root::<message::Builder<'_>>().init_finish();
    fin.set_question_id(question);
    fin.set_release_result_caps(true);
    builder
}

fn refusal(question: u32) -> Builder<HeapAllocator> {
    let mut builder = Builder::new_default();
    let mut ret = builder.init_root::<message::Builder<'_>>().init_return();
    ret.set_answer_id(question);
    let mut exc = ret.init_exception();
    exc.set_reason("this connector exports no capabilities");
    exc.set_type(exception::Type::Unimplemented);
    builder
}

fn unimplemented(original: &Reader<OwnedSegments>) -> Result<Builder<HeapAllocator>, EdgeError> {
    let mut builder = Builder::new_default();
    builder.init_root::<message::Builder<'_>>().set_unimplemented(original.get_root()?)?;
    Ok(builder)
}

fn le_u32(bytes: [u8; 4]) -> usize {
    u32::from_le_bytes(bytes) as usize
}

/// Splits one complete message in the standard stream framing (segment table, then segments) off the front of
/// `buf`, or returns `None` until enough bytes have arrived.
fn take_frame(buf: &mut BytesMut) -> Result<Option<BytesMut>, EdgeError> {
    let Some(count) = buf.first_chunk::<4>() else {
        return Ok(None);
    };
    let segments = le_u32(*count) + 1;
    if segments > MAX_SEGMENTS {
        return Err(EdgeError::RpcProtocol(format!("message with {segments} segments")));
    }
    // Why: the segment table is padded to a word boundary; 4 bytes of count plus 4 per segment needs 4 bytes of
    // padding exactly when the segment count is even.
    let header_len = 4 + segments * 4 + if segments.is_multiple_of(2) { 4 } else { 0 };
    if buf.len() < header_len {
        return Ok(None);
    }
    let (sizes, _) = buf[4..4 + segments * 4].as_chunks::<4>();
    let words: usize = sizes.iter().copied().map(le_u32).sum();
    if words > MAX_MESSAGE_WORDS {
        return Err(EdgeError::RpcProtocol(format!("message of {words} words")));
    }
    let total = header_len + words * WORD_BYTES;
    if buf.len() < total {
        buf.reserve(total - buf.len());
        return Ok(None);
    }
    Ok(Some(buf.split_to(total)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    /// The edge side of an in-memory control stream.
    struct Edge {
        io: DuplexStream,
        buf: BytesMut,
    }

    impl Edge {
        async fn next(&mut self) -> Reader<OwnedSegments> {
            loop {
                if let Some(frame) = take_frame(&mut self.buf).expect("well-formed frame") {
                    return capnp::serialize::read_message(&frame[..], ReaderOptions::new()).expect("decodes");
                }
                assert!(self.io.read_buf(&mut self.buf).await.expect("readable") > 0, "client closed early");
            }
        }

        async fn send(&mut self, builder: &Builder<HeapAllocator>) {
            self.io.write_all(&capnp::serialize::write_message_to_words(builder)).await.expect("writable");
        }
    }

    fn pair() -> (RpcConn<DuplexStream>, Edge) {
        let (client, edge) = tokio::io::duplex(4096);
        (RpcConn::new(client), Edge { io: edge, buf: BytesMut::new() })
    }

    #[test]
    fn configuration_bootstrap_exports_capability_zero() {
        let bytes = configuration_bootstrap(42);
        let message = capnp::serialize::read_message(&bytes[..], ReaderOptions::new()).expect("frame");
        let root: message::Reader<'_> = message.get_root().expect("root");
        let message::Return(ret) = root.which().expect("return") else { panic!("return") };
        let ret = ret.expect("result");
        assert_eq!(ret.get_answer_id(), 42);
        let return_::Results(payload) = ret.which().expect("results") else { panic!("results") };
        let payload = payload.expect("payload");
        assert!(!payload.get_content().is_null());
        assert_eq!(bootstrap_import(&payload).expect("import"), 0);
        // Why: the payload's capability pointer must reference the same descriptor the edge imports.
        assert_eq!(&bytes[7 * WORD_BYTES..8 * WORD_BYTES], &3u64.to_le_bytes());
    }

    #[test]
    fn configuration_rpc_acknowledges_version_and_refuses_other_interfaces() {
        let mut message = Builder::new_default();
        {
            let mut call = message.init_root::<message::Builder<'_>>().init_call();
            call.set_question_id(9);
            call.set_interface_id(configuration_manager::Client::TYPE_ID);
            call.set_method_id(0);
            call.reborrow().init_target().set_imported_cap(0);
            let mut params: configuration_manager::update_configuration_params::Builder<'_> =
                call.init_params().init_content().init_as();
            params.set_version(17);
            params.set_config(b"{\"ingress\":[]}");
        }
        let bytes = capnp::serialize::write_message_to_words(&message);
        let message = capnp::serialize::read_message(&bytes[..], ReaderOptions::new()).expect("request");
        let reply = configuration_reply(&message).expect("handled").expect("reply");
        let message = capnp::serialize::read_message(&reply[..], ReaderOptions::new()).expect("response");
        let answer = Answer { message };
        let result: configuration_manager::update_configuration_results::Reader<'_> =
            answer.payload().expect("payload").get_content().get_as().expect("result");
        let ack = result.get_result().expect("ack");
        assert_eq!(ack.get_latest_applied_version(), 17);
        assert_eq!(ack.get_err().expect("error").as_bytes(), b"");

        let bytes = capnp::serialize::write_message_to_words(&call_message(10));
        let message = capnp::serialize::read_message(&bytes[..], ReaderOptions::new()).expect("unsupported call");
        let reply = configuration_reply(&message).expect("refused").expect("reply");
        let message = capnp::serialize::read_message(&reply[..], ReaderOptions::new()).expect("refusal");
        assert_exception_return(&message, 10);
    }

    fn bootstrap_return(question: u32, export: u32) -> Builder<HeapAllocator> {
        let mut builder = Builder::new_default();
        let mut ret = builder.init_root::<message::Builder<'_>>().init_return();
        ret.set_answer_id(question);
        ret.init_results().init_cap_table(1).get(0).set_sender_hosted(export);
        builder
    }

    fn exception_return(question: u32, reason: &str) -> Builder<HeapAllocator> {
        let mut builder = Builder::new_default();
        let mut ret = builder.init_root::<message::Builder<'_>>().init_return();
        ret.set_answer_id(question);
        ret.init_exception().set_reason(reason);
        builder
    }

    fn call_message(question: u32) -> Builder<HeapAllocator> {
        let mut builder = Builder::new_default();
        let mut call = builder.init_root::<message::Builder<'_>>().init_call();
        call.set_question_id(question);
        call.init_target().set_imported_cap(0);
        builder
    }

    fn assert_exception_return(msg: &Reader<OwnedSegments>, answer: u32) {
        let root: message::Reader<'_> = msg.get_root().expect("root");
        let Ok(message::Return(ret)) = root.which() else { panic!("expected a return") };
        let ret = ret.expect("return body");
        assert_eq!(ret.get_answer_id(), answer);
        assert!(matches!(ret.which(), Ok(return_::Exception(_))));
    }

    fn question_of(msg: &Reader<OwnedSegments>) -> u32 {
        let root: message::Reader<'_> = msg.get_root().expect("root");
        match root.which().expect("known message") {
            message::Bootstrap(b) => b.expect("body").get_question_id(),
            message::Call(c) => c.expect("body").get_question_id(),
            message::Finish(f) => f.expect("body").get_question_id(),
            _ => panic!("unexpected message kind"),
        }
    }

    #[test]
    fn splits_frames_only_when_complete() {
        let bytes = capnp::serialize::write_message_to_words(&finish(9));
        let mut buf = BytesMut::from(&bytes[..bytes.len() - 1]);
        assert!(take_frame(&mut buf).expect("valid prefix").is_none());
        buf.extend_from_slice(&bytes[bytes.len() - 1..]);
        buf.extend_from_slice(&bytes);
        assert_eq!(&take_frame(&mut buf).expect("valid").expect("first frame")[..], &bytes[..]);
        assert_eq!(&take_frame(&mut buf).expect("valid").expect("second frame")[..], &bytes[..]);
        assert!(buf.is_empty());
    }

    #[test]
    fn rejects_oversized_segment_tables() {
        let mut buf = BytesMut::from(&u32::try_from(MAX_SEGMENTS).expect("fits").to_le_bytes()[..]);
        assert!(matches!(take_frame(&mut buf), Err(EdgeError::RpcProtocol(_))));
    }

    #[tokio::test]
    async fn bootstraps_then_finishes_the_question() {
        let (mut rpc, mut edge) = pair();
        let edge_side = tokio::spawn(async move {
            let question = question_of(&edge.next().await);
            edge.send(&bootstrap_return(question, 42)).await;
            assert_eq!(question_of(&edge.next().await), question, "finish names the answered question");
        });
        assert_eq!(rpc.bootstrap().await.expect("bootstrap succeeds"), 42);
        edge_side.await.expect("edge task");
    }

    #[tokio::test]
    async fn refuses_edge_initiated_calls_while_waiting() {
        let (mut rpc, mut edge) = pair();
        let edge_side = tokio::spawn(async move {
            let question = question_of(&edge.next().await);
            edge.send(&call_message(77)).await;
            assert_exception_return(&edge.next().await, 77);
            edge.send(&bootstrap_return(question, 5)).await;
            let _finish = edge.next().await;
        });
        assert_eq!(rpc.bootstrap().await.expect("bootstrap succeeds"), 5);
        edge_side.await.expect("edge task");
    }

    #[tokio::test]
    async fn surfaces_an_exception_return() {
        let (mut rpc, mut edge) = pair();
        tokio::spawn(async move {
            let question = question_of(&edge.next().await);
            edge.send(&exception_return(question, "nope")).await;
            let _finish = edge.next().await;
        });
        let err = rpc.bootstrap().await.expect_err("exception");
        assert!(matches!(&err, EdgeError::RpcException(r) if r.contains("nope")), "{err}");
    }

    #[tokio::test]
    async fn serving_stops_on_request_and_fails_on_edge_close() {
        let (mut rpc, edge) = pair();
        rpc.serve_until(std::future::ready(())).await.expect("stops when asked");
        drop(edge);
        let err = rpc.serve_until(std::future::pending()).await.expect_err("edge went away");
        assert!(matches!(err, EdgeError::EdgeClosed(_)), "{err}");
    }
}
