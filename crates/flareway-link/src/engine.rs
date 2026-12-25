//! The link protocol without sockets, clocks or tasks: messages and bytes go in, messages and bytes come out.

use std::collections::VecDeque;
use std::io;
use std::task::Poll;

use bytes::{Buf, BufMut, Bytes};

use crate::error::LinkError;
use crate::message::{MAX_DATA, Message};

/// The most bytes an end keeps that the other end has not confirmed, and the most it keeps for a slow reader.
// Why: the wire contract's limit. It is several times what one round trip holds on a fast line.
pub(crate) const WINDOW: usize = 4 * 1024 * 1024;

/// How many bytes the application takes before the other end is told.
// Why: the wire contract's limit. A quarter of the window keeps a sender busy, and fewer messages cost less at the relay.
const CONFIRM_EVERY: u64 = 1024 * 1024;

/// How far a full read buffer must empty before the bytes that found no room are asked for again.
// Why: asking at the first free byte would have the other end send a window again for one byte. Half a window arrives
// while the application still has the other half to read.
const REFILL_BELOW: usize = WINDOW / 2;

/// One end of a link.
#[derive(Debug, Default)]
pub(crate) struct Engine {
    outgoing: Outgoing,
    incoming: Incoming,
    hello: Owed,
    welcome: Owed,
    /// Set when `FIN` is first sent.
    fin_order: FinOrder,
    failure: Option<LinkError>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Owed {
    #[default]
    No,
    Yes,
}

/// Which end finished sending first, as far as this end can prove it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum FinOrder {
    #[default]
    Unproven,
    /// This end had received the other's `FIN` before it sent its own.
    PeerFirst,
}

impl Engine {
    // The application's side.

    /// Moves received bytes into `into`; ready without any is the end of the stream.
    pub(crate) fn read(&mut self, into: &mut impl BufMut) -> Poll<io::Result<()>> {
        if self.incoming.has_bytes() {
            self.incoming.take(into);
            return Poll::Ready(Ok(()));
        }
        match (self.incoming.progress, &self.failure) {
            (Receiving::Ended, _) => Poll::Ready(Ok(())),
            (Receiving::Open, Some(failure)) => Poll::Ready(Err(failure.clone().into())),
            (Receiving::Open, None) => Poll::Pending,
        }
    }

    /// Accepts as much of `bytes` as the window has room for.
    pub(crate) fn write(&mut self, bytes: &[u8]) -> Poll<io::Result<usize>> {
        if self.outgoing.progress != Sending::Open {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Some(failure) = &self.failure {
            return Poll::Ready(Err(failure.clone().into()));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.outgoing.accept(bytes) {
            0 => Poll::Pending,
            accepted => Poll::Ready(Ok(accepted)),
        }
    }

    /// Fails once written bytes can no longer arrive.
    pub(crate) fn flush(&self) -> io::Result<()> {
        match &self.failure {
            Some(failure) if self.outgoing.progress != Sending::Confirmed => Err(failure.clone().into()),
            _ => Ok(()),
        }
    }

    /// Ends the outgoing direction; ready once the other end confirmed that.
    pub(crate) fn shutdown(&mut self) -> Poll<io::Result<()>> {
        self.outgoing.end();
        self.flush()?;
        if self.outgoing.progress == Sending::Confirmed { Poll::Ready(Ok(())) } else { Poll::Pending }
    }

    /// The application is gone: ends the outgoing direction, and throws away everything incoming.
    pub(crate) fn abandon(&mut self) {
        self.outgoing.end();
        self.incoming.abandon();
    }

    pub(crate) fn has_news_for_reader(&self) -> bool {
        self.incoming.has_bytes() || self.incoming.progress == Receiving::Ended || self.failure.is_some()
    }

    pub(crate) fn has_news_for_writer(&self) -> bool {
        self.outgoing.room() > 0 || self.outgoing.progress == Sending::Confirmed || self.failure.is_some()
    }

    // The socket's side.

    /// A new socket is open; nothing sent or heard on an older one counts on it.
    pub(crate) fn connected(&mut self) {
        self.hello = Owed::Yes;
        self.welcome = Owed::No;
        self.incoming.overflow = Overflow::None;
        self.outgoing.position = Position::Unknown;
    }

    /// Asks the other end for a sign of life.
    pub(crate) fn greet(&mut self) {
        self.hello = Owed::Yes;
    }

    /// Whether the other end answered on the current socket.
    pub(crate) fn is_linked(&self) -> bool {
        self.outgoing.position != Position::Unknown
    }

    pub(crate) fn receive(&mut self, message: Message) -> Result<(), LinkError> {
        match message {
            Message::Data { offset, bytes } => self.incoming.data(offset, &bytes),
            Message::Hello(received) => {
                self.welcome = Owed::Yes;
                self.outgoing.resume(received)
            }
            Message::Welcome(received) => self.outgoing.resume(received),
            Message::Confirm(received) => self.outgoing.confirm(received),
            Message::Fin(offset) => self.incoming.fin(offset),
            Message::Reset(reason) => Err(LinkError::Reset(reason)),
        }
    }

    /// The next message to send, if there is one now.
    pub(crate) fn next_message(&mut self) -> Option<Message> {
        if std::mem::take(&mut self.hello) == Owed::Yes || self.incoming.wants_refill() {
            return Some(Message::Hello(self.incoming.announce()));
        }
        if std::mem::take(&mut self.welcome) == Owed::Yes {
            return Some(Message::Welcome(self.incoming.announce()));
        }
        if let Some(received) = self.incoming.confirmation() {
            return Some(Message::Confirm(received));
        }
        let first_fin = !self.outgoing.fin_was_sent();
        let message = self.outgoing.next_message()?;
        if first_fin && self.outgoing.fin_was_sent() && self.incoming.progress == Receiving::Ended {
            self.fin_order = FinOrder::PeerFirst;
        }
        Some(message)
    }

    /// Whether taking bytes off the read buffer gave the other end something to hear.
    pub(crate) fn owes_the_peer(&self) -> bool {
        self.incoming.owes_confirmation() || self.incoming.wants_refill()
    }

    /// Whether both directions have ended and this end knows it.
    pub(crate) fn is_complete(&self) -> bool {
        self.outgoing.progress == Sending::Confirmed && self.incoming.progress == Receiving::Ended
    }

    /// Whether the other end is known to be complete too, so that nobody needs this end any more.
    ///
    /// Why: an end that is not sure stays for a while, because its last confirmation may be lost with a socket. The proof
    /// is the order: this end's count, with the other's `FIN` in it, left ahead of its own `FIN`, and that was confirmed.
    pub(crate) fn peer_is_complete(&self) -> bool {
        self.is_complete() && self.fin_order == FinOrder::PeerFirst
    }

    /// Ends the link. The first failure is the cause; later ones are its consequences.
    pub(crate) fn fail(&mut self, failure: LinkError) {
        self.failure.get_or_insert(failure);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Sending {
    #[default]
    Open,
    /// The application has written everything.
    Ending,
    /// The other end has everything, and the `FIN`.
    Confirmed,
}

/// Where sending goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Position {
    /// The other end has not said on this socket what it has.
    #[default]
    Unknown,
    At(u64),
}

/// The direction to the other end.
#[derive(Debug, Default)]
struct Outgoing {
    unconfirmed: VecDeque<u8>,
    /// Offset of the first unconfirmed byte; once everything is confirmed, the offset after the `FIN`.
    base: u64,
    /// The highest offset ever sent, on any socket.
    sent: u64,
    position: Position,
    progress: Sending,
}

impl Outgoing {
    fn room(&self) -> usize {
        WINDOW - self.unconfirmed.len()
    }

    fn accept(&mut self, bytes: &[u8]) -> usize {
        let accepted = bytes.len().min(self.room());
        self.unconfirmed.extend(&bytes[..accepted]);
        accepted
    }

    fn end(&mut self) {
        if self.progress == Sending::Open {
            self.progress = Sending::Ending;
        }
    }

    /// The offset after the last byte, where the `FIN` goes.
    fn end_of_bytes(&self) -> u64 {
        self.base + self.unconfirmed.len() as u64
    }

    fn fin_was_sent(&self) -> bool {
        self.progress == Sending::Confirmed || self.sent > self.end_of_bytes()
    }

    fn next_message(&mut self) -> Option<Message> {
        let Position::At(offset) = self.position else { return None };
        let end = self.end_of_bytes();
        if offset < end {
            let bytes = self.copy_from(offset);
            self.advance_to(offset + bytes.len() as u64);
            return Some(Message::Data { offset, bytes });
        }
        if self.progress == Sending::Ending && offset == end {
            self.advance_to(end + 1);
            return Some(Message::Fin(end));
        }
        None
    }

    fn copy_from(&self, offset: u64) -> Bytes {
        let (front, back) = self.unconfirmed.as_slices();
        let mut bytes = front.chain(back);
        bytes.advance(within_window(offset - self.base));
        let length = bytes.remaining().min(MAX_DATA);
        bytes.copy_to_bytes(length)
    }

    fn advance_to(&mut self, offset: u64) {
        self.position = Position::At(offset);
        self.sent = self.sent.max(offset);
    }

    fn confirm(&mut self, received: u64) -> Result<(), LinkError> {
        if received < self.base || received > self.sent {
            return Err(LinkError::Mismatch);
        }
        if self.progress == Sending::Ending && received > self.end_of_bytes() {
            self.progress = Sending::Confirmed;
            self.unconfirmed = VecDeque::new();
        } else {
            self.unconfirmed.advance(within_window(received - self.base));
        }
        self.base = received;
        if let Position::At(offset) = self.position {
            self.position = Position::At(offset.max(received));
        }
        Ok(())
    }

    fn resume(&mut self, received: u64) -> Result<(), LinkError> {
        self.confirm(received)?;
        self.position = Position::At(received);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Receiving {
    #[default]
    Open,
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Reader {
    #[default]
    Reading,
    /// Dropped: bytes count as taken when they arrive.
    Gone,
}

/// Whether bytes were turned away because the read buffer was full.
///
/// Why: a count in a `HELLO` or `WELCOME` must include the bytes that the application has not taken yet, or a restarted peer
/// could not be told from the old one. That count opens the window again while the read buffer is still full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Overflow {
    #[default]
    None,
    TurnedAway,
}

/// The direction from the other end.
#[derive(Debug, Default)]
struct Incoming {
    unread: VecDeque<u8>,
    /// The next offset expected; the `FIN` takes up one.
    received: u64,
    /// The highest count the other end was told.
    told: u64,
    progress: Receiving,
    reader: Reader,
    overflow: Overflow,
}

impl Incoming {
    fn has_bytes(&self) -> bool {
        !self.unread.is_empty()
    }

    fn take(&mut self, into: &mut impl BufMut) {
        let length = self.unread.len().min(into.remaining_mut());
        into.put((&mut self.unread).take(length));
    }

    fn abandon(&mut self) {
        self.reader = Reader::Gone;
        self.unread = VecDeque::new();
    }

    fn data(&mut self, offset: u64, bytes: &[u8]) -> Result<(), LinkError> {
        let end = offset + bytes.len() as u64;
        if self.progress == Receiving::Ended {
            // Why: bytes at or after the received end cannot come from the peer that sent that end.
            return if end < self.received { Ok(()) } else { Err(LinkError::Mismatch) };
        }
        if offset > self.received || end <= self.received {
            return Ok(());
        }
        let fresh = &bytes[within_window(self.received - offset)..];
        let kept = match self.reader {
            Reader::Gone => fresh.len(),
            Reader::Reading => self.keep(fresh),
        };
        self.received += kept as u64;
        Ok(())
    }

    fn keep(&mut self, fresh: &[u8]) -> usize {
        let kept = fresh.len().min(WINDOW - self.unread.len());
        self.unread.extend(&fresh[..kept]);
        if kept < fresh.len() {
            self.overflow = Overflow::TurnedAway;
        }
        kept
    }

    fn fin(&mut self, offset: u64) -> Result<(), LinkError> {
        match self.progress {
            Receiving::Open if offset > self.received => Ok(()),
            Receiving::Open if offset == self.received => {
                self.received += 1;
                self.progress = Receiving::Ended;
                Ok(())
            }
            Receiving::Ended if offset + 1 == self.received => Ok(()),
            // Why: the stream cannot end before bytes that already arrived, or at two places.
            Receiving::Open | Receiving::Ended => Err(LinkError::Mismatch),
        }
    }

    /// The true count, for a greeting.
    fn announce(&mut self) -> u64 {
        self.overflow = Overflow::None;
        self.told = self.received;
        self.received
    }

    fn wants_refill(&self) -> bool {
        self.overflow == Overflow::TurnedAway && self.unread.len() <= REFILL_BELOW
    }

    fn owes_confirmation(&self) -> bool {
        self.confirmable() > self.told
    }

    fn confirmation(&mut self) -> Option<u64> {
        let count = self.confirmable();
        if count <= self.told {
            return None;
        }
        self.told = count;
        Some(count)
    }

    /// The count to confirm now, which may be one the other end already knows.
    ///
    /// Why: only bytes the application took count, so that the window of the other end also bounds the read buffer here. An
    /// ended stream needs no bound any more, and its sender waits for the answer.
    fn confirmable(&self) -> u64 {
        if self.progress == Receiving::Ended {
            return self.received;
        }
        let taken = self.received - self.unread.len() as u64;
        if taken >= self.told + CONFIRM_EVERY { taken } else { self.told }
    }
}

fn within_window(distance: u64) -> usize {
    usize::try_from(distance).expect("invariant: a distance inside a buffer or a message fits the memory")
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1024 * 1024;

    fn data(offset: u64, bytes: &[u8]) -> Message {
        Message::Data { offset, bytes: Bytes::copy_from_slice(bytes) }
    }

    fn everything_to_send(engine: &mut Engine) -> Vec<Message> {
        std::iter::from_fn(|| engine.next_message()).collect()
    }

    /// Connected, and in touch with a peer that has received nothing yet.
    fn linked() -> Engine {
        let mut engine = Engine::default();
        engine.connected();
        assert_eq!(engine.next_message(), Some(Message::Hello(0)));
        engine.receive(Message::Welcome(0)).expect("welcome");
        engine
    }

    fn accepted(engine: &mut Engine, bytes: &[u8]) -> usize {
        match engine.write(bytes) {
            Poll::Ready(Ok(accepted)) => accepted,
            Poll::Ready(Err(err)) => panic!("{err}"),
            Poll::Pending => 0,
        }
    }

    fn read(engine: &mut Engine, limit: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        assert!(matches!(engine.read(&mut (&mut bytes).limit(limit)), Poll::Ready(Ok(()))));
        bytes
    }

    #[test]
    fn data_waits_until_the_peer_is_heard_on_each_socket() {
        let mut engine = Engine::default();
        assert_eq!(accepted(&mut engine, b"abcdef"), 6);
        engine.connected();
        assert_eq!(everything_to_send(&mut engine), [Message::Hello(0)]);
        engine.receive(Message::Hello(0)).expect("hello");
        assert_eq!(everything_to_send(&mut engine), [Message::Welcome(0), data(0, b"abcdef")]);

        engine.connected();
        assert_eq!(everything_to_send(&mut engine), [Message::Hello(0)]);
        engine.receive(Message::Welcome(4)).expect("welcome");
        assert_eq!(everything_to_send(&mut engine), [data(4, b"ef")]);
    }

    #[test]
    fn a_peer_with_impossible_counts_is_another_one() {
        for greeting in [Message::Hello, Message::Welcome, Message::Confirm] {
            let mut engine = linked();
            accepted(&mut engine, b"abcdef");
            everything_to_send(&mut engine);
            engine.receive(Message::Confirm(4)).expect("confirm");
            assert!(matches!(engine.receive(greeting(3)), Err(LinkError::Mismatch)), "below what was discarded");
            assert!(matches!(engine.receive(greeting(7)), Err(LinkError::Mismatch)), "above what was sent");
            assert!(engine.receive(greeting(6)).is_ok());
        }
    }

    #[test]
    fn bytes_already_received_and_bytes_ahead_are_dropped() {
        let mut engine = linked();
        engine.receive(data(0, b"abc")).expect("data");
        engine.receive(data(1, b"bcde")).expect("overlapping data");
        engine.receive(data(0, b"ab")).expect("old data");
        engine.receive(data(6, b"g")).expect("data after a gap");
        engine.receive(Message::Fin(7)).expect("end after a gap");
        assert_eq!(read(&mut engine, 100), b"abcde");
        assert!(engine.read(&mut Vec::new()).is_pending(), "the end is not reached");
        engine.connected();
        assert_eq!(engine.next_message(), Some(Message::Hello(5)));
    }

    #[test]
    fn an_end_that_contradicts_the_received_bytes_is_another_peer() {
        let mut engine = linked();
        engine.receive(data(0, b"abc")).expect("data");
        assert!(matches!(engine.receive(Message::Fin(2)), Err(LinkError::Mismatch)));
        engine.receive(Message::Fin(3)).expect("end");
        engine.receive(Message::Fin(3)).expect("the same end again");
        engine.receive(data(1, b"bc")).expect("old data again");
        assert!(matches!(engine.receive(data(1, b"bcd")), Err(LinkError::Mismatch)));
        assert!(matches!(engine.receive(Message::Fin(4)), Err(LinkError::Mismatch)));
    }

    #[test]
    fn a_direction_is_confirmed_per_mebibyte_taken_and_at_its_end() {
        let mut engine = linked();
        for index in 0..8 {
            engine.receive(data(index * 262_144, &vec![7; 262_144])).expect("data");
        }
        assert_eq!(everything_to_send(&mut engine), [], "the application has taken nothing");
        read(&mut engine, MIB - 1);
        assert_eq!(everything_to_send(&mut engine), []);
        read(&mut engine, 1);
        assert_eq!(everything_to_send(&mut engine), [Message::Confirm(1_048_576)]);
        engine.receive(Message::Fin(2_097_152)).expect("end");
        assert_eq!(
            everything_to_send(&mut engine),
            [Message::Confirm(2_097_153)],
            "the end does not wait for the reader"
        );
        assert_eq!(read(&mut engine, 2 * MIB).len(), MIB, "the rest can still be read");
    }

    #[test]
    fn no_more_than_the_window_is_kept_unconfirmed() {
        let mut engine = linked();
        assert_eq!(accepted(&mut engine, &vec![1; 5 * MIB]), 4_194_304);
        assert_eq!(accepted(&mut engine, b"x"), 0);
        let sizes: Vec<_> = everything_to_send(&mut engine)
            .into_iter()
            .map(|message| match message {
                Message::Data { bytes, .. } => bytes.len(),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(sizes, [262_144; 16]);
        engine.receive(Message::Confirm(3)).expect("confirm");
        assert_eq!(accepted(&mut engine, b"wxyz"), 3);
        assert_eq!(everything_to_send(&mut engine), [data(4_194_304, b"wxy")]);
    }

    #[test]
    fn a_reconnected_slow_reader_turns_bytes_away_and_asks_for_them_later() {
        let mut engine = linked();
        for index in 0..16 {
            engine.receive(data(index * 262_144, &vec![1; 262_144])).expect("data");
        }
        // The greeting on a new socket confirms bytes that nobody has read, so the peer may send another window.
        engine.connected();
        assert_eq!(everything_to_send(&mut engine), [Message::Hello(4_194_304)]);
        engine.receive(Message::Welcome(0)).expect("welcome");
        engine.receive(data(4_194_304, &vec![2; 262_144])).expect("data without room");
        assert_eq!(everything_to_send(&mut engine), []);
        assert_eq!(read(&mut engine, 2 * MIB - 1).len(), 2 * MIB - 1);
        assert_eq!(everything_to_send(&mut engine), []);
        read(&mut engine, 1);
        assert_eq!(
            everything_to_send(&mut engine),
            [Message::Hello(4_194_304)],
            "asks again from the first missing byte"
        );
        engine.receive(data(4_194_304, b"next")).expect("data again");
        assert_eq!(read(&mut engine, 2 * MIB).len(), 2 * MIB);
        assert_eq!(read(&mut engine, 100), b"next");
    }

    #[test]
    fn an_abandoned_end_still_takes_and_confirms_everything() {
        let mut engine = linked();
        accepted(&mut engine, b"bye");
        engine.abandon();
        assert_eq!(everything_to_send(&mut engine), [data(0, b"bye"), Message::Fin(3)]);
        for index in 0..40 {
            engine.receive(data(index * 262_144, &vec![1; 262_144])).expect("data");
            assert!(engine.incoming.unread.is_empty());
        }
        assert_eq!(everything_to_send(&mut engine), [Message::Confirm(10_485_760)]);
    }

    #[test]
    fn only_the_end_that_finished_second_knows_that_the_peer_is_complete() {
        let mut second = linked();
        second.receive(Message::Fin(0)).expect("the peer ends first");
        assert!(second.shutdown().is_pending());
        assert_eq!(everything_to_send(&mut second), [Message::Confirm(1), Message::Fin(0)]);
        second.receive(Message::Confirm(1)).expect("confirm");
        assert!(second.is_complete() && second.peer_is_complete());

        let mut first = linked();
        assert!(first.shutdown().is_pending());
        assert_eq!(everything_to_send(&mut first), [Message::Fin(0)]);
        first.receive(Message::Fin(0)).expect("both end at once");
        first.receive(Message::Confirm(1)).expect("confirm");
        assert!(first.is_complete() && !first.peer_is_complete());
    }

    #[test]
    fn a_failure_comes_after_the_received_bytes_and_never_as_an_end() {
        let mut engine = linked();
        engine.receive(data(0, b"abc")).expect("data");
        engine.fail(LinkError::Closed);
        engine.fail(LinkError::Stopped);
        assert_eq!(read(&mut engine, 100), b"abc");
        let Poll::Ready(Err(err)) = engine.read(&mut Vec::new()) else { panic!("the failure is reported") };
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(err.to_string(), "the other end closed the link before it was finished");
        assert!(matches!(engine.write(b"x"), Poll::Ready(Err(_))));
        assert!(matches!(engine.shutdown(), Poll::Ready(Err(_))));
    }

    /// Two ends and a relay that forwards only between open sockets, stepped in every order a seed can choose.
    #[test]
    fn every_order_of_losses_converges_once_the_sockets_stay() {
        for seed in 0..400 {
            Interleaving::new(seed).run();
        }
    }

    struct Interleaving {
        rng: fastrand::Rng,
        ends: [Engine; 2],
        /// Sockets by end; what they carry is lost with them.
        sockets: [Option<Socket>; 2],
        read: [Vec<u8>; 2],
        written: [Vec<u8>; 2],
    }

    #[derive(Default)]
    struct Socket {
        to_relay: VecDeque<Message>,
        to_end: VecDeque<Message>,
    }

    impl Interleaving {
        fn new(seed: u64) -> Self {
            Self {
                rng: fastrand::Rng::with_seed(seed),
                ends: Default::default(),
                sockets: [None, None],
                read: Default::default(),
                written: Default::default(),
            }
        }

        fn run(mut self) {
            for _ in 0..300 {
                let losing = self.rng.u8(..10) == 0;
                self.step(losing);
            }
            // Why: far more steps than the rest needs; the sockets stay, so an end that waits for nothing would show here.
            for _ in 0..20_000 {
                self.step(false);
            }
            for side in 0..2 {
                assert!(self.ends[side].is_complete(), "end {side} waits for something: {:?}", self.ends[side]);
                assert_eq!(self.read[side], self.written[1 - side]);
            }
        }

        fn step(&mut self, lose: bool) {
            let side = self.rng.usize(..2);
            if lose {
                self.sockets[side] = None;
                return;
            }
            match self.rng.u8(..6) {
                0 => self.dial(side),
                1 => self.write(side),
                2 => self.read(side),
                3 => {
                    if let Some(socket) = &mut self.sockets[side] {
                        socket.to_relay.extend(self.ends[side].next_message());
                    }
                }
                4 => self.relay(side),
                _ => self.deliver(side),
            }
        }

        fn dial(&mut self, side: usize) {
            if self.sockets[side].is_none() {
                self.sockets[side] = Some(Socket::default());
                self.ends[side].connected();
            }
        }

        fn write(&mut self, side: usize) {
            if self.written[side].len() >= 60 {
                let _ = self.ends[side].shutdown();
                return;
            }
            let bytes: Vec<u8> = (0..self.rng.usize(1..6)).map(|_| self.rng.u8(..)).collect();
            assert_eq!(accepted(&mut self.ends[side], &bytes), bytes.len());
            self.written[side].extend(bytes);
        }

        fn read(&mut self, side: usize) {
            let limit = self.rng.usize(1..8);
            match self.ends[side].read(&mut (&mut self.read[side]).limit(limit)) {
                Poll::Ready(Err(err)) => panic!("{err}"),
                Poll::Ready(Ok(())) | Poll::Pending => {}
            }
        }

        fn relay(&mut self, side: usize) {
            let Some(message) = self.sockets[side].as_mut().and_then(|socket| socket.to_relay.pop_front()) else {
                return;
            };
            // Why: the relay keeps nothing for an end that is away.
            if let Some(other) = &mut self.sockets[1 - side] {
                other.to_end.push_back(message);
            }
        }

        fn deliver(&mut self, side: usize) {
            let Some(message) = self.sockets[side].as_mut().and_then(|socket| socket.to_end.pop_front()) else {
                return;
            };
            self.ends[side].receive(message).expect("the peer is the same all along");
        }
    }
}
