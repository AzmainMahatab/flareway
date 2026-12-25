//! `LinkStream` against a relay in memory, and against another end spoken by hand.
//!
//! The clock is paused: it jumps to the next timer whenever every task waits, so hours pass in no time.

mod support;

use std::io::ErrorKind;
use std::time::Duration;

use flareway_link::{Dial, DialError, LinkError, LinkStream, Malformed};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::time::{Instant, sleep, timeout};
use tokio_tungstenite::tungstenite::Message as Frame;

use support::{
    Chaos, Doorway, KIB, MIB, Peer, Relay, Socket, cause, close, message, seconds_since, unreachable, within,
};

const HELLO: u8 = 1;
const WELCOME: u8 = 2;
const CONFIRM: u8 = 3;
const FIN: u8 = 4;
const RESET: u8 = 5;

fn data(offset: u64, bytes: &[u8]) -> Frame {
    message(0, offset, bytes)
}

fn random_bytes(rng: &mut fastrand::Rng, length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    rng.fill(&mut bytes);
    bytes
}

/// Writes in pieces of all sizes, with pauses, then ends the direction.
async fn write_in_pieces(mut to: impl AsyncWrite + Unpin, bytes: &[u8], mut rng: fastrand::Rng) {
    let mut rest = bytes;
    while !rest.is_empty() {
        let (piece, later) = rest.split_at(rng.usize(1..=64 * KIB).min(rest.len()));
        to.write_all(piece).await.expect("the link survives");
        rest = later;
        if rng.bool() {
            sleep(Duration::from_millis(rng.u64(..200))).await;
        }
    }
    to.shutdown().await.expect("the end is confirmed");
}

async fn read_everything(mut from: impl AsyncRead + Unpin) -> Vec<u8> {
    let mut bytes = Vec::new();
    from.read_to_end(&mut bytes).await.expect("a clean end");
    bytes
}

#[tokio::test(start_paused = true)]
async fn both_directions_arrive_unchanged_whatever_happens_to_the_sockets() {
    const SEEDS: u64 = 24;
    const FAULTS: usize = 20;
    let (mut struck, mut dials) = (0, 0);
    for seed in 0..SEEDS {
        let mut rng = fastrand::Rng::with_seed(seed);
        let (up, down) = (random_bytes(&mut rng, 3 * MIB + 1), random_bytes(&mut rng, 2 * MIB + 7));
        let (client, connector, relay) = Relay::link(Some(Chaos::new(seed, FAULTS)));
        let (client_read, client_write) = split(client);
        let (connector_read, connector_write) = split(connector);
        let ((), (), at_connector, at_client) = within(async {
            tokio::join!(
                write_in_pieces(client_write, &up, rng.fork()),
                write_in_pieces(connector_write, &down, rng.fork()),
                read_everything(connector_read),
                read_everything(client_read),
            )
        })
        .await;
        assert!(at_connector == up && at_client == down, "seed {seed} damaged the stream");
        struck += FAULTS - relay.faults_left();
        dials += relay.dials();
    }
    assert!(struck > 200 && dials > 200, "{struck} faults and {dials} dials are too few to prove anything");
}

#[tokio::test(start_paused = true)]
async fn each_direction_ends_on_its_own() {
    for connector_first in [false, true] {
        let (client, connector, relay) = Relay::link(None);
        let (mut first, mut second) = if connector_first { (connector, client) } else { (client, connector) };
        first.write_all(b"question").await.expect("write");
        within(first.shutdown()).await.expect("confirmed");
        let mut question = Vec::new();
        within(second.read_to_end(&mut question)).await.expect("a clean end");
        assert_eq!(question, b"question");

        second.write_all(b"answer").await.expect("the other direction is still open");
        let mut answer = [0; 6];
        within(first.read_exact(&mut answer)).await.expect("reading goes on after the shutdown");
        assert_eq!(&answer, b"answer");
        assert_eq!(first.write(b"more").await.expect_err("this direction is over").kind(), ErrorKind::BrokenPipe);

        let start = Instant::now();
        within(second.shutdown()).await.expect("confirmed");
        assert_eq!(within(first.read(&mut answer)).await.expect("a clean end"), 0);
        // Both ends are complete and one can prove it, so the sockets close at once, while the streams still exist.
        within(async {
            while !relay.is_empty() {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        assert_eq!(seconds_since(start), 0);
        assert_eq!(within(second.read(&mut answer)).await.expect("still a clean end"), 0);
        first.flush().await.expect("nothing was lost");
    }
}

#[tokio::test(start_paused = true)]
async fn both_ends_can_finish_at_the_same_time() {
    let (mut client, mut connector, relay) = Relay::link(None);
    let (one, two) = within(async { tokio::join!(client.shutdown(), connector.shutdown()) }).await;
    one.expect("confirmed");
    two.expect("confirmed");
    assert_eq!(read_everything(&mut client).await, b"");
    assert_eq!(read_everything(&mut connector).await, b"");
    sleep(Duration::from_secs(66)).await;
    assert!(relay.is_empty(), "neither end stays for ever");
}

#[tokio::test(start_paused = true)]
async fn shutdown_returns_only_when_the_other_end_confirmed_everything() {
    let (mut stream, mut peer) = Peer::linked().await;
    stream.write_all(b"abc").await.expect("write");
    peer.expect(data(0, b"abc")).await;
    assert!(timeout(Duration::from_secs(10), stream.shutdown()).await.is_err(), "nothing is confirmed");
    peer.expect(message(FIN, 3, b"")).await;
    peer.send(message(CONFIRM, 3, b"")).await;
    assert!(timeout(Duration::from_secs(10), stream.shutdown()).await.is_err(), "the end is not confirmed");
    peer.send(message(CONFIRM, 4, b"")).await;
    within(stream.shutdown()).await.expect("everything is confirmed");
}

#[tokio::test(start_paused = true)]
async fn a_single_key_leaves_without_delay_or_flush() {
    let (mut stream, mut peer) = Peer::linked().await;
    for (offset, key) in (0..).zip([b"k", b"e", b"y"]) {
        sleep(Duration::from_secs(1)).await;
        let start = Instant::now();
        assert_eq!(stream.write(key).await.expect("write"), 1);
        peer.expect(data(offset, key)).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}

#[tokio::test(start_paused = true)]
async fn bytes_written_while_the_network_is_busy_gather_into_the_largest_messages() {
    let (mut stream, mut peer) = Peer::linked().await;
    for _ in 0..MIB / 100 {
        stream.write_all(&[7; 100]).await.expect("write");
        // Lets the first bytes leave before the others are written.
        tokio::task::yield_now().await;
    }
    let (mut received, mut messages) = (0, Vec::new());
    while received < MIB / 100 * 100 {
        let Some(Frame::Binary(bytes)) = peer.next().await else { panic!("data") };
        received += bytes.len() - 9;
        messages.push(bytes.len() - 9);
    }
    assert!(messages.contains(&(256 * KIB)), "{messages:?}");
    assert!(messages.iter().all(|length| *length <= 256 * KIB), "{messages:?}");
}

/// Writes for ever and counts what was accepted.
async fn fill(mut to: impl AsyncWrite + Unpin, accepted: &mut usize) {
    loop {
        *accepted += to.write(&[5; 1000]).await.expect("write");
    }
}

#[tokio::test(start_paused = true)]
async fn slow_readers_hold_back_the_writers_and_nothing_else() {
    let (client, connector, relay) = Relay::link(None);
    let (mut client_read, mut client_write) = split(client);
    let (mut connector_read, mut connector_write) = split(connector);

    // Nobody reads, in either direction. A greeting confirms what waits for the reader, and only then does the sender
    // keep as much again. The first question to a quiet end is such a greeting.
    let mut accepted = [0, 0];
    for (minutes, at_most) in [(3, 4 * MIB), (60, 8 * MIB)] {
        let [up, down] = &mut accepted;
        let stalled = async { tokio::join!(fill(&mut client_write, up), fill(&mut connector_write, down)) };
        assert!(timeout(Duration::from_mins(minutes), stalled).await.is_err());
        assert_eq!(accepted, [at_most, at_most]);
        assert_eq!(relay.dials(), 2, "the sockets stay alive");
    }

    // One direction flows again while the other is still full.
    let mut bytes = vec![0; 4 * MIB];
    within(connector_read.read_exact(&mut bytes)).await.expect("read");
    for _ in 0..3 {
        let (written, read) = within(async {
            tokio::join!(client_write.write_all(&bytes), async {
                connector_read.read_exact(&mut vec![0; 4 * MIB]).await
            })
        })
        .await;
        written.expect("written");
        read.expect("read");
    }
    within(client_read.read_exact(&mut bytes)).await.expect("the other direction is intact");
    assert!(bytes.iter().all(|byte| *byte == 5));
    within(connector_write.write_all(b"x")).await.expect("there is room again");
}

#[tokio::test(start_paused = true)]
async fn a_slow_reader_gets_everything_even_when_sockets_break_while_its_buffer_is_full() {
    let mut rng = fastrand::Rng::with_seed(7);
    let content = random_bytes(&mut rng, 20 * MIB);
    let (mut client, mut connector, relay) = Relay::link(None);
    let reading = async {
        let mut received = Vec::new();
        for side in [0, 1, 1, 0] {
            // Time enough to fill every buffer again.
            sleep(Duration::from_secs(5)).await;
            relay.cut(side);
            sleep(Duration::from_secs(5)).await;
            let already = received.len();
            received.resize(already + 3 * MIB, 0);
            connector.read_exact(&mut received[already..]).await.expect("read");
        }
        connector.read_to_end(&mut received).await.expect("a clean end");
        received
    };
    let writing = async {
        client.write_all(&content).await.expect("write");
        client.shutdown().await.expect("confirmed");
    };
    let ((), received) = within(async { tokio::join!(writing, reading) }).await;
    assert!(received == content);
}

#[tokio::test(start_paused = true)]
async fn a_restarted_end_ends_the_link_on_both_sides_instead_of_mixing_streams() {
    let relay = Relay::new(None);
    let mut survivor = LinkStream::start(None, relay.doorway(0));
    // The first life of the other end, spoken by hand: it sent a few bytes, which nobody has read yet.
    let mut old = relay.doorway(1).dial().await.expect("dial");
    old.send(message(HELLO, 0, b"")).await.expect("hello");
    old.send(data(0, b"old bytes")).await.expect("data");
    within(async { while !matches!(old.next().await, Some(Ok(Frame::Binary(bytes))) if bytes[0] == WELCOME) {} }).await;
    sleep(Duration::from_secs(1)).await;
    drop(old);

    let mut restarted = LinkStream::start(None, relay.doorway(1));
    restarted.write_all(b"completely different and longer").await.expect("accepted before the ends met");
    let err = within(restarted.read(&mut [0; 8])).await.expect_err("the counts do not fit");
    assert!(matches!(cause(&err), LinkError::Mismatch), "{err:?}");

    let mut received = Vec::new();
    let err = within(survivor.read_to_end(&mut received)).await.expect_err("a broken stream is not a clean end");
    assert_eq!(received, b"old bytes");
    assert!(matches!(cause(&err), LinkError::Reset(_)), "{err:?}");
    assert_eq!(err.kind(), ErrorKind::ConnectionReset);
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_forgot_confirmed_bytes_is_reset() {
    let (mut stream, mut peer) = Peer::linked().await;
    stream.write_all(b"abc").await.expect("write");
    peer.expect(data(0, b"abc")).await;
    peer.send(message(CONFIRM, 3, b"")).await;
    peer.send(message(HELLO, 0, b"")).await;
    let err = within(stream.read(&mut [0; 8])).await.expect_err("bytes 0 to 3 are gone");
    assert!(matches!(cause(&err), LinkError::Mismatch), "{err:?}");
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    peer.expect_reset_and_close().await;
}

#[tokio::test(start_paused = true)]
async fn a_reset_fails_the_link_after_the_received_bytes() {
    let (mut stream, mut peer) = Peer::linked().await;
    peer.send(data(0, b"partial")).await;
    peer.send(message(RESET, 0, b"out of \x1b[31mluck")).await;
    let mut received = Vec::new();
    let err = within(stream.read_to_end(&mut received)).await.expect_err("a reset is not a clean end");
    assert_eq!(received, b"partial");
    assert!(matches!(cause(&err), LinkError::Reset(reason) if reason == "out of \x1b[31mluck"), "{err:?}");
    assert!(!err.to_string().contains('\x1b'), "text of the other end is escaped");
    assert_eq!(stream.write(b"x").await.expect_err("the link is over").kind(), ErrorKind::ConnectionReset);
    assert!(stream.flush().await.is_err());
    assert!(within(stream.shutdown()).await.is_err());
    peer.expect(close(1000)).await;
}

#[tokio::test(start_paused = true)]
async fn a_message_outside_the_protocol_ends_the_link() {
    for (nonsense, expected) in [(Frame::text("hi"), Malformed::Text), (message(9, 0, b""), Malformed::Kind(9))] {
        let (mut stream, mut peer) = Peer::linked().await;
        peer.send(nonsense).await;
        let err = within(stream.read(&mut [0; 8])).await.expect_err("not the protocol");
        assert!(matches!(cause(&err), LinkError::Malformed(why) if *why == expected), "{err:?}");
        peer.expect_reset_and_close().await;
    }
}

#[tokio::test(start_paused = true)]
async fn code_1000_before_the_end_fails_the_link_without_another_dial() {
    let (mut stream, mut peer) = Peer::linked().await;
    peer.send(data(0, b"partial")).await;
    peer.send(close(1000)).await;
    let mut received = Vec::new();
    let err = within(stream.read_to_end(&mut received)).await.expect_err("truncation is not a clean end");
    assert_eq!(received, b"partial");
    assert!(matches!(cause(&err), LinkError::Closed), "{err:?}");
    assert!(within(peer.arrivals.recv()).await.is_none(), "the task ended instead of dialing");
}

#[tokio::test(start_paused = true)]
async fn after_any_other_loss_the_link_goes_on_where_it_stopped() {
    let (mut stream, mut peer) = Peer::linked().await;
    let mut expected = 0;
    for loss in [Some(close(4000)), Some(close(1012)), Some(Frame::Close(None)), None] {
        stream.write_all(b"abcd").await.expect("write");
        peer.expect(data(expected, b"abcd")).await;
        peer.send(data(expected, b"wxyz")).await;
        let mut received = [0; 4];
        within(stream.read_exact(&mut received)).await.expect("read");
        assert_eq!(&received, b"wxyz");
        if let Some(close) = loss {
            peer.send(close).await;
        }
        peer.accept_next_dial().await;
        peer.expect(message(HELLO, expected + 4, b"")).await;
        // The other end only got half of the last bytes.
        peer.send(message(HELLO, expected + 2, b"")).await;
        peer.expect(message(WELCOME, expected + 4, b"")).await;
        peer.expect(data(expected + 2, b"cd")).await;
        peer.send(message(CONFIRM, expected + 4, b"")).await;
        expected += 4;
    }
}

#[tokio::test(start_paused = true)]
async fn a_lost_socket_is_replaced_at_once_and_a_failing_relay_is_not_hammered() {
    let (_stream, mut peer) = Peer::linked().await;
    assert!(timeout(Duration::from_mins(1), peer.next()).await.is_err(), "an idle link says nothing");
    let start = Instant::now();
    peer.send(close(1011)).await;
    peer.accept_next_dial().await;
    assert_eq!(start.elapsed(), Duration::ZERO);

    // From here on every socket closes right after the ends met.
    let start = Instant::now();
    let mut dials = 0;
    while start.elapsed() < Duration::from_mins(5) {
        peer.expect(message(HELLO, 0, b"")).await;
        peer.send(message(WELCOME, 0, b"")).await;
        peer.send(close(4000)).await;
        peer.accept_next_dial().await;
        dials += 1;
    }
    assert!((30..100).contains(&dials), "{dials} dials in five minutes");
}

#[tokio::test(start_paused = true)]
async fn a_silent_socket_is_pinged_and_then_replaced() {
    let (mut stream, mut peer) = Peer::linked().await;
    let start = Instant::now();
    assert!(matches!(within(peer.socket.next()).await, Some(Ok(Frame::Ping(_)))));
    assert_eq!(seconds_since(start), 20);
    // Flushes the answer to the ping; after that this socket stays silent.
    peer.send(data(0, b"last")).await;
    peer.accept_next_dial().await;
    assert_eq!(seconds_since(start), 65);
    peer.expect(message(HELLO, 4, b"")).await;
    let mut last = [0; 4];
    within(stream.read_exact(&mut last)).await.expect("the link is alive");
}

/// Fails every dial.
struct Offline {
    dials: tokio::sync::mpsc::UnboundedSender<Instant>,
    error: fn() -> DialError,
}

impl Dial for Offline {
    type Transport = tokio::io::DuplexStream;

    fn dial(&mut self) -> impl Future<Output = Result<Socket, DialError>> + Send {
        let _ = self.dials.send(Instant::now());
        std::future::ready(Err((self.error)()))
    }
}

#[tokio::test(start_paused = true)]
async fn gives_up_after_ten_minutes_without_a_connection() {
    let start = Instant::now();
    let (dials, mut dialed) = tokio::sync::mpsc::unbounded_channel();
    let mut stream = LinkStream::start(None, Offline { dials, error: unreachable });
    let err = within(stream.read(&mut [0; 8])).await.expect_err("no connection");
    assert_eq!(seconds_since(start), 600);
    assert_eq!(err.kind(), ErrorKind::TimedOut);
    assert!(
        matches!(cause(&err), LinkError::GaveUp { last_dial: Some(why) } if matches!(**why, DialError::Unreachable(_))),
        "{err:?}"
    );
    let times: Vec<_> = std::iter::from_fn(|| dialed.try_recv().ok()).map(|time| time - start).collect();
    assert_eq!(times[1], Duration::ZERO, "the first retry is immediate");
    assert!((75..=160).contains(&times.len()), "{} dials, 4 to 8 seconds apart at the end", times.len());
}

#[tokio::test(start_paused = true)]
async fn gives_up_when_sockets_open_but_the_other_end_is_never_heard() {
    let start = Instant::now();
    let (doorway, mut arrivals) = Doorway::new();
    let mut stream = LinkStream::start(None, doorway);
    let relay = tokio::spawn(async move {
        while let Some(mut socket) = arrivals.recv().await {
            sleep(Duration::from_secs(15)).await;
            let _ = socket.send(close(1011)).await;
        }
    });
    let err = within(stream.read(&mut [0; 8])).await.expect_err("nobody is there");
    assert_eq!(seconds_since(start), 600);
    assert!(matches!(cause(&err), LinkError::GaveUp { .. }), "{err:?}");
    within(relay).await.expect("the task let go of its dialer");
}

#[tokio::test(start_paused = true)]
async fn an_idle_link_asks_the_other_end_whether_it_is_still_there() {
    let (mut stream, mut peer) = Peer::linked().await;
    let start = Instant::now();
    let mut answers = 0;
    while start.elapsed() < Duration::from_hours(1) {
        peer.expect(message(HELLO, 0, b"")).await;
        peer.send(message(WELCOME, 0, b"")).await;
        answers += 1;
    }
    assert!((7..=15).contains(&answers), "{answers} questions in an hour");

    // The relay goes on answering pings, but the other end is gone.
    let start = Instant::now();
    peer.expect(message(HELLO, 0, b"")).await;
    let silent = async { while matches!(peer.next().await, Some(Frame::Binary(bytes)) if bytes[0] == HELLO) {} };
    let (err, ()) = within(async { tokio::join!(stream.read_u8(), silent) }).await;
    let err = err.expect_err("nobody is there");
    assert!(matches!(cause(&err), LinkError::GaveUp { last_dial: None }), "{err:?}");
    assert_eq!(seconds_since(start), 600);
}

#[tokio::test(start_paused = true)]
async fn a_refused_dial_ends_the_link_at_once() {
    let start = Instant::now();
    let (dials, mut dialed) = tokio::sync::mpsc::unbounded_channel();
    let mut stream = LinkStream::start(None, Offline { dials, error: || DialError::Refused("401".into()) });
    let err = within(stream.read(&mut [0; 8])).await.expect_err("refused");
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
    assert!(matches!(cause(&err), LinkError::Refused(_)), "{err:?}");
    assert_eq!(err.to_string(), "the relay refused the connection: 401");
    assert!(within(dialed.recv()).await.is_some());
    assert!(within(dialed.recv()).await.is_none(), "one dial, and the task is gone");
}

/// Never finishes a dial.
struct Stuck(tokio::sync::mpsc::UnboundedSender<Instant>);

impl Dial for Stuck {
    type Transport = tokio::io::DuplexStream;

    async fn dial(&mut self) -> Result<Socket, DialError> {
        let _ = self.0.send(Instant::now());
        std::future::pending().await
    }
}

#[tokio::test(start_paused = true)]
async fn a_dial_that_hangs_is_started_again() {
    let (dials, mut dialed) = tokio::sync::mpsc::unbounded_channel();
    let _stream = LinkStream::start(None, Stuck(dials));
    let first = within(dialed.recv()).await.expect("a dial");
    let second = within(dialed.recv()).await.expect("another dial");
    assert_eq!((second - first).as_secs(), 20);
}

#[tokio::test(start_paused = true)]
async fn dropping_delivers_what_was_written_also_over_a_new_socket() {
    let mut rng = fastrand::Rng::with_seed(3);
    let content = random_bytes(&mut rng, 3 * MIB);
    let (mut client, mut connector, relay) = Relay::link(None);
    client.write_all(&content).await.expect("write");
    let mut start = vec![0; MIB];
    within(connector.read_exact(&mut start)).await.expect("read");
    drop(client);
    relay.cut(0);
    let rest = within(read_everything(&mut connector)).await;
    assert!([start, rest].concat() == content);
}

#[tokio::test(start_paused = true)]
async fn a_dropped_stream_does_not_hold_back_the_other_end() {
    let (client, mut connector, relay) = Relay::link(None);
    drop(client);
    within(connector.write_all(&vec![1; 10 * MIB])).await.expect("nobody reads, but the bytes are taken");
    within(connector.shutdown()).await.expect("confirmed");
    assert_eq!(within(connector.read(&mut [0; 8])).await.expect("a clean end"), 0);
    sleep(Duration::from_secs(13)).await;
    assert!(relay.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_dropped_stream_resets_the_link_when_its_time_is_up() {
    let (mut stream, mut peer) = Peer::linked().await;
    stream.write_all(b"bye").await.expect("write");
    let start = Instant::now();
    drop(stream);
    peer.expect(data(0, b"bye")).await;
    peer.expect(message(FIN, 3, b"")).await;
    peer.expect_reset_and_close().await;
    assert_eq!(seconds_since(start), 10);
    assert!(within(peer.arrivals.recv()).await.is_none(), "the task is gone");
}

#[tokio::test(start_paused = true)]
async fn a_complete_end_stays_until_its_last_confirmation_must_have_arrived() {
    let (mut stream, mut peer) = Peer::linked().await;
    let shutdown = async {
        peer.expect(message(FIN, 0, b"")).await;
        peer.send(message(CONFIRM, 1, b"")).await;
    };
    within(async { tokio::join!(stream.shutdown(), shutdown) }).await.0.expect("confirmed");
    let start = Instant::now();
    peer.send(message(FIN, 0, b"")).await;
    peer.expect(message(CONFIRM, 1, b"")).await;
    drop(stream);
    // The confirmation was lost with the other end's network path, which that end noticed late.
    assert!(timeout(Duration::from_mins(1), peer.next()).await.is_err(), "the end stays");
    peer.send(message(HELLO, 1, b"")).await;
    peer.expect(message(WELCOME, 1, b"")).await;
    peer.expect(close(1000)).await;
    assert_eq!(seconds_since(start), 60 + 65);
}

#[test]
fn a_runtime_that_shuts_down_stops_the_link_visibly() {
    let runtime = || tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    let first = runtime();
    let (doorway, _arrivals) = Doorway::new();
    let mut stream = first.block_on(async { LinkStream::start(None, doorway) });
    drop(first);
    let err = runtime().block_on(stream.read(&mut [0; 8])).expect_err("not a clean end");
    assert!(matches!(cause(&err), LinkError::Stopped), "{err:?}");
}

#[test]
fn the_stream_can_move_between_tasks() {
    fn movable<T: Send + Unpin + 'static>() {}
    movable::<LinkStream>();
}
