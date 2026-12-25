//! The messages two ends of a link exchange, and their bytes.

use bytes::{Buf, BufMut, Bytes, BytesMut};

/// The most bytes of the stream one `DATA` message carries.
// Why: the wire contract's limit. Larger messages would hold up a confirmation or a key press behind them for longer.
pub(crate) const MAX_DATA: usize = 256 * 1024;

/// The most bytes the reason in a `RESET` takes.
// Why: the wire contract's limit.
const MAX_REASON: usize = 100;

const DATA: u8 = 0;
const HELLO: u8 = 1;
const WELCOME: u8 = 2;
const CONFIRM: u8 = 3;
const FIN: u8 = 4;
const RESET: u8 = 5;

/// One WebSocket message of a link: a kind byte, an unsigned 64-bit big-endian number, and what belongs to the kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Message {
    /// Bytes of the stream, the first of them at `offset`.
    Data { offset: u64, bytes: Bytes },
    /// Sent first on every socket, with the count of bytes received so far. Asks for a [`Self::Welcome`].
    Hello(u64),
    /// Answers a [`Self::Hello`] with the count of bytes received so far.
    Welcome(u64),
    /// The count of bytes received so far.
    Confirm(u64),
    /// The stream ends at this offset.
    Fin(u64),
    /// The link is over, with a reason for people to read.
    Reset(String),
}

/// Why a message from the other end is not one of the link protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    #[error("a text message")]
    Text,
    #[error("a message of {0} bytes is too short")]
    Short(usize),
    #[error("unknown kind {0}")]
    Kind(u8),
    #[error("{0} bytes too many after a message that ends with its number")]
    Trailing(usize),
    #[error("data of {0} bytes, which is not between 1 and {MAX_DATA}")]
    DataLength(usize),
    #[error("an offset beyond the largest number")]
    Offset,
    #[error("a reset without a readable reason")]
    Reset,
}

impl Message {
    pub(crate) fn encode(&self) -> Bytes {
        match self {
            Self::Data { offset, bytes } => frame(DATA, *offset, bytes),
            Self::Hello(received) => frame(HELLO, *received, &[]),
            Self::Welcome(received) => frame(WELCOME, *received, &[]),
            Self::Confirm(received) => frame(CONFIRM, *received, &[]),
            Self::Fin(offset) => frame(FIN, *offset, &[]),
            Self::Reset(reason) => frame(RESET, 0, &reason.as_bytes()[..reason.floor_char_boundary(MAX_REASON)]),
        }
    }

    pub(crate) fn decode(mut message: Bytes) -> Result<Self, Malformed> {
        let length = message.len();
        let (Ok(kind), Ok(number)) = (message.try_get_u8(), message.try_get_u64()) else {
            return Err(Malformed::Short(length));
        };
        match kind {
            DATA => data(number, message),
            HELLO => only_number(&message).map(|()| Self::Hello(number)),
            WELCOME => only_number(&message).map(|()| Self::Welcome(number)),
            CONFIRM => only_number(&message).map(|()| Self::Confirm(number)),
            // Why: the end takes up one offset itself, so the count after it must still be a number.
            FIN if number == u64::MAX => Err(Malformed::Offset),
            FIN => only_number(&message).map(|()| Self::Fin(number)),
            RESET => reset(number, &message),
            unknown => Err(Malformed::Kind(unknown)),
        }
    }
}

fn frame(kind: u8, number: u64, rest: &[u8]) -> Bytes {
    let mut message = BytesMut::with_capacity(size_of::<u8>() + size_of::<u64>() + rest.len());
    message.put_u8(kind);
    message.put_u64(number);
    message.put_slice(rest);
    message.freeze()
}

fn data(offset: u64, bytes: Bytes) -> Result<Message, Malformed> {
    if !(1..=MAX_DATA).contains(&bytes.len()) {
        return Err(Malformed::DataLength(bytes.len()));
    }
    // Why: an end of the stream must still fit behind the last byte.
    let end = offset.checked_add(bytes.len() as u64).ok_or(Malformed::Offset)?;
    if end == u64::MAX { Err(Malformed::Offset) } else { Ok(Message::Data { offset, bytes }) }
}

fn only_number(rest: &Bytes) -> Result<(), Malformed> {
    if rest.is_empty() { Ok(()) } else { Err(Malformed::Trailing(rest.len())) }
}

fn reset(number: u64, reason: &Bytes) -> Result<Message, Malformed> {
    if number != 0 || reason.len() > MAX_REASON {
        return Err(Malformed::Reset);
    }
    str::from_utf8(reason).map(|reason| Message::Reset(reason.to_owned())).map_err(|_| Malformed::Reset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_the_bytes_of_the_contract() {
        let vectors: [(Message, &[u8]); 6] = [
            (
                Message::Data { offset: 0x0102_0304_0506_0708, bytes: Bytes::from_static(b"hi") },
                b"\x00\x01\x02\x03\x04\x05\x06\x07\x08hi",
            ),
            (Message::Hello(0), b"\x01\0\0\0\0\0\0\0\0"),
            (Message::Welcome(1), b"\x02\0\0\0\0\0\0\0\x01"),
            (Message::Confirm(0x0010_0000), b"\x03\0\0\0\0\0\x10\0\0"),
            (Message::Fin(u64::MAX - 1), b"\x04\xff\xff\xff\xff\xff\xff\xff\xfe"),
            (Message::Reset("übel".into()), b"\x05\0\0\0\0\0\0\0\0\xc3\xbcbel"),
        ];
        for (message, wire) in vectors {
            assert_eq!(message.encode(), wire, "{message:?}");
            assert_eq!(Message::decode(Bytes::from_static(wire)), Ok(message));
        }
    }

    #[test]
    fn malformed_messages_are_rejected() {
        let number_only = |kind: u8| [&[kind][..], &[0; 8], b"x"].concat();
        let cases: Vec<(Vec<u8>, Malformed)> = vec![
            (vec![], Malformed::Short(0)),
            (vec![1, 0, 0, 0, 0, 0, 0, 0], Malformed::Short(8)),
            (vec![6, 0, 0, 0, 0, 0, 0, 0, 0], Malformed::Kind(6)),
            (vec![0, 0, 0, 0, 0, 0, 0, 0, 0], Malformed::DataLength(0)),
            ([vec![0; 9], vec![7; 262_145]].concat(), Malformed::DataLength(262_145)),
            (b"\x00\xff\xff\xff\xff\xff\xff\xff\xffx".to_vec(), Malformed::Offset),
            (b"\x00\xff\xff\xff\xff\xff\xff\xff\xfex".to_vec(), Malformed::Offset),
            (b"\x04\xff\xff\xff\xff\xff\xff\xff\xff".to_vec(), Malformed::Offset),
            (number_only(1), Malformed::Trailing(1)),
            (number_only(2), Malformed::Trailing(1)),
            (number_only(3), Malformed::Trailing(1)),
            (number_only(4), Malformed::Trailing(1)),
            (b"\x05\0\0\0\0\0\0\0\x01why".to_vec(), Malformed::Reset),
            (b"\x05\0\0\0\0\0\0\0\0\xff".to_vec(), Malformed::Reset),
            ([&b"\x05\0\0\0\0\0\0\0\0"[..], &[b'a'; 101]].concat(), Malformed::Reset),
        ];
        for (wire, why) in cases {
            assert_eq!(Message::decode(Bytes::from(wire)), Err(why));
        }
    }

    #[test]
    fn the_largest_data_message_is_accepted() {
        let wire = [vec![0; 9], vec![7; 262_144]].concat();
        assert!(
            matches!(Message::decode(Bytes::from(wire)), Ok(Message::Data { offset: 0, bytes }) if bytes.len() == 262_144)
        );
    }

    #[test]
    fn a_long_reason_is_cut_between_characters() {
        // 99 bytes, then a character of two bytes that would end at 101.
        let wire = Message::Reset(format!("{}é", "a".repeat(99))).encode();
        assert_eq!(wire.len(), 9 + 99);
    }
}
