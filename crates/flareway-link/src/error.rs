//! Why dials and links fail.

use std::error::Error;
use std::io;
use std::sync::Arc;

use crate::message::Malformed;

/// Why a dial brought no socket.
#[derive(Debug, thiserror::Error)]
pub enum DialError {
    /// Worth another try: the network is down, or the relay did not answer.
    #[error("the relay could not be reached: {0}")]
    Unreachable(#[source] Box<dyn Error + Send + Sync>),
    /// The relay refused this end, and will do so again.
    #[error("the relay refused the connection: {0}")]
    Refused(#[source] Box<dyn Error + Send + Sync>),
}

/// Why a link ended before both directions were finished.
///
/// Every [`io::Error`] of a [`LinkStream`](crate::LinkStream) that comes from the link carries one of these, found with
/// [`io::Error::get_ref`] and a downcast.
#[derive(Debug, Clone, thiserror::Error)]
pub enum LinkError {
    /// The other end gave the link up, for this reason. The text comes from the other end, so it is shown escaped.
    #[error("the other end reset the link: {0:?}")]
    Reset(String),
    /// The relay closed the socket for good, because the other end is gone.
    #[error("the other end closed the link before it was finished")]
    Closed,
    /// Nothing came from the other end for 10 minutes. `last_dial` is the failure of the latest dial, if it failed.
    #[error("the other end could not be reached for 10 minutes")]
    GaveUp { last_dial: Option<Arc<DialError>> },
    /// The relay refused a dial. The error is always [`DialError::Refused`].
    #[error(transparent)]
    Refused(Arc<DialError>),
    /// The other end counts differently, so it lost its state and the stream cannot go on.
    #[error("the other end is not the one this link began with")]
    Mismatch,
    /// The other end sent something that is not the link protocol.
    #[error("the other end does not speak the link protocol: {0}")]
    Malformed(#[from] Malformed),
    /// The background task ended early: the stream was dropped, or the Tokio runtime shut down.
    #[error("the link was stopped")]
    Stopped,
}

impl LinkError {
    /// What the other end is told in a `RESET`, or `None` if it knows already or cannot be told.
    pub(crate) fn reason_for_peer(&self) -> Option<&'static str> {
        match self {
            Self::Reset(_) | Self::Closed | Self::Refused(_) => None,
            Self::GaveUp { .. } => Some("nothing was heard for 10 minutes"),
            Self::Mismatch => Some("the offsets do not belong to this link"),
            Self::Malformed(_) => Some("a message was not understood"),
            Self::Stopped => Some("the stream was dropped"),
        }
    }

    fn kind(&self) -> io::ErrorKind {
        match self {
            Self::Reset(_) => io::ErrorKind::ConnectionReset,
            Self::Closed | Self::Stopped => io::ErrorKind::ConnectionAborted,
            Self::GaveUp { .. } => io::ErrorKind::TimedOut,
            Self::Refused(_) => io::ErrorKind::ConnectionRefused,
            Self::Mismatch | Self::Malformed(_) => io::ErrorKind::InvalidData,
        }
    }
}

impl From<LinkError> for io::Error {
    fn from(err: LinkError) -> Self {
        Self::new(err.kind(), err)
    }
}
