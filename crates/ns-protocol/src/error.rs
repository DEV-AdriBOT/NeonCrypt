use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Crypto(ns_core::Error),
    /// Structurally invalid or truncated wire data.
    Malformed(&'static str),
    /// Valid structure but unsupported version/type.
    Unsupported(&'static str),
    /// Prekey bundle or card failed validation (signature, expiry...).
    InvalidBundle(&'static str),
    /// A referenced prekey is unknown (never existed or already purged).
    UnknownPrekey,
    /// Message already processed or its key was consumed/skipped past (replay or too old).
    Replay,
    /// Peer skipped too many messages.
    TooManySkipped,
    /// This side cannot send yet (responder before its first receive).
    NoSendingChain,
    /// Message too large.
    TooLarge,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Crypto(e) => write!(f, "{e}"),
            Error::Malformed(w) => write!(f, "malformed data: {w}"),
            Error::Unsupported(w) => write!(f, "unsupported: {w}"),
            Error::InvalidBundle(w) => write!(f, "invalid bundle: {w}"),
            Error::UnknownPrekey => write!(f, "message refers to an unknown or purged prekey"),
            Error::Replay => write!(f, "replayed or already-consumed message"),
            Error::TooManySkipped => write!(f, "too many skipped messages"),
            Error::NoSendingChain => write!(
                f,
                "cannot send yet: no message has been received from the peer on this session"
            ),
            Error::TooLarge => write!(f, "message too large"),
        }
    }
}
impl std::error::Error for Error {}
impl From<ns_core::Error> for Error {
    fn from(e: ns_core::Error) -> Self {
        Error::Crypto(e)
    }
}
