use core::fmt;

/// Errors returned by NC operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The round count is outside `1..=MAX_ROUNDS`.
    InvalidRounds(usize),
    /// A key, nonce or block had the wrong length.
    InvalidLength {
        what: &'static str,
        expected: usize,
        got: usize,
    },
    /// The message is too long for a single CTR stream (counter would wrap).
    MessageTooLong,
    /// The operating-system random number generator failed.
    Randomness,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidRounds(r) => {
                write!(
                    f,
                    "invalid round count {r} (must be 1..={})",
                    crate::MAX_ROUNDS
                )
            }
            Error::InvalidLength {
                what,
                expected,
                got,
            } => write!(
                f,
                "invalid {what} length: expected {expected} bytes, got {got}"
            ),
            Error::MessageTooLong => write!(f, "message too long for one CTR stream"),
            Error::Randomness => write!(f, "operating-system randomness unavailable"),
        }
    }
}

impl std::error::Error for Error {}
