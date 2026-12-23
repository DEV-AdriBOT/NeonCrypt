//! Encrypted storage for NeonSecure secrets and state.
//!
//! Design (see docs/KEY-MANAGEMENT.md):
//!
//! * A random 256-bit **master key** (MK) encrypts every record
//!   (XChaCha20-Poly1305, per-record random nonce, AAD binds vault id + record name).
//! * MK is protected by exactly one *protection* chosen at creation:
//!   - `os-keyring`: MK lives in the operating system's credential store.
//!   - `passphrase`: MK is wrapped with a key derived by Argon2id from a passphrase.
//! * No silent fallback: if the requested protection is unavailable, creation fails.
//! * FIDO2 is **not** implemented (see docs); status reports it as unsupported.

mod paths;
mod store;
mod typed;

pub use paths::default_home;
pub use store::{os_keyring_probe, Keystore, Protection, Status, Unlock};
pub use typed::{Contact, Vault};

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Crypto(ns_core::Error),
    Protocol(ns_protocol::Error),
    /// Wrong passphrase or tampered keystore header/record.
    Unlock,
    /// Requested protection unavailable on this system.
    Unavailable(String),
    AlreadyExists(String),
    NotFound(String),
    Invalid(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Crypto(e) => write!(f, "{e}"),
            Error::Protocol(e) => write!(f, "{e}"),
            Error::Unlock => write!(
                f,
                "could not unlock keystore (wrong passphrase, or the keystore was modified)"
            ),
            Error::Unavailable(s) => write!(f, "unavailable: {s}"),
            Error::AlreadyExists(s) => write!(f, "already exists: {s}"),
            Error::NotFound(s) => write!(f, "not found: {s}"),
            Error::Invalid(s) => write!(f, "invalid: {s}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
impl From<ns_core::Error> for Error {
    fn from(e: ns_core::Error) -> Self {
        Error::Crypto(e)
    }
}
impl From<ns_protocol::Error> for Error {
    fn from(e: ns_protocol::Error) -> Self {
        Error::Protocol(e)
    }
}
