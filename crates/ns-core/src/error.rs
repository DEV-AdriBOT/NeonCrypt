use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Operating-system randomness failed.
    Randomness,
    /// Wrong length for a key, ciphertext, signature or nonce.
    Length(&'static str),
    /// A public key or ciphertext failed validation.
    InvalidKey(&'static str),
    /// AEAD tag mismatch (wrong key, wrong associated data, or tampering).
    Authentication,
    /// A signature did not verify.
    Signature(&'static str),
    /// Diffie-Hellman produced the all-zero value (low-order point).
    DegenerateDh,
    /// KDF output length invalid.
    Kdf,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Randomness => write!(f, "operating-system randomness unavailable"),
            Error::Length(w) => write!(f, "invalid length: {w}"),
            Error::InvalidKey(w) => write!(f, "invalid key material: {w}"),
            Error::Authentication => write!(f, "authentication failed"),
            Error::Signature(w) => write!(f, "signature verification failed: {w}"),
            Error::DegenerateDh => write!(f, "degenerate Diffie-Hellman output"),
            Error::Kdf => write!(f, "invalid KDF output length"),
        }
    }
}
impl std::error::Error for Error {}
