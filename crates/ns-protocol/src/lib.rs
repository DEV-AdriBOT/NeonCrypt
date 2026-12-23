//! NeonSecure protocol layer. See `specifications/NS-Protocol.md`.
//!
//! * Key agreement: PQXDH (Signal's published specification) using X25519 +
//!   ML-KEM-1024, HKDF-SHA-512.
//! * Session: the Signal Double Ratchet (published specification) with
//!   X25519 DH ratchet, HKDF-SHA-512 root KDF, HMAC-SHA-512 chain KDF,
//!   XChaCha20-Poly1305 message AEAD.
//! * Identities: Ed25519 + ML-DSA-87 dual-signed identity cards and prekey bundles.
//!
//! No novel key-combination or ratcheting construction is introduced. The few
//! places where this implementation differs from the cited specifications
//! (algorithm choices, AD binding, no one-time prekeys, no PQ ratchet) are
//! listed in the specification document.

pub mod armor;
pub mod error;
pub mod identity;
pub mod packet;
pub mod prekeys;
pub mod ratchet;
pub mod session;
pub mod wire;

pub use error::Error;

/// Protocol version carried in every packet.
pub const VERSION: u8 = 1;
