//! NeonSecure primitives.
//!
//! Thin wrappers over maintained RustCrypto / dalek crates. **Nothing in this
//! crate implements a cryptographic primitive itself**; the wrappers fix
//! parameter choices (ML-KEM-1024, ML-DSA-87, HKDF-SHA-512, XChaCha20-Poly1305),
//! enforce key/ciphertext lengths, and zeroize secrets.
//!
//! None of the underlying PQ crates (`ml-kem`, `ml-dsa`) has been independently
//! audited at the time of writing; see SECURITY.md.

pub mod aead;
pub mod error;
pub mod kdf;
pub mod kem;
pub mod rand;
pub mod sig;
pub mod x25519;

pub use error::Error;
