//! # NeonCipher-512 (NC-512)
//!
//! An **experimental** 512-bit block cipher with a 512-bit key and an ARX
//! (Addition, Rotation, XOR) round function over eight 64-bit words.
//!
//! **WARNING:** NC has had no cryptanalysis. It exists for research and
//! friendly cryptanalysis challenges. Never use it to protect real data.
//! See `specifications/NC-512.md` for the complete specification and the
//! design rationale.
//!
//! This crate is deliberately isolated: nothing in the NeonSecure (NS) crates
//! depends on it.

mod cipher;
mod constants;
mod error;
mod mode;

pub use cipher::{Cipher, Key, State};
pub use constants::{
    BLOCK_BYTES, DEFAULT_ROUNDS, KEY_BYTES, MAX_ROUNDS, NONCE_BYTES, PERMUTATION, ROTATIONS,
    SPEC_VERSION, WORDS,
};
pub use error::Error;
pub use mode::{ctr_xor, decrypt_message, encrypt_message, encrypt_message_with_nonce, Sealed};

/// Fill `buf` from the operating-system CSPRNG.
pub fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|_| Error::Randomness)
}
