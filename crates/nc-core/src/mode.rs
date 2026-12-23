//! Experimental CTR message mode.
//!
//! Counter block = nonce (32 bytes, words 0..4) || counter (u64 LE, word 4) ||
//! zeros (words 5..8). **No authentication**: ciphertexts are malleable.

use crate::cipher::{state_to_bytes, Cipher, Key};
use crate::constants::*;
use crate::error::Error;

/// A CTR-mode ciphertext with its nonce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub nonce: [u8; NONCE_BYTES],
    pub ciphertext: Vec<u8>,
}

/// XOR `data` with the NC-CTR keystream (encryption == decryption).
pub fn ctr_xor(cipher: &Cipher, nonce: &[u8; NONCE_BYTES], data: &[u8]) -> Result<Vec<u8>, Error> {
    let blocks = data.len().div_ceil(BLOCK_BYTES) as u64;
    if blocks > u64::MAX - 1 {
        return Err(Error::MessageTooLong);
    }
    let mut ctr_state = [0u64; WORDS];
    for i in 0..4 {
        ctr_state[i] = u64::from_le_bytes(nonce[8 * i..8 * i + 8].try_into().unwrap());
    }
    let mut out = Vec::with_capacity(data.len());
    for (n, chunk) in data.chunks(BLOCK_BYTES).enumerate() {
        ctr_state[4] = n as u64;
        let mut s = ctr_state;
        cipher.encrypt_state(&mut s);
        let ks = state_to_bytes(&s);
        out.extend(chunk.iter().zip(ks.iter()).map(|(a, b)| a ^ b));
    }
    Ok(out)
}

/// Encrypt with a fresh random nonce.
pub fn encrypt_message(key: &Key, rounds: usize, plaintext: &[u8]) -> Result<Sealed, Error> {
    let mut nonce = [0u8; NONCE_BYTES];
    crate::fill_random(&mut nonce)?;
    encrypt_message_with_nonce(key, rounds, &nonce, plaintext)
}

/// Encrypt with a caller-supplied nonce (test vectors and challenges).
/// Reusing a nonce with the same key leaks the XOR of the plaintexts.
pub fn encrypt_message_with_nonce(
    key: &Key,
    rounds: usize,
    nonce: &[u8; NONCE_BYTES],
    plaintext: &[u8],
) -> Result<Sealed, Error> {
    let cipher = Cipher::with_rounds(key, rounds)?;
    Ok(Sealed {
        nonce: *nonce,
        ciphertext: ctr_xor(&cipher, nonce, plaintext)?,
    })
}

pub fn decrypt_message(key: &Key, rounds: usize, sealed: &Sealed) -> Result<Vec<u8>, Error> {
    let cipher = Cipher::with_rounds(key, rounds)?;
    ctr_xor(&cipher, &sealed.nonce, &sealed.ciphertext)
}
