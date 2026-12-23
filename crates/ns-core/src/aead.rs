//! XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha) with a 24-byte nonce.
use crate::Error;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

pub fn seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, Error> {
    let c = XChaCha20Poly1305::new(key.into());
    c.encrypt(nonce.into(), Payload { msg: pt, aad })
        .map_err(|_| Error::Authentication)
}

pub fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, Error> {
    if ct.len() < TAG_LEN {
        return Err(Error::Length("ciphertext shorter than tag"));
    }
    let c = XChaCha20Poly1305::new(key.into());
    c.decrypt(nonce.into(), Payload { msg: ct, aad })
        .map_err(|_| Error::Authentication)
}
