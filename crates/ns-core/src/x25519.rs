//! X25519 (RFC 7748).
use crate::{rand, Error};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret([u8; 32]);

impl Secret {
    pub fn generate() -> Result<Self, Error> {
        Ok(Secret(rand::bytes::<32>()?))
    }
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Secret(b)
    }
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
    pub fn public(&self) -> [u8; 32] {
        PublicKey::from(&StaticSecret::from(self.0)).to_bytes()
    }
    /// Diffie-Hellman; rejects the all-zero output produced by low-order points.
    pub fn diffie_hellman(&self, their_public: &[u8; 32]) -> Result<[u8; 32], Error> {
        let out = StaticSecret::from(self.0).diffie_hellman(&PublicKey::from(*their_public));
        let bytes = out.to_bytes();
        if bool::from(bytes.ct_eq(&[0u8; 32])) {
            return Err(Error::DegenerateDh);
        }
        Ok(bytes)
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("x25519::Secret(<redacted>)")
    }
}
