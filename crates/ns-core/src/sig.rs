//! Hybrid signatures: Ed25519 (RFC 8032) **and** ML-DSA-87 (FIPS 204).
//!
//! A hybrid signature is the pair of independent signatures over the same
//! message; verification requires **both** to be valid (logical AND), so a
//! forgery needs to break both schemes. This is plain "dual signing", not a
//! new construction.
use crate::{rand, Error};
use ed25519_dalek::{Signature as EdSig, Signer as _, SigningKey as EdSk, VerifyingKey as EdVk};
use ml_dsa::signature::{Keypair, SignatureEncoding, Verifier as _};
use ml_dsa::{
    KeyExport, KeyInit, MlDsa87, Signature as PqSig, SigningKey as PqSk, VerifyingKey as PqVk,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const ED_PK_LEN: usize = 32;
pub const ED_SIG_LEN: usize = 64;
pub const PQ_PK_LEN: usize = 2592;
pub const PQ_SIG_LEN: usize = 4627;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SigningSeeds {
    ed: [u8; 32],
    pq: [u8; 32],
}

pub struct HybridSignature {
    pub ed25519: [u8; ED_SIG_LEN],
    pub ml_dsa_87: Vec<u8>,
}

impl SigningSeeds {
    pub fn generate() -> Result<Self, Error> {
        Ok(SigningSeeds {
            ed: rand::bytes()?,
            pq: rand::bytes()?,
        })
    }
    pub fn from_bytes(ed: [u8; 32], pq: [u8; 32]) -> Self {
        SigningSeeds { ed, pq }
    }
    pub fn to_bytes(&self) -> ([u8; 32], [u8; 32]) {
        (self.ed, self.pq)
    }
    fn ed(&self) -> EdSk {
        EdSk::from_bytes(&self.ed)
    }
    fn pq(&self) -> PqSk<MlDsa87> {
        PqSk::<MlDsa87>::new(&self.pq.into())
    }
    pub fn ed25519_public(&self) -> [u8; ED_PK_LEN] {
        self.ed().verifying_key().to_bytes()
    }
    pub fn ml_dsa_public(&self) -> Vec<u8> {
        self.pq().verifying_key().to_bytes().to_vec()
    }
    pub fn sign(&self, msg: &[u8]) -> Result<HybridSignature, Error> {
        let e = self.ed().sign(msg);
        let p = self
            .pq()
            .try_sign(msg)
            .map_err(|_| Error::Signature("ML-DSA signing failed"))?;
        Ok(HybridSignature {
            ed25519: e.to_bytes(),
            ml_dsa_87: p.to_bytes().to_vec(),
        })
    }
}

impl core::fmt::Debug for SigningSeeds {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SigningSeeds(<redacted>)")
    }
}

/// Verify both signatures; either failing rejects. Uses strict Ed25519 verification.
pub fn verify(
    ed_pk: &[u8; ED_PK_LEN],
    pq_pk: &[u8],
    msg: &[u8],
    sig: &HybridSignature,
) -> Result<(), Error> {
    let vk = EdVk::from_bytes(ed_pk).map_err(|_| Error::InvalidKey("Ed25519 public key"))?;
    let es = EdSig::from_bytes(&sig.ed25519);
    vk.verify_strict(msg, &es)
        .map_err(|_| Error::Signature("Ed25519"))?;

    if pq_pk.len() != PQ_PK_LEN {
        return Err(Error::Length("ML-DSA-87 public key must be 2592 bytes"));
    }
    if sig.ml_dsa_87.len() != PQ_SIG_LEN {
        return Err(Error::Length("ML-DSA-87 signature must be 4627 bytes"));
    }
    let enc = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(pq_pk)
        .map_err(|_| Error::Length("pq pk"))?;
    let pvk = PqVk::<MlDsa87>::decode(&enc);
    let ps = PqSig::<MlDsa87>::try_from(sig.ml_dsa_87.as_slice())
        .map_err(|_| Error::Signature("ML-DSA signature encoding"))?;
    pvk.verify(msg, &ps)
        .map_err(|_| Error::Signature("ML-DSA-87"))?;
    Ok(())
}
