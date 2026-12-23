//! Long-term identities.
//!
//! An identity has three key pairs:
//!  * Ed25519 signing key and ML-DSA-87 signing key (authenticate cards/bundles),
//!  * an X25519 identity DH key (used in PQXDH).
//!
//! The *identity card* is the public half, self-signed by both signature keys
//! (the self-signature proves the card's keys belong together; it does **not**
//! prove who the owner is: users must compare fingerprints out of band).

use crate::wire::{Reader, Writer};
use crate::Error;
use ns_core::sig::{self, HybridSignature, SigningSeeds};
use ns_core::{kdf, rand, x25519};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MAX_NAME: usize = 64;
const DOMAIN_CARD: &[u8] = b"NeonSecure-v1 identity-card\0";
const DOMAIN_FP: &[u8] = b"NeonSecure-v1 fingerprint\0";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityCard {
    pub name: String,
    pub created: u64,
    pub ed25519_pk: [u8; sig::ED_PK_LEN],
    pub ml_dsa_pk: Vec<u8>,
    pub x25519_pk: [u8; 32],
    ed_sig: [u8; sig::ED_SIG_LEN],
    pq_sig: Vec<u8>,
}

impl IdentityCard {
    fn body(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(self.name.as_bytes())
            .u64(self.created)
            .raw(&self.ed25519_pk)
            .raw(&self.ml_dsa_pk)
            .raw(&self.x25519_pk);
        w.finish()
    }

    fn signed_message(body: &[u8]) -> Vec<u8> {
        [DOMAIN_CARD, body].concat()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.body()).raw(&self.ed_sig).raw(&self.pq_sig);
        w.finish()
    }

    /// Decode and verify both self-signatures.
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let name = std::str::from_utf8(r.bytes(MAX_NAME)?)
            .map_err(|_| Error::Malformed("name is not UTF-8"))?
            .to_string();
        if name.is_empty() || name.chars().any(|c| c.is_control()) {
            return Err(Error::Malformed("invalid name"));
        }
        let created = r.u64()?;
        let ed25519_pk = r.array::<32>()?;
        let ml_dsa_pk = r.take(sig::PQ_PK_LEN)?.to_vec();
        let x25519_pk = r.array::<32>()?;
        let ed_sig = r.array::<{ sig::ED_SIG_LEN }>()?;
        let pq_sig = r.take(sig::PQ_SIG_LEN)?.to_vec();
        r.finish()?;
        let card = IdentityCard {
            name,
            created,
            ed25519_pk,
            ml_dsa_pk,
            x25519_pk,
            ed_sig,
            pq_sig,
        };
        card.verify()?;
        Ok(card)
    }

    pub fn verify(&self) -> Result<(), Error> {
        let msg = Self::signed_message(&self.body());
        let s = HybridSignature {
            ed25519: self.ed_sig,
            ml_dsa_87: self.pq_sig.clone(),
        };
        sig::verify(&self.ed25519_pk, &self.ml_dsa_pk, &msg, &s)?;
        Ok(())
    }

    /// SHA-512 over the public keys (name and timestamp excluded).
    pub fn fingerprint(&self) -> [u8; 64] {
        kdf::sha512(&[
            DOMAIN_FP,
            &self.ed25519_pk,
            &self.ml_dsa_pk,
            &self.x25519_pk,
        ])
    }

    /// Human-comparable fingerprint: first 24 bytes of the hash, 8 groups of 6 hex digits.
    pub fn fingerprint_display(&self) -> String {
        display_fingerprint(&self.fingerprint())
    }
}

pub fn display_fingerprint(fp: &[u8; 64]) -> String {
    let hex: String = fp[..24].iter().map(|b| format!("{b:02x}")).collect();
    hex.as_bytes()
        .chunks(6)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Normalize user-typed fingerprint text (case, spaces, dashes) to hex.
pub fn normalize_fingerprint(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Secret identity material. Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    #[zeroize(skip)]
    pub card: IdentityCard,
    seeds: SigningSeeds,
    dh: x25519::Secret,
}

impl Identity {
    pub fn generate(name: &str, now: u64) -> Result<Self, Error> {
        if name.is_empty() || name.len() > MAX_NAME || name.chars().any(|c| c.is_control()) {
            return Err(Error::Malformed("name must be 1-64 printable bytes"));
        }
        let seeds = SigningSeeds::generate()?;
        let dh = x25519::Secret::generate()?;
        Self::assemble(name.to_string(), now, seeds, dh)
    }

    fn assemble(
        name: String,
        created: u64,
        seeds: SigningSeeds,
        dh: x25519::Secret,
    ) -> Result<Self, Error> {
        let mut card = IdentityCard {
            name,
            created,
            ed25519_pk: seeds.ed25519_public(),
            ml_dsa_pk: seeds.ml_dsa_public(),
            x25519_pk: dh.public(),
            ed_sig: [0; 64],
            pq_sig: Vec::new(),
        };
        let s = seeds.sign(&IdentityCard::signed_message(&card.body()))?;
        card.ed_sig = s.ed25519;
        card.pq_sig = s.ml_dsa_87;
        Ok(Identity { card, seeds, dh })
    }

    pub fn sign(&self, msg: &[u8]) -> Result<HybridSignature, Error> {
        Ok(self.seeds.sign(msg)?)
    }

    pub fn dh_secret(&self) -> &x25519::Secret {
        &self.dh
    }

    /// Secret serialization for the keystore (sealed there; never written bare).
    pub fn to_secret_bytes(&self) -> Vec<u8> {
        let (ed, pq) = self.seeds.to_bytes();
        let mut w = Writer::new();
        w.u8(1)
            .bytes(self.card.name.as_bytes())
            .u64(self.card.created)
            .raw(&ed)
            .raw(&pq)
            .raw(&self.dh.to_bytes());
        w.finish()
    }

    pub fn from_secret_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Unsupported("identity record version"));
        }
        let name = std::str::from_utf8(r.bytes(MAX_NAME)?)
            .map_err(|_| Error::Malformed("name"))?
            .to_string();
        let created = r.u64()?;
        let ed = r.array::<32>()?;
        let pq = r.array::<32>()?;
        let dh = r.array::<32>()?;
        r.finish()?;
        Self::assemble(
            name,
            created,
            SigningSeeds::from_bytes(ed, pq),
            x25519::Secret::from_bytes(dh),
        )
    }
}

/// Random 4-byte identifier helper (prekey ids).
pub fn random_id() -> Result<u32, Error> {
    Ok(u32::from_be_bytes(rand::bytes::<4>()?))
}
