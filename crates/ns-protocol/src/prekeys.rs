//! Signed prekeys (X25519) and post-quantum last-resort prekeys (ML-KEM-1024),
//! packaged in a dual-signed bundle that a peer can import offline.
//!
//! One-time prekeys are intentionally **not** implemented (they need a server
//! that hands each out once); PQXDH permits omitting them. See the spec for the
//! resulting limitations.

use crate::identity::{random_id, Identity, IdentityCard};
use crate::wire::{Reader, Writer};
use crate::Error;
use ns_core::kem::{self, KemSecret};
use ns_core::sig::{self, HybridSignature};
use ns_core::x25519;
use zeroize::{Zeroize, ZeroizeOnDrop};

const DOMAIN_BUNDLE: &[u8] = b"NeonSecure-v1 prekey-bundle\0";
/// Accepted clock skew for `created` timestamps in the future.
pub const MAX_SKEW_SECS: u64 = 24 * 3600;
pub const MAX_VALIDITY_SECS: u64 = 366 * 24 * 3600;
pub const MAX_RETIRED: usize = 8;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PrekeySecret {
    #[zeroize(skip)]
    pub spk_id: u32,
    #[zeroize(skip)]
    pub pq_id: u32,
    #[zeroize(skip)]
    pub created: u64,
    pub spk: x25519::Secret,
    pub pq: KemSecret,
}

impl PrekeySecret {
    pub fn generate(now: u64) -> Result<Self, Error> {
        Ok(PrekeySecret {
            spk_id: random_id()?,
            pq_id: random_id()?,
            created: now,
            spk: x25519::Secret::generate()?,
            pq: KemSecret::generate()?,
        })
    }
}

/// Current prekeys plus recently retired ones (kept so in-flight initial
/// messages still decrypt; delete them with `purge_retired` for forward secrecy).
#[derive(Default)]
pub struct PrekeyStore {
    pub current: Option<PrekeySecret>,
    pub retired: Vec<PrekeySecret>,
}

impl PrekeyStore {
    /// Rotate: current becomes retired (bounded), a fresh set becomes current.
    pub fn rotate(&mut self, now: u64) -> Result<&PrekeySecret, Error> {
        if let Some(old) = self.current.take() {
            self.retired.insert(0, old);
            self.retired.truncate(MAX_RETIRED);
        }
        self.current = Some(PrekeySecret::generate(now)?);
        Ok(self.current.as_ref().unwrap())
    }

    pub fn purge_retired(&mut self) -> usize {
        let n = self.retired.len();
        self.retired.clear();
        n
    }

    pub fn find(&self, spk_id: u32, pq_id: u32) -> Option<&PrekeySecret> {
        self.current
            .iter()
            .chain(self.retired.iter())
            .find(|p| p.spk_id == spk_id && p.pq_id == pq_id)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(1);
        let all: Vec<&PrekeySecret> = self.current.iter().chain(self.retired.iter()).collect();
        w.u8(self.current.is_some() as u8);
        w.u32(all.len() as u32);
        for p in all {
            w.u32(p.spk_id)
                .u32(p.pq_id)
                .u64(p.created)
                .raw(&p.spk.to_bytes())
                .raw(&p.pq.seed());
        }
        w.finish()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Unsupported("prekey store version"));
        }
        let has_current = r.u8()? != 0;
        let n = r.u32()? as usize;
        if n > MAX_RETIRED + 1 {
            return Err(Error::Malformed("too many prekeys"));
        }
        let mut store = PrekeyStore::default();
        for i in 0..n {
            let spk_id = r.u32()?;
            let pq_id = r.u32()?;
            let created = r.u64()?;
            let spk = x25519::Secret::from_bytes(r.array::<32>()?);
            let pq = KemSecret::from_seed(r.array::<{ kem::SEED_LEN }>()?);
            let p = PrekeySecret {
                spk_id,
                pq_id,
                created,
                spk,
                pq,
            };
            if i == 0 && has_current {
                store.current = Some(p);
            } else {
                store.retired.push(p);
            }
        }
        r.finish()?;
        Ok(store)
    }
}

/// Public prekey bundle: identity card + signed prekeys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrekeyBundle {
    pub card: IdentityCard,
    pub spk_id: u32,
    pub spk_pub: [u8; 32],
    pub pq_id: u32,
    pub pq_ek: Vec<u8>,
    pub created: u64,
    pub expires: u64,
    ed_sig: [u8; sig::ED_SIG_LEN],
    pq_sig: Vec<u8>,
}

impl PrekeyBundle {
    fn body(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.card.encode())
            .u32(self.spk_id)
            .raw(&self.spk_pub)
            .u32(self.pq_id)
            .raw(&self.pq_ek)
            .u64(self.created)
            .u64(self.expires);
        w.finish()
    }

    pub fn build(
        identity: &Identity,
        prekeys: &PrekeySecret,
        validity_secs: u64,
    ) -> Result<Self, Error> {
        if validity_secs == 0 || validity_secs > MAX_VALIDITY_SECS {
            return Err(Error::InvalidBundle("validity out of range"));
        }
        let mut b = PrekeyBundle {
            card: identity.card.clone(),
            spk_id: prekeys.spk_id,
            spk_pub: prekeys.spk.public(),
            pq_id: prekeys.pq_id,
            pq_ek: prekeys.pq.encapsulation_key().to_vec(),
            created: prekeys.created,
            expires: prekeys.created.saturating_add(validity_secs),
            ed_sig: [0; 64],
            pq_sig: Vec::new(),
        };
        let msg = [DOMAIN_BUNDLE, &b.body()].concat();
        let s = identity.sign(&msg)?;
        b.ed_sig = s.ed25519;
        b.pq_sig = s.ml_dsa_87;
        Ok(b)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.body()).raw(&self.ed_sig).raw(&self.pq_sig);
        w.finish()
    }

    /// Decode and verify structure and signatures (not expiry: see `check_valid_at`).
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let card = IdentityCard::decode(r.bytes(16 * 1024)?)?;
        let spk_id = r.u32()?;
        let spk_pub = r.array::<32>()?;
        let pq_id = r.u32()?;
        let pq_ek = r.take(kem::EK_LEN)?.to_vec();
        let created = r.u64()?;
        let expires = r.u64()?;
        let ed_sig = r.array::<{ sig::ED_SIG_LEN }>()?;
        let pq_sig = r.take(sig::PQ_SIG_LEN)?.to_vec();
        r.finish()?;
        let bundle = PrekeyBundle {
            card,
            spk_id,
            spk_pub,
            pq_id,
            pq_ek,
            created,
            expires,
            ed_sig,
            pq_sig,
        };
        let msg = [DOMAIN_BUNDLE, &bundle.body()].concat();
        let s = HybridSignature {
            ed25519: bundle.ed_sig,
            ml_dsa_87: bundle.pq_sig.clone(),
        };
        sig::verify(&bundle.card.ed25519_pk, &bundle.card.ml_dsa_pk, &msg, &s)
            .map_err(|_| Error::InvalidBundle("bundle signature invalid"))?;
        if bundle.expires <= bundle.created || bundle.expires - bundle.created > MAX_VALIDITY_SECS {
            return Err(Error::InvalidBundle("implausible validity period"));
        }
        Ok(bundle)
    }

    pub fn check_valid_at(&self, now: u64) -> Result<(), Error> {
        if self.created > now.saturating_add(MAX_SKEW_SECS) {
            return Err(Error::InvalidBundle("bundle is dated in the future"));
        }
        if now >= self.expires {
            return Err(Error::InvalidBundle(
                "bundle has expired; ask for a fresh one",
            ));
        }
        Ok(())
    }
}
