//! The Signal Double Ratchet (Perrin & Marlinspike, revision 1, 2016), §3.
//!
//! Instantiation (the spec leaves these open):
//!  * DH: X25519.
//!  * KDF_RK(rk, dh_out): HKDF-SHA-512(salt = rk, ikm = dh_out, info = RK_INFO) -> 64 bytes = (rk', ck).
//!  * KDF_CK(ck): mk = HMAC-SHA-512(ck, 0x01)[..32]; ck' = HMAC-SHA-512(ck, 0x02)[..32].
//!  * ENCRYPT(mk, pt, ad): HKDF-SHA-512(salt = 0^64, ikm = mk, info = MSG_INFO) -> 56 bytes =
//!    (XChaCha20-Poly1305 key, 24-byte nonce); AEAD with AD = session AD || header.
//!    The nonce can be derived (not random) because every message key is used once.
//!  * No header encryption variant; header is authenticated, not hidden.
//!  * MAX_SKIP bounds the work a peer can force; skipped keys are capped.
//!
//! State changes are committed only after a message authenticates (`decrypt`
//! works on a copy), so forged messages cannot desynchronize a session.

use crate::wire::{Reader, Writer};
use crate::Error;
use ns_core::{aead, kdf, x25519};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MAX_SKIP: u32 = 1000;
pub const MAX_STORED_SKIPPED: usize = 2000;
pub const HEADER_LEN: usize = 32 + 4 + 4;
const RK_INFO: &[u8] = b"NeonSecure-v1 DoubleRatchet RK";
const MSG_INFO: &[u8] = b"NeonSecure-v1 DoubleRatchet MSG";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub dh: [u8; 32],
    pub pn: u32,
    pub n: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut o = [0u8; HEADER_LEN];
        o[..32].copy_from_slice(&self.dh);
        o[32..36].copy_from_slice(&self.pn.to_be_bytes());
        o[36..].copy_from_slice(&self.n.to_be_bytes());
        o
    }
    pub fn decode(b: &[u8; HEADER_LEN]) -> Self {
        Header {
            dh: b[..32].try_into().unwrap(),
            pn: u32::from_be_bytes(b[32..36].try_into().unwrap()),
            n: u32::from_be_bytes(b[36..].try_into().unwrap()),
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SkippedKey {
    dh: [u8; 32],
    n: u32,
    mk: [u8; 32],
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Ratchet {
    dhs: x25519::Secret,
    dhr: Option<[u8; 32]>,
    rk: [u8; 32],
    cks: Option<[u8; 32]>,
    ckr: Option<[u8; 32]>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: Vec<SkippedKey>,
    ad: Vec<u8>,
}

fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), Error> {
    let mut out = [0u8; 64];
    kdf::hkdf_sha512(rk, dh_out, RK_INFO, &mut out)?;
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(&out[..32]);
    b.copy_from_slice(&out[32..]);
    out.zeroize();
    Ok((a, b))
}

fn kdf_ck(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut mk_full = kdf::hmac_sha512(ck, &[0x01]);
    let mut ck_full = kdf::hmac_sha512(ck, &[0x02]);
    let mut mk = [0u8; 32];
    let mut next = [0u8; 32];
    mk.copy_from_slice(&mk_full[..32]);
    next.copy_from_slice(&ck_full[..32]);
    mk_full.zeroize();
    ck_full.zeroize();
    (next, mk)
}

fn msg_key_nonce(mk: &[u8; 32]) -> Result<([u8; 32], [u8; 24]), Error> {
    let mut out = [0u8; 56];
    kdf::hkdf_sha512(&[0u8; 64], mk, MSG_INFO, &mut out)?;
    let mut k = [0u8; 32];
    let mut n = [0u8; 24];
    k.copy_from_slice(&out[..32]);
    n.copy_from_slice(&out[32..]);
    out.zeroize();
    Ok((k, n))
}

fn full_ad(ad: &[u8], header: &Header) -> Vec<u8> {
    [ad, &header.encode()[..]].concat()
}

impl Ratchet {
    /// RatchetInitAlice: Alice knows Bob's initial ratchet public key (his signed prekey).
    pub fn init_initiator(
        sk: &[u8; 32],
        bob_ratchet_pub: [u8; 32],
        ad: Vec<u8>,
    ) -> Result<Self, Error> {
        let dhs = x25519::Secret::generate()?;
        let (rk, cks) = kdf_rk(sk, &dhs.diffie_hellman(&bob_ratchet_pub)?)?;
        Ok(Ratchet {
            dhs,
            dhr: Some(bob_ratchet_pub),
            rk,
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: Vec::new(),
            ad,
        })
    }

    /// RatchetInitBob: Bob's initial ratchet key pair is his signed prekey.
    pub fn init_responder(sk: &[u8; 32], own_ratchet: x25519::Secret, ad: Vec<u8>) -> Self {
        Ratchet {
            dhs: own_ratchet,
            dhr: None,
            rk: *sk,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: Vec::new(),
            ad,
        }
    }

    pub fn can_send(&self) -> bool {
        self.cks.is_some()
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<(Header, Vec<u8>), Error> {
        let cks = self.cks.ok_or(Error::NoSendingChain)?;
        if self.ns == u32::MAX {
            return Err(Error::TooLarge);
        }
        let (next, mut mk) = kdf_ck(&cks);
        let header = Header {
            dh: self.dhs.public(),
            pn: self.pn,
            n: self.ns,
        };
        let (mut k, nonce) = msg_key_nonce(&mk)?;
        mk.zeroize();
        let ct = aead::seal(&k, &nonce, &full_ad(&self.ad, &header), plaintext)?;
        k.zeroize();
        self.cks = Some(next);
        self.ns += 1;
        Ok((header, ct))
    }

    /// Decrypt; on any error the state is left untouched.
    pub fn decrypt(&mut self, header: &Header, ct: &[u8]) -> Result<Vec<u8>, Error> {
        let mut trial = self.clone();
        let pt = trial.decrypt_inner(header, ct)?;
        *self = trial;
        Ok(pt)
    }

    fn open(&self, mk: &[u8; 32], header: &Header, ct: &[u8]) -> Result<Vec<u8>, Error> {
        let (mut k, nonce) = msg_key_nonce(mk)?;
        let r = aead::open(&k, &nonce, &full_ad(&self.ad, header), ct);
        k.zeroize();
        Ok(r?)
    }

    fn decrypt_inner(&mut self, header: &Header, ct: &[u8]) -> Result<Vec<u8>, Error> {
        if let Some(i) = self
            .skipped
            .iter()
            .position(|s| s.dh == header.dh && s.n == header.n)
        {
            let mk = self.skipped[i].mk;
            let pt = self.open(&mk, header, ct)?;
            self.skipped.remove(i);
            return Ok(pt);
        }
        if self.dhr == Some(header.dh) && header.n < self.nr {
            return Err(Error::Replay);
        }
        if self.dhr != Some(header.dh) {
            self.skip_message_keys(header.pn)?;
            self.dh_ratchet(&header.dh)?;
        }
        self.skip_message_keys(header.n)?;
        let ckr = self.ckr.ok_or(Error::Malformed("no receiving chain"))?;
        let (next, mut mk) = kdf_ck(&ckr);
        let pt = self.open(&mk, header, ct);
        mk.zeroize();
        let pt = pt?;
        self.ckr = Some(next);
        self.nr += 1;
        Ok(pt)
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<(), Error> {
        let Some(mut ckr) = self.ckr else {
            return Ok(());
        };
        if until > self.nr.saturating_add(MAX_SKIP) {
            return Err(Error::TooManySkipped);
        }
        let dh = self
            .dhr
            .expect("receiving chain implies a remote ratchet key");
        while self.nr < until {
            let (next, mk) = kdf_ck(&ckr);
            ckr = next;
            self.skipped.push(SkippedKey { dh, n: self.nr, mk });
            self.nr += 1;
        }
        if self.skipped.len() > MAX_STORED_SKIPPED {
            let excess = self.skipped.len() - MAX_STORED_SKIPPED;
            self.skipped.drain(..excess);
        }
        self.ckr = Some(ckr);
        Ok(())
    }

    fn dh_ratchet(&mut self, their: &[u8; 32]) -> Result<(), Error> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dhr = Some(*their);
        let (rk, ckr) = kdf_rk(&self.rk, &self.dhs.diffie_hellman(their)?)?;
        self.rk = rk;
        self.ckr = Some(ckr);
        self.dhs = x25519::Secret::generate()?;
        let (rk, cks) = kdf_rk(&self.rk, &self.dhs.diffie_hellman(their)?)?;
        self.rk = rk;
        self.cks = Some(cks);
        Ok(())
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(1).raw(&self.dhs.to_bytes());
        for opt in [self.dhr, self.cks, self.ckr] {
            match opt {
                Some(v) => w.u8(1).raw(&v),
                None => w.u8(0),
            };
        }
        w.raw(&self.rk).u32(self.ns).u32(self.nr).u32(self.pn);
        w.u32(self.skipped.len() as u32);
        for s in &self.skipped {
            w.raw(&s.dh).u32(s.n).raw(&s.mk);
        }
        w.bytes(&self.ad);
        w.finish()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Unsupported("ratchet state version"));
        }
        let dhs = x25519::Secret::from_bytes(r.array::<32>()?);
        let mut opts = [None, None, None];
        for o in opts.iter_mut() {
            *o = match r.u8()? {
                0 => None,
                1 => Some(r.array::<32>()?),
                _ => return Err(Error::Malformed("option flag")),
            };
        }
        let rk = r.array::<32>()?;
        let (ns, nr, pn) = (r.u32()?, r.u32()?, r.u32()?);
        let n = r.u32()? as usize;
        if n > MAX_STORED_SKIPPED {
            return Err(Error::Malformed("too many skipped keys"));
        }
        let mut skipped = Vec::with_capacity(n);
        for _ in 0..n {
            skipped.push(SkippedKey {
                dh: r.array::<32>()?,
                n: r.u32()?,
                mk: r.array::<32>()?,
            });
        }
        let ad = r.bytes(1024)?.to_vec();
        r.finish()?;
        Ok(Ratchet {
            dhs,
            dhr: opts[0],
            rk,
            cks: opts[1],
            ckr: opts[2],
            ns,
            nr,
            pn,
            skipped,
            ad,
        })
    }
}
