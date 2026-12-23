//! Sessions: PQXDH key agreement + Double Ratchet, bound to a peer identity.
//!
//! PQXDH: Signal, "The PQXDH Key Agreement Protocol" (2023-2024), without
//! one-time prekeys.
//!   SK = HKDF-SHA-512(salt = 0^64, ikm = 0xFF^32 || DH1 || DH2 || DH3 || SS, info = PQXDH_INFO)
//!   DH1 = DH(IK_A, SPK_B)   DH2 = DH(EK_A, IK_B)   DH3 = DH(EK_A, SPK_B)
//!   SS  = ML-KEM-1024 shared secret encapsulated to PQSPK_B.
//! Deviation (strictly adds context): the ratchet AD is
//!   fp(IK_A) || fp(IK_B) || SHA-512(handshake)[..32]
//! so the handshake transcript and both full (incl. post-quantum) identities
//! are authenticated by every message, not only the X25519 identity keys.

use crate::identity::{Identity, IdentityCard};
use crate::packet::{Handshake, InitialMessage, Packet, RatchetMessage, MAX_CIPHERTEXT};
use crate::prekeys::{PrekeyBundle, PrekeyStore};
use crate::ratchet::Ratchet;
use crate::wire::{Reader, Writer};
use crate::Error;
use ns_core::{kdf, kem, x25519};
use zeroize::Zeroize;

const PQXDH_INFO: &[u8] = b"NeonSecure-v1 PQXDH X25519 ML-KEM-1024 HKDF-SHA-512";
pub const MAX_PLAINTEXT: usize = 1024 * 1024;
/// Plaintexts are padded (ISO/IEC 7816-4 style) to a multiple of this size.
pub const PAD_BLOCK: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

pub struct Session {
    pub peer_fingerprint: [u8; 64],
    pub peer_name: String,
    pub role: Role,
    pub handshake_id: [u8; 32],
    pub created: u64,
    ratchet: Ratchet,
    /// Initiator only: sender card + handshake, re-sent with every message until the peer answers.
    pending: Option<(IdentityCard, Handshake)>,
}

fn pad(pt: &[u8]) -> Result<Vec<u8>, Error> {
    if pt.len() > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    let mut v = pt.to_vec();
    v.push(0x80);
    v.resize(v.len().div_ceil(PAD_BLOCK) * PAD_BLOCK, 0);
    Ok(v)
}

fn unpad(mut v: Vec<u8>) -> Result<Vec<u8>, Error> {
    while v.last() == Some(&0) {
        v.pop();
    }
    if v.pop() != Some(0x80) {
        return Err(Error::Malformed("bad padding"));
    }
    Ok(v)
}

fn derive_sk(
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    dh3: &[u8; 32],
    ss: &[u8; 32],
) -> Result<[u8; 32], Error> {
    let mut ikm = Vec::with_capacity(32 * 5);
    ikm.extend_from_slice(&[0xFF; 32]);
    for p in [dh1, dh2, dh3, ss] {
        ikm.extend_from_slice(p);
    }
    let mut sk = [0u8; 32];
    let r = kdf::hkdf_sha512(&[0u8; 64], &ikm, PQXDH_INFO, &mut sk);
    ikm.zeroize();
    r?;
    Ok(sk)
}

/// Identifier of a PQXDH handshake (hash of its public parameters); stable across re-sends.
pub fn handshake_id(hs: &Handshake) -> [u8; 32] {
    let h = kdf::sha512(&[b"NeonSecure-v1 handshake\0", &hs.encode()]);
    let mut id = [0u8; 32];
    id.copy_from_slice(&h[..32]);
    id
}

fn session_ad(fp_a: &[u8; 64], fp_b: &[u8; 64], hs: &Handshake) -> (Vec<u8>, [u8; 32]) {
    let id = handshake_id(hs);
    let mut ad = Vec::with_capacity(160);
    ad.extend_from_slice(fp_a);
    ad.extend_from_slice(fp_b);
    ad.extend_from_slice(&id);
    (ad, id)
}

impl Session {
    /// Start a session with the owner of `bundle` (the bundle's card must already
    /// be trusted/verified by the caller; this function checks signatures and expiry).
    pub fn initiate(me: &Identity, bundle: &PrekeyBundle, now: u64) -> Result<Self, Error> {
        bundle.check_valid_at(now)?;
        let ek = x25519::Secret::generate()?;
        let (kem_ct, mut ss) = kem::encapsulate(&bundle.pq_ek)?;
        let mut dh1 = me.dh_secret().diffie_hellman(&bundle.spk_pub)?;
        let mut dh2 = ek.diffie_hellman(&bundle.card.x25519_pk)?;
        let mut dh3 = ek.diffie_hellman(&bundle.spk_pub)?;
        let sk = derive_sk(&dh1, &dh2, &dh3, &ss);
        dh1.zeroize();
        dh2.zeroize();
        dh3.zeroize();
        ss.zeroize();
        let mut sk = sk?;
        let hs = Handshake {
            ephemeral: ek.public(),
            kem_ct: kem_ct.to_vec(),
            spk_id: bundle.spk_id,
            pq_id: bundle.pq_id,
        };
        let fp_a = me.card.fingerprint();
        let fp_b = bundle.card.fingerprint();
        let (ad, handshake_id) = session_ad(&fp_a, &fp_b, &hs);
        let ratchet = Ratchet::init_initiator(&sk, bundle.spk_pub, ad);
        sk.zeroize();
        Ok(Session {
            peer_fingerprint: fp_b,
            peer_name: bundle.card.name.clone(),
            role: Role::Initiator,
            handshake_id,
            created: now,
            ratchet: ratchet?,
            pending: Some((me.card.clone(), hs)),
        })
    }

    /// Process an initial message addressed to `me`. Returns the new session and the
    /// decrypted first plaintext. Nothing should be persisted unless this returns `Ok`.
    pub fn respond(
        me: &Identity,
        prekeys: &PrekeyStore,
        init: &InitialMessage,
        now: u64,
    ) -> Result<(Self, Vec<u8>), Error> {
        let hs = &init.handshake;
        let pk = prekeys
            .find(hs.spk_id, hs.pq_id)
            .ok_or(Error::UnknownPrekey)?;
        let mut ss = pk.pq.decapsulate(&hs.kem_ct)?;
        let mut dh1 = pk.spk.diffie_hellman(&init.sender.x25519_pk)?;
        let mut dh2 = me.dh_secret().diffie_hellman(&hs.ephemeral)?;
        let mut dh3 = pk.spk.diffie_hellman(&hs.ephemeral)?;
        let sk = derive_sk(&dh1, &dh2, &dh3, &ss);
        dh1.zeroize();
        dh2.zeroize();
        dh3.zeroize();
        ss.zeroize();
        let mut sk = sk?;
        let fp_a = init.sender.fingerprint();
        let fp_b = me.card.fingerprint();
        let (ad, handshake_id) = session_ad(&fp_a, &fp_b, hs);
        let mut ratchet =
            Ratchet::init_responder(&sk, x25519::Secret::from_bytes(pk.spk.to_bytes()), ad);
        sk.zeroize();
        let padded = ratchet.decrypt(&init.message.header, &init.message.ciphertext)?;
        let pt = unpad(padded)?;
        Ok((
            Session {
                peer_fingerprint: fp_a,
                peer_name: init.sender.name.clone(),
                role: Role::Responder,
                handshake_id,
                created: now,
                ratchet,
                pending: None,
            },
            pt,
        ))
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Packet, Error> {
        let padded = pad(plaintext)?;
        let (header, ciphertext) = self.ratchet.encrypt(&padded)?;
        let message = RatchetMessage { header, ciphertext };
        Ok(match &self.pending {
            Some((card, hs)) => Packet::Initial(InitialMessage {
                sender: card.clone(),
                handshake: hs.clone(),
                message,
            }),
            None => Packet::Message(message),
        })
    }

    /// Decrypt a packet belonging to this session. Rejects replays; state changes
    /// only on success.
    pub fn decrypt(&mut self, packet: &Packet) -> Result<Vec<u8>, Error> {
        let msg = match packet {
            Packet::Message(m) => m,
            Packet::Initial(i) => {
                if self.role != Role::Responder
                    || handshake_id(&i.handshake) != self.handshake_id
                    || i.sender.fingerprint() != self.peer_fingerprint
                {
                    return Err(Error::Malformed(
                        "initial message belongs to a different handshake",
                    ));
                }
                &i.message
            }
            _ => return Err(Error::Malformed("not a message packet")),
        };
        if msg.ciphertext.len() > MAX_CIPHERTEXT {
            return Err(Error::TooLarge);
        }
        let padded = self.ratchet.decrypt(&msg.header, &msg.ciphertext)?;
        let pt = unpad(padded)?;
        // First authenticated message from the responder acknowledges the handshake.
        self.pending = None;
        Ok(pt)
    }

    /// True if this session can currently send (responders must receive first).
    pub fn can_send(&self) -> bool {
        self.ratchet.can_send()
    }

    pub fn awaiting_ack(&self) -> bool {
        self.pending.is_some()
    }

    pub fn skipped_keys(&self) -> usize {
        self.ratchet.skipped_count()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(1)
            .u8(match self.role {
                Role::Initiator => 0,
                Role::Responder => 1,
            })
            .raw(&self.peer_fingerprint)
            .bytes(self.peer_name.as_bytes())
            .raw(&self.handshake_id)
            .u64(self.created);
        match &self.pending {
            Some((card, hs)) => {
                w.u8(1).bytes(&card.encode()).raw(&hs.encode());
            }
            None => {
                w.u8(0);
            }
        }
        w.bytes(&self.ratchet.to_bytes());
        w.finish()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(Error::Unsupported("session record version"));
        }
        let role = match r.u8()? {
            0 => Role::Initiator,
            1 => Role::Responder,
            _ => return Err(Error::Malformed("role")),
        };
        let peer_fingerprint = r.array::<64>()?;
        let peer_name = std::str::from_utf8(r.bytes(64)?)
            .map_err(|_| Error::Malformed("name"))?
            .to_string();
        let handshake_id = r.array::<32>()?;
        let created = r.u64()?;
        let pending = match r.u8()? {
            0 => None,
            1 => {
                let card = IdentityCard::decode(r.bytes(16 * 1024)?)?;
                let hs = Handshake {
                    ephemeral: r.array::<32>()?,
                    kem_ct: r.take(kem::CT_LEN)?.to_vec(),
                    spk_id: r.u32()?,
                    pq_id: r.u32()?,
                };
                Some((card, hs))
            }
            _ => return Err(Error::Malformed("pending flag")),
        };
        let ratchet = Ratchet::from_bytes(r.bytes(4 * 1024 * 1024)?)?;
        r.finish()?;
        Ok(Session {
            peer_fingerprint,
            peer_name,
            role,
            handshake_id,
            created,
            ratchet,
            pending,
        })
    }
}
