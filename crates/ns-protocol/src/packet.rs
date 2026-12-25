//! Wire packets. Layout: magic "NSEC" | version | type | body.

use crate::identity::IdentityCard;
use crate::prekeys::PrekeyBundle;
use crate::ratchet::{Header, HEADER_LEN};
use crate::wire::{Reader, Writer};
use crate::{armor, Error, VERSION};
use ns_core::kem;

pub const MAGIC: &[u8; 4] = b"NSEC";
pub const MAX_CIPHERTEXT: usize = 1024 * 1024 + 4096;

const T_CARD: u8 = 1;
const T_BUNDLE: u8 = 2;
const T_INITIAL: u8 = 3;
const T_MESSAGE: u8 = 4;
/// Initial message whose handshake names a one-time prekey.
const T_INITIAL_OTK: u8 = 5;

/// PQXDH handshake parameters sent by the initiator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handshake {
    pub ephemeral: [u8; 32],
    pub kem_ct: Vec<u8>,
    pub spk_id: u32,
    pub pq_id: u32,
    /// X25519 one-time prekey of the responder used for a fourth DH (PQXDH `DH4`).
    pub one_time_id: Option<u32>,
}

impl Handshake {
    /// Without a one-time prekey this is byte-for-byte the original encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&self.ephemeral)
            .raw(&self.kem_ct)
            .u32(self.spk_id)
            .u32(self.pq_id);
        if let Some(id) = self.one_time_id {
            w.u32(id);
        }
        w.finish()
    }
    fn read(r: &mut Reader, with_one_time: bool) -> Result<Self, Error> {
        Ok(Handshake {
            ephemeral: r.array::<32>()?,
            kem_ct: r.take(kem::CT_LEN)?.to_vec(),
            spk_id: r.u32()?,
            pq_id: r.u32()?,
            one_time_id: if with_one_time { Some(r.u32()?) } else { None },
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatchetMessage {
    pub header: Header,
    pub ciphertext: Vec<u8>,
}

impl RatchetMessage {
    fn write(&self, w: &mut Writer) {
        w.raw(&self.header.encode()).bytes(&self.ciphertext);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        let h: [u8; HEADER_LEN] = r.array()?;
        Ok(RatchetMessage {
            header: Header::decode(&h),
            ciphertext: r.bytes(MAX_CIPHERTEXT)?.to_vec(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialMessage {
    pub sender: IdentityCard,
    pub handshake: Handshake,
    pub message: RatchetMessage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet {
    Card(IdentityCard),
    Bundle(PrekeyBundle),
    Initial(InitialMessage),
    Message(RatchetMessage),
}

impl Packet {
    pub fn label(&self) -> &'static str {
        match self {
            Packet::Card(_) => "IDENTITY",
            Packet::Bundle(_) => "PREKEY BUNDLE",
            Packet::Initial(_) => "INITIAL MESSAGE",
            Packet::Message(_) => "MESSAGE",
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(MAGIC).u8(VERSION);
        match self {
            Packet::Card(c) => {
                w.u8(T_CARD).raw(&c.encode());
            }
            Packet::Bundle(b) => {
                w.u8(T_BUNDLE).raw(&b.encode());
            }
            Packet::Initial(i) => {
                w.u8(if i.handshake.one_time_id.is_some() {
                    T_INITIAL_OTK
                } else {
                    T_INITIAL
                })
                .bytes(&i.sender.encode())
                .raw(&i.handshake.encode());
                i.message.write(&mut w);
            }
            Packet::Message(m) => {
                w.u8(T_MESSAGE);
                m.write(&mut w);
            }
        }
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        if &r.array::<4>()? != MAGIC {
            return Err(Error::Malformed("bad magic"));
        }
        if r.u8()? != VERSION {
            return Err(Error::Unsupported("protocol version"));
        }
        let t = r.u8()?;
        let rest_start = b.len() - r.remaining();
        let p = match t {
            T_CARD => Packet::Card(IdentityCard::decode(&b[rest_start..])?),
            T_BUNDLE => Packet::Bundle(PrekeyBundle::decode(&b[rest_start..])?),
            T_INITIAL | T_INITIAL_OTK => {
                let sender = IdentityCard::decode(r.bytes(16 * 1024)?)?;
                let handshake = Handshake::read(&mut r, t == T_INITIAL_OTK)?;
                let message = RatchetMessage::read(&mut r)?;
                r.finish()?;
                Packet::Initial(InitialMessage {
                    sender,
                    handshake,
                    message,
                })
            }
            T_MESSAGE => {
                let m = RatchetMessage::read(&mut r)?;
                r.finish()?;
                Packet::Message(m)
            }
            _ => return Err(Error::Unsupported("packet type")),
        };
        Ok(p)
    }

    pub fn to_armor(&self) -> String {
        armor::encode(self.label(), &self.encode())
    }

    pub fn from_armor(text: &str) -> Result<Self, Error> {
        let (label, data) = armor::decode(text)?;
        let p = Self::decode(&data)?;
        if label != p.label() {
            return Err(Error::Malformed("armor label does not match packet type"));
        }
        Ok(p)
    }
}
