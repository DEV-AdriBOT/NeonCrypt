//! Typed records on top of the byte store: identity, prekeys, contacts, sessions.

use crate::{Error, Keystore};
use ns_protocol::identity::{display_fingerprint, Identity, IdentityCard};
use ns_protocol::prekeys::{PrekeyBundle, PrekeyStore};
use ns_protocol::session::Session;
use ns_protocol::wire::{Reader, Writer};

/// A peer we know about. `verified` is set only by an explicit fingerprint check.
#[derive(Clone)]
pub struct Contact {
    pub card: IdentityCard,
    pub bundle: Option<PrekeyBundle>,
    pub verified: bool,
    pub added: u64,
}

impl Contact {
    pub fn id(&self) -> String {
        self.card.fingerprint()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(1)
            .u8(self.verified as u8)
            .u64(self.added)
            .bytes(&self.card.encode());
        match &self.bundle {
            Some(b) => w.u8(1).bytes(&b.encode()),
            None => w.u8(0),
        };
        w.finish()
    }
    fn decode(b: &[u8]) -> Result<Self, ns_protocol::Error> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(ns_protocol::Error::Unsupported("contact version"));
        }
        let verified = r.u8()? != 0;
        let added = r.u64()?;
        let card = IdentityCard::decode(r.bytes(16 * 1024)?)?;
        let bundle = match r.u8()? {
            0 => None,
            _ => Some(PrekeyBundle::decode(r.bytes(64 * 1024)?)?),
        };
        r.finish()?;
        Ok(Contact {
            card,
            bundle,
            verified,
            added,
        })
    }
    pub fn fingerprint_display(&self) -> String {
        display_fingerprint(&self.card.fingerprint())
    }
}

/// How many accepted handshake ids are remembered per contact.
const MAX_SEEN: usize = 1024;

/// High-level access to everything NeonSecure persists.
pub struct Vault<'a> {
    pub ks: &'a Keystore,
}

fn contact_rec(id: &str) -> String {
    format!("contact-{id}")
}
fn session_rec(id: &str) -> String {
    format!("session-{id}")
}

impl<'a> Vault<'a> {
    pub fn new(ks: &'a Keystore) -> Self {
        Vault { ks }
    }

    pub fn save_identity(&self, id: &Identity) -> Result<(), Error> {
        self.ks.put("identity", &id.to_secret_bytes())
    }
    pub fn load_identity(&self) -> Result<Identity, Error> {
        let b = self
            .ks
            .get("identity")?
            .ok_or_else(|| Error::NotFound("identity (run `ns identity create`)".into()))?;
        Ok(Identity::from_secret_bytes(&b)?)
    }
    pub fn has_identity(&self) -> Result<bool, Error> {
        Ok(self.ks.get("identity")?.is_some())
    }

    pub fn save_prekeys(&self, p: &PrekeyStore) -> Result<(), Error> {
        self.ks.put("prekeys", &p.to_bytes())
    }
    pub fn load_prekeys(&self) -> Result<PrekeyStore, Error> {
        match self.ks.get("prekeys")? {
            Some(b) => Ok(PrekeyStore::from_bytes(&b)?),
            None => Ok(PrekeyStore::default()),
        }
    }

    pub fn save_contact(&self, c: &Contact) -> Result<(), Error> {
        self.ks.put(&contact_rec(&c.id()), &c.encode())
    }
    pub fn load_contact(&self, id: &str) -> Result<Contact, Error> {
        let b = self
            .ks
            .get(&contact_rec(id))?
            .ok_or_else(|| Error::NotFound(format!("contact {id}")))?;
        Ok(Contact::decode(&b)?)
    }
    pub fn list_contacts(&self) -> Result<Vec<Contact>, Error> {
        self.ks
            .list("contact-")?
            .iter()
            .map(|n| self.load_contact(n.trim_start_matches("contact-")))
            .collect()
    }
    /// Find a contact by id prefix, fingerprint prefix or (unique) name.
    pub fn find_contact(&self, query: &str) -> Result<Contact, Error> {
        let q = query.to_ascii_lowercase();
        let mut hits: Vec<Contact> = self
            .list_contacts()?
            .into_iter()
            .filter(|c| c.id().starts_with(&q) || c.card.name.to_ascii_lowercase() == q)
            .collect();
        match hits.len() {
            0 => Err(Error::NotFound(format!("contact {query:?}"))),
            1 => Ok(hits.remove(0)),
            _ => Err(Error::Invalid(format!(
                "{query:?} matches several contacts; use the contact id"
            ))),
        }
    }

    pub fn save_session(&self, contact_id: &str, s: &Session) -> Result<(), Error> {
        self.ks.put(&session_rec(contact_id), &s.to_bytes())
    }
    pub fn load_session(&self, contact_id: &str) -> Result<Option<Session>, Error> {
        match self.ks.get(&session_rec(contact_id))? {
            Some(b) => Ok(Some(Session::from_bytes(&b)?)),
            None => Ok(None),
        }
    }
    pub fn list_sessions(&self) -> Result<Vec<(String, Session)>, Error> {
        let mut v = Vec::new();
        for n in self.ks.list("session-")? {
            let id = n.trim_start_matches("session-").to_string();
            if let Some(s) = self.load_session(&id)? {
                v.push((id, s));
            }
        }
        Ok(v)
    }
    /// Handshake ids already accepted from this contact (persisted so that a replayed
    /// initial message can never start, or reset, a session -- even after the original
    /// session was replaced or deleted).
    pub fn handshake_seen(&self, contact_id: &str, id: &[u8; 32]) -> Result<bool, Error> {
        Ok(self.seen_ids(contact_id)?.iter().any(|x| x == id))
    }
    pub fn record_handshake(&self, contact_id: &str, id: &[u8; 32]) -> Result<(), Error> {
        let mut ids = self.seen_ids(contact_id)?;
        if !ids.contains(id) {
            ids.push(*id);
            if ids.len() > MAX_SEEN {
                ids.remove(0);
            }
        }
        self.ks.put(&format!("seen-{contact_id}"), &ids.concat())
    }
    fn seen_ids(&self, contact_id: &str) -> Result<Vec<[u8; 32]>, Error> {
        match self.ks.get(&format!("seen-{contact_id}"))? {
            None => Ok(Vec::new()),
            Some(b) => {
                if b.len() % 32 != 0 {
                    return Err(Error::Invalid("seen-handshake record is corrupt".into()));
                }
                Ok(b.chunks(32)
                    .map(|c| <[u8; 32]>::try_from(c).unwrap())
                    .collect())
            }
        }
    }

    pub fn delete_session(&self, contact_id: &str) -> Result<bool, Error> {
        self.ks.delete(&session_rec(contact_id))
    }
}
