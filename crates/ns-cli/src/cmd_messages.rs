use crate::util::*;
use base64::Engine;
use clap::{Args, Subcommand};
use ns_keystore::{Contact, Vault};
use ns_protocol::identity::Identity;
use ns_protocol::packet::Packet;
use ns_protocol::prekeys::PrekeyStore;
use ns_protocol::session::{handshake_id, Role, Session};
use ns_protocol::Error as PErr;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Args)]
pub struct EncryptArgs {
    /// Recipient (contact name or id)
    #[arg(long)]
    pub to: String,
    /// Message file (default: stdin if piped, else prompt)
    #[arg(long = "in")]
    pub input: Option<PathBuf>,
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Allow encrypting to a contact whose fingerprint you have not verified
    #[arg(long)]
    pub allow_unverified: bool,
    #[arg(long)]
    pub force: bool,
}

#[derive(Args)]
pub struct DecryptArgs {
    /// Armored packet file (default: stdin)
    #[arg(long = "in")]
    pub input: Option<PathBuf>,
    /// Write the plaintext here (default: stdout)
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// JSON output (plaintext as base64)
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub force: bool,
}

#[derive(Subcommand)]
pub enum SessionCmd {
    /// Start a session with a contact and output the initial packet (contains a short greeting)
    Create {
        #[arg(long)]
        to: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        allow_unverified: bool,
        #[arg(long)]
        force: bool,
    },
    /// List sessions
    List {
        #[arg(long)]
        json: bool,
    },
    /// Delete a session (its keys are gone; the next message starts a new handshake)
    Delete { contact: String },
}

pub fn encrypt_to(
    vault: &Vault,
    contact: &Contact,
    allow_unverified: bool,
    plaintext: &[u8],
) -> Res<Packet> {
    if !contact.verified && !allow_unverified {
        return err(format!(
            "{} is UNVERIFIED. Compare fingerprints and run `ns identity verify {}`, or pass --allow-unverified to accept the risk of impersonation.",
            contact.card.name,
            contact.id()
        ));
    }
    let cid = contact.id();
    let mut session = match vault.load_session(&cid)? {
        Some(s) => s,
        None => {
            let me = vault.load_identity()?;
            let bundle = contact.bundle.as_ref().ok_or("no prekey bundle for this contact: ask them for `ns identity export` and import it")?;
            eprintln!(
                "starting new session with {} (PQXDH: X25519 + ML-KEM-1024)",
                contact.card.name
            );
            Session::initiate(&me, bundle, now())?
        }
    };
    let pkt = match session.encrypt(plaintext) {
        Ok(p) => p,
        Err(PErr::NoSendingChain) => {
            return err(
                "cannot send yet: wait for the first message from this contact on this session",
            )
        }
        Err(e) => return Err(e.into()),
    };
    vault.save_session(&cid, &session)?;
    Ok(pkt)
}

pub fn encrypt(g: &Global, a: EncryptArgs) -> Res<ExitCode> {
    let pt = match &a.input {
        Some(p) => read_file_limited(p)?,
        None if std::io::stdin().is_terminal() => prompt("Message: ")?.into_bytes(),
        None if g.uses_stdin_for_secret() => {
            return err("stdin is used for the passphrase; give the message with --in")
        }
        None => read_stdin_limited()?,
    };
    if pt.len() > ns_protocol::session::MAX_PLAINTEXT {
        return err("message exceeds 1 MiB");
    }
    let ks = g.open_keystore()?;
    let vault = Vault::new(&ks);
    let contact = vault.find_contact(&a.to)?;
    let pkt = encrypt_to(&vault, &contact, a.allow_unverified, &pt)?;
    write_out(&a.out, pkt.to_armor().as_bytes(), a.force)?;
    Ok(ExitCode::SUCCESS)
}

pub struct Received {
    pub from: String,
    pub contact_id: String,
    pub verified: bool,
    pub fingerprint: String,
    pub plaintext: Vec<u8>,
    pub new_session: bool,
}

/// Process one incoming packet against the vault; persists state only on success.
pub fn receive(
    vault: &Vault,
    me: &Identity,
    prekeys: &PrekeyStore,
    packet: &Packet,
) -> Res<Received> {
    match packet {
        Packet::Initial(init) => {
            let fp = init.sender.fingerprint();
            let cid: String = fp[..8].iter().map(|b| format!("{b:02x}")).collect();
            let hid = handshake_id(&init.handshake);
            // A handshake we already accepted may only ever be processed by its own session
            // (re-sent first flight). Never fall through to a fresh handshake: that would let a
            // replayed packet reset the session and re-deliver its plaintext.
            if let Some(mut s) = vault.load_session(&cid)? {
                if s.role == Role::Responder && s.handshake_id == hid {
                    let pt = s.decrypt(packet).map_err(|e| match e {
                        PErr::Replay => "replayed message: it was already received".to_string(),
                        e => e.to_string(),
                    })?;
                    vault.save_session(&cid, &s)?;
                    let c = vault.load_contact(&cid)?;
                    return Ok(Received {
                        from: c.card.name.clone(),
                        contact_id: cid,
                        verified: c.verified,
                        fingerprint: c.fingerprint_display(),
                        plaintext: pt,
                        new_session: false,
                    });
                }
            }
            if vault.handshake_seen(&cid, &hid)? {
                return err("replayed handshake: this initial message belongs to a session that was already established (and later replaced or deleted); refusing");
            }
            let (session, pt) = Session::respond(me, prekeys, init, now())?;
            let had_session = vault.load_session(&cid)?.is_some();
            let mut contact = match vault.load_contact(&cid) {
                Ok(c) => c,
                Err(_) => Contact {
                    card: init.sender.clone(),
                    bundle: None,
                    verified: false,
                    added: now(),
                },
            };
            contact.card = init.sender.clone();
            vault.save_contact(&contact)?;
            vault.record_handshake(&cid, &hid)?;
            vault.save_session(&cid, &session)?;
            if had_session {
                eprintln!(
                    "note: replaced the previous session with {} (peer started a new handshake)",
                    contact.card.name
                );
            }
            Ok(Received {
                from: contact.card.name.clone(),
                contact_id: cid,
                verified: contact.verified,
                fingerprint: contact.fingerprint_display(),
                plaintext: pt,
                new_session: true,
            })
        }
        Packet::Message(_) => {
            let mut last_err = None;
            for (cid, mut s) in vault.list_sessions()? {
                match s.decrypt(packet) {
                    Ok(pt) => {
                        vault.save_session(&cid, &s)?;
                        let c = vault.load_contact(&cid)?;
                        return Ok(Received { from: c.card.name.clone(), contact_id: cid, verified: c.verified, fingerprint: c.fingerprint_display(), plaintext: pt, new_session: false });
                    }
                    Err(PErr::Replay) => return err("replayed message: this message was already received (or its key was already consumed)"),
                    Err(e) => last_err = Some(e),
                }
            }
            match last_err {
                Some(e) => err(format!("no session could decrypt this message ({e})")),
                None => err("no sessions: this message belongs to a session you do not have"),
            }
        }
        Packet::Card(_) | Packet::Bundle(_) => {
            err("this is an identity/bundle, not a message; use `ns identity import`")
        }
    }
}

pub fn decrypt(g: &Global, a: DecryptArgs) -> Res<ExitCode> {
    let raw = match &a.input {
        Some(p) => read_file_limited(p)?,
        None if g.uses_stdin_for_secret() => {
            return err("stdin is used for the passphrase; give the packet with --in")
        }
        None => read_stdin_limited()?,
    };
    let packet = Packet::from_armor(&String::from_utf8(raw).map_err(|_| "input is not text")?)?;
    let ks = g.open_keystore()?;
    let vault = Vault::new(&ks);
    let me = vault.load_identity()?;
    let prekeys = vault.load_prekeys()?;
    let r = receive(&vault, &me, &prekeys, &packet)?;
    if a.json {
        let text = std::str::from_utf8(&r.plaintext).ok();
        println!(
            "{}",
            serde_json::json!({
                "from": r.from, "contact_id": r.contact_id, "verified": r.verified, "fingerprint": r.fingerprint,
                "new_session": r.new_session,
                "plaintext_utf8": text,
                "plaintext_base64": base64::engine::general_purpose::STANDARD.encode(&r.plaintext),
            })
        );
    } else {
        eprintln!(
            "from {} [{}] fingerprint {}",
            r.from,
            if r.verified {
                "verified"
            } else {
                "UNVERIFIED sender identity"
            },
            r.fingerprint
        );
        write_out(&a.out, &r.plaintext, a.force)?;
        if a.out.is_none() && !r.plaintext.ends_with(b"\n") {
            println!();
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub fn session(g: &Global, c: SessionCmd) -> Res<ExitCode> {
    let ks = g.open_keystore()?;
    let vault = Vault::new(&ks);
    match c {
        SessionCmd::Create {
            to,
            out,
            allow_unverified,
            force,
        } => {
            let contact = vault.find_contact(&to)?;
            if vault.load_session(&contact.id())?.is_some() {
                return err(
                    "a session with this contact already exists (`ns session delete` to reset it)",
                );
            }
            let pkt = encrypt_to(&vault, &contact, allow_unverified, b"[session established]")?;
            write_out(&out, pkt.to_armor().as_bytes(), force)?;
        }
        SessionCmd::List { json } => {
            let ss = vault.list_sessions()?;
            if json {
                let v: Vec<_> = ss.iter().map(|(id, s)| serde_json::json!({
                    "contact_id": id, "peer": s.peer_name, "role": format!("{:?}", s.role).to_lowercase(),
                    "created": s.created, "awaiting_ack": s.awaiting_ack(), "can_send": s.can_send(), "skipped_keys": s.skipped_keys(),
                })).collect();
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else if ss.is_empty() {
                println!("no sessions");
            } else {
                for (id, s) in ss {
                    println!(
                        "{id}  {:<20} {:?}  {}",
                        s.peer_name,
                        s.role,
                        if s.awaiting_ack() {
                            "awaiting reply (handshake re-sent with each message)"
                        } else {
                            "established"
                        }
                    );
                }
            }
        }
        SessionCmd::Delete { contact } => {
            let c = vault.find_contact(&contact)?;
            if vault.delete_session(&c.id())? {
                println!("session with {} deleted", c.card.name);
            } else {
                println!("no session with {}", c.card.name);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
