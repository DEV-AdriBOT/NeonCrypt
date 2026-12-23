use crate::util::*;
use clap::{Args, Subcommand};
use ns_keystore::{Contact, Keystore, Protection, Vault};
use ns_protocol::identity::{display_fingerprint, normalize_fingerprint, Identity};
use ns_protocol::packet::Packet;
use ns_protocol::prekeys::PrekeyBundle;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Subcommand)]
pub enum IdentityCmd {
    /// Create your identity and keystore
    Create(CreateArgs),
    /// Export your public identity card / prekey bundle (safe to share)
    Export(ExportArgs),
    /// Import a contact's card or bundle (from a file or stdin)
    Import(ImportArgs),
    /// Mark a contact as verified after comparing fingerprints out of band
    Verify(VerifyArgs),
    /// Show your identity and fingerprint
    Show {
        #[arg(long)]
        json: bool,
    },
    /// List contacts
    List {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
pub struct CreateArgs {
    /// Display name stored in your card (visible to contacts)
    #[arg(long)]
    name: Option<String>,
    /// Key protection: `os` (OS credential store) or `passphrase` (Argon2id). No silent fallback.
    #[arg(long, value_parser = ["os", "passphrase"])]
    keystore: Option<String>,
}

#[derive(Args)]
pub struct ExportArgs {
    #[arg(long)]
    out: Option<PathBuf>,
    /// Export only the identity card, without prekeys
    #[arg(long)]
    card_only: bool,
    /// Generate fresh prekeys first (previous ones are kept as "retired" for in-flight messages)
    #[arg(long)]
    rotate_prekeys: bool,
    /// Delete retired prekeys now (forward secrecy for first-flight messages; late messages to them will fail)
    #[arg(long)]
    purge_retired: bool,
    /// Bundle validity in days when rotating (1-365)
    #[arg(long, default_value_t = 30)]
    validity_days: u64,
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
pub struct ImportArgs {
    /// File with an armored card or bundle (default: stdin)
    file: Option<PathBuf>,
}

#[derive(Args)]
pub struct VerifyArgs {
    /// Contact name or id
    contact: String,
    /// The fingerprint your contact read to you (public; otherwise you are prompted)
    #[arg(long)]
    fingerprint: Option<String>,
}

pub fn run(g: &Global, c: IdentityCmd) -> Res<ExitCode> {
    match c {
        IdentityCmd::Create(a) => create(g, a),
        IdentityCmd::Export(a) => export(g, a),
        IdentityCmd::Import(a) => import(g, a),
        IdentityCmd::Verify(a) => verify(g, a),
        IdentityCmd::Show { json } => show(g, json),
        IdentityCmd::List { json } => list(g, json),
    }
}

fn create(g: &Global, a: CreateArgs) -> Res<ExitCode> {
    let home = g.home_dir()?;
    if Keystore::status(&home).exists {
        return err(format!("a keystore already exists at {}", home.display()));
    }
    let interactive = std::io::stdin().is_terminal();
    let name = match a.name {
        Some(n) => n,
        None if interactive => prompt("Your display name: ")?,
        None => return err("--name is required when not interactive"),
    };
    let protection = match a.keystore {
        Some(p) => p,
        None if interactive => {
            let ans = prompt("Protect keys with [o]s credential store or [p]assphrase? ")?;
            if ans.to_lowercase().starts_with('o') {
                "os".into()
            } else {
                "passphrase".into()
            }
        }
        None => return err("--keystore os|passphrase is required when not interactive"),
    };
    let ks = if protection == "os" {
        Keystore::create(&home, Protection::OsKeyring)?
    } else {
        let p = g.passphrase("New keystore passphrase (min 10 chars): ")?;
        if !g.passphrase_stdin && g.passphrase_file.is_none() {
            let again = g.passphrase("Repeat passphrase: ")?;
            if *p != *again {
                return err("passphrases do not match");
            }
        }
        Keystore::create(&home, Protection::Passphrase(&p))?
    };
    let vault = Vault::new(&ks);
    let now = now();
    let id = Identity::generate(&name, now)?;
    vault.save_identity(&id)?;
    let mut pk = vault.load_prekeys()?;
    pk.rotate(now)?;
    vault.save_prekeys(&pk)?;
    println!(
        "Identity created for {:?} ({} protection) in {}",
        id.card.name,
        ks.protection(),
        home.display()
    );
    println!("Fingerprint: {}", id.card.fingerprint_display());
    println!("Share it with contacts over a channel you trust (voice, in person) so they can verify you.");
    println!("Next: `ns identity export --out my-bundle.txt` and send that file to your contact.");
    Ok(ExitCode::SUCCESS)
}

fn export(g: &Global, a: ExportArgs) -> Res<ExitCode> {
    if a.validity_days == 0 || a.validity_days > 365 {
        return err("--validity-days must be 1..=365");
    }
    let ks = g.open_keystore()?;
    let vault = Vault::new(&ks);
    let id = vault.load_identity()?;
    let mut pk = vault.load_prekeys()?;
    let now = now();
    if a.rotate_prekeys || pk.current.is_none() {
        pk.rotate(now)?;
    }
    if a.purge_retired {
        let n = pk.purge_retired();
        eprintln!("purged {n} retired prekey set(s)");
    }
    vault.save_prekeys(&pk)?;
    let packet = if a.card_only {
        Packet::Card(id.card.clone())
    } else {
        let cur = pk.current.as_ref().unwrap();
        let validity = a.validity_days * 86_400;
        if now >= cur.created + validity && !a.rotate_prekeys {
            return err(
                "current prekeys are older than the validity period; re-run with --rotate-prekeys",
            );
        }
        Packet::Bundle(PrekeyBundle::build(&id, cur, validity)?)
    };
    write_out(&a.out, packet.to_armor().as_bytes(), a.force)?;
    if a.out.is_some() {
        eprintln!(
            "exported {} (public). Fingerprint: {}",
            packet.label().to_lowercase(),
            id.card.fingerprint_display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn import(g: &Global, a: ImportArgs) -> Res<ExitCode> {
    let raw = match &a.file {
        Some(p) => read_file_limited(p)?,
        None if g.uses_stdin_for_secret() => {
            return err("stdin is used for the passphrase; give a file")
        }
        None => read_stdin_limited()?,
    };
    let text = String::from_utf8(raw).map_err(|_| "input is not text")?;
    let packet = Packet::from_armor(&text)?;
    let (card, bundle) = match packet {
        Packet::Card(c) => (c, None),
        Packet::Bundle(b) => (b.card.clone(), Some(b)),
        _ => return err("this is a message, not an identity or bundle; use `ns decrypt`"),
    };
    let ks = g.open_keystore()?;
    let vault = Vault::new(&ks);
    let me = vault.load_identity()?;
    if card.fingerprint() == me.card.fingerprint() {
        return err("that is your own identity");
    }
    let mut contact = Contact {
        card,
        bundle,
        verified: false,
        added: now(),
    };
    let id = contact.id();
    if let Ok(old) = vault.load_contact(&id) {
        contact.verified = old.verified;
        contact.added = old.added;
        if contact.bundle.as_ref().is_none_or(|nb| {
            old.bundle
                .as_ref()
                .is_some_and(|ob| ob.created > nb.created)
        }) {
            contact.bundle = old.bundle;
        }
        println!("Updated existing contact {id}.");
    }
    vault.save_contact(&contact)?;
    println!(
        "Contact: {} (id {id}){}",
        contact.card.name,
        if contact.bundle.is_some() {
            ", prekey bundle stored"
        } else {
            ", identity only (no prekeys: you cannot start a session yet)"
        }
    );
    println!("Fingerprint: {}", contact.fingerprint_display());
    if contact.verified {
        println!("Status: VERIFIED");
    } else {
        println!("Status: UNVERIFIED. Compare this fingerprint with your contact over a trusted channel, then run:\n  ns identity verify {id}");
    }
    Ok(ExitCode::SUCCESS)
}

fn verify(g: &Global, a: VerifyArgs) -> Res<ExitCode> {
    let ks = g.open_keystore()?;
    let vault = Vault::new(&ks);
    let mut c = vault.find_contact(&a.contact)?;
    let mine = c.card.fingerprint();
    println!("Contact {} (id {})", c.card.name, c.id());
    println!("Fingerprint: {}", display_fingerprint(&mine));
    let typed = match a.fingerprint {
        Some(f) => f,
        None if std::io::stdin().is_terminal() && !g.uses_stdin_for_secret() => {
            prompt("Type the fingerprint your contact reads to you: ")?
        }
        None => return err("pass --fingerprint when not interactive"),
    };
    let want: String = mine[..24].iter().map(|b| format!("{b:02x}")).collect();
    if normalize_fingerprint(&typed) != want {
        return err("fingerprint does NOT match. Do not trust this contact: it may be an impersonation attempt.");
    }
    c.verified = true;
    vault.save_contact(&c)?;
    println!(
        "Verified. Messages to and from {} are now authenticated to that identity.",
        c.card.name
    );
    Ok(ExitCode::SUCCESS)
}

fn show(g: &Global, json: bool) -> Res<ExitCode> {
    let ks = g.open_keystore()?;
    let id = Vault::new(&ks).load_identity()?;
    if json {
        println!(
            "{}",
            serde_json::json!({"name": id.card.name, "fingerprint": id.card.fingerprint_display(), "protection": ks.protection()})
        );
    } else {
        println!(
            "{}\nFingerprint: {}\nKey protection: {}",
            id.card.name,
            id.card.fingerprint_display(),
            ks.protection()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn list(g: &Global, json: bool) -> Res<ExitCode> {
    let ks = g.open_keystore()?;
    let cs = Vault::new(&ks).list_contacts()?;
    if json {
        let v: Vec<_> = cs.iter().map(|c| serde_json::json!({"id": c.id(), "name": c.card.name, "fingerprint": c.fingerprint_display(), "verified": c.verified, "has_bundle": c.bundle.is_some()})).collect();
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else if cs.is_empty() {
        println!("no contacts yet (use `ns identity import`)");
    } else {
        for c in cs {
            println!(
                "{}  {:<20} {}  {}{}",
                c.id(),
                c.card.name,
                if c.verified {
                    "verified  "
                } else {
                    "UNVERIFIED"
                },
                c.fingerprint_display(),
                if c.bundle.is_some() {
                    ""
                } else {
                    "  (no prekeys)"
                }
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}
