use crate::util::*;
use clap::Subcommand;
use ns_keystore::{os_keyring_probe, Keystore};
use ns_protocol::identity::Identity;
use std::process::ExitCode;

#[derive(Subcommand)]
pub enum KeystoreCmd {
    /// Show the keystore location, protection and available backends
    Status {
        #[arg(long)]
        json: bool,
    },
}

pub fn version(json: bool) -> Res<ExitCode> {
    let suite = serde_json::json!({
        "key_agreement": "PQXDH: X25519 + ML-KEM-1024, HKDF-SHA-512",
        "session": "Signal Double Ratchet (X25519, HKDF-SHA-512, HMAC-SHA-512)",
        "aead": "XChaCha20-Poly1305",
        "identity_signatures": "Ed25519 + ML-DSA-87 (both must verify)",
        "keystore_kdf": "Argon2id",
    });
    if json {
        println!(
            "{}",
            serde_json::json!({"tool": "ns", "version": env!("CARGO_PKG_VERSION"), "suite": suite, "audited": false})
        );
    } else {
        println!("ns {} — NeonSecure", env!("CARGO_PKG_VERSION"));
        for (k, v) in suite.as_object().unwrap() {
            println!("  {k:<20} {}", v.as_str().unwrap());
        }
        println!("Not independently audited.");
    }
    Ok(ExitCode::SUCCESS)
}

fn unsupported() -> Vec<(&'static str, &'static str)> {
    vec![
        ("fido2", "not implemented: FIDO2/CTAP2 hmac-secret key protection cannot be validated without hardware authenticators in this build; no code is shipped for it rather than untested code"),
        ("one-time-prekeys", "not implemented: they require a prekey server; PQXDH without them is used (see docs/NS-Protocol)"),
        ("post-quantum-ratchet", "not implemented: DH ratchet steps are classical X25519; PQ protection comes from the PQXDH root secret"),
        ("message-signatures", "intentionally absent: messages are authenticated by the session AEAD (deniable), not signed"),
    ]
}

pub fn keystore(g: &Global, c: KeystoreCmd) -> Res<ExitCode> {
    let KeystoreCmd::Status { json } = c;
    let home = g.home_dir()?;
    let st = Keystore::status(&home);
    let os = os_keyring_probe();
    if json {
        println!(
            "{}",
            serde_json::json!({
                "home": home, "exists": st.exists, "protection": st.protection, "vault_id": st.vault_id,
                "backends": {
                    "os_keyring": {"available": os.is_ok(), "detail": os.as_ref().err()},
                    "passphrase_argon2id": {"available": true},
                    "fido2": {"available": false, "detail": unsupported()[0].1},
                }
            })
        );
    } else {
        println!("home: {}", home.display());
        match &st.protection {
            Some(p) => println!("keystore: present, protection = {p}"),
            None => println!("keystore: not created (run `ns identity create`)"),
        }
        println!(
            "backend os-keyring        : {}",
            match &os {
                Ok(()) => "available".to_string(),
                Err(e) => format!("UNAVAILABLE ({e})"),
            }
        );
        println!("backend passphrase/Argon2 : available");
        println!("backend fido2             : UNSUPPORTED in this build");
    }
    Ok(ExitCode::SUCCESS)
}

pub fn doctor(g: &Global, json: bool) -> Res<ExitCode> {
    let mut checks: Vec<(String, bool, String)> = Vec::new();
    let mut add = |n: &str, ok: bool, d: String| checks.push((n.to_string(), ok, d));

    add(
        "os randomness",
        ns_core::rand::bytes::<32>().is_ok_and(|b| b != [0u8; 32]),
        "getrandom(32)".into(),
    );
    // Self-tests against RFC vectors.
    let a = ns_core::x25519::Secret::from_bytes(hex32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    add(
        "x25519 (RFC 7748)",
        a.public() == hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
        "public key derivation".into(),
    );
    let ks = ns_core::sig::SigningSeeds::from_bytes(
        hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
        [3; 32],
    );
    add(
        "ed25519 (RFC 8032)",
        ks.ed25519_public()
            == hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        "public key derivation".into(),
    );
    let kem_ok = ns_core::kem::KemSecret::generate().and_then(|s| {
        let (ct, ss) = ns_core::kem::encapsulate(&s.encapsulation_key())?;
        Ok(s.decapsulate(&ct)? == ss)
    });
    add(
        "ml-kem-1024",
        kem_ok.unwrap_or(false),
        "encapsulate/decapsulate round trip".into(),
    );
    let dsa_ok = ns_core::sig::SigningSeeds::generate().and_then(|s| {
        let sg = s.sign(b"doctor")?;
        ns_core::sig::verify(&s.ed25519_public(), &s.ml_dsa_public(), b"doctor", &sg)
    });
    add(
        "ed25519 + ml-dsa-87",
        dsa_ok.is_ok(),
        "hybrid sign/verify".into(),
    );
    let aead_ok = ns_core::aead::seal(&[1; 32], &[2; 24], b"a", b"m")
        .and_then(|c| ns_core::aead::open(&[1; 32], &[2; 24], b"a", &c));
    add(
        "xchacha20-poly1305",
        aead_ok.is_ok_and(|m| m == b"m"),
        "seal/open".into(),
    );
    let id_ok = Identity::generate("doctor", now())
        .and_then(|i| ns_protocol::identity::IdentityCard::decode(&i.card.encode()).map(|_| ()));
    add(
        "identity card",
        id_ok.is_ok(),
        "create/encode/verify".into(),
    );

    let home = g.home_dir()?;
    let st = Keystore::status(&home);
    add(
        "keystore",
        true,
        if st.exists {
            format!("present ({})", st.protection.clone().unwrap_or_default())
        } else {
            "not created yet".into()
        },
    );
    #[cfg(unix)]
    if st.exists {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&home)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        add(
            "keystore permissions",
            mode & 0o077 == 0,
            format!("directory mode {mode:o} (want 700)"),
        );
    }
    let os = os_keyring_probe();
    add(
        "os credential store",
        os.is_ok(),
        os.err()
            .unwrap_or_else(|| "store/read/delete probe ok".into()),
    );

    let failed = checks.iter().filter(|c| !c.1).count();
    if json {
        let items: Vec<_> = checks
            .iter()
            .map(|(n, ok, d)| serde_json::json!({"check": n, "ok": ok, "detail": d}))
            .collect();
        let un: Vec<_> = unsupported()
            .iter()
            .map(|(k, v)| serde_json::json!({"feature": k, "status": v}))
            .collect();
        println!(
            "{}",
            serde_json::json!({"checks": items, "unsupported": un, "failed": failed})
        );
    } else {
        for (n, ok, d) in &checks {
            println!("[{}] {n:<24} {d}", if *ok { " ok " } else { "FAIL" });
        }
        println!("\nNot supported (reported, never silently substituted):");
        for (k, v) in unsupported() {
            println!("  - {k}: {v}");
        }
    }
    // An unavailable OS credential store is informational, not a failure of the tool.
    let hard_fail = checks
        .iter()
        .any(|(n, ok, _)| !ok && n != "os credential store");
    Ok(if hard_fail {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn hex32(s: &str) -> [u8; 32] {
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    o
}
