use ns_keystore::*;
use ns_protocol::identity::Identity;
use ns_protocol::prekeys::PrekeyStore;
use std::fs;
use std::path::PathBuf;

const PASS: &[u8] = b"correct horse battery";

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("nskeystore-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    p
}

#[test]
fn passphrase_create_open_roundtrip() {
    let home = tmp("roundtrip");
    let ks = Keystore::create(&home, Protection::Passphrase(PASS)).unwrap();
    ks.put("alpha", b"secret data").unwrap();
    drop(ks);
    let ks = Keystore::open(&home, Unlock::Passphrase(PASS)).unwrap();
    assert_eq!(&**ks.get("alpha").unwrap().unwrap(), b"secret data");
    assert!(ks.get("missing").unwrap().is_none());
    assert_eq!(ks.list("al").unwrap(), vec!["alpha"]);
    assert!(ks.delete("alpha").unwrap());
    assert!(!ks.delete("alpha").unwrap());
    // Plaintext never appears on disk.
    ks.put("beta", b"PLAINTEXT-MARKER-1234").unwrap();
    let raw = fs::read(home.join("records/beta.rec")).unwrap();
    assert!(!raw.windows(21).any(|w| w == b"PLAINTEXT-MARKER-1234"));
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn wrong_passphrase_and_bad_inputs_rejected() {
    let home = tmp("wrongpass");
    assert!(matches!(
        Keystore::create(&home, Protection::Passphrase(b"short")),
        Err(Error::Invalid(_))
    ));
    Keystore::create(&home, Protection::Passphrase(PASS)).unwrap();
    assert!(matches!(
        Keystore::open(&home, Unlock::Passphrase(b"wrong passphrase!")),
        Err(Error::Unlock)
    ));
    assert!(matches!(
        Keystore::create(&home, Protection::Passphrase(PASS)),
        Err(Error::AlreadyExists(_))
    ));
    assert!(matches!(
        Keystore::open(&home, Unlock::OsKeyring),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        Keystore::open(&tmp("nonexistent"), Unlock::Passphrase(PASS)),
        Err(Error::NotFound(_))
    ));
    let ks = Keystore::open(&home, Unlock::Passphrase(PASS)).unwrap();
    for bad in ["", "../x", "A", "a/b", ".hidden", &"a".repeat(101)] {
        assert!(ks.put(bad, b"x").is_err(), "{bad:?}");
    }
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn tampering_is_detected() {
    let home = tmp("tamper");
    let ks = Keystore::create(&home, Protection::Passphrase(PASS)).unwrap();
    ks.put("rec", b"payload").unwrap();
    // Flip a ciphertext byte.
    let p = home.join("records/rec.rec");
    let mut raw = fs::read(&p).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 1;
    fs::write(&p, &raw).unwrap();
    assert!(ks.get("rec").is_err());
    // A record copied under another name must not authenticate (AAD binds the name).
    ks.put("one", b"one").unwrap();
    fs::copy(home.join("records/one.rec"), home.join("records/two.rec")).unwrap();
    assert!(ks.get("two").is_err());
    // Weakening Argon2 parameters in the header is refused.
    let hdr = fs::read_to_string(home.join("keystore.json")).unwrap();
    let weak = hdr.replace("\"m_kib\": 65536", "\"m_kib\": 8");
    assert_ne!(hdr, weak);
    fs::write(home.join("keystore.json"), weak).unwrap();
    assert!(Keystore::open(&home, Unlock::Passphrase(PASS)).is_err());
    fs::remove_dir_all(&home).unwrap();
}

#[cfg(unix)]
#[test]
fn files_are_private_on_unix() {
    use std::os::unix::fs::PermissionsExt;
    let home = tmp("perms");
    let ks = Keystore::create(&home, Protection::Passphrase(PASS)).unwrap();
    ks.put("x", b"y").unwrap();
    let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&home), 0o700);
    assert_eq!(mode(&home.join("keystore.json")), 0o600);
    assert_eq!(mode(&home.join("records/x.rec")), 0o600);
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn typed_vault_roundtrip() {
    let home = tmp("vault");
    let ks = Keystore::create(&home, Protection::Passphrase(PASS)).unwrap();
    let v = Vault::new(&ks);
    assert!(!v.has_identity().unwrap());
    let id = Identity::generate("alice", 1_800_000_000).unwrap();
    v.save_identity(&id).unwrap();
    assert_eq!(v.load_identity().unwrap().card, id.card);
    let mut pk = PrekeyStore::default();
    pk.rotate(1_800_000_000).unwrap();
    v.save_prekeys(&pk).unwrap();
    assert_eq!(
        v.load_prekeys().unwrap().current.unwrap().spk_id,
        pk.current.as_ref().unwrap().spk_id
    );
    let other = Identity::generate("bob", 1_800_000_000).unwrap();
    let c = Contact {
        card: other.card.clone(),
        bundle: None,
        verified: false,
        added: 5,
    };
    v.save_contact(&c).unwrap();
    let got = v.find_contact("bob").unwrap();
    assert!(!got.verified);
    assert_eq!(got.card, other.card);
    assert_eq!(v.find_contact(&c.id()[..4]).unwrap().id(), c.id());
    assert!(v.find_contact("nobody").is_err());
    fs::remove_dir_all(&home).unwrap();
}

/// Needs a real OS credential store (Keychain / Credential Manager / Secret Service);
/// run with `cargo test -p ns-keystore -- --ignored` on a desktop session.
#[test]
#[ignore]
fn os_keyring_roundtrip() {
    let home = tmp("oskeyring");
    let ks = Keystore::create(&home, Protection::OsKeyring).unwrap();
    ks.put("a", b"b").unwrap();
    drop(ks);
    let ks = Keystore::open(&home, Unlock::OsKeyring).unwrap();
    assert_eq!(&**ks.get("a").unwrap().unwrap(), b"b");
    ks.destroy_os_secret().unwrap();
    assert!(Keystore::open(&home, Unlock::OsKeyring).is_err());
    fs::remove_dir_all(&home).unwrap();
}
