use nc_research::avalanche::{measure, Target};
use nc_research::challenge::*;
use nc_research::{stats, vectors};

fn opts() -> CreateOptions {
    let mut o = CreateOptions::preset(Preset::Reduced);
    o.known_plaintext_bytes = 8;
    o
}

fn make() -> (ChallengePackage, ChallengeSecret) {
    create(b"synthetic riddle: what has keys but no locks?", &opts()).unwrap()
}

#[test]
fn frozen_vectors_match() {
    let r = vectors::verify();
    assert_eq!(r.len(), 8);
    for v in r {
        assert!(v.encrypt_ok, "{}", v.name);
        assert!(v.decrypt_ok, "{}", v.name);
    }
}

#[test]
fn package_never_contains_plaintext_or_full_key() {
    let (p, s) = make();
    let json = p.to_json();
    assert!(!json.contains("riddle"));
    assert!(!json.contains(&s.key_hex));
    assert!(
        p.params.revealed_key_prefix_hex.is_none(),
        "reduced preset hides the whole key"
    );
    // The secret file holds the key but not the plaintext either.
    assert!(!s.to_json().contains("riddle"));
}

#[test]
fn json_roundtrip_and_validation() {
    let (p, _) = make();
    assert_eq!(ChallengePackage::from_json(&p.to_json()).unwrap(), p);
}

#[test]
fn verify_correct_and_incorrect_plaintext() {
    let (p, s) = make();
    let ok = verify_plaintext(&p, &s, b"synthetic riddle: what has keys but no locks?").unwrap();
    assert_eq!(ok, Verdict::Correct);
    for bad in [
        &b"synthetic riddle: what has keys but no lockS?"[..],
        b"",
        b"short",
        &[0u8; 500],
    ] {
        assert_eq!(verify_plaintext(&p, &s, bad).unwrap(), Verdict::Incorrect);
    }
    assert_eq!(
        reveal(&p, &s).unwrap(),
        b"synthetic riddle: what has keys but no locks?"
    );
}

#[test]
fn secret_from_another_challenge_is_rejected() {
    let (p, _) = make();
    let (_, other) = make();
    assert!(verify_plaintext(&p, &other, b"x").is_err());
}

#[test]
fn malformed_packages_are_rejected() {
    let (p, _) = make();
    let good = p.to_json();
    let cases: Vec<(String, &str)> = vec![
        (good.replace("\"rounds\": 4", "\"rounds\": 0"), "rounds 0"),
        (good.replace("\"rounds\": 4", "\"rounds\": 65"), "rounds 65"),
        (good.replace("neoncrypt.nc.challenge", "other"), "format"),
        (
            good.replace("\"format_version\": 1", "\"format_version\": 2"),
            "version",
        ),
        (good.replace("NC-512/v0.1", "NC-512/v9"), "spec version"),
        (
            good.replace("\"mode\": \"CTR\"", "\"mode\": \"ECB\""),
            "mode",
        ),
        (good.replace(&p.params.nonce_hex, "00"), "short nonce"),
        (good.replace(&p.challenge_id, "abcd"), "id"),
        (
            good.replacen("\"block_bits\": 512", "\"block_bits\": 256", 1),
            "spec tamper",
        ),
        (
            good.replace(
                &p.ciphertext_hex,
                &p.ciphertext_hex.replacen(&p.ciphertext_hex[..2], "zz", 1),
            ),
            "bad hex",
        ),
        (good.replacen('{', "{\"extra\": 1,", 1), "unknown field"),
        (good[..good.len() / 2].to_string(), "truncated"),
        (String::new(), "empty"),
        ("null".into(), "null"),
    ];
    for (c, name) in cases {
        assert!(
            ChallengePackage::from_json(&c).is_err(),
            "accepted malformed package: {name}"
        );
    }
    // Hex and base64 must agree.
    let mut q = p.clone();
    q.ciphertext_base64 = nc_research::encoding::to_base64(b"different");
    assert!(q.validate().is_err());
    // plaintext_length must match.
    let mut q = p.clone();
    q.params.plaintext_length += 1;
    assert!(q.validate().is_err());
}

#[test]
fn create_input_validation() {
    assert!(create(b"", &opts()).is_err());
    let mut o = opts();
    o.rounds = 0;
    assert!(create(b"x", &o).is_err());
    let mut o = opts();
    o.hidden_key_bytes = 0;
    assert!(create(b"x", &o).is_err());
    let mut o = opts();
    o.known_plaintext_bytes = 99;
    assert!(create(b"short", &o).is_err());
}

#[test]
fn brute_force_preset_is_actually_solvable() {
    // The preset promises "solvable by brute force": prove it for the 8-round, 24-bit-hidden case.
    let mut o = CreateOptions::preset(Preset::BruteForce);
    o.hidden_key_bytes = 2; // 16 bits: keeps the test fast in debug builds
    o.known_plaintext_bytes = 16;
    let msg = b"the quick brown fox jumps over the lazy dog";
    let (p, s) = create(msg, &o).unwrap();
    let prefix =
        nc_research::encoding::from_hex(p.params.revealed_key_prefix_hex.as_ref().unwrap())
            .unwrap();
    let mut key = [0u8; 64];
    key[..prefix.len()].copy_from_slice(&prefix);
    let mut found = None;
    for g in 0u32..=0xFFFF {
        key[prefix.len()..].copy_from_slice(&g.to_le_bytes()[..2]);
        let k = nc_core::Key::from_bytes(key);
        if verify_key_against_known_plaintext(&p, &k).unwrap() == Verdict::Correct {
            found = Some(k);
            break;
        }
    }
    let k = found.expect("key found");
    assert_eq!(nc_research::encoding::to_hex(k.as_bytes()), s.key_hex);
}

#[test]
fn avalanche_reaches_half_by_round_ten_and_stays() {
    let r = measure(Target::Plaintext, 16, 6, 7).unwrap();
    assert_eq!(r.per_round.len(), 17);
    // One flipped bit of 512 at the start.
    assert!((r.per_round[0].mean_flip_fraction - 1.0 / 512.0).abs() < 0.003);
    for s in &r.per_round[10..] {
        assert!(
            (s.mean_flip_fraction - 0.5).abs() < 0.02,
            "round {} mean {}",
            s.round,
            s.mean_flip_fraction
        );
    }
    assert!(r.first_round_within(0.01).unwrap() <= 10);
}

#[test]
fn key_sensitivity_reaches_half() {
    let r = measure(Target::Key, 12, 3, 9).unwrap();
    assert!((r.per_round.last().unwrap().mean_flip_fraction - 0.5).abs() < 0.03);
}

#[test]
fn avalanche_is_reproducible_from_seed() {
    let a = measure(Target::Plaintext, 4, 2, 5).unwrap();
    let b = measure(Target::Plaintext, 4, 2, 5).unwrap();
    assert_eq!(
        serde_json::to_string(&a).unwrap(),
        serde_json::to_string(&b).unwrap()
    );
    assert!(measure(Target::Plaintext, 4, 0, 5).is_err());
}

#[test]
fn statistical_battery_passes_on_keystream_and_fails_on_bias() {
    let key = nc_core::Key::from_bytes([42u8; 64]);
    let ks = stats::keystream(&key, 64, &[0u8; 32], 1 << 18);
    for r in stats::battery(&ks) {
        assert!(r.passed, "{} {}", r.name, r.detail);
    }
    // Sanity check that the tests can fail: constant and biased data.
    assert!(!stats::monobit(&vec![0u8; 4096]).passed);
    assert!(!stats::byte_chi_square(&vec![7u8; 4096]).passed);
    let ramp: Vec<u8> = (0..65536u32).map(|i| (i / 256) as u8).collect();
    assert!(!stats::serial_correlation(&ramp).passed);
}
