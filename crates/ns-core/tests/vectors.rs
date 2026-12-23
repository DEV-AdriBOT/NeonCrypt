//! Known-answer and behavioural tests for the NS primitives.
//!
//! Official vectors: RFC 7748 §6.1 (X25519), RFC 8032 §7.1 test 1 (Ed25519),
//! RFC 4231 test case 1 (HMAC-SHA-512). HKDF-SHA-512 has no RFC vectors;
//! its expected value was produced by an independent implementation
//! (Python hashlib/hmac, RFC 5869 algorithm). ML-KEM/ML-DSA/XChaCha20-Poly1305
//! are exercised behaviourally here; their official KAT suites live upstream
//! (see docs/TESTING.md for what is and is not covered).

use ns_core::*;

fn h(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}
fn a32(s: &str) -> [u8; 32] {
    h(s).try_into().unwrap()
}

#[test]
fn x25519_rfc7748_section_6_1() {
    let alice = x25519::Secret::from_bytes(a32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let bob = x25519::Secret::from_bytes(a32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    assert_eq!(
        alice.public(),
        a32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        bob.public(),
        a32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );
    let k = a32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(alice.diffie_hellman(&bob.public()).unwrap(), k);
    assert_eq!(bob.diffie_hellman(&alice.public()).unwrap(), k);
}

#[test]
fn x25519_rejects_low_order_point() {
    let s = x25519::Secret::generate().unwrap();
    assert_eq!(
        s.diffie_hellman(&[0u8; 32]).unwrap_err(),
        Error::DegenerateDh
    );
}

#[test]
fn ed25519_rfc8032_test1_via_hybrid_seed() {
    // The Ed25519 half of the hybrid signer must match RFC 8032 test 1.
    let seeds = sig::SigningSeeds::from_bytes(
        a32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
        [1u8; 32],
    );
    assert_eq!(
        seeds.ed25519_public(),
        a32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    );
    let s = seeds.sign(b"").unwrap();
    assert_eq!(
        s.ed25519.to_vec(),
        h("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    );
}

#[test]
fn hmac_sha512_rfc4231_case1() {
    assert_eq!(
        kdf::hmac_sha512(&[0x0b; 20], b"Hi There").to_vec(),
        h("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854")
    );
}

#[test]
fn hkdf_sha512_matches_independent_implementation() {
    let ikm: Vec<u8> = (0u8..22).collect();
    let mut out = [0u8; 80];
    kdf::hkdf_sha512(&[0u8; 64], &ikm, b"ctx", &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        h("7d0dcb5e5478dba3b0f784fb920fd074379d16f3293e76204c803ed0d1cf7004d4676639a9bd884ad51ae4a9454d6e4695e770a413ae71360688e7f24c3ec3c5ea69f8f4af7f157fb6282516df72a2a5")
    );
}

#[test]
fn hkdf_rejects_oversized_output() {
    let mut out = vec![0u8; 255 * 64 + 1];
    assert_eq!(
        kdf::hkdf_sha512(b"", b"x", b"", &mut out).unwrap_err(),
        Error::Kdf
    );
}

#[test]
fn aead_roundtrip_and_tamper() {
    let key = rand::bytes::<32>().unwrap();
    let nonce = rand::bytes::<24>().unwrap();
    let ct = aead::seal(&key, &nonce, b"aad", b"hello").unwrap();
    assert_eq!(ct.len(), 5 + aead::TAG_LEN);
    assert_eq!(aead::open(&key, &nonce, b"aad", &ct).unwrap(), b"hello");
    assert_eq!(
        aead::open(&key, &nonce, b"AAD", &ct).unwrap_err(),
        Error::Authentication
    );
    let mut bad = ct.clone();
    bad[0] ^= 1;
    assert_eq!(
        aead::open(&key, &nonce, b"aad", &bad).unwrap_err(),
        Error::Authentication
    );
    let mut wrong = key;
    wrong[0] ^= 1;
    assert_eq!(
        aead::open(&wrong, &nonce, b"aad", &ct).unwrap_err(),
        Error::Authentication
    );
    assert!(aead::open(&key, &nonce, b"aad", &[0u8; 3]).is_err());
}

#[test]
fn mlkem1024_roundtrip_sizes_and_implicit_rejection() {
    let sk = kem::KemSecret::generate().unwrap();
    let ek = sk.encapsulation_key();
    assert_eq!(ek.len(), kem::EK_LEN);
    let (ct, ss) = kem::encapsulate(&ek).unwrap();
    assert_eq!(ct.len(), kem::CT_LEN);
    assert_eq!(sk.decapsulate(&ct).unwrap(), ss);
    // Seed round-trip gives the same key.
    let again = kem::KemSecret::from_seed(sk.seed());
    assert_eq!(again.encapsulation_key().to_vec(), ek.to_vec());
    // Corrupted ciphertext: implicit rejection yields a different key, not an error.
    let mut bad = ct;
    bad[0] ^= 1;
    assert_ne!(sk.decapsulate(&bad).unwrap(), ss);
    assert!(sk.decapsulate(&ct[..100]).is_err());
    assert!(kem::encapsulate(&ek[..100]).is_err());
}

#[test]
fn mlkem_rejects_non_canonical_encapsulation_key() {
    // Coefficients >= q (3329) violate the FIPS 203 modulus check.
    let bad = vec![0xFFu8; kem::EK_LEN];
    assert!(kem::encapsulate(&bad).is_err());
}

#[test]
fn hybrid_signature_requires_both() {
    let seeds = sig::SigningSeeds::generate().unwrap();
    let ed_pk = seeds.ed25519_public();
    let pq_pk = seeds.ml_dsa_public();
    assert_eq!(pq_pk.len(), sig::PQ_PK_LEN);
    let s = seeds.sign(b"message").unwrap();
    assert_eq!(s.ml_dsa_87.len(), sig::PQ_SIG_LEN);
    sig::verify(&ed_pk, &pq_pk, b"message", &s).unwrap();
    assert!(sig::verify(&ed_pk, &pq_pk, b"messagE", &s).is_err());

    let mut bad_ed = sig::HybridSignature {
        ed25519: s.ed25519,
        ml_dsa_87: s.ml_dsa_87.clone(),
    };
    bad_ed.ed25519[0] ^= 1;
    assert!(sig::verify(&ed_pk, &pq_pk, b"message", &bad_ed).is_err());

    let mut bad_pq = sig::HybridSignature {
        ed25519: s.ed25519,
        ml_dsa_87: s.ml_dsa_87.clone(),
    };
    bad_pq.ml_dsa_87[10] ^= 1;
    assert!(sig::verify(&ed_pk, &pq_pk, b"message", &bad_pq).is_err());

    let other = sig::SigningSeeds::generate().unwrap();
    assert!(sig::verify(&other.ed25519_public(), &pq_pk, b"message", &s).is_err());
    assert!(sig::verify(&ed_pk, &other.ml_dsa_public(), b"message", &s).is_err());
}
