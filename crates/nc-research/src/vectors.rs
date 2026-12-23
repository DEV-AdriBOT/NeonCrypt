//! Deterministic NC-512 test vectors.
//!
//! IMPORTANT: these vectors were produced by this implementation and then
//! cross-checked against an independent Python reference
//! (`tests/reference/nc512_ref.py`) written from the specification. They guard
//! against regressions and implementation drift; they are not evidence of
//! security.

use crate::encoding::{from_hex, to_hex};
use nc_core::{Cipher, Key};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Vector {
    pub name: &'static str,
    pub rounds: usize,
    pub key_hex: String,
    pub plaintext_hex: String,
    pub ciphertext_hex: String,
}

fn pattern(f: impl Fn(usize) -> u8) -> Vec<u8> {
    (0..64).map(f).collect()
}

/// (name, rounds, key pattern id, plaintext pattern id)
const CASES: &[(&str, usize, u8, u8)] = &[
    ("zero-key/zero-pt/1r", 1, 0, 0),
    ("zero-key/zero-pt/8r", 8, 0, 0),
    ("zero-key/zero-pt/64r", 64, 0, 0),
    ("seq-key/seq-pt/4r", 4, 1, 1),
    ("seq-key/seq-pt/64r", 64, 1, 1),
    ("ff-key/ff-pt/64r", 64, 2, 2),
    ("seq-key/zero-pt/16r", 16, 1, 0),
    ("zero-key/seq-pt/32r", 32, 0, 1),
];

fn make(id: u8) -> Vec<u8> {
    match id {
        0 => pattern(|_| 0),
        1 => pattern(|i| i as u8),
        _ => pattern(|_| 0xFF),
    }
}

/// Expected ciphertexts, frozen. Order matches `CASES`.
const EXPECTED: &[&str] = &[
    "f2891cb1b991ede8201944b5f985f3bbe2640578294025af3329cc49b585b173f187acd967cb7aff91ed69ed50023804d42e3c3878d01d69efce7c46b11456a7",
    "3af4aec28da776567a35a2ea3a30ca57acc9261abf3d0f651315fbc7770b9f8e05f7825cc38a458e6223b1a5d0c3f7ecc83f564f9fcd2ee8b7224b956d6d5598",
    "5477b95ef061fef9ec83ce0a77bbd955c2ec2436d9183efe73a57e2529cecd5a521b1599db88dca7a2aa76921079bab74bb45954be16e6d70f307422fe3ada07",
    "3fed7884c3082baf9f590cee867a529d98077b42279ce05ed812905f3b73e95ebc3f01459c40a924374ec80d153b00edcee40e2d9d0501681221cef1ce15ad0b",
    "39592c6cf1af5c3a9e888c2d7f38b93f508a0017e0258ba4266232298e9a293d9f6a6ea64c857cbcacc95334b6b010242053c898be36a603b34da17f724e6647",
    "7fcd330898dc9a1a7c2d3a39f8dfebb0df3c7dd9047e9fc8cb83eac84b32a6ee0e0eba41beacb4f2395294d440d1dde6b3a1c0a4fa17fdf6c1735e5b96ef673a",
    "c3dbff139f67745bbf7141c357430ad59562884fb2c07ee811b0162931b1487cf6050751b200359a05fc8df006ee13a708d1dc471d6c59f3f1c48d9e755491c6",
    "e8f30a9a0a65fd8633290f4d12460a7ac2e1051ea82d00666cc7b541c0a1a40a46256665de901fe61cc7cf82ba1b5f01b5a18c1aeaa263d9737df3ef9b3c46e7",
];

pub fn compute() -> Vec<Vector> {
    CASES
        .iter()
        .map(|&(name, rounds, k, p)| {
            let key = Key::from_slice(&make(k)).unwrap();
            let pt = make(p);
            let ct = Cipher::with_rounds(&key, rounds)
                .unwrap()
                .encrypt_block(pt.as_slice().try_into().unwrap());
            Vector {
                name,
                rounds,
                key_hex: to_hex(&make(k)),
                plaintext_hex: to_hex(&pt),
                ciphertext_hex: to_hex(&ct),
            }
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct VectorCheck {
    pub name: &'static str,
    pub encrypt_ok: bool,
    pub decrypt_ok: bool,
}

/// Compare against the frozen expectations (and check decryption).
pub fn verify() -> Vec<VectorCheck> {
    compute()
        .into_iter()
        .enumerate()
        .map(|(i, v)| {
            let expected = EXPECTED.get(i).copied().unwrap_or("");
            let key = Key::from_slice(&from_hex(&v.key_hex).unwrap()).unwrap();
            let ct = from_hex(&v.ciphertext_hex).unwrap();
            let back = Cipher::with_rounds(&key, v.rounds)
                .unwrap()
                .decrypt_block(ct.as_slice().try_into().unwrap());
            VectorCheck {
                name: v.name,
                encrypt_ok: expected == v.ciphertext_hex,
                decrypt_ok: to_hex(&back) == v.plaintext_hex,
            }
        })
        .collect()
}
