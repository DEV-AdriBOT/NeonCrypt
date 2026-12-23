//! Solver for `brute-force` preset challenges: tries every value of the hidden
//! key suffix (up to 4 bytes) against the known-plaintext hint.
//!
//! Usage: cargo run --release -p nc-research --example solve_brute_force -- challenge.json
use nc_core::{Cipher, Key, KEY_BYTES};
use nc_research::{challenge::ChallengePackage, encoding::from_hex};

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: solve_brute_force PACKAGE.json");
    let pkg = ChallengePackage::from_json(&std::fs::read_to_string(path).expect("read"))
        .expect("valid package");
    let prefix = from_hex(
        pkg.params
            .revealed_key_prefix_hex
            .as_deref()
            .expect("no revealed key prefix"),
    )
    .unwrap();
    let hidden = KEY_BYTES - prefix.len();
    assert!(
        hidden <= 4,
        "{hidden} hidden bytes is too many for this demo"
    );
    let known = pkg
        .params
        .known_plaintext_prefix
        .as_ref()
        .expect("no known plaintext");
    let kp = from_hex(&known.hex).unwrap();
    let ct = pkg.ciphertext().unwrap();
    let nonce = pkg.nonce().unwrap();
    let rounds = pkg.params.rounds as usize;
    let mut key = [0u8; KEY_BYTES];
    key[..prefix.len()].copy_from_slice(&prefix);
    for guess in 0u64..(1u64 << (8 * hidden)) {
        key[prefix.len()..].copy_from_slice(&guess.to_le_bytes()[..hidden]);
        // Only the first keystream block is needed to test a guess.
        let n = kp.len().min(64);
        let c = Cipher::with_rounds(&Key::from_bytes(key), rounds).unwrap();
        let dec = nc_core::ctr_xor(&c, &nonce, &ct[..n]).unwrap();
        if dec == kp[..n] {
            let full = nc_core::ctr_xor(&c, &nonce, &ct).unwrap();
            println!(
                "key suffix = {guess:#x}\nplaintext = {}",
                String::from_utf8_lossy(&full)
            );
            return;
        }
    }
    println!("not found");
}
