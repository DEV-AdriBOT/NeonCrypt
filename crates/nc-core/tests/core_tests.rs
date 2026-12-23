use nc_core::*;
use proptest::prelude::*;

fn key(seed: u8) -> Key {
    let mut k = [0u8; KEY_BYTES];
    for (i, b) in k.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8).wrapping_mul(31);
    }
    Key::from_bytes(k)
}

#[test]
fn block_roundtrip_all_round_counts() {
    let k = key(1);
    let mut block = [0u8; BLOCK_BYTES];
    for (i, b) in block.iter_mut().enumerate() {
        *b = i as u8;
    }
    for r in 1..=MAX_ROUNDS {
        let c = Cipher::with_rounds(&k, r).unwrap();
        let ct = c.encrypt_block(&block);
        assert_ne!(ct, block);
        assert_eq!(c.decrypt_block(&ct), block, "rounds={r}");
    }
}

#[test]
fn invalid_rounds_rejected() {
    assert_eq!(
        Cipher::with_rounds(&key(0), 0).unwrap_err(),
        Error::InvalidRounds(0)
    );
    assert_eq!(
        Cipher::with_rounds(&key(0), 65).unwrap_err(),
        Error::InvalidRounds(65)
    );
}

#[test]
fn key_length_checked() {
    assert!(Key::from_slice(&[0u8; 63]).is_err());
    assert!(Key::from_slice(&[0u8; 65]).is_err());
    assert!(Key::from_slice(&[0u8; 64]).is_ok());
}

#[test]
fn different_keys_different_ciphertext() {
    let b = [7u8; BLOCK_BYTES];
    let a = Cipher::new(&key(1)).encrypt_block(&b);
    let c = Cipher::new(&key(2)).encrypt_block(&b);
    assert_ne!(a, c);
}

#[test]
fn permutation_is_valid() {
    let mut seen = [false; WORDS];
    for &p in PERMUTATION.iter() {
        assert!(!seen[p]);
        seen[p] = true;
    }
}

#[test]
fn rotations_in_range_and_distinct_per_row() {
    for row in ROTATIONS.iter() {
        for (i, &r) in row.iter().enumerate() {
            assert!((1..64).contains(&r));
            assert!(r % 8 != 0 && r != 32);
            assert!(!row[..i].contains(&r));
        }
    }
}

#[test]
fn trace_matches_encrypt() {
    let c = Cipher::with_rounds(&key(9), 12).unwrap();
    let block = [0xA5u8; BLOCK_BYTES];
    let trace = c.trace_encrypt(&block);
    assert_eq!(trace.len(), 14);
    let out = c.encrypt_block(&block);
    let last = trace.last().unwrap();
    for (i, w) in last.iter().enumerate() {
        assert_eq!(w.to_le_bytes(), out[8 * i..8 * i + 8]);
    }
}

#[test]
fn ctr_boundaries() {
    let k = key(3);
    let nonce = [9u8; NONCE_BYTES];
    for len in [0usize, 1, 63, 64, 65, 127, 128, 129, 1000] {
        let pt: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        let s = encrypt_message_with_nonce(&k, 64, &nonce, &pt).unwrap();
        assert_eq!(s.ciphertext.len(), len);
        assert_eq!(decrypt_message(&k, 64, &s).unwrap(), pt);
    }
}

#[test]
fn random_keys_differ() {
    assert_ne!(
        Key::generate().unwrap().as_bytes(),
        Key::generate().unwrap().as_bytes()
    );
}

proptest! {
    #[test]
    fn prop_block_roundtrip(k in prop::array::uniform32(any::<u8>()), k2 in prop::array::uniform32(any::<u8>()),
                            b in prop::array::uniform32(any::<u8>()), b2 in prop::array::uniform32(any::<u8>()),
                            rounds in 1usize..=64) {
        let mut kb = [0u8; 64]; kb[..32].copy_from_slice(&k); kb[32..].copy_from_slice(&k2);
        let mut bb = [0u8; 64]; bb[..32].copy_from_slice(&b); bb[32..].copy_from_slice(&b2);
        let c = Cipher::with_rounds(&Key::from_bytes(kb), rounds).unwrap();
        prop_assert_eq!(c.decrypt_block(&c.encrypt_block(&bb)), bb);
    }

    #[test]
    fn prop_encrypt_is_injective_on_pairs(k in prop::array::uniform32(any::<u8>()),
                                          a in prop::array::uniform32(any::<u8>()), flip in 0usize..32) {
        let mut kb = [0u8; 64]; kb[..32].copy_from_slice(&k);
        let c = Cipher::new(&Key::from_bytes(kb));
        let mut x = [0u8; 64]; x[..32].copy_from_slice(&a);
        let mut y = x; y[flip] ^= 1;
        prop_assert_ne!(c.encrypt_block(&x), c.encrypt_block(&y));
    }

    #[test]
    fn prop_ctr_roundtrip(pt in prop::collection::vec(any::<u8>(), 0..600),
                          nonce in prop::array::uniform32(any::<u8>()), rounds in 1usize..=64) {
        let k = key(5);
        let s = encrypt_message_with_nonce(&k, rounds, &nonce, &pt).unwrap();
        prop_assert_eq!(decrypt_message(&k, rounds, &s).unwrap(), pt);
    }
}
