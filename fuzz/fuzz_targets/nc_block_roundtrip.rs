#![no_main]
use libfuzzer_sys::fuzz_target;

// decrypt(encrypt(x)) == x for arbitrary key, block and round count.
fuzz_target!(|data: &[u8]| {
    if data.len() < 1 + 64 + 64 {
        return;
    }
    let rounds = 1 + (data[0] as usize % nc_core::MAX_ROUNDS);
    let key = nc_core::Key::from_slice(&data[1..65]).unwrap();
    let block: [u8; 64] = data[65..129].try_into().unwrap();
    let c = nc_core::Cipher::with_rounds(&key, rounds).unwrap();
    assert_eq!(c.decrypt_block(&c.encrypt_block(&block)), block);
});
