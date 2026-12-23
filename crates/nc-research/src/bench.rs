//! Throughput comparison of NC-512 against AES-256 and ChaCha20.
//!
//! Wall-clock micro-benchmark: single-threaded, one buffer, no warm-up
//! statistics. Treat results as indicative of this machine and build only.
//! AES uses hardware instructions where the `aes` crate detects them; NC and
//! ChaCha20 are software. Speed says nothing about security.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use nc_core::{ctr_xor, Cipher, Key};
use serde::Serialize;
use std::hint::black_box;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize)]
pub struct BenchResult {
    pub name: String,
    pub mode: &'static str,
    pub bytes_processed: u64,
    pub seconds: f64,
    pub mib_per_s: f64,
}

fn run<F: FnMut()>(
    name: &str,
    mode: &'static str,
    bytes_per_iter: usize,
    budget: Duration,
    mut f: F,
) -> BenchResult {
    f(); // warm-up
    let start = Instant::now();
    let mut iters = 0u64;
    while start.elapsed() < budget {
        f();
        iters += 1;
    }
    let secs = start.elapsed().as_secs_f64();
    let bytes = iters * bytes_per_iter as u64;
    BenchResult {
        name: name.into(),
        mode,
        bytes_processed: bytes,
        seconds: secs,
        mib_per_s: bytes as f64 / (1024.0 * 1024.0) / secs,
    }
}

/// Run all benchmarks, each for roughly `budget`.
#[allow(clippy::chunks_exact_to_as_chunks)] // as_chunks_mut is newer than our MSRV (1.89)
pub fn run_all(budget: Duration, buf_len: usize) -> Vec<BenchResult> {
    let buf_len = buf_len.max(64) / 64 * 64;
    let mut out = Vec::new();
    let mut buf = vec![0x5Au8; buf_len];

    let key = Key::from_bytes([7u8; 64]);
    for rounds in [64usize, 32, 16] {
        let c = Cipher::with_rounds(&key, rounds).unwrap();
        let nonce = [1u8; 32];
        let name = format!("NC-512 ({rounds} rounds)");
        out.push(run(&name, "CTR keystream XOR", buf_len, budget, || {
            let v = ctr_xor(&c, &nonce, black_box(&buf)).unwrap();
            black_box(v);
        }));
    }

    let aes = aes::Aes256::new(&[3u8; 32].into());
    out.push(run(
        "AES-256",
        "ECB-style block loop (16 B blocks, hardware if available)",
        buf_len,
        budget,
        || {
            for chunk in buf.chunks_exact_mut(16) {
                let mut b = aes::Block::try_from(&*chunk).unwrap();
                aes.encrypt_block(&mut b);
                chunk.copy_from_slice(&b);
            }
            black_box(&buf);
        },
    ));

    let mut cc = chacha20::ChaCha20::new(&[9u8; 32].into(), &[2u8; 12].into());
    out.push(run(
        "ChaCha20",
        "stream keystream XOR",
        buf_len,
        budget,
        || {
            cc.apply_keystream(&mut buf);
            black_box(&buf);
        },
    ));
    out
}
