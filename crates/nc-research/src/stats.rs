//! Small statistical sanity battery on NC-CTR keystream.
//!
//! These tests detect only gross, simple biases. They are **not** a
//! substitute for NIST STS, Dieharder or TestU01, and passing them is not
//! evidence of security.

use nc_core::{ctr_xor, Cipher, Key, NONCE_BYTES};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct StatResult {
    pub name: &'static str,
    pub statistic: f64,
    pub threshold: f64,
    pub passed: bool,
    pub detail: String,
}

/// Generate `len` bytes of keystream (CTR over zero plaintext).
pub fn keystream(key: &Key, rounds: usize, nonce: &[u8; NONCE_BYTES], len: usize) -> Vec<u8> {
    let c = Cipher::with_rounds(key, rounds).expect("valid rounds");
    ctr_xor(&c, nonce, &vec![0u8; len]).expect("ctr")
}

/// Monobit frequency test: z = |ones - zeros| / sqrt(n_bits). Pass if z < 4.
pub fn monobit(data: &[u8]) -> StatResult {
    let n = (data.len() * 8) as f64;
    let ones: u64 = data.iter().map(|b| b.count_ones() as u64).sum();
    let z = ((2 * ones) as f64 - n).abs() / n.sqrt();
    StatResult {
        name: "monobit",
        statistic: z,
        threshold: 4.0,
        passed: z < 4.0,
        detail: format!("{ones} ones in {} bits", data.len() * 8),
    }
}

/// Byte-frequency chi-square (255 d.o.f.; mean 255, sd ~22.6). Pass if within 255 +/- 5 sd.
pub fn byte_chi_square(data: &[u8]) -> StatResult {
    let mut freq = [0u64; 256];
    for b in data {
        freq[*b as usize] += 1;
    }
    let e = data.len() as f64 / 256.0;
    let chi: f64 = freq.iter().map(|&o| (o as f64 - e).powi(2) / e).sum();
    let dev = (chi - 255.0).abs() / (510.0f64).sqrt();
    StatResult {
        name: "byte-chi-square",
        statistic: chi,
        threshold: 5.0,
        passed: dev < 5.0,
        detail: format!("chi2={chi:.1}, {dev:.2} sd from expected 255"),
    }
}

/// Lag-1 serial correlation of bytes. Pass if |r| < 5/sqrt(n).
pub fn serial_correlation(data: &[u8]) -> StatResult {
    let n = data.len() as f64;
    let mean = data.iter().map(|&b| b as f64).sum::<f64>() / n;
    let mut num = 0.0;
    let mut den = 0.0;
    for i in 0..data.len() {
        let a = data[i] as f64 - mean;
        let b = data[(i + 1) % data.len()] as f64 - mean;
        num += a * b;
        den += a * a;
    }
    let r = num / den;
    let thr = 5.0 / n.sqrt();
    StatResult {
        name: "serial-correlation",
        statistic: r,
        threshold: thr,
        passed: r.abs() < thr,
        detail: format!("r={r:.6}"),
    }
}

pub fn battery(data: &[u8]) -> Vec<StatResult> {
    vec![
        monobit(data),
        byte_chi_square(data),
        serial_correlation(data),
    ]
}
