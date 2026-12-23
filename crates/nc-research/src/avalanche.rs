//! Avalanche and key-sensitivity *measurements*.
//!
//! For each trial we flip one input bit (plaintext bit or key bit), encrypt
//! both versions with a round trace, and record how many bits of the internal
//! state differ after every round. The ideal for a random permutation is that
//! each state bit flips with probability 1/2.
//!
//! These are statistical measurements, **not** security proofs: a cipher can
//! have perfect avalanche and still be trivially breakable.

use crate::rng::DetRng;
use nc_core::{Cipher, Key, BLOCK_BYTES, KEY_BYTES};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Plaintext,
    Key,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoundStat {
    /// 0 = after initial key addition, `r` = after round `r`.
    pub round: usize,
    /// Mean fraction of the 512 state bits that differ (ideal 0.5).
    pub mean_flip_fraction: f64,
    /// Smallest per-input-bit mean flip fraction.
    pub min_input_bit_mean: f64,
    /// Largest per-input-bit mean flip fraction.
    pub max_input_bit_mean: f64,
    /// Max |P(output bit i flips | input bit j flipped) - 0.5| over all (i, j).
    pub sac_max_abs_deviation: f64,
    /// RMS of the same deviation over all (i, j).
    pub sac_rms_deviation: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AvalancheReport {
    pub target: String,
    pub trials_per_input_bit: usize,
    pub seed: u64,
    pub rounds_cipher: usize,
    /// Expected standard deviation of one (i, j) probability estimate if the
    /// true probability were exactly 0.5: `0.5 / sqrt(trials)`.
    pub per_cell_noise_sigma: f64,
    pub per_round: Vec<RoundStat>,
    pub note: &'static str,
}

fn input_bits(t: Target) -> usize {
    8 * match t {
        Target::Plaintext => BLOCK_BYTES,
        Target::Key => KEY_BYTES,
    }
}

/// Run an avalanche (`Target::Plaintext`) or key-sensitivity (`Target::Key`)
/// experiment on a `rounds`-round cipher.
pub fn measure(
    target: Target,
    rounds: usize,
    trials: usize,
    seed: u64,
) -> Result<AvalancheReport, String> {
    if trials == 0 || trials > 60_000 {
        return Err("trials must be in 1..=60000".into());
    }
    let mut rng = DetRng::new(seed);
    let nbits = input_bits(target);
    let out_bits = 512usize;
    let steps = rounds + 1; // index 0..=rounds (state after whitening, then each round)
                            // counts[step][in_bit][out_bit]
    let mut counts = vec![0u16; steps * nbits * out_bits];
    let mut total_flips = vec![vec![0u64; nbits]; steps];

    for _ in 0..trials {
        let key_bytes = rng.block();
        let block = rng.block();
        let base_key = Key::from_bytes(key_bytes);
        let base_trace = Cipher::with_rounds(&base_key, rounds)
            .map_err(|e| e.to_string())?
            .trace_encrypt(&block);
        for j in 0..nbits {
            let trace = match target {
                Target::Plaintext => {
                    let mut b = block;
                    b[j / 8] ^= 1 << (j % 8);
                    Cipher::with_rounds(&base_key, rounds)
                        .unwrap()
                        .trace_encrypt(&b)
                }
                Target::Key => {
                    let mut k = key_bytes;
                    k[j / 8] ^= 1 << (j % 8);
                    Cipher::with_rounds(&Key::from_bytes(k), rounds)
                        .unwrap()
                        .trace_encrypt(&block)
                }
            };
            for s in 0..steps {
                let a = &base_trace[s + 1];
                let b = &trace[s + 1];
                let row = &mut counts[(s * nbits + j) * out_bits..][..out_bits];
                let mut hw = 0u64;
                for w in 0..8 {
                    let mut d = a[w] ^ b[w];
                    hw += d.count_ones() as u64;
                    while d != 0 {
                        let bit = d.trailing_zeros() as usize;
                        row[w * 64 + bit] += 1;
                        d &= d - 1;
                    }
                }
                total_flips[s][j] += hw;
            }
        }
    }

    let t = trials as f64;
    let mut per_round = Vec::with_capacity(steps);
    for s in 0..steps {
        let mut sum = 0.0;
        let mut min_m = f64::MAX;
        let mut max_m = f64::MIN;
        for &flips in &total_flips[s] {
            let m = flips as f64 / (t * out_bits as f64);
            sum += m;
            min_m = min_m.min(m);
            max_m = max_m.max(m);
        }
        let mut max_dev = 0.0f64;
        let mut sq = 0.0f64;
        for c in &counts[s * nbits * out_bits..(s + 1) * nbits * out_bits] {
            let d = (*c as f64 / t - 0.5).abs();
            max_dev = max_dev.max(d);
            sq += d * d;
        }
        per_round.push(RoundStat {
            round: s,
            mean_flip_fraction: sum / nbits as f64,
            min_input_bit_mean: min_m,
            max_input_bit_mean: max_m,
            sac_max_abs_deviation: max_dev,
            sac_rms_deviation: (sq / (nbits * out_bits) as f64).sqrt(),
        });
    }
    Ok(AvalancheReport {
        target: match target {
            Target::Plaintext => "plaintext".into(),
            Target::Key => "key".into(),
        },
        trials_per_input_bit: trials,
        seed,
        rounds_cipher: rounds,
        per_cell_noise_sigma: 0.5 / t.sqrt(),
        per_round,
        note: "Statistical measurement only. Good avalanche is necessary, not sufficient, for security.",
    })
}

impl AvalancheReport {
    /// First round whose mean flip fraction is within `tol` of 0.5.
    pub fn first_round_within(&self, tol: f64) -> Option<usize> {
        self.per_round
            .iter()
            .find(|r| (r.mean_flip_fraction - 0.5).abs() <= tol)
            .map(|r| r.round)
    }
}
