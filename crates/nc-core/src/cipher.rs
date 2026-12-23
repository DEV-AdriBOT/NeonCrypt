use crate::constants::*;
use crate::error::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Internal cipher state: eight 64-bit words.
pub type State = [u64; WORDS];

/// A 512-bit NC key. Zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key([u8; KEY_BYTES]);

impl Key {
    pub fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Key(bytes)
    }
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        let arr: [u8; KEY_BYTES] = bytes.try_into().map_err(|_| Error::InvalidLength {
            what: "key",
            expected: KEY_BYTES,
            got: bytes.len(),
        })?;
        Ok(Key(arr))
    }
    /// Generate a key from the operating-system CSPRNG.
    pub fn generate() -> Result<Self, Error> {
        let mut k = [0u8; KEY_BYTES];
        crate::fill_random(&mut k)?;
        Ok(Key(k))
    }
    pub fn as_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

/// NC-512 with a fixed key and round count.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Cipher {
    subkeys: Vec<State>,
    #[zeroize(skip)]
    rounds: usize,
}

#[inline(always)]
fn mix(a: &mut u64, b: &mut u64, rot: u32) {
    *a = a.wrapping_add(*b);
    *b = b.rotate_left(rot) ^ *a;
}

#[inline(always)]
fn unmix(a: &mut u64, b: &mut u64, rot: u32) {
    *b = (*b ^ *a).rotate_right(rot);
    *a = a.wrapping_sub(*b);
}

#[inline(always)]
fn mix_layer(s: &mut State, rots: &[u32; 4]) {
    for j in 0..4 {
        let (lo, hi) = s.split_at_mut(2 * j + 1);
        mix(&mut lo[2 * j], &mut hi[0], rots[j]);
    }
}

#[inline(always)]
fn unmix_layer(s: &mut State, rots: &[u32; 4]) {
    for j in 0..4 {
        let (lo, hi) = s.split_at_mut(2 * j + 1);
        unmix(&mut lo[2 * j], &mut hi[0], rots[j]);
    }
}

#[inline(always)]
fn permute(s: &mut State) {
    let old = *s;
    for i in 0..WORDS {
        s[i] = old[PERMUTATION[i]];
    }
}

#[inline(always)]
fn unpermute(s: &mut State) {
    let old = *s;
    for i in 0..WORDS {
        s[PERMUTATION[i]] = old[i];
    }
}

#[inline(always)]
fn add_key(s: &mut State, k: &State) {
    for i in 0..WORDS {
        s[i] = s[i].wrapping_add(k[i]);
    }
}

#[inline(always)]
fn sub_key(s: &mut State, k: &State) {
    for i in 0..WORDS {
        s[i] = s[i].wrapping_sub(k[i]);
    }
}

/// Little-endian block <-> state conversion.
pub(crate) fn bytes_to_state(b: &[u8; BLOCK_BYTES]) -> State {
    let mut s = [0u64; WORDS];
    for (i, w) in s.iter_mut().enumerate() {
        *w = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
    }
    s
}

pub(crate) fn state_to_bytes(s: &State) -> [u8; BLOCK_BYTES] {
    let mut b = [0u8; BLOCK_BYTES];
    for (i, w) in s.iter().enumerate() {
        b[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
    b
}

impl core::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Cipher {{ rounds: {}, subkeys: <redacted> }}",
            self.rounds
        )
    }
}

impl Cipher {
    /// Create a cipher with the full 64 rounds.
    pub fn new(key: &Key) -> Self {
        Self::with_rounds(key, DEFAULT_ROUNDS).expect("DEFAULT_ROUNDS is valid")
    }

    /// Create a (possibly reduced-round) cipher. Reduced-round variants exist
    /// only for research and challenges; they are weaker by construction.
    pub fn with_rounds(key: &Key, rounds: usize) -> Result<Self, Error> {
        if rounds == 0 || rounds > MAX_ROUNDS {
            return Err(Error::InvalidRounds(rounds));
        }
        Ok(Cipher {
            subkeys: key_schedule(key, rounds + 1),
            rounds,
        })
    }

    pub fn rounds(&self) -> usize {
        self.rounds
    }

    /// Subkeys (research inspection only).
    pub fn subkeys(&self) -> &[State] {
        &self.subkeys
    }

    pub fn encrypt_state(&self, s: &mut State) {
        add_key(s, &self.subkeys[0]);
        for r in 0..self.rounds {
            mix_layer(s, &ROTATIONS[r % 8]);
            permute(s);
            add_key(s, &self.subkeys[r + 1]);
        }
    }

    pub fn decrypt_state(&self, s: &mut State) {
        for r in (0..self.rounds).rev() {
            sub_key(s, &self.subkeys[r + 1]);
            unpermute(s);
            unmix_layer(s, &ROTATIONS[r % 8]);
        }
        sub_key(s, &self.subkeys[0]);
    }

    /// Encrypt one 64-byte block (little-endian word serialization).
    pub fn encrypt_block(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        let mut s = bytes_to_state(block);
        self.encrypt_state(&mut s);
        state_to_bytes(&s)
    }

    /// Decrypt one 64-byte block.
    pub fn decrypt_block(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        let mut s = bytes_to_state(block);
        self.decrypt_state(&mut s);
        state_to_bytes(&s)
    }

    /// Encrypt a block and return the state after every step.
    ///
    /// `trace[0]` is the input, `trace[1]` the state after the initial key
    /// addition, and `trace[r + 1]` the state after round `r` (1-based
    /// `r = 1..=rounds` maps to index `r + 1`). Length is `rounds + 2`.
    pub fn trace_encrypt(&self, block: &[u8; BLOCK_BYTES]) -> Vec<State> {
        let mut s = bytes_to_state(block);
        let mut trace = Vec::with_capacity(self.rounds + 2);
        trace.push(s);
        add_key(&mut s, &self.subkeys[0]);
        trace.push(s);
        for r in 0..self.rounds {
            mix_layer(&mut s, &ROTATIONS[r % 8]);
            permute(&mut s);
            add_key(&mut s, &self.subkeys[r + 1]);
            trace.push(s);
        }
        trace
    }
}

/// Key schedule: `count` subkeys of eight words each.
///
/// `t = K`; for each `i`: `t[j] ^= C(8i + j)`, then apply `KS_LAYERS` mixing
/// layers (MIX + word permutation) and output `t` as subkey `i`.
/// The schedule is an invertible permutation of the key (documented weakness:
/// any single subkey reveals the master key).
fn key_schedule(key: &Key, count: usize) -> Vec<State> {
    let mut t = bytes_to_state(key.as_bytes());
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        for (j, w) in t.iter_mut().enumerate() {
            *w ^= round_constant((8 * i + j) as u64);
        }
        for l in 0..KS_LAYERS {
            mix_layer(&mut t, &KS_ROTATIONS[l % KS_ROTATIONS.len()]);
            permute(&mut t);
        }
        out.push(t);
    }
    t.zeroize();
    out
}
