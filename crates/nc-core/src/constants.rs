//! Public parameters of NC-512. Every value here is part of the specification.

/// Specification identifier recorded in challenge packages.
pub const SPEC_VERSION: &str = "NC-512/v0.1";
/// Number of 64-bit words in the state.
pub const WORDS: usize = 8;
/// Block size in bytes (512 bits).
pub const BLOCK_BYTES: usize = 64;
/// Key size in bytes (512 bits).
pub const KEY_BYTES: usize = 64;
/// Nonce size in bytes used by the CTR message mode (256 bits).
pub const NONCE_BYTES: usize = 32;
/// Full round count.
pub const DEFAULT_ROUNDS: usize = 64;
/// Maximum round count (reduced-round variants are allowed for challenges).
pub const MAX_ROUNDS: usize = 64;

/// Rotation constants. Round `r` uses row `r % 8`; column `j` is used by the
/// MIX on word pair `(2j, 2j+1)`. All values are in `1..=63`, distinct within a
/// row, and never a multiple of 8 or 32 (avoids byte/half-word alignment that
/// would make the rotation trivial for byte-oriented attacks).
pub const ROTATIONS: [[u32; 4]; 8] = [
    [13, 44, 29, 57],
    [37, 19, 53, 23],
    [11, 41, 31, 59],
    [47, 17, 5, 35],
    [21, 61, 9, 43],
    [27, 51, 15, 39],
    [3, 33, 55, 25],
    [49, 7, 45, 63],
];

/// Word permutation applied after each MIX layer: `new[i] = old[PERMUTATION[i]]`.
///
/// Chosen by exhaustive search over all fixed-point-free permutations of eight
/// words: it is a single 8-cycle and achieves the minimum possible number of
/// rounds (3) for every input word to influence every output word.
pub const PERMUTATION: [usize; WORDS] = [1, 2, 4, 7, 5, 6, 3, 0];

/// Rotations used inside the key schedule's mixing permutation (2 layers).
pub(crate) const KS_ROTATIONS: [[u32; 4]; 2] = [[24, 53, 17, 41], [37, 11, 59, 29]];

/// Number of mixing layers applied between successive subkeys.
pub(crate) const KS_LAYERS: usize = 2;

/// Round constant `C(n)`: the SplitMix64 output function applied to `n * phi`,
/// where phi = 0x9E3779B97F4A7C15 is the 64-bit golden-ratio constant.
/// Both constants are public, widely used values (no hidden structure).
pub(crate) fn round_constant(n: u64) -> u64 {
    let mut z = n.wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
