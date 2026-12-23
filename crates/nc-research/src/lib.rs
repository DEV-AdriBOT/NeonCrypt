//! Research tooling for NeonCipher-512.
//!
//! Three kinds of evidence are produced here and **must not be conflated**:
//!
//! 1. *Correctness tests* (`vectors`, round-trips): the implementation does
//!    what the specification says.
//! 2. *Statistical measurements* (`avalanche`, `stats`): the output looks
//!    random in specific, narrow ways. Passing them is necessary for a good
//!    cipher but says almost nothing about security.
//! 3. *Cryptanalysis*: attacks, bounds, proofs. **None has been performed on
//!    NC.** This crate contains no such analysis.

pub mod avalanche;
pub mod bench;
pub mod challenge;
pub mod encoding;
pub mod rng;
pub mod stats;
pub mod vectors;
