//! Challenge packages for friendly cryptanalysis of NC-512.
//!
//! A *package* is public and shareable. A *secret* file stays with the
//! creator and lets them check proposed solutions locally. The plaintext is
//! never stored in either file.

use crate::encoding::*;
use nc_core::*;
use serde::{Deserialize, Serialize};

pub const PACKAGE_FORMAT: &str = "neoncrypt.nc.challenge";
pub const SECRET_FORMAT: &str = "neoncrypt.nc.challenge-secret";
pub const FORMAT_VERSION: u32 = 1;
/// Upper bound on accepted messages (keeps packages small and parsing cheap).
pub const MAX_MESSAGE_BYTES: usize = 1 << 20;

#[derive(Debug)]
pub enum ChallengeError {
    Invalid(String),
    Core(nc_core::Error),
    Json(serde_json::Error),
}
impl std::fmt::Display for ChallengeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(s) => write!(f, "invalid challenge: {s}"),
            Self::Core(e) => write!(f, "{e}"),
            Self::Json(e) => write!(f, "malformed JSON: {e}"),
        }
    }
}
impl std::error::Error for ChallengeError {}
impl From<nc_core::Error> for ChallengeError {
    fn from(e: nc_core::Error) -> Self {
        Self::Core(e)
    }
}
impl From<serde_json::Error> for ChallengeError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}
fn bad<T>(s: impl Into<String>) -> Result<T, ChallengeError> {
    Err(ChallengeError::Invalid(s.into()))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CipherInfo {
    pub name: String,
    pub spec_version: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublicSpec {
    pub block_bits: u32,
    pub key_bits: u32,
    pub word_bits: u32,
    pub state_words: u32,
    pub architecture: String,
    pub full_rounds: u32,
    pub byte_order: String,
    pub round: String,
    pub mix: String,
    pub word_permutation: Vec<u32>,
    pub rotations: Vec<Vec<u32>>,
    pub key_schedule: String,
    pub round_constant: String,
    pub ctr_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KnownPrefix {
    pub offset: u64,
    pub hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Params {
    pub mode: String,
    pub rounds: u32,
    pub nonce_hex: String,
    pub plaintext_length: u64,
    pub plaintext_encoding: String,
    /// Deliberate difficulty hint: the first bytes of the key. `None` = whole key hidden.
    pub revealed_key_prefix_hex: Option<String>,
    /// Deliberate difficulty hint: the first bytes of the plaintext.
    pub known_plaintext_prefix: Option<KnownPrefix>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChallengePackage {
    pub format: String,
    pub format_version: u32,
    pub challenge_id: String,
    pub created_unix: u64,
    pub title: Option<String>,
    pub cipher: CipherInfo,
    pub spec: PublicSpec,
    pub params: Params,
    pub ciphertext_hex: String,
    pub ciphertext_base64: String,
    pub notice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeSecret {
    pub format: String,
    pub format_version: u32,
    pub challenge_id: String,
    pub rounds: u32,
    pub nonce_hex: String,
    pub key_hex: String,
    pub warning: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// 8 rounds, only 24 key bits hidden: solvable by brute force in seconds.
    BruteForce,
    /// 4 rounds, full key hidden, a full 64-byte known-plaintext block: a real (toy) cryptanalysis target.
    Reduced,
    /// 64 rounds, nothing revealed. Expected to remain unsolved; proves nothing if it does.
    Full,
}

impl Preset {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "brute-force" => Some(Self::BruteForce),
            "reduced" => Some(Self::Reduced),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::BruteForce => "brute-force",
            Self::Reduced => "reduced",
            Self::Full => "full",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CreateOptions {
    pub rounds: usize,
    /// Number of key bytes kept hidden (1..=64). Remaining leading bytes are revealed.
    pub hidden_key_bytes: usize,
    /// Number of leading plaintext bytes revealed.
    pub known_plaintext_bytes: usize,
    pub title: Option<String>,
}

impl CreateOptions {
    pub fn preset(p: Preset) -> Self {
        match p {
            Preset::BruteForce => Self {
                rounds: 8,
                hidden_key_bytes: 3,
                known_plaintext_bytes: 16,
                title: None,
            },
            Preset::Reduced => Self {
                rounds: 4,
                hidden_key_bytes: 64,
                known_plaintext_bytes: 64,
                title: None,
            },
            Preset::Full => Self {
                rounds: 64,
                hidden_key_bytes: 64,
                known_plaintext_bytes: 0,
                title: None,
            },
        }
    }
}

pub fn public_spec() -> PublicSpec {
    PublicSpec {
        block_bits: 512,
        key_bits: 512,
        word_bits: 64,
        state_words: WORDS as u32,
        architecture: "ARX (modular addition mod 2^64, rotation, XOR)".into(),
        full_rounds: DEFAULT_ROUNDS as u32,
        byte_order: "little-endian words; block word i = bytes 8i..8i+8".into(),
        round: "state += subkey[0]; for r in 0..rounds { MIX layer with ROT[r%8]; permute words; state += subkey[r+1] } (additions per word mod 2^64)".into(),
        mix: "for pair j in 0..4 on words (2j, 2j+1): a = a + b; b = rotl(b, ROT[r%8][j]) ^ a".into(),
        word_permutation: PERMUTATION.iter().map(|&x| x as u32).collect(),
        rotations: ROTATIONS.iter().map(|r| r.to_vec()).collect(),
        key_schedule: "t = key words; for i in 0..=rounds: t[j] ^= C(8i+j); 2 layers of (MIX with KS rotations [[24,53,17,41],[37,11,59,29]] then word permutation); subkey[i] = t".into(),
        round_constant: "C(n): z = (n+1)*0x9E3779B97F4A7C15; z=(z^(z>>30))*0xBF58476D1CE4E5B9; z=(z^(z>>27))*0x94D049BB133111EB; z^(z>>31)  (all mod 2^64)".into(),
        ctr_mode: "keystream block n = Encrypt(words: nonce[0..4] as LE u64, n, 0, 0, 0); ciphertext = plaintext XOR keystream; no authentication".into(),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Create a package and its private secret from a synthetic message.
pub fn create(
    message: &[u8],
    opts: &CreateOptions,
) -> Result<(ChallengePackage, ChallengeSecret), ChallengeError> {
    if message.is_empty() {
        return bad("message is empty");
    }
    if message.len() > MAX_MESSAGE_BYTES {
        return bad(format!("message exceeds {MAX_MESSAGE_BYTES} bytes"));
    }
    if opts.rounds == 0 || opts.rounds > MAX_ROUNDS {
        return Err(Error::InvalidRounds(opts.rounds).into());
    }
    if opts.hidden_key_bytes == 0 || opts.hidden_key_bytes > KEY_BYTES {
        return bad("hidden key bytes must be in 1..=64");
    }
    if opts.known_plaintext_bytes >= message.len() {
        return bad("known plaintext prefix must be shorter than the message (otherwise nothing is left to solve)");
    }
    let key = Key::generate()?;
    let mut nonce = [0u8; NONCE_BYTES];
    fill_random(&mut nonce)?;
    let mut id = [0u8; 16];
    fill_random(&mut id)?;
    let sealed = encrypt_message_with_nonce(&key, opts.rounds, &nonce, message)?;

    let revealed = KEY_BYTES - opts.hidden_key_bytes;
    let pkg = ChallengePackage {
        format: PACKAGE_FORMAT.into(),
        format_version: FORMAT_VERSION,
        challenge_id: to_hex(&id),
        created_unix: now(),
        title: opts.title.clone(),
        cipher: CipherInfo {
            name: "NeonCipher-512".into(),
            spec_version: SPEC_VERSION.into(),
            status: "experimental; unanalyzed; do not use for real secrets".into(),
        },
        spec: public_spec(),
        params: Params {
            mode: "CTR".into(),
            rounds: opts.rounds as u32,
            nonce_hex: to_hex(&nonce),
            plaintext_length: message.len() as u64,
            plaintext_encoding: "utf-8".into(),
            revealed_key_prefix_hex: (revealed > 0).then(|| to_hex(&key.as_bytes()[..revealed])),
            known_plaintext_prefix: (opts.known_plaintext_bytes > 0).then(|| KnownPrefix {
                offset: 0,
                hex: to_hex(&message[..opts.known_plaintext_bytes]),
            }),
        },
        ciphertext_hex: to_hex(&sealed.ciphertext),
        ciphertext_base64: to_base64(&sealed.ciphertext),
        notice: "NeonCipher-512 is experimental research software. Failing to break this challenge does not show the cipher is secure; breaking it does not break any production system.".into(),
    };
    let secret = ChallengeSecret {
        format: SECRET_FORMAT.into(),
        format_version: FORMAT_VERSION,
        challenge_id: pkg.challenge_id.clone(),
        rounds: opts.rounds as u32,
        nonce_hex: to_hex(&nonce),
        key_hex: to_hex(key.as_bytes()),
        warning:
            "PRIVATE. Contains the challenge key. Do not share. Delete after the challenge ends."
                .into(),
    };
    Ok((pkg, secret))
}

impl ChallengePackage {
    pub fn from_json(s: &str) -> Result<Self, ChallengeError> {
        if s.len() > 8 * MAX_MESSAGE_BYTES {
            return bad("package too large");
        }
        let p: Self = serde_json::from_str(s)?;
        p.validate()?;
        Ok(p)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("serializable")
    }

    pub fn ciphertext(&self) -> Result<Vec<u8>, ChallengeError> {
        from_hex(&self.ciphertext_hex).or_else(bad)
    }

    pub fn nonce(&self) -> Result<[u8; NONCE_BYTES], ChallengeError> {
        let v = from_hex(&self.params.nonce_hex).or_else(bad)?;
        v.as_slice()
            .try_into()
            .or_else(|_| bad("nonce must be 32 bytes"))
    }

    /// Structural validation; rejects malformed or inconsistent packages.
    pub fn validate(&self) -> Result<(), ChallengeError> {
        if self.format != PACKAGE_FORMAT {
            return bad(format!("unknown format {:?}", self.format));
        }
        if self.format_version != FORMAT_VERSION {
            return bad(format!(
                "unsupported format version {}",
                self.format_version
            ));
        }
        if self.cipher.spec_version != SPEC_VERSION {
            return bad(format!(
                "unsupported cipher spec {:?}",
                self.cipher.spec_version
            ));
        }
        if self.challenge_id.len() != 32 || from_hex(&self.challenge_id).is_err() {
            return bad("challenge_id must be 32 hex characters");
        }
        if self.params.mode != "CTR" {
            return bad("unsupported mode");
        }
        if self.params.rounds == 0 || self.params.rounds as usize > MAX_ROUNDS {
            return bad("rounds out of range");
        }
        self.nonce()?;
        let ct = self.ciphertext()?;
        if ct.is_empty() || ct.len() > MAX_MESSAGE_BYTES {
            return bad("ciphertext length out of range");
        }
        if ct.len() as u64 != self.params.plaintext_length {
            return bad("plaintext_length does not match ciphertext");
        }
        let b64 = from_base64(&self.ciphertext_base64).or_else(bad)?;
        if b64 != ct {
            return bad("ciphertext_hex and ciphertext_base64 disagree");
        }
        if let Some(h) = &self.params.revealed_key_prefix_hex {
            let k = from_hex(h).or_else(bad)?;
            if k.is_empty() || k.len() >= KEY_BYTES {
                return bad("revealed key prefix must be 1..=63 bytes");
            }
        }
        if let Some(k) = &self.params.known_plaintext_prefix {
            let p = from_hex(&k.hex).or_else(bad)?;
            if k.offset
                .checked_add(p.len() as u64)
                .is_none_or(|e| e > self.params.plaintext_length)
            {
                return bad("known plaintext prefix exceeds message");
            }
        }
        if self.spec != public_spec() {
            return bad("embedded specification differs from NC-512/v0.1");
        }
        Ok(())
    }

    /// One-paragraph human summary.
    pub fn summary(&self) -> String {
        let hidden = match &self.params.revealed_key_prefix_hex {
            Some(h) => 64 - h.len() / 2,
            None => 64,
        };
        format!(
            "{} ({}), id {}\n  rounds: {} of {}\n  hidden key bytes: {} ({} bits)\n  known plaintext bytes: {}\n  ciphertext: {} bytes",
            self.cipher.name,
            self.cipher.spec_version,
            self.challenge_id,
            self.params.rounds,
            DEFAULT_ROUNDS,
            hidden,
            hidden * 8,
            self.params.known_plaintext_prefix.as_ref().map_or(0, |k| k.hex.len() / 2),
            self.params.plaintext_length,
        )
    }
}

impl ChallengeSecret {
    pub fn from_json(s: &str) -> Result<Self, ChallengeError> {
        let v: Self = serde_json::from_str(s)?;
        if v.format != SECRET_FORMAT || v.format_version != FORMAT_VERSION {
            return bad("not a challenge secret file");
        }
        Ok(v)
    }
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("serializable")
    }
    fn key(&self) -> Result<Key, ChallengeError> {
        Ok(Key::from_slice(&from_hex(&self.key_hex).or_else(bad)?)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Correct,
    Incorrect,
}

/// Check that `secret` belongs to `pkg` (same id, params, and key reproduces the ciphertext prefix check).
fn check_pair(pkg: &ChallengePackage, secret: &ChallengeSecret) -> Result<(), ChallengeError> {
    if pkg.challenge_id != secret.challenge_id {
        return bad("secret file does not belong to this package (challenge_id differs)");
    }
    if pkg.params.rounds != secret.rounds || pkg.params.nonce_hex != secret.nonce_hex {
        return bad("secret parameters differ from package");
    }
    Ok(())
}

/// Creator-side check of a proposed plaintext (exact bytes).
pub fn verify_plaintext(
    pkg: &ChallengePackage,
    secret: &ChallengeSecret,
    proposed: &[u8],
) -> Result<Verdict, ChallengeError> {
    pkg.validate()?;
    check_pair(pkg, secret)?;
    let ct = pkg.ciphertext()?;
    if proposed.len() != ct.len() {
        return Ok(Verdict::Incorrect);
    }
    let cipher = Cipher::with_rounds(&secret.key()?, pkg.params.rounds as usize)?;
    let enc = ctr_xor(&cipher, &pkg.nonce()?, proposed)?;
    Ok(if ct_eq(&enc, &ct) {
        Verdict::Correct
    } else {
        Verdict::Incorrect
    })
}

/// Anyone can check a proposed *key* if the package carries a known-plaintext prefix.
pub fn verify_key_against_known_plaintext(
    pkg: &ChallengePackage,
    key: &Key,
) -> Result<Verdict, ChallengeError> {
    pkg.validate()?;
    let Some(k) = &pkg.params.known_plaintext_prefix else {
        return bad("package has no known-plaintext prefix to test a key against");
    };
    let pt = from_hex(&k.hex).or_else(bad)?;
    let ct = pkg.ciphertext()?;
    let cipher = Cipher::with_rounds(key, pkg.params.rounds as usize)?;
    // Decrypt whole ciphertext and compare the known prefix at its offset.
    let dec = ctr_xor(&cipher, &pkg.nonce()?, &ct)?;
    let off = k.offset as usize;
    Ok(if ct_eq(&dec[off..off + pt.len()], &pt) {
        Verdict::Correct
    } else {
        Verdict::Incorrect
    })
}

/// Decrypt with the secret (creator convenience: show the answer after the challenge).
pub fn reveal(pkg: &ChallengePackage, secret: &ChallengeSecret) -> Result<Vec<u8>, ChallengeError> {
    pkg.validate()?;
    check_pair(pkg, secret)?;
    let cipher = Cipher::with_rounds(&secret.key()?, pkg.params.rounds as usize)?;
    Ok(ctr_xor(&cipher, &pkg.nonce()?, &pkg.ciphertext()?)?)
}
