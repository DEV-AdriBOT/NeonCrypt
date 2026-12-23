//! ML-KEM-1024 (FIPS 203).
//!
//! Secret keys are stored as their 64-byte seed (d || z), the FIPS 203
//! recommended compact form.
use crate::Error;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{DecapsulationKey, EncapsulationKey, Kem, KeyExport, KeyInit, MlKem1024};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const SEED_LEN: usize = 64;
pub const EK_LEN: usize = 1568;
pub const CT_LEN: usize = 1568;
pub const SS_LEN: usize = 32;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KemSecret {
    seed: [u8; SEED_LEN],
}

impl KemSecret {
    pub fn generate() -> Result<Self, Error> {
        let seed = crate::rand::bytes::<SEED_LEN>()?;
        Ok(KemSecret { seed })
    }
    pub fn from_seed(seed: [u8; SEED_LEN]) -> Self {
        KemSecret { seed }
    }
    pub fn seed(&self) -> [u8; SEED_LEN] {
        self.seed
    }
    fn dk(&self) -> DecapsulationKey<MlKem1024> {
        DecapsulationKey::<MlKem1024>::new(&self.seed.into())
    }
    pub fn encapsulation_key(&self) -> [u8; EK_LEN] {
        let ek = self.dk().encapsulation_key().clone();
        let bytes = ek.to_bytes();
        let mut out = [0u8; EK_LEN];
        out.copy_from_slice(&bytes);
        out
    }
    /// ML-KEM decapsulation (implicit rejection: a bad ciphertext yields a pseudorandom key,
    /// which later fails AEAD authentication).
    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; SS_LEN], Error> {
        if ct.len() != CT_LEN {
            return Err(Error::Length("ML-KEM-1024 ciphertext must be 1568 bytes"));
        }
        let ss = self
            .dk()
            .decapsulate_slice(ct)
            .map_err(|_| Error::Length("ML-KEM ciphertext"))?;
        let mut out = [0u8; SS_LEN];
        out.copy_from_slice(&ss);
        Ok(out)
    }
}

impl core::fmt::Debug for KemSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KemSecret(<redacted>)")
    }
}

/// Validate an encapsulation key (FIPS 203 modulus check) and encapsulate to it.
pub fn encapsulate(ek_bytes: &[u8]) -> Result<([u8; CT_LEN], [u8; SS_LEN]), Error> {
    if ek_bytes.len() != EK_LEN {
        return Err(Error::Length(
            "ML-KEM-1024 encapsulation key must be 1568 bytes",
        ));
    }
    let arr = ml_kem::array::Array::try_from(ek_bytes).map_err(|_| Error::Length("ek"))?;
    let ek = EncapsulationKey::<MlKem1024>::new(&arr)
        .map_err(|_| Error::InvalidKey("ML-KEM encapsulation key"))?;
    let (ct, ss) = ek.encapsulate();
    let mut c = [0u8; CT_LEN];
    c.copy_from_slice(&ct);
    let mut s = [0u8; SS_LEN];
    s.copy_from_slice(&ss);
    Ok((c, s))
}

/// Used only so `Kem` stays referenced for docs; keygen goes through seeds.
#[allow(dead_code)]
fn _assert_kem() {
    let _ = MlKem1024::generate_keypair;
}
