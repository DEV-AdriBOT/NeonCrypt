use crate::Error;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ns_core::{aead, kdf, rand};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const HEADER_FILE: &str = "keystore.json";
const RECORD_DIR: &str = "records";
const KEYRING_SERVICE: &str = "NeonSecure";
const RECORD_MAGIC: &[u8; 4] = b"NSK1";
pub const MIN_PASSPHRASE_CHARS: usize = 10;
/// Argon2id parameters for new keystores: 64 MiB, 3 passes, 1 lane.
const ARGON_M_KIB: u32 = 64 * 1024;
const ARGON_T: u32 = 3;
const ARGON_P: u32 = 1;
/// Parameters below these are refused when opening (downgrade protection).
const MIN_M_KIB: u32 = 19 * 1024;
const MIN_T: u32 = 2;

pub enum Protection<'a> {
    OsKeyring,
    Passphrase(&'a [u8]),
}

pub enum Unlock<'a> {
    /// Use whatever the keystore header says; for passphrase keystores supply it.
    Passphrase(&'a [u8]),
    OsKeyring,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    format: String,
    version: u32,
    vault_id: String,
    protection: String,
    argon2: Option<ArgonHeader>,
    wrapped_master_key: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct ArgonHeader {
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
    nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub exists: bool,
    pub protection: Option<String>,
    pub vault_id: Option<String>,
}

pub struct Keystore {
    home: PathBuf,
    vault_id: String,
    record_key: Zeroizing<[u8; 32]>,
    protection: String,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn derive_kek(pass: &[u8], a: &ArgonHeader) -> Result<Zeroizing<[u8; 32]>, Error> {
    let salt = B64
        .decode(&a.salt)
        .map_err(|_| Error::Invalid("salt".into()))?;
    if a.m_kib < MIN_M_KIB
        || a.t < MIN_T
        || a.p == 0
        || a.p > 16
        || a.m_kib > 1024 * 1024
        || a.t > 64
        || salt.len() < 16
    {
        return Err(Error::Invalid(
            "keystore KDF parameters are below the accepted minimum (possible tampering)".into(),
        ));
    }
    let params = argon2::Params::new(a.m_kib, a.t, a.p, Some(32))
        .map_err(|e| Error::Invalid(e.to_string()))?;
    let ctx = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    ctx.hash_password_into(pass, &salt, &mut *out)
        .map_err(|e| Error::Invalid(e.to_string()))?;
    Ok(out)
}

fn wrap_aad(vault_id: &str, a: &ArgonHeader) -> Vec<u8> {
    format!(
        "NeonSecure-v1 wrap|{vault_id}|{}|{}|{}|{}",
        a.m_kib, a.t, a.p, a.salt
    )
    .into_bytes()
}

fn record_key(mk: &[u8; 32], vault_id: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut k = Zeroizing::new([0u8; 32]);
    kdf::hkdf_sha512(
        vault_id.as_bytes(),
        mk,
        b"NeonSecure-v1 record key",
        &mut *k,
    )?;
    Ok(k)
}

fn secure_dir(p: &Path) -> Result<(), Error> {
    fs::create_dir_all(p)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), Error> {
    let tmp = path.with_extension(format!("tmp{}", hex(&rand::bytes::<4>()?)));
    {
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(())
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 100
        && n.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.'
        })
        && !n.starts_with('.')
}

/// Check that the OS credential store works by storing, reading and deleting a probe item.
pub fn os_keyring_probe() -> Result<(), String> {
    let id = hex(&rand::bytes::<8>().map_err(|e| e.to_string())?);
    let e =
        keyring::Entry::new(KEYRING_SERVICE, &format!("probe-{id}")).map_err(|e| e.to_string())?;
    e.set_secret(b"probe").map_err(|e| e.to_string())?;
    let got = e.get_secret().map_err(|e| e.to_string())?;
    let _ = e.delete_credential();
    if got != b"probe" {
        return Err("credential store returned different data".into());
    }
    Ok(())
}

impl Keystore {
    pub fn status(home: &Path) -> Status {
        match fs::read(home.join(HEADER_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice::<Header>(&b).ok())
        {
            Some(h) => Status {
                exists: true,
                protection: Some(h.protection),
                vault_id: Some(h.vault_id),
            },
            None => Status {
                exists: false,
                protection: None,
                vault_id: None,
            },
        }
    }

    pub fn create(home: &Path, protection: Protection) -> Result<Self, Error> {
        if home.join(HEADER_FILE).exists() {
            return Err(Error::AlreadyExists(format!(
                "keystore at {}",
                home.display()
            )));
        }
        secure_dir(home)?;
        secure_dir(&home.join(RECORD_DIR))?;
        let vault_id = hex(&rand::bytes::<16>()?);
        let mut mk = Zeroizing::new(rand::bytes::<32>()?);
        let header = match protection {
            Protection::Passphrase(pass) => {
                if pass.len() < MIN_PASSPHRASE_CHARS {
                    return Err(Error::Invalid(format!(
                        "passphrase must be at least {MIN_PASSPHRASE_CHARS} characters"
                    )));
                }
                let salt = rand::bytes::<16>()?;
                let nonce = rand::bytes::<24>()?;
                let a = ArgonHeader {
                    m_kib: ARGON_M_KIB,
                    t: ARGON_T,
                    p: ARGON_P,
                    salt: B64.encode(salt),
                    nonce: B64.encode(nonce),
                };
                let kek = derive_kek(pass, &a)?;
                let wrapped = aead::seal(&kek, &nonce, &wrap_aad(&vault_id, &a), &*mk)?;
                Header {
                    format: "neonsecure.keystore".into(),
                    version: 1,
                    vault_id: vault_id.clone(),
                    protection: "passphrase".into(),
                    argon2: Some(a),
                    wrapped_master_key: Some(B64.encode(wrapped)),
                }
            }
            Protection::OsKeyring => {
                os_keyring_probe()
                    .map_err(|e| Error::Unavailable(format!("OS credential store: {e}")))?;
                let entry = keyring::Entry::new(KEYRING_SERVICE, &vault_id)
                    .map_err(|e| Error::Unavailable(e.to_string()))?;
                entry
                    .set_secret(&*mk)
                    .map_err(|e| Error::Unavailable(format!("OS credential store: {e}")))?;
                Header {
                    format: "neonsecure.keystore".into(),
                    version: 1,
                    vault_id: vault_id.clone(),
                    protection: "os-keyring".into(),
                    argon2: None,
                    wrapped_master_key: None,
                }
            }
        };
        atomic_write(
            &home.join(HEADER_FILE),
            &serde_json::to_vec_pretty(&header).unwrap(),
        )?;
        let rk = record_key(&mk, &vault_id)?;
        mk.zeroize();
        Ok(Keystore {
            home: home.to_path_buf(),
            vault_id,
            record_key: rk,
            protection: header.protection,
        })
    }

    pub fn open(home: &Path, unlock: Unlock) -> Result<Self, Error> {
        let raw = fs::read(home.join(HEADER_FILE)).map_err(|_| {
            Error::NotFound(format!(
                "no keystore at {} (run `ns identity create`)",
                home.display()
            ))
        })?;
        let h: Header = serde_json::from_slice(&raw)
            .map_err(|e| Error::Invalid(format!("keystore header: {e}")))?;
        if h.format != "neonsecure.keystore" || h.version != 1 {
            return Err(Error::Invalid("unsupported keystore format".into()));
        }
        let mk: Zeroizing<[u8; 32]> = match (h.protection.as_str(), unlock) {
            ("passphrase", Unlock::Passphrase(pass)) => {
                let a = h
                    .argon2
                    .as_ref()
                    .ok_or_else(|| Error::Invalid("missing argon2 parameters".into()))?;
                let wrapped = B64
                    .decode(h.wrapped_master_key.as_deref().unwrap_or(""))
                    .map_err(|_| Error::Invalid("wrapped key".into()))?;
                let nonce: [u8; 24] = B64
                    .decode(&a.nonce)
                    .ok()
                    .and_then(|n| n.try_into().ok())
                    .ok_or_else(|| Error::Invalid("nonce".into()))?;
                let kek = derive_kek(pass, a)?;
                let mk = aead::open(&kek, &nonce, &wrap_aad(&h.vault_id, a), &wrapped)
                    .map_err(|_| Error::Unlock)?;
                Zeroizing::new(<[u8; 32]>::try_from(mk.as_slice()).map_err(|_| Error::Unlock)?)
            }
            ("os-keyring", Unlock::OsKeyring) => {
                let e = keyring::Entry::new(KEYRING_SERVICE, &h.vault_id)
                    .map_err(|e| Error::Unavailable(e.to_string()))?;
                let s = Zeroizing::new(
                    e.get_secret()
                        .map_err(|e| Error::Unavailable(format!("OS credential store: {e}")))?,
                );
                Zeroizing::new(<[u8; 32]>::try_from(s.as_slice()).map_err(|_| Error::Unlock)?)
            }
            ("passphrase", Unlock::OsKeyring) => {
                return Err(Error::Invalid(
                    "this keystore is passphrase-protected".into(),
                ))
            }
            ("os-keyring", Unlock::Passphrase(_)) => {
                return Err(Error::Invalid(
                    "this keystore uses the OS credential store".into(),
                ))
            }
            (other, _) => return Err(Error::Invalid(format!("unknown protection {other:?}"))),
        };
        let rk = record_key(&mk, &h.vault_id)?;
        Ok(Keystore {
            home: home.to_path_buf(),
            vault_id: h.vault_id,
            record_key: rk,
            protection: h.protection,
        })
    }

    pub fn protection(&self) -> &str {
        &self.protection
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    fn record_path(&self, name: &str) -> Result<PathBuf, Error> {
        if !valid_name(name) {
            return Err(Error::Invalid(format!("bad record name {name:?}")));
        }
        Ok(self.home.join(RECORD_DIR).join(format!("{name}.rec")))
    }

    fn aad(&self, name: &str) -> Vec<u8> {
        format!("NeonSecure-v1 record|{}|{name}", self.vault_id).into_bytes()
    }

    pub fn put(&self, name: &str, data: &[u8]) -> Result<(), Error> {
        let path = self.record_path(name)?;
        let nonce = rand::bytes::<24>()?;
        let ct = aead::seal(&self.record_key, &nonce, &self.aad(name), data)?;
        let mut out = Vec::with_capacity(4 + 24 + ct.len());
        out.extend_from_slice(RECORD_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        atomic_write(&path, &out)
    }

    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let path = self.record_path(name)?;
        let raw = match fs::read(&path) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if raw.len() < 4 + 24 + aead::TAG_LEN || &raw[..4] != RECORD_MAGIC {
            return Err(Error::Invalid(format!("record {name} is corrupt")));
        }
        let nonce: [u8; 24] = raw[4..28].try_into().unwrap();
        let pt =
            aead::open(&self.record_key, &nonce, &self.aad(name), &raw[28..]).map_err(|_| {
                Error::Invalid(format!(
                    "record {name} failed authentication (corrupt or tampered)"
                ))
            })?;
        Ok(Some(Zeroizing::new(pt)))
    }

    pub fn delete(&self, name: &str) -> Result<bool, Error> {
        match fs::remove_file(self.record_path(name)?) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Names of records starting with `prefix`.
    pub fn list(&self, prefix: &str) -> Result<Vec<String>, Error> {
        let mut v = Vec::new();
        for e in fs::read_dir(self.home.join(RECORD_DIR))? {
            let name = e?.file_name().to_string_lossy().to_string();
            if let Some(n) = name.strip_suffix(".rec") {
                if n.starts_with(prefix) {
                    v.push(n.to_string());
                }
            }
        }
        v.sort();
        Ok(v)
    }

    /// Remove the keystore's OS keyring item (for `os-keyring` stores). Records stay on disk
    /// but become permanently undecryptable.
    pub fn destroy_os_secret(&self) -> Result<(), Error> {
        if self.protection == "os-keyring" {
            let e = keyring::Entry::new(KEYRING_SERVICE, &self.vault_id)
                .map_err(|e| Error::Unavailable(e.to_string()))?;
            e.delete_credential()
                .map_err(|e| Error::Unavailable(e.to_string()))?;
        }
        Ok(())
    }
}
