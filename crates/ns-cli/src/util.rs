use clap::Args;
use ns_keystore::{default_home, Keystore, Unlock};
use std::io::{BufRead, IsTerminal, Read};
use std::path::PathBuf;
use zeroize::Zeroizing;

pub type Res<T> = Result<T, Box<dyn std::error::Error>>;
pub const MAX_INPUT: u64 = 16 * 1024 * 1024;

pub fn err<T>(s: impl Into<String>) -> Res<T> {
    Err(s.into().into())
}

/// Options shared by all commands. Secrets are never accepted as arguments.
#[derive(Args, Clone)]
pub struct Global {
    /// Keystore directory (default: platform data dir, or $NS_HOME)
    #[arg(long, global = true, value_name = "DIR")]
    pub home: Option<PathBuf>,
    /// Read the keystore passphrase from this file (first line)
    #[arg(long, global = true, value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,
    /// Read the keystore passphrase from the first line of standard input
    #[arg(long, global = true)]
    pub passphrase_stdin: bool,
}

impl Global {
    pub fn home_dir(&self) -> Res<PathBuf> {
        self.home
            .clone()
            .or_else(default_home)
            .ok_or_else(|| "cannot determine home directory; use --home".into())
    }

    pub fn passphrase(&self, prompt: &str) -> Res<Zeroizing<Vec<u8>>> {
        if self.passphrase_stdin {
            let mut l = Zeroizing::new(String::new());
            std::io::stdin().lock().read_line(&mut l)?;
            return Ok(Zeroizing::new(
                l.trim_end_matches(['\n', '\r']).as_bytes().to_vec(),
            ));
        }
        if let Some(p) = &self.passphrase_file {
            let s = Zeroizing::new(
                std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?,
            );
            let line = s.lines().next().unwrap_or("");
            return Ok(Zeroizing::new(line.as_bytes().to_vec()));
        }
        if std::io::stdin().is_terminal() {
            let p = Zeroizing::new(rpassword::prompt_password(prompt)?);
            return Ok(Zeroizing::new(p.as_bytes().to_vec()));
        }
        err("no passphrase source: use --passphrase-file, --passphrase-stdin, or run interactively")
    }

    pub fn uses_stdin_for_secret(&self) -> bool {
        self.passphrase_stdin
    }

    /// Open the keystore, asking for a passphrase only if the keystore needs one.
    pub fn open_keystore(&self) -> Res<Keystore> {
        let home = self.home_dir()?;
        let st = Keystore::status(&home);
        if !st.exists {
            return err(format!(
                "no keystore at {} — run `ns identity create` first",
                home.display()
            ));
        }
        Ok(match st.protection.as_deref() {
            Some("os-keyring") => Keystore::open(&home, Unlock::OsKeyring)?,
            _ => {
                let p = self.passphrase("Keystore passphrase: ")?;
                Keystore::open(&home, Unlock::Passphrase(&p))?
            }
        })
    }
}

pub fn read_stdin_limited() -> Res<Vec<u8>> {
    let mut v = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_INPUT + 1)
        .read_to_end(&mut v)?;
    if v.len() as u64 > MAX_INPUT {
        return err("input exceeds 16 MiB");
    }
    Ok(v)
}

pub fn read_file_limited(p: &std::path::Path) -> Res<Vec<u8>> {
    let md = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if md.len() > MAX_INPUT {
        return err(format!("{}: exceeds 16 MiB", p.display()));
    }
    Ok(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?)
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn write_out(path: &Option<PathBuf>, data: &[u8], force: bool) -> Res<()> {
    use std::io::Write;
    match path {
        Some(p) => {
            let mut o = std::fs::OpenOptions::new();
            o.write(true);
            if force {
                o.create(true).truncate(true);
            } else {
                o.create_new(true);
            }
            let mut f = o
                .open(p)
                .map_err(|e| format!("{}: {e} (use --force to overwrite)", p.display()))?;
            f.write_all(data)?;
        }
        None => std::io::stdout().write_all(data)?,
    }
    Ok(())
}

/// Read a line from the terminal (visible).
pub fn prompt(q: &str) -> Res<String> {
    use std::io::Write;
    eprint!("{q}");
    std::io::stderr().flush()?;
    let mut s = String::new();
    if std::io::stdin().lock().read_line(&mut s)? == 0 {
        return err("unexpected end of input");
    }
    Ok(s.trim_end_matches(['\n', '\r']).to_string())
}
