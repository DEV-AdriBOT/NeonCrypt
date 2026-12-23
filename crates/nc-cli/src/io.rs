//! Input/output helpers. Secrets are only ever read from a file, stdin or a
//! hidden terminal prompt — never from command-line arguments.

use clap::Args;
use nc_core::{Key, KEY_BYTES};
use nc_research::encoding::{from_hex, to_base64, to_hex};
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub type Res<T> = Result<T, Box<dyn std::error::Error>>;

pub const MAX_INPUT: u64 = 16 * 1024 * 1024;

pub fn err<T>(s: impl Into<String>) -> Res<T> {
    Err(s.into().into())
}

pub fn read_stdin() -> Res<Vec<u8>> {
    let mut v = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_INPUT + 1)
        .read_to_end(&mut v)?;
    if v.len() as u64 > MAX_INPUT {
        return err("input exceeds 16 MiB limit");
    }
    Ok(v)
}

pub fn read_file(p: &Path) -> Res<Vec<u8>> {
    let md = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if md.len() > MAX_INPUT {
        return err(format!("{}: exceeds 16 MiB limit", p.display()));
    }
    Ok(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?)
}

/// Write a file; `private` restricts it to the owner on Unix. Never overwrites unless `force`.
pub fn write_file(p: &Path, data: &[u8], private: bool, force: bool) -> Res<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true);
    if force {
        o.create(true).truncate(true);
    } else {
        o.create_new(true);
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut f = o
        .open(p)
        .map_err(|e| format!("{}: {e} (use --force to overwrite)", p.display()))?;
    f.write_all(data)?;
    Ok(())
}

/// Where a key may come from. Exactly one source is used; none is an argv secret.
#[derive(Args, Clone, Default)]
pub struct KeySource {
    /// Read the key (128 hex characters) from this file
    #[arg(long, value_name = "PATH")]
    pub key_file: Option<PathBuf>,
    /// Read the key from the first line of standard input
    #[arg(long)]
    pub key_stdin: bool,
}

pub fn parse_key_text(text: &str) -> Res<Key> {
    let b = from_hex(text.trim()).map_err(|e| format!("key is not valid hex: {e}"))?;
    if b.len() != KEY_BYTES {
        return err(format!(
            "key must be {KEY_BYTES} bytes (128 hex chars), got {}",
            b.len()
        ));
    }
    Ok(Key::from_slice(&b)?)
}

pub fn load_key(src: &KeySource) -> Res<Key> {
    if src.key_stdin {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        let k = parse_key_text(&line);
        zeroize::Zeroize::zeroize(&mut line);
        return k;
    }
    if let Some(p) = &src.key_file {
        let mut s = String::from_utf8(read_file(p)?).map_err(|_| "key file is not UTF-8 text")?;
        let k = parse_key_text(&s);
        zeroize::Zeroize::zeroize(&mut s);
        return k;
    }
    if std::io::stdin().is_terminal() {
        let mut s = rpassword::prompt_password("Key (128 hex chars, hidden): ")?;
        let k = parse_key_text(&s);
        zeroize::Zeroize::zeroize(&mut s);
        return k;
    }
    err("no key source: use --key-file, --key-stdin, or run interactively")
}

#[derive(Args)]
pub struct KeygenArgs {
    /// Write the key to this file (mode 0600 on Unix); refuses to overwrite
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Print the key to standard output (it will be visible in your terminal)
    #[arg(long)]
    pub stdout: bool,
    /// Overwrite --out if it exists
    #[arg(long)]
    pub force: bool,
    /// Key encoding
    #[arg(long, value_parser = ["hex", "base64"], default_value = "hex")]
    pub format: String,
    /// JSON output
    #[arg(long)]
    pub json: bool,
}

pub fn keygen(a: KeygenArgs) -> Res<ExitCode> {
    if a.out.is_none() && !a.stdout {
        return err("refusing to print a key by default: pass --out PATH or --stdout");
    }
    if a.format == "base64" && a.out.is_some() {
        return err(
            "key files must be hex (that is what --key-file reads); use --stdout for base64",
        );
    }
    let key = Key::generate()?;
    let text = if a.format == "hex" {
        to_hex(key.as_bytes())
    } else {
        to_base64(key.as_bytes())
    };
    if let Some(p) = &a.out {
        write_file(p, format!("{text}\n").as_bytes(), true, a.force)?;
        eprintln!(
            "key written to {} (test key; NC is experimental)",
            p.display()
        );
    }
    if a.stdout {
        if a.json {
            println!(
                "{}",
                serde_json::json!({"cipher":"NeonCipher-512","format":a.format,"key":text})
            );
        } else {
            println!("{text}");
        }
    }
    Ok(ExitCode::SUCCESS)
}
