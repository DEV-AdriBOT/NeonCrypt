//! ASCII armor for copy/paste transport: Base64 in 64-column lines between
//! `-----BEGIN NEONSECURE <LABEL>-----` markers. Armor adds no security; it is
//! only a text container for the binary packet (which is self-authenticating).

use crate::Error;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

pub const MAX_ARMORED: usize = 4 * 1024 * 1024;

pub fn encode(label: &str, data: &[u8]) -> String {
    let b64 = STANDARD.encode(data);
    let mut s = format!("-----BEGIN NEONSECURE {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END NEONSECURE {label}-----\n"));
    s
}

/// Decode an armored block; returns (label, bytes). Rejects anything but one block.
pub fn decode(text: &str) -> Result<(String, Vec<u8>), Error> {
    if text.len() > MAX_ARMORED {
        return Err(Error::Malformed("armored input too large"));
    }
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let begin = lines.next().ok_or(Error::Malformed("empty input"))?;
    let label = begin
        .strip_prefix("-----BEGIN NEONSECURE ")
        .and_then(|r| r.strip_suffix("-----"))
        .ok_or(Error::Malformed("missing BEGIN line"))?
        .to_string();
    let end = format!("-----END NEONSECURE {label}-----");
    let mut b64 = String::new();
    let mut ended = false;
    for l in lines.by_ref() {
        if l == end {
            ended = true;
            break;
        }
        b64.push_str(l);
    }
    if !ended {
        return Err(Error::Malformed("missing END line"));
    }
    if lines.next().is_some() {
        return Err(Error::Malformed("data after END line"));
    }
    let data = STANDARD
        .decode(b64)
        .map_err(|_| Error::Malformed("invalid base64"))?;
    Ok((label, data))
}
