//! Optional networked terminal chat.
//!
//! Transport is plain TCP carrying length-prefixed NeonSecure packets (the same
//! ciphertexts `ns encrypt` produces). The network is untrusted by design:
//! confidentiality, integrity, replay protection and peer authentication come from
//! the session, not the socket. Not provided: transport-level metadata protection
//! (IP addresses, timing and message sizes are visible), NAT traversal, relays.

use crate::cmd_messages::{encrypt_to, receive};
use crate::util::*;
use clap::Subcommand;
use ns_keystore::Vault;
use ns_protocol::packet::Packet;
use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

const MAX_FRAME: u32 = 4 * 1024 * 1024;

#[derive(Subcommand)]
pub enum ChatCmd {
    /// Wait for one peer to connect
    Listen {
        /// Address to bind, e.g. 127.0.0.1:7777
        addr: String,
        /// Contact to talk to (needed to reply on a session you initiated; optional if the peer starts it)
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        allow_unverified: bool,
    },
    /// Connect to a listening peer
    Connect {
        addr: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        allow_unverified: bool,
    },
}

fn write_frame(s: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    s.write_all(&(data.len() as u32).to_be_bytes())?;
    s.write_all(data)?;
    s.flush()
}

fn read_frame(s: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match s.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_be_bytes(len);
    if n > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut buf = vec![0u8; n as usize];
    s.read_exact(&mut buf)?;
    Ok(Some(buf))
}

pub fn run(g: &Global, c: ChatCmd) -> Res<ExitCode> {
    if g.uses_stdin_for_secret() {
        return err(
            "chat reads messages from stdin; use --passphrase-file instead of --passphrase-stdin",
        );
    }
    let ks = g.open_keystore()?;
    let (mut stream, to, allow) = match c {
        ChatCmd::Connect {
            addr,
            to,
            allow_unverified,
        } => {
            eprintln!("connecting to {addr} ...");
            (TcpStream::connect(&addr)?, Some(to), allow_unverified)
        }
        ChatCmd::Listen {
            addr,
            to,
            allow_unverified,
        } => {
            let l = TcpListener::bind(&addr)?;
            eprintln!(
                "listening on {} (plain TCP; payloads are end-to-end encrypted) ...",
                l.local_addr()?
            );
            let (s, peer) = l.accept()?;
            eprintln!("connection from {peer}");
            (s, to, allow_unverified)
        }
    };
    let vault = Vault::new(&ks);
    let me = vault.load_identity()?;
    let prekeys = vault.load_prekeys()?;
    let mut target = match &to {
        Some(t) => Some(vault.find_contact(t)?),
        None => None,
    };
    eprintln!("type messages and press Enter; Ctrl-D to quit. Unverified contacts are marked.");

    let lock = Arc::new(Mutex::new(()));
    let mut rd = stream.try_clone()?;
    let reader_lock = lock.clone();
    // Receiver runs on this thread's scope via a scoped thread so it can borrow the vault.
    std::thread::scope(|scope| -> Res<()> {
        let vault_ref = &vault;
        let me_ref = &me;
        let prekeys_ref = &prekeys;
        scope.spawn(move || loop {
            match read_frame(&mut rd) {
                Ok(Some(frame)) => {
                    let _g = reader_lock.lock().unwrap();
                    let res = std::str::from_utf8(&frame)
                        .map_err(|_| "frame is not text".to_string())
                        .and_then(|t| Packet::from_armor(t).map_err(|e| e.to_string()))
                        .and_then(|p| {
                            receive(vault_ref, me_ref, prekeys_ref, &p).map_err(|e| e.to_string())
                        });
                    match res {
                        Ok(r) => println!(
                            "<{}{}> {}",
                            r.from,
                            if r.verified { "" } else { " (unverified)" },
                            String::from_utf8_lossy(&r.plaintext)
                        ),
                        Err(e) => eprintln!("[rejected incoming packet: {e}]"),
                    }
                }
                Ok(None) => {
                    eprintln!("[peer closed the connection]");
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("[connection error: {e}]");
                    std::process::exit(1);
                }
            }
        });
        for line in std::io::stdin().lock().lines() {
            let line = line?;
            if line.is_empty() {
                continue;
            }
            let _g = lock.lock().unwrap();
            // Re-resolve the target after a peer-initiated session created the contact.
            if target.is_none() {
                if let Some(s) = vault.list_sessions()?.first() {
                    target = Some(vault.load_contact(&s.0)?);
                }
            }
            let Some(t) = &target else {
                eprintln!("[no peer yet: wait for their first message, or use --to]");
                continue;
            };
            // Refresh verification status from disk each time.
            let fresh = vault.load_contact(&t.id()).unwrap_or_else(|_| t.clone());
            match encrypt_to(&vault, &fresh, allow, line.as_bytes()) {
                Ok(p) => write_frame(&mut stream, p.to_armor().as_bytes())?,
                Err(e) => eprintln!("[not sent: {e}]"),
            }
        }
        // stdin ended: close the connection so the peer (and our reader thread) see EOF.
        let _ = stream.shutdown(std::net::Shutdown::Both);
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}
