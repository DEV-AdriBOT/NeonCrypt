//! `ns` — NeonSecure command-line interface.

mod chat;
mod cmd_identity;
mod cmd_messages;
mod cmd_misc;
mod util;

use clap::{Parser, Subcommand};
use std::process::ExitCode;
use util::Global;

#[derive(Parser)]
#[command(
    name = "ns",
    about = "NeonSecure (NS): PQXDH + Double Ratchet messaging with X25519/ML-KEM-1024, Ed25519/ML-DSA-87, XChaCha20-Poly1305",
    after_help = "NS has not been independently audited. See SECURITY.md and docs/THREAT-MODEL.md.",
    version
)]
struct Cli {
    #[command(flatten)]
    global: Global,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print version and algorithm suite
    Version {
        #[arg(long)]
        json: bool,
    },
    /// Manage your identity and your contacts' identities
    Identity {
        #[command(subcommand)]
        action: cmd_identity::IdentityCmd,
    },
    /// Encrypt a message to a contact (starts a session if needed)
    Encrypt(cmd_messages::EncryptArgs),
    /// Decrypt a received message packet
    Decrypt(cmd_messages::DecryptArgs),
    /// Manage sessions
    Session {
        #[command(subcommand)]
        action: cmd_messages::SessionCmd,
    },
    /// Inspect keystore and key-protection backends
    Keystore {
        #[command(subcommand)]
        action: cmd_misc::KeystoreCmd,
    },
    /// Check this system: randomness, crypto self-tests, keystores, unsupported features
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Optional networked terminal chat over TCP (messages are end-to-end encrypted packets)
    Chat {
        #[command(subcommand)]
        action: chat::ChatCmd,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let g = cli.global;
    let r = match cli.command {
        Cmd::Version { json } => cmd_misc::version(json),
        Cmd::Identity { action } => cmd_identity::run(&g, action),
        Cmd::Encrypt(a) => cmd_messages::encrypt(&g, a),
        Cmd::Decrypt(a) => cmd_messages::decrypt(&g, a),
        Cmd::Session { action } => cmd_messages::session(&g, action),
        Cmd::Keystore { action } => cmd_misc::keystore(&g, action),
        Cmd::Doctor { json } => cmd_misc::doctor(&g, json),
        Cmd::Chat { action } => chat::run(&g, action),
    };
    match r {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
