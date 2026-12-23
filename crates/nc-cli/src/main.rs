//! `nc` — NeonCipher-512 command-line interface.
//!
//! EXPERIMENTAL. Never use for real secrets.

mod cmd_challenge;
mod cmd_research;
mod io;

use clap::{Parser, Subcommand};
use std::process::ExitCode;

pub const BANNER: &str =
    "NeonCipher-512 is EXPERIMENTAL and unanalyzed. Do not use it to protect real information.";

#[derive(Parser)]
#[command(name = "nc", about = "NeonCipher-512 (NC): experimental cipher for research and challenges", after_help = BANNER, version)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print version and cipher parameters
    Version {
        #[arg(long)]
        json: bool,
    },
    /// Generate a random 512-bit test key (never printed unless you ask; use --out or --stdout)
    Keygen(io::KeygenArgs),
    /// Encrypt non-sensitive test data (CTR message mode, or one raw block with --block)
    Encrypt(cmd_research::CryptArgs),
    /// Decrypt data produced by `nc encrypt`
    Decrypt(cmd_research::CryptArgs),
    /// Create, inspect and verify cryptanalysis challenges
    Challenge {
        #[command(subcommand)]
        action: cmd_challenge::ChallengeCmd,
    },
    /// Run built-in correctness and statistical self-tests
    Test(cmd_research::TestArgs),
    /// Throughput comparison against AES-256 and ChaCha20
    Benchmark(cmd_research::BenchArgs),
    /// Measure avalanche / key sensitivity per round
    Avalanche(cmd_research::AvalancheArgs),
    /// Print or verify deterministic test vectors
    Vectors(cmd_research::VectorsArgs),
    /// Show internal state after every round for synthetic data
    Inspect(cmd_research::InspectArgs),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let r = match cli.command {
        Cmd::Version { json } => cmd_research::version(json),
        Cmd::Keygen(a) => io::keygen(a),
        Cmd::Encrypt(a) => cmd_research::encrypt(a),
        Cmd::Decrypt(a) => cmd_research::decrypt(a),
        Cmd::Challenge { action } => cmd_challenge::run(action),
        Cmd::Test(a) => cmd_research::test(a),
        Cmd::Benchmark(a) => cmd_research::benchmark(a),
        Cmd::Avalanche(a) => cmd_research::avalanche(a),
        Cmd::Vectors(a) => cmd_research::vectors(a),
        Cmd::Inspect(a) => cmd_research::inspect(a),
    };
    match r {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
