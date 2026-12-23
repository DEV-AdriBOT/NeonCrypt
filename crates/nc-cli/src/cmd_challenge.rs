use crate::io::*;
use clap::{Args, Subcommand};
use nc_research::challenge::*;
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Subcommand)]
pub enum ChallengeCmd {
    /// Create a challenge package (shareable) and a private secret file (keep!)
    Create(CreateArgs),
    /// Show what a challenge package contains and validate it
    Inspect(InspectArgs),
    /// Creator-side: check a proposed plaintext against the private secret file
    Verify(VerifyArgs),
    /// Anyone: test a candidate key against a package's known-plaintext hint
    CheckKey(CheckKeyArgs),
    /// Creator-side: decrypt the challenge with the secret file (gives up the answer)
    Reveal(RevealArgs),
}

#[derive(Args)]
pub struct CreateArgs {
    /// Read the synthetic challenge message from this file (otherwise prompt, or read stdin if piped)
    #[arg(long)]
    message_file: Option<PathBuf>,
    /// Difficulty preset: brute-force | reduced | full
    #[arg(long, value_parser = ["brute-force", "reduced", "full"])]
    preset: Option<String>,
    /// Override round count (1-64)
    #[arg(long)]
    rounds: Option<usize>,
    /// Override: number of key bytes left hidden (1-64; the rest are revealed as a hint)
    #[arg(long)]
    hidden_key_bytes: Option<usize>,
    /// Override: number of leading plaintext bytes revealed as a hint
    #[arg(long)]
    known_plaintext_bytes: Option<usize>,
    /// Optional title stored in the public package
    #[arg(long)]
    title: Option<String>,
    /// Output package path (default: challenge-<id>.json)
    #[arg(long)]
    out: Option<PathBuf>,
    /// Output secret path (default: challenge-<id>.secret.json)
    #[arg(long)]
    secret_out: Option<PathBuf>,
    /// Do not ask for confirmation
    #[arg(long, short = 'y')]
    yes: bool,
    #[arg(long)]
    force: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct InspectArgs {
    package: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct VerifyArgs {
    /// The public challenge package
    #[arg(long)]
    package: PathBuf,
    /// The private secret file written by `challenge create`
    #[arg(long)]
    secret: PathBuf,
    /// File holding the proposed plaintext (otherwise stdin). A trailing newline is NOT ignored unless --trim.
    #[arg(long)]
    solution_file: Option<PathBuf>,
    /// Strip one trailing newline from the proposed plaintext
    #[arg(long)]
    trim: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct CheckKeyArgs {
    #[arg(long)]
    package: PathBuf,
    #[command(flatten)]
    key: KeySource,
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct RevealArgs {
    #[arg(long)]
    package: PathBuf,
    #[arg(long)]
    secret: PathBuf,
}

pub fn run(c: ChallengeCmd) -> Res<ExitCode> {
    match c {
        ChallengeCmd::Create(a) => create(a),
        ChallengeCmd::Inspect(a) => inspect(a),
        ChallengeCmd::Verify(a) => verify(a),
        ChallengeCmd::CheckKey(a) => check_key(a),
        ChallengeCmd::Reveal(a) => reveal_cmd(a),
    }
}

fn prompt(q: &str) -> Res<String> {
    eprint!("{q}");
    std::io::stderr().flush()?;
    let mut s = String::new();
    if std::io::stdin().lock().read_line(&mut s)? == 0 {
        return err("unexpected end of input");
    }
    Ok(s.trim_end_matches(['\n', '\r']).to_string())
}

fn load_package(p: &std::path::Path) -> Res<ChallengePackage> {
    let text = String::from_utf8(read_file(p)?).map_err(|_| "package is not UTF-8")?;
    Ok(ChallengePackage::from_json(&text)?)
}

fn create(a: CreateArgs) -> Res<ExitCode> {
    let interactive = std::io::stdin().is_terminal() && a.message_file.is_none();
    let message: Vec<u8> = if let Some(p) = &a.message_file {
        read_file(p)?
    } else if interactive {
        eprintln!("NeonCipher-512 challenge creator\n{}\n", crate::BANNER);
        eprintln!("Enter a SYNTHETIC message (a riddle, a phrase). Never enter anything real.");
        prompt("Message: ")?.into_bytes()
    } else {
        read_stdin()?
    };
    let message = if a.message_file.is_some() || !interactive {
        // files/pipes: drop one trailing newline so the answer is the text itself
        let mut m = message;
        if m.last() == Some(&b'\n') {
            m.pop();
            if m.last() == Some(&b'\r') {
                m.pop();
            }
        }
        m
    } else {
        message
    };
    if std::str::from_utf8(&message).is_err() {
        return err("message must be valid UTF-8 text");
    }

    let preset_name = match (&a.preset, interactive) {
        (Some(p), _) => p.clone(),
        (None, true) => {
            eprintln!("\nDifficulty:");
            eprintln!("  1) brute-force : 8 rounds, 24 key bits hidden, 16 plaintext bytes known (solvable by a script in seconds)");
            eprintln!("  2) reduced     : 4 rounds, full key hidden, 64 plaintext bytes known (a real cryptanalysis exercise)");
            eprintln!("  3) full        : 64 rounds, nothing revealed (expected to stay unsolved)");
            match prompt("Choose [1-3, default 1]: ")?.trim() {
                "" | "1" => "brute-force".into(),
                "2" => "reduced".into(),
                "3" => "full".into(),
                other => return err(format!("invalid choice {other:?}")),
            }
        }
        (None, false) => "brute-force".into(),
    };
    let mut opts = CreateOptions::preset(Preset::parse(&preset_name).ok_or("unknown preset")?);
    if let Some(r) = a.rounds {
        opts.rounds = r;
    }
    if let Some(h) = a.hidden_key_bytes {
        opts.hidden_key_bytes = h;
    }
    if let Some(k) = a.known_plaintext_bytes {
        opts.known_plaintext_bytes = k;
    }
    if opts.known_plaintext_bytes >= message.len() {
        // A hint as long as the message would give the answer away; keep half as the hint.
        let reduced = message.len() / 2;
        eprintln!(
            "note: the message is short ({} bytes); revealing only the first {reduced} byte(s) as the known-plaintext hint instead of {}.",
            message.len(),
            opts.known_plaintext_bytes
        );
        opts.known_plaintext_bytes = reduced;
    }
    opts.title = match (&a.title, interactive) {
        (Some(t), _) => Some(t.clone()),
        (None, true) => Some(prompt("Title (optional): ")?).filter(|t| !t.is_empty()),
        _ => None,
    };

    if interactive && !a.yes {
        eprintln!(
            "\nPlan: {} rounds, {} hidden key bytes, {} known plaintext bytes, {} message bytes.",
            opts.rounds,
            opts.hidden_key_bytes,
            opts.known_plaintext_bytes,
            message.len()
        );
        let ans = prompt("Create challenge? [Y/n]: ")?;
        let ans = ans.trim();
        if !(ans.is_empty() || ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes")) {
            return err("cancelled");
        }
    }

    let (pkg, secret) = nc_research::challenge::create(&message, &opts)?;
    let short = &pkg.challenge_id[..8];
    let out = a
        .out
        .unwrap_or_else(|| PathBuf::from(format!("challenge-{short}.json")));
    let sout = a
        .secret_out
        .unwrap_or_else(|| PathBuf::from(format!("challenge-{short}.secret.json")));
    write_file(&out, pkg.to_json().as_bytes(), false, a.force)?;
    write_file(&sout, secret.to_json().as_bytes(), true, a.force)?;

    if a.json {
        println!(
            "{}",
            serde_json::json!({
                "challenge_id": pkg.challenge_id,
                "package": out, "secret": sout,
                "rounds": pkg.params.rounds,
            })
        );
    } else {
        println!("Challenge {} created.", pkg.challenge_id);
        println!("  share : {}", out.display());
        println!(
            "  KEEP  : {}   (private: holds the key; never share)",
            sout.display()
        );
        println!("\nThe package contains the ciphertext and public parameters, but not the plaintext or the full key.");
        println!("Check a guess locally:\n  nc challenge verify --package {} --secret {} --solution-file guess.txt", out.display(), sout.display());
        println!("\nNote: an unsolved challenge does NOT demonstrate that NC is secure.");
    }
    Ok(ExitCode::SUCCESS)
}

fn inspect(a: InspectArgs) -> Res<ExitCode> {
    let pkg = load_package(&a.package)?;
    if a.json {
        println!("{}", pkg.to_json());
    } else {
        println!("{}", pkg.summary());
        if let Some(t) = &pkg.title {
            println!("  title: {t}");
        }
        println!(
            "  mode: {}, nonce: {}",
            pkg.params.mode, pkg.params.nonce_hex
        );
        if let Some(h) = &pkg.params.revealed_key_prefix_hex {
            println!("  revealed key prefix ({} bytes): {h}", h.len() / 2);
        }
        if let Some(k) = &pkg.params.known_plaintext_prefix {
            println!("  known plaintext at offset {}: {}", k.offset, k.hex);
        }
        println!("  ciphertext (hex): {}", pkg.ciphertext_hex);
        println!("package is valid. {}", pkg.notice);
    }
    Ok(ExitCode::SUCCESS)
}

fn load_secret(p: &std::path::Path) -> Res<ChallengeSecret> {
    let text = String::from_utf8(read_file(p)?).map_err(|_| "secret is not UTF-8")?;
    Ok(ChallengeSecret::from_json(&text)?)
}

fn verify(a: VerifyArgs) -> Res<ExitCode> {
    let pkg = load_package(&a.package)?;
    let secret = load_secret(&a.secret)?;
    let mut guess = match &a.solution_file {
        Some(p) => read_file(p)?,
        None if std::io::stdin().is_terminal() => prompt("Proposed plaintext: ")?.into_bytes(),
        None => read_stdin()?,
    };
    if a.trim && guess.last() == Some(&b'\n') {
        guess.pop();
        if guess.last() == Some(&b'\r') {
            guess.pop();
        }
    }
    let v = verify_plaintext(&pkg, &secret, &guess)?;
    let ok = v == Verdict::Correct;
    if a.json {
        println!(
            "{}",
            serde_json::json!({"challenge_id": pkg.challenge_id, "correct": ok})
        );
    } else if ok {
        println!(
            "CORRECT: the proposed plaintext solves challenge {}.",
            pkg.challenge_id
        );
    } else {
        println!("incorrect.");
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn check_key(a: CheckKeyArgs) -> Res<ExitCode> {
    let pkg = load_package(&a.package)?;
    let key = load_key(&a.key)?;
    let ok = verify_key_against_known_plaintext(&pkg, &key)? == Verdict::Correct;
    if a.json {
        println!(
            "{}",
            serde_json::json!({"key_consistent_with_known_plaintext": ok})
        );
    } else if ok {
        println!("key reproduces the known plaintext prefix.");
    } else {
        println!("key does not match.");
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn reveal_cmd(a: RevealArgs) -> Res<ExitCode> {
    let pkg = load_package(&a.package)?;
    let secret = load_secret(&a.secret)?;
    let pt = reveal(&pkg, &secret)?;
    println!("{}", String::from_utf8_lossy(&pt));
    Ok(ExitCode::SUCCESS)
}
