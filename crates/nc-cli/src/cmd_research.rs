use crate::io::*;
use clap::Args;
use nc_core::*;
use nc_research::{avalanche, bench, challenge, encoding::*, stats, vectors};
use serde::{Deserialize, Serialize};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

pub fn version(json: bool) -> Res<ExitCode> {
    if json {
        println!(
            "{}",
            serde_json::json!({
                "tool": "nc", "tool_version": env!("CARGO_PKG_VERSION"),
                "cipher": "NeonCipher-512", "spec": SPEC_VERSION,
                "block_bits": 512, "key_bits": 512, "rounds": DEFAULT_ROUNDS,
                "status": "experimental"
            })
        );
    } else {
        println!("nc {} — NeonCipher-512 ({SPEC_VERSION}): 512-bit block, 512-bit key, {DEFAULT_ROUNDS} ARX rounds", env!("CARGO_PKG_VERSION"));
        println!("{}", crate::BANNER);
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Args)]
pub struct CryptArgs {
    #[command(flatten)]
    key: KeySource,
    /// Input file (default: stdin if piped, else prompt)
    #[arg(long = "in", value_name = "PATH")]
    input: Option<PathBuf>,
    /// Output file (default: stdout)
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,
    /// Ciphertext encoding in the envelope (encrypt only)
    #[arg(long, value_parser = ["hex", "base64"], default_value = "hex")]
    format: String,
    /// Rounds (1-64; reduced rounds are for research only). Decrypt reads this from the envelope.
    #[arg(long, default_value_t = DEFAULT_ROUNDS)]
    rounds: usize,
    /// Single raw 64-byte block (input is 128 hex chars, output hex) instead of CTR message mode
    #[arg(long)]
    block: bool,
    /// Print the envelope as compact JSON (default is pretty JSON)
    #[arg(long)]
    json: bool,
    #[arg(long)]
    force: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: String,
    spec: String,
    mode: String,
    rounds: u32,
    nonce_hex: String,
    ciphertext_encoding: String,
    ciphertext: String,
    warning: String,
}

fn get_input(a: &CryptArgs) -> Res<Vec<u8>> {
    if let Some(p) = &a.input {
        return read_file(p);
    }
    if a.key.key_stdin {
        return err("--key-stdin uses stdin; give the data with --in PATH");
    }
    if std::io::stdin().is_terminal() {
        eprintln!("{}", crate::BANNER);
        eprint!("Input (single line): ");
        let mut s = String::new();
        std::io::stdin().read_line(&mut s)?;
        return Ok(s.trim_end_matches(['\n', '\r']).as_bytes().to_vec());
    }
    read_stdin()
}

fn emit(a: &CryptArgs, data: &[u8]) -> Res<()> {
    match &a.out {
        Some(p) => write_file(p, data, false, a.force),
        None => {
            use std::io::Write;
            std::io::stdout().write_all(data)?;
            Ok(())
        }
    }
}

pub fn encrypt(a: CryptArgs) -> Res<ExitCode> {
    let key = load_key(&a.key)?;
    let input = get_input(&a)?;
    if a.block {
        let b = from_hex(std::str::from_utf8(&input)?.trim())?;
        let block: [u8; BLOCK_BYTES] = b
            .as_slice()
            .try_into()
            .map_err(|_| "block must be 64 bytes (128 hex chars)")?;
        let ct = Cipher::with_rounds(&key, a.rounds)?.encrypt_block(&block);
        emit(&a, format!("{}\n", to_hex(&ct)).as_bytes())?;
        return Ok(ExitCode::SUCCESS);
    }
    let sealed = encrypt_message(&key, a.rounds, &input)?;
    let env = Envelope {
        format: "neoncrypt.nc.message".into(),
        spec: SPEC_VERSION.into(),
        mode: "CTR".into(),
        rounds: a.rounds as u32,
        nonce_hex: to_hex(&sealed.nonce),
        ciphertext_encoding: a.format.clone(),
        ciphertext: if a.format == "hex" {
            to_hex(&sealed.ciphertext)
        } else {
            to_base64(&sealed.ciphertext)
        },
        warning: "NC is experimental and unauthenticated. Not for real data.".into(),
    };
    let text = if a.json {
        serde_json::to_string(&env)?
    } else {
        serde_json::to_string_pretty(&env)?
    };
    emit(&a, format!("{text}\n").as_bytes())?;
    Ok(ExitCode::SUCCESS)
}

pub fn decrypt(a: CryptArgs) -> Res<ExitCode> {
    let key = load_key(&a.key)?;
    let input = get_input(&a)?;
    if a.block {
        let b = from_hex(std::str::from_utf8(&input)?.trim())?;
        let block: [u8; BLOCK_BYTES] = b
            .as_slice()
            .try_into()
            .map_err(|_| "block must be 64 bytes (128 hex chars)")?;
        let pt = Cipher::with_rounds(&key, a.rounds)?.decrypt_block(&block);
        emit(&a, format!("{}\n", to_hex(&pt)).as_bytes())?;
        return Ok(ExitCode::SUCCESS);
    }
    let env: Envelope =
        serde_json::from_slice(&input).map_err(|e| format!("malformed envelope: {e}"))?;
    if env.format != "neoncrypt.nc.message" || env.spec != SPEC_VERSION || env.mode != "CTR" {
        return err("unsupported envelope (format/spec/mode mismatch)");
    }
    let ct = match env.ciphertext_encoding.as_str() {
        "hex" => from_hex(&env.ciphertext)?,
        "base64" => from_base64(&env.ciphertext)?,
        o => return err(format!("unknown ciphertext encoding {o:?}")),
    };
    let nonce: [u8; NONCE_BYTES] = from_hex(&env.nonce_hex)?
        .as_slice()
        .try_into()
        .map_err(|_| "nonce must be 32 bytes")?;
    let pt = decrypt_message(
        &key,
        env.rounds as usize,
        &Sealed {
            nonce,
            ciphertext: ct,
        },
    )?;
    emit(&a, &pt)?;
    eprintln!("(NC has no authentication: a wrong key or modified ciphertext yields garbage, not an error.)");
    Ok(ExitCode::SUCCESS)
}

#[derive(Args)]
pub struct TestArgs {
    /// Seed for the deterministic statistical experiments
    #[arg(long, default_value_t = 1)]
    seed: u64,
    #[arg(long)]
    json: bool,
}

pub fn test(a: TestArgs) -> Res<ExitCode> {
    let mut results: Vec<(&str, String, bool)> = Vec::new();
    let mut add = |kind: &'static str, name: String, ok: bool| results.push((kind, name, ok));

    // --- correctness ---
    for v in vectors::verify() {
        add(
            "correctness",
            format!("vector {}", v.name),
            v.encrypt_ok && v.decrypt_ok,
        );
    }
    let mut rng = nc_research::rng::DetRng::new(a.seed);
    let mut rt_ok = true;
    for rounds in 1..=MAX_ROUNDS {
        let key = Key::from_bytes(rng.block());
        let c = Cipher::with_rounds(&key, rounds)?;
        let b = rng.block();
        rt_ok &= c.decrypt_block(&c.encrypt_block(&b)) == b;
    }
    add(
        "correctness",
        "block round-trip, rounds 1..=64".into(),
        rt_ok,
    );
    let mut ctr_ok = true;
    for len in [0usize, 1, 63, 64, 65, 200] {
        let mut pt = vec![0u8; len];
        rng.fill(&mut pt);
        let key = Key::generate()?;
        let s = encrypt_message(&key, 64, &pt)?;
        ctr_ok &= decrypt_message(&key, 64, &s)? == pt;
    }
    add(
        "correctness",
        "CTR round-trip, boundary lengths".into(),
        ctr_ok,
    );
    let mut copts = challenge::CreateOptions::preset(challenge::Preset::Reduced);
    copts.known_plaintext_bytes = 8;
    let (pkg, sec) = challenge::create(b"synthetic self-test", &copts)?;
    let ok = challenge::verify_plaintext(&pkg, &sec, b"synthetic self-test")?
        == challenge::Verdict::Correct
        && challenge::verify_plaintext(&pkg, &sec, b"synthetic self-tesT")?
            == challenge::Verdict::Incorrect;
    add("correctness", "challenge create/verify".into(), ok);
    let mut bad_json = pkg.to_json();
    bad_json = bad_json.replace("\"rounds\": 4", "\"rounds\": 400");
    add(
        "correctness",
        "malformed challenge rejected".into(),
        challenge::ChallengePackage::from_json(&bad_json).is_err(),
    );

    // --- statistical (measurements; not security evidence) ---
    let av = avalanche::measure(avalanche::Target::Plaintext, 16, 8, a.seed)?;
    let r_full = av.first_round_within(0.01);
    let last = av.per_round.last().unwrap();
    add("statistical", format!("plaintext avalanche @16 rounds: mean flip {:.4} (first round within 0.01 of 0.5: {:?})", last.mean_flip_fraction, r_full),
        (last.mean_flip_fraction - 0.5).abs() < 0.01);
    let ks = stats::keystream(&Key::generate()?, 64, &[0u8; NONCE_BYTES], 1 << 20);
    for s in stats::battery(&ks) {
        add(
            "statistical",
            format!("keystream {} ({})", s.name, s.detail),
            s.passed,
        );
    }

    let failed = results.iter().filter(|r| !r.2).count();
    if a.json {
        let items: Vec<_> = results
            .iter()
            .map(|(k, n, ok)| serde_json::json!({"kind": k, "name": n, "passed": ok}))
            .collect();
        println!(
            "{}",
            serde_json::json!({"results": items, "failed": failed,
            "cryptanalysis": "not performed: no security claim is made"})
        );
    } else {
        for (k, n, ok) in &results {
            println!("[{}] {:<11} {n}", if *ok { "PASS" } else { "FAIL" }, k);
        }
        println!("[----] cryptanalysis  NOT PERFORMED. Passing the tests above says nothing about security.");
        println!("{} checks, {} failed", results.len(), failed);
    }
    Ok(if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

#[derive(Args)]
pub struct BenchArgs {
    /// Seconds per algorithm
    #[arg(long, default_value_t = 1.0)]
    seconds: f64,
    /// Buffer size in KiB
    #[arg(long, default_value_t = 64)]
    buffer_kib: usize,
    #[arg(long)]
    json: bool,
}

pub fn benchmark(a: BenchArgs) -> Res<ExitCode> {
    if !(0.05..=60.0).contains(&a.seconds) {
        return err("--seconds must be in 0.05..=60");
    }
    if cfg!(debug_assertions) {
        eprintln!("warning: debug build; numbers are meaningless. Use `cargo run --release`.");
    }
    let r = bench::run_all(Duration::from_secs_f64(a.seconds), a.buffer_kib * 1024);
    if a.json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        println!("{:<22} {:>10}  mode", "algorithm", "MiB/s");
        for b in &r {
            println!("{:<22} {:>10.1}  {}", b.name, b.mib_per_s, b.mode);
        }
        println!("\nMeasurement on this machine only; speed is unrelated to security. AES-256 here is 16-byte blocks (ECB-style loop) to time the raw block function.");
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Args)]
pub struct AvalancheArgs {
    /// plaintext | key
    #[arg(long, value_parser = ["plaintext", "key"], default_value = "plaintext")]
    target: String,
    #[arg(long, default_value_t = DEFAULT_ROUNDS)]
    rounds: usize,
    /// Random (key, block) samples; each flips all 512 input bits one at a time
    #[arg(long, default_value_t = 32)]
    trials: usize,
    #[arg(long, default_value_t = 1)]
    seed: u64,
    #[arg(long)]
    json: bool,
}

pub fn avalanche(a: AvalancheArgs) -> Res<ExitCode> {
    let t = if a.target == "key" {
        avalanche::Target::Key
    } else {
        avalanche::Target::Plaintext
    };
    let r = avalanche::measure(t, a.rounds, a.trials, a.seed)?;
    if a.json {
        println!("{}", serde_json::to_string_pretty(&r)?);
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "{} avalanche: {} samples x 512 input bits, seed {}, noise sigma/cell {:.4}",
        r.target, r.trials_per_input_bit, r.seed, r.per_cell_noise_sigma
    );
    println!(
        "{:>5} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "round", "mean", "min-bit", "max-bit", "SAC max", "SAC rms"
    );
    for s in &r.per_round {
        println!(
            "{:>5} {:>10.4} {:>10.4} {:>10.4} {:>10.4} {:>10.4}",
            s.round,
            s.mean_flip_fraction,
            s.min_input_bit_mean,
            s.max_input_bit_mean,
            s.sac_max_abs_deviation,
            s.sac_rms_deviation
        );
    }
    println!(
        "first round with mean within 0.01 of 0.5: {:?}",
        r.first_round_within(0.01)
    );
    println!("{}", r.note);
    Ok(ExitCode::SUCCESS)
}

#[derive(Args)]
pub struct VectorsArgs {
    /// Verify against the frozen expected values (exit 1 on mismatch)
    #[arg(long)]
    verify: bool,
    #[arg(long)]
    json: bool,
}

pub fn vectors(a: VectorsArgs) -> Res<ExitCode> {
    if a.verify {
        let res = vectors::verify();
        let bad = res
            .iter()
            .filter(|r| !(r.encrypt_ok && r.decrypt_ok))
            .count();
        if a.json {
            println!("{}", serde_json::to_string_pretty(&res)?);
        } else {
            for r in &res {
                println!(
                    "[{}] {}",
                    if r.encrypt_ok && r.decrypt_ok {
                        "PASS"
                    } else {
                        "FAIL"
                    },
                    r.name
                );
            }
        }
        return Ok(if bad == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        });
    }
    let v = vectors::compute();
    if a.json {
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else {
        for x in v {
            println!(
                "# {} ({} rounds)\nkey        {}\nplaintext  {}\nciphertext {}\n",
                x.name, x.rounds, x.key_hex, x.plaintext_hex, x.ciphertext_hex
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Args)]
pub struct InspectArgs {
    /// Rounds to run
    #[arg(long, default_value_t = 8)]
    rounds: usize,
    /// 64-byte synthetic block as 128 hex chars (default: bytes 00..3f)
    #[arg(long)]
    block_hex: Option<String>,
    /// Flip one input bit (0..511) and show the difference trace against the unflipped input
    #[arg(long)]
    flip_bit: Option<usize>,
    /// Use a key from a file/stdin instead of the synthetic key 00..3f
    #[command(flatten)]
    key: KeySource,
    #[arg(long)]
    json: bool,
}

pub fn inspect(a: InspectArgs) -> Res<ExitCode> {
    let key = if a.key.key_file.is_some() || a.key.key_stdin {
        load_key(&a.key)?
    } else {
        eprintln!("(using synthetic key 00..3f; inspection is for synthetic data only)");
        Key::from_bytes(std::array::from_fn(|i| i as u8))
    };
    let mut block: [u8; BLOCK_BYTES] = match &a.block_hex {
        Some(h) => from_hex(h)?
            .as_slice()
            .try_into()
            .map_err(|_| "block must be 128 hex chars")?,
        None => std::array::from_fn(|i| i as u8),
    };
    let c = Cipher::with_rounds(&key, a.rounds)?;
    let base = c.trace_encrypt(&block);
    let flipped = match a.flip_bit {
        Some(b) if b < 512 => {
            block[b / 8] ^= 1 << (b % 8);
            Some(c.trace_encrypt(&block))
        }
        Some(_) => return err("--flip-bit must be in 0..512"),
        None => None,
    };
    let label = |i: usize| match i {
        0 => "input".to_string(),
        1 => "whiten".to_string(),
        n => format!("round {}", n - 1),
    };
    if a.json {
        let rows: Vec<_> = base.iter().enumerate().map(|(i, s)| {
            let diff = flipped.as_ref().map(|f| (0..8).map(|w| (s[w] ^ f[i][w]).count_ones()).sum::<u32>());
            serde_json::json!({"step": label(i), "state": s.iter().map(|w| format!("{w:016x}")).collect::<Vec<_>>(), "diff_bits": diff})
        }).collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
    } else {
        for (i, s) in base.iter().enumerate() {
            let words: Vec<String> = s.iter().map(|w| format!("{w:016x}")).collect();
            let d = flipped
                .as_ref()
                .map(|f| {
                    format!(
                        "  diff={:>3} bits",
                        (0..8).map(|w| (s[w] ^ f[i][w]).count_ones()).sum::<u32>()
                    )
                })
                .unwrap_or_default();
            println!("{:<8} {}{d}", label(i), words.join(" "));
        }
    }
    Ok(ExitCode::SUCCESS)
}
