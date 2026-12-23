//! End-to-end tests of the `ns` binary: two separate keystores exchange messages
//! only through files, exactly as a user would.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Party {
    home: PathBuf,
    pw: PathBuf,
}

fn tmpdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("ns-cli-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn ns(p: &Party, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ns"));
    c.arg("--home")
        .arg(&p.home)
        .arg("--passphrase-file")
        .arg(&p.pw)
        .args(args);
    c.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    if let Some(s) = stdin {
        child.stdin.take().unwrap().write_all(s).unwrap();
    } else {
        drop(child.stdin.take());
    }
    child.wait_with_output().unwrap()
}

fn ok(o: &Output) -> String {
    assert!(
        o.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).to_string()
}

fn fail(o: &Output) -> String {
    assert!(!o.status.success(), "command unexpectedly succeeded");
    String::from_utf8_lossy(&o.stderr).to_string()
}

fn party(dir: &Path, name: &str) -> Party {
    let pw = dir.join(format!("{name}.pw"));
    std::fs::write(&pw, format!("{name}-test-passphrase\n")).unwrap();
    let p = Party {
        home: dir.join(name),
        pw,
    };
    ok(&ns(
        &p,
        &[
            "identity",
            "create",
            "--name",
            name,
            "--keystore",
            "passphrase",
        ],
        None,
    ));
    p
}

fn fingerprint(p: &Party) -> String {
    let j = ok(&ns(p, &["identity", "show", "--json"], None));
    let v: serde_json::Value = serde_json::from_str(&j).unwrap();
    v["fingerprint"].as_str().unwrap().to_string()
}

/// Exchange bundles and verify in both directions.
fn pair(dir: &Path) -> (Party, Party) {
    let a = party(dir, "alice");
    let b = party(dir, "bob");
    let (fa, fb) = (dir.join("a.txt"), dir.join("b.txt"));
    ok(&ns(
        &a,
        &["identity", "export", "--out", fa.to_str().unwrap()],
        None,
    ));
    ok(&ns(
        &b,
        &["identity", "export", "--out", fb.to_str().unwrap()],
        None,
    ));
    ok(&ns(&a, &["identity", "import", fb.to_str().unwrap()], None));
    ok(&ns(&b, &["identity", "import", fa.to_str().unwrap()], None));
    ok(&ns(
        &a,
        &[
            "identity",
            "verify",
            "bob",
            "--fingerprint",
            &fingerprint(&b),
        ],
        None,
    ));
    ok(&ns(
        &b,
        &[
            "identity",
            "verify",
            "alice",
            "--fingerprint",
            &fingerprint(&a),
        ],
        None,
    ));
    (a, b)
}

#[test]
fn offline_exchange_replay_and_tamper() {
    let dir = tmpdir("flow");
    let (a, b) = pair(&dir);
    let m1 = dir.join("m1.txt");

    // Alice -> Bob (new session)
    ok(&ns(
        &a,
        &["encrypt", "--to", "bob", "--out", m1.to_str().unwrap()],
        Some(b"hello bob\n"),
    ));
    let out = ns(&b, &["decrypt", "--in", m1.to_str().unwrap()], None);
    assert_eq!(ok(&out), "hello bob\n");
    assert!(String::from_utf8_lossy(&out.stderr).contains("[verified]"));

    // REGRESSION: replaying the initial message must be rejected and must NOT reset Bob's session.
    let err = fail(&ns(&b, &["decrypt", "--in", m1.to_str().unwrap()], None));
    assert!(err.contains("replayed"), "{err}");

    // Bob -> Alice, Alice -> Bob, still working after the replay attempt.
    let m2 = dir.join("m2.txt");
    ok(&ns(
        &b,
        &["encrypt", "--to", "alice", "--out", m2.to_str().unwrap()],
        Some(b"hi alice"),
    ));
    assert_eq!(
        ok(&ns(&a, &["decrypt", "--in", m2.to_str().unwrap()], None)),
        "hi alice\n"
    );
    let m3 = dir.join("m3.txt");
    ok(&ns(
        &a,
        &["encrypt", "--to", "bob", "--out", m3.to_str().unwrap()],
        Some(b"third"),
    ));
    assert_eq!(
        ok(&ns(&b, &["decrypt", "--in", m3.to_str().unwrap()], None)),
        "third\n"
    );

    // Replays of ordinary messages.
    assert!(fail(&ns(&b, &["decrypt", "--in", m3.to_str().unwrap()], None)).contains("replayed"));
    assert!(fail(&ns(&a, &["decrypt", "--in", m2.to_str().unwrap()], None)).contains("replayed"));

    // Replaying the initial message after the session was deleted must still fail.
    ok(&ns(&b, &["session", "delete", "alice"], None));
    assert!(
        fail(&ns(&b, &["decrypt", "--in", m1.to_str().unwrap()], None))
            .contains("replayed handshake")
    );

    // Tampered ciphertext of a fresh message is rejected.
    let m4 = dir.join("m4.txt");
    ok(&ns(
        &b,
        &[
            "identity",
            "export",
            "--out",
            dir.join("b2.txt").to_str().unwrap(),
        ],
        None,
    ));
    ok(&ns(
        &a,
        &["encrypt", "--to", "bob", "--out", m4.to_str().unwrap()],
        Some(b"fourth"),
    ));
    let text = std::fs::read_to_string(&m4).unwrap();
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let mid = lines.len() / 2;
    let mut chars: Vec<char> = lines[mid].chars().collect();
    chars[3] = if chars[3] == 'A' { 'B' } else { 'A' };
    lines[mid] = chars.into_iter().collect();
    let bad = dir.join("m4bad.txt");
    std::fs::write(&bad, lines.join("\n") + "\n").unwrap();
    fail(&ns(&b, &["decrypt", "--in", bad.to_str().unwrap()], None));
}

#[test]
fn unverified_contact_is_refused_unless_overridden() {
    let dir = tmpdir("unverified");
    let a = party(&dir, "alice");
    let b = party(&dir, "bob");
    let fb = dir.join("b.txt");
    ok(&ns(
        &b,
        &["identity", "export", "--out", fb.to_str().unwrap()],
        None,
    ));
    ok(&ns(&a, &["identity", "import", fb.to_str().unwrap()], None));
    assert!(fail(&ns(&a, &["encrypt", "--to", "bob"], Some(b"x"))).contains("UNVERIFIED"));
    ok(&ns(
        &a,
        &["encrypt", "--to", "bob", "--allow-unverified"],
        Some(b"x"),
    ));
    // Wrong fingerprint is rejected and does not verify.
    assert!(fail(&ns(
        &a,
        &["identity", "verify", "bob", "--fingerprint", "00 00"],
        None
    ))
    .contains("does NOT match"));
    let list = ok(&ns(&a, &["identity", "list"], None));
    assert!(list.contains("UNVERIFIED"));
}

#[test]
fn wrong_passphrase_and_secret_flags() {
    let dir = tmpdir("pass");
    let a = party(&dir, "alice");
    let bad = Party {
        home: a.home.clone(),
        pw: dir.join("bad.pw"),
    };
    std::fs::write(&bad.pw, "not the passphrase\n").unwrap();
    assert!(fail(&ns(&bad, &["identity", "show"], None)).contains("could not unlock"));
    // There is no command-line flag that accepts a passphrase value.
    let o = Command::new(env!("CARGO_BIN_EXE_ns"))
        .args(["--passphrase", "hunter2", "version"])
        .output()
        .unwrap();
    assert!(!o.status.success());
}

#[test]
fn malformed_packets_rejected_cleanly() {
    let dir = tmpdir("malformed");
    let (_a, b) = pair(&dir);
    for input in [
        "",
        "garbage",
        "-----BEGIN NEONSECURE MESSAGE-----\n!!!\n-----END NEONSECURE MESSAGE-----\n",
    ] {
        let o = ns(&b, &["decrypt"], Some(input.as_bytes()));
        let e = fail(&o);
        assert!(!e.contains("panicked"), "{e}");
    }
}

#[test]
fn doctor_and_status_report_unsupported_features() {
    let dir = tmpdir("doctor");
    let a = party(&dir, "alice");
    let j = ok(&ns(&a, &["doctor", "--json"], None));
    let v: serde_json::Value = serde_json::from_str(&j).unwrap();
    assert!(v["failed"].as_u64().unwrap_or(99) <= 1); // only the OS credential store may legitimately fail
    let un = v["unsupported"].as_array().unwrap();
    assert!(un.iter().any(|u| u["feature"] == "fido2"));
    let s = ok(&ns(&a, &["keystore", "status", "--json"], None));
    let v: serde_json::Value = serde_json::from_str(&s).unwrap();
    assert_eq!(v["protection"], "passphrase");
    assert_eq!(v["backends"]["fido2"]["available"], false);
}
