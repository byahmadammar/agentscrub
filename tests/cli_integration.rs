//! End-to-end integration tests for the `agentscrub` CLI binary.

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::tempdir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_agentscrub")
}

fn noisy_fixture() -> String {
    let mut raw = String::new();
    raw.push_str("\x1b[32mDownloading 10%\rDownloading 50%\rDownloading 100%\x1b[0m\n");
    raw.push_str("⠋ Installing deps (1.0s)\n");
    raw.push_str("⠙ Installing deps (1.5s)\n");
    raw.push_str("⠹ Installing deps (2.0s)\n");
    for i in 1..=15 {
        use std::fmt::Write as _;
        let _ = writeln!(
            raw,
            "\x1b[90m2026-12-25T10:00:{i:02}Z\x1b[0m INFO worker={i} compiled chunk in {i}ms"
        );
    }
    raw.push_str("OPENAI_API_KEY=sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz\n");
    raw.push_str("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n");
    raw.push_str("DATABASE_URL=postgres://admin:TopS3cretPass!@db.prod:5432/main\n");
    raw.push_str("opaque_blob=9xK2mP7vQ4wL8nR1zB5cT3yF6hJ0dG8sA4eU\n");
    raw.push_str("commit e3b0c44298fc1c149afbf4c8996fb92427ae41e4\n");
    raw.push_str("\x1b[1;31merror[E0308]\x1b[0m: mismatched types\n");
    raw.push_str("  --> src/app.rs:99:14\n");
    raw.push_str("   |\n");
    raw.push_str("99 |     let x: u32 = \"oops\";\n");
    raw.push_str("   |            ---   ^^^^^^ expected `u32`, found `&str`\n");
    raw
}

#[test]
fn cli_pipes_stdin_and_prints_stats_to_stderr() {
    let input = noisy_fixture();
    let mut child = Command::new(bin_path())
        .args(["--stats", "--summary-footer"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentscrub");

    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(input.as_bytes())
        .expect("write stdin");

    let out = child.wait_with_output().expect("wait");
    assert!(out.status.success());

    let stdout = String::from_utf8(out.stdout).expect("stdout utf8");
    let stderr = String::from_utf8(out.stderr).expect("stderr utf8");

    assert!(!stdout.contains('\x1b'));
    assert!(!stdout.contains("sk-proj-"));
    assert!(!stdout.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!stdout.contains("TopS3cretPass!"));
    assert!(!stdout.contains("9xK2mP7vQ4wL8nR1zB5cT3yF6hJ0dG8sA4eU"));
    assert!(stdout.contains("[REDACTED:OPENAI_KEY]"));
    assert!(stdout.contains("[REDACTED:AWS_ACCESS_KEY]"));
    assert!(stdout.contains("[REDACTED:URL_CREDENTIALS]"));
    assert!(stdout.contains("[REDACTED:HIGH_ENTROPY_SECRET]"));
    assert!(stdout.contains("commit e3b0c44298fc1c149afbf4c8996fb92427ae41e4"));
    assert!(stdout.contains("error[E0308]: mismatched types"));
    assert!(stdout.contains("expected `u32`, found `&str`"));
    assert!(stdout.contains("[AgentScrub:"));

    assert!(stderr.contains("AgentScrub Report"));
    assert!(stderr.contains("Tokens~:"));
    assert!(stderr.contains("Secrets:  4 redacted"));
}

#[test]
fn cli_file_io_and_json_output() {
    let dir = tempdir().expect("tempdir");
    let in_path = dir.path().join("raw.log");
    let out_path = dir.path().join("scrubbed.json");
    fs::write(&in_path, noisy_fixture()).expect("write fixture");

    let out = Command::new(bin_path())
        .arg(&in_path)
        .arg("--json")
        .arg("-o")
        .arg(&out_path)
        .arg("--stats-json")
        .output()
        .expect("run cli");

    assert!(out.status.success());

    let json_text = fs::read_to_string(&out_path).expect("read out");
    let parsed: Value = serde_json::from_str(&json_text).expect("valid json");
    assert!(parsed["stats"]["tokens_saved_est"].as_u64().unwrap_or(0) > 0);
    assert_eq!(parsed["stats"]["secrets_redacted_total"], 4);
    assert!(parsed["output"]
        .as_str()
        .expect("output")
        .contains("error[E0308]"));

    let stderr = String::from_utf8(out.stderr).expect("stderr utf8");
    let stats_val: Value = serde_json::from_str(stderr.trim()).expect("valid stats json");
    assert_eq!(stats_val["secrets_redacted_total"], 4);
}

#[test]
fn cli_custom_rule_allowlist_and_indexed_style() {
    let input = "token=MYCO-11223344\nagain=MYCO-11223344\nsafe=AKIAIOSFODNN7EXAMPLE\n";
    let mut child = Command::new(bin_path())
        .args([
            "--redact-style",
            "indexed",
            "--custom-rule",
            "MYCO_KEY=MYCO-\\d{8}",
            "--allowlist",
            "AKIAIOSFODNN7EXAMPLE",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");

    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(input.as_bytes())
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert!(out.status.success());

    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert_eq!(
        stdout,
        "token=[REDACTED:MYCO_KEY#1]\nagain=[REDACTED:MYCO_KEY#1]\nsafe=AKIAIOSFODNN7EXAMPLE\n"
    );
}

#[test]
fn cli_audit_detects_secrets_without_leaking_and_returns_exit_code_2() {
    let input = "line1 ok\nGITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz\n";
    let mut child = Command::new(bin_path())
        .args(["audit", "--fail-on-secrets", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");

    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(input.as_bytes())
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(2));

    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(!stdout.contains("ghp_1234567890"));
    let parsed: Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(parsed["total_secrets"], 1);
    assert_eq!(parsed["findings"][0]["rule"], "GITHUB_TOKEN");
    assert_eq!(parsed["findings"][0]["line"], 2);
}

#[test]
fn cli_exec_wraps_command_and_preserves_exit_code() {
    #[cfg(unix)]
    let (prog, args) = (
        "sh",
        vec![
            "-c",
            "printf '\\033[31mAPI_KEY=sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz\\033[0m\\n'; exit 7",
        ],
    );
    #[cfg(windows)]
    let (prog, args) = (
        "cmd",
        vec![
            "/C",
            "echo API_KEY=sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz & exit /B 7",
        ],
    );

    let out = Command::new(bin_path())
        .arg("exec")
        .arg("--stats")
        .arg("--")
        .arg(prog)
        .args(args)
        .output()
        .expect("run exec");

    assert_eq!(out.status.code(), Some(7));
    let stdout = String::from_utf8(out.stdout).expect("stdout");
    assert!(stdout.contains("API_KEY=[REDACTED:OPENAI_KEY]"));
    assert!(!stdout.contains("sk-proj-"));
    let stderr = String::from_utf8(out.stderr).expect("stderr");
    assert!(stderr.contains("AgentScrub Report"));
}

#[test]
fn cli_rejects_invalid_arguments_cleanly() {
    let out = Command::new(bin_path())
        .args(["--entropy-threshold", "9.9"])
        .output()
        .expect("run cli");
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).expect("stderr");
    assert!(stderr.contains("entropy_threshold"));
}
