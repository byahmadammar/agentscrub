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

#[test]
fn cli_audit_honors_output_flag_atomically() {
    let dir = tempfile::tempdir().expect("tempdir");
    let in_path = dir.path().join("in.log");
    let out_path = dir.path().join("audit.json");
    fs::write(
        &in_path,
        "ok\nGITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz\n",
    )
    .expect("write input");
    fs::write(&out_path, "STALE_AUDIT_CONTENT").expect("write stale output");

    let out = Command::new(bin_path())
        .args([
            "audit",
            "--fail-on-secrets",
            "--json",
            "-o",
            out_path.to_str().expect("utf8"),
            in_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run audit");

    assert_eq!(out.status.code(), Some(2));
    assert!(
        out.stdout.is_empty(),
        "stdout should be empty when -o is used"
    );
    let written = fs::read_to_string(&out_path).expect("read audit output");
    assert!(!written.contains("ghp_1234567890"));
    let parsed: Value = serde_json::from_str(&written).expect("valid audit json");
    assert_eq!(parsed["total_secrets"], 1);
    assert_eq!(parsed["findings"][0]["rule"], "GITHUB_TOKEN");
}

#[cfg(target_os = "linux")]
#[test]
fn cli_output_preserves_existing_file_when_write_fails_midway() {
    let dir = tempfile::tempdir().expect("tempdir");
    let in_path = dir.path().join("large.log");
    let out_path = dir.path().join("existing.log");

    // Generate > 8 KiB of unique lines so scrubbed output exceeds the 512-byte fsize limit.
    let mut input = String::new();
    for i in 0..300 {
        use std::fmt::Write as _;
        let _ = writeln!(
            input,
            "line-{i:04}: unique synthetic payload data 0123456789"
        );
    }
    fs::write(&in_path, &input).expect("write input");

    let sentinel = "ORIGINAL_SENTINEL_BYTES_".repeat(200);
    fs::write(&out_path, &sentinel).expect("write sentinel");

    // Ignore SIGXFSZ so write(2) returns EFBIG cleanly under a 512-byte file-size limit.
    let status = Command::new("sh")
        .args([
            "-c",
            "trap '' XFSZ; prlimit --fsize=512 -- \"$1\" --preset redact-only \"$2\" -o \"$3\"",
            "sh",
            bin_path(),
            in_path.to_str().expect("in"),
            out_path.to_str().expect("out"),
        ])
        .output()
        .expect("run under prlimit");

    assert!(
        !status.status.success(),
        "expected failure under RLIMIT_FSIZE"
    );
    let after = fs::read_to_string(&out_path).expect("read preserved output");
    assert_eq!(
        after, sentinel,
        "pre-existing output file must not be truncated on failed write"
    );
    let leaked_temps: Vec<_> = fs::read_dir(dir.path())
        .expect("read_dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains("agentscrub-tmp"))
        .collect();
    assert!(
        leaked_temps.is_empty(),
        "staging temp file must be cleaned up on write failure: {leaked_temps:?}"
    );
}

#[test]
fn cli_handles_malformed_csi_before_multibyte_utf8_and_preserves_c1_under_no_ansi() {
    let payload = "\x1b[مhello\n\u{009B}مworld\n\x1b[🚀rocket\n\u{009B}31mRED_C1\u{009B}0m\n";

    for flags in [
        vec![],
        vec!["--no-progress"],
        vec!["--no-ansi"],
        vec!["--preset", "redact-only"],
    ] {
        let mut child = Command::new(bin_path())
            .args(&flags)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cli");

        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(payload.as_bytes())
            .expect("write payload");

        let out = child.wait_with_output().expect("wait");
        assert!(
            out.status.success(),
            "CLI panicked/failed with flags {flags:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("utf8");
        assert!(stdout.contains("مhello"));
        assert!(stdout.contains("مworld"));
        assert!(stdout.contains("🚀rocket"));
        if flags.contains(&"--no-ansi") || flags.contains(&"redact-only") {
            assert!(
                stdout.contains("\u{009B}31mRED_C1\u{009B}0m"),
                "C1 CSI stripped unexpectedly under {flags:?}: {stdout:?}"
            );
        } else {
            assert!(!stdout.contains('\u{009B}'));
        }
    }
}

#[test]
fn cli_enforces_strict_max_lines_and_aggressive_two_line_non_inflation() {
    let mut lines = vec!["ERROR: root cause failure at startup".to_string()];
    for i in 1..=34 {
        if i % 5 == 0 && i <= 25 {
            lines.push(format!("ERROR: cascade failure #{i}"));
        } else {
            lines.push(format!("INFO background step {i} ok"));
        }
    }
    let input = format!("{}\n", lines.join("\n"));

    let mut child = Command::new(bin_path())
        .args(["--max-lines", "5", "--no-fuzzy-dedup"])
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
    assert!(
        stdout.lines().count() <= 5,
        "expected <= 5 lines, got {}:\n{stdout}",
        stdout.lines().count()
    );
    assert!(stdout.contains("ERROR: root cause failure at startup"));

    // 2-line input under --preset aggressive must not inflate into a collapsed marker
    let two_lines = "INFO job 1 ok\nINFO job 2 ok\n";
    let mut agg = Command::new(bin_path())
        .args(["--preset", "aggressive"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    agg.stdin
        .as_mut()
        .expect("stdin")
        .write_all(two_lines.as_bytes())
        .expect("write");
    let agg_out = agg.wait_with_output().expect("wait");
    assert!(agg_out.status.success());
    assert_eq!(String::from_utf8(agg_out.stdout).expect("utf8"), two_lines);
}

#[test]
fn cli_redacts_json_aws_and_new_provider_secrets_without_entropy() {
    let aws_secret = ["wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY"].join("");
    let supabase = ["sbp_", "0123456789abcdef0123456789abcdef01234567"].join("");
    let telegram = ["123456789:AA", "HdqTcvCH1vGWJxfSeofSAs0K5PALDsaw99"].join("");
    let twilio = ["SK", "0123456789abcdef0123456789abcdef"].join("");
    let input = format!(
        "{{\"aws_secret_access_key\": \"{aws_secret}\"}}\n\
         SUPABASE={supabase}\n\
         TG={telegram}\n\
         TWILIO={twilio}\n\
         curl -u admin:SuperSecretPassword123 https://example.com\n"
    );

    let mut child = Command::new(bin_path())
        .args(["--no-entropy"])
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

    assert!(stdout.contains("\"aws_secret_access_key\": \"[REDACTED:AWS_SECRET_KEY]\""));
    assert!(stdout.contains("SUPABASE=[REDACTED:SUPABASE_TOKEN]"));
    assert!(stdout.contains("TG=[REDACTED:TELEGRAM_BOT_TOKEN]"));
    assert!(stdout.contains("TWILIO=[REDACTED:TWILIO_API_KEY]"));
    assert!(stdout.contains("curl -u admin:[REDACTED:CURL_CREDENTIALS] https://example.com"));
    assert!(!stdout.contains("wJalrXUtnFEMI"));
    assert!(!stdout.contains("SuperSecretPassword123"));
}
