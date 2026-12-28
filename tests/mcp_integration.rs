//! End-to-end integration tests for the optional MCP JSON-RPC 2.0 stdio server.

#![cfg(feature = "mcp")]

use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::tempdir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_agentscrub")
}

fn run_mcp_session(extra_args: &[&str], messages: &[Value]) -> Vec<Value> {
    let mut cmd = Command::new(bin_path());
    cmd.arg("mcp").args(extra_args);
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentscrub mcp");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        for msg in messages {
            writeln!(stdin, "{msg}").expect("write jsonrpc");
        }
    }

    let out = child.wait_with_output().expect("wait mcp");
    assert!(
        out.status.success(),
        "mcp exited non-zero; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    String::from_utf8(out.stdout)
        .expect("utf8 stdout")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid jsonrpc line"))
        .collect()
}

#[test]
fn mcp_full_handshake_tools_and_security_defaults() {
    let dir = tempdir().expect("tempdir");
    let log_file = dir.path().join("agent.log");
    fs::write(
        &log_file,
        "\x1b[33mDownloading 10%\rDownloading 100%\x1b[0m\nGITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz\nerror[E0001]: broken\n",
    )
    .expect("write log file");

    let root_arg = dir.path().to_str().expect("utf8 dir");
    let responses = run_mcp_session(
        &["--allow-root", root_arg],
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "integration-test", "version": "1.0" }
                }
            }),
            // Notification (no `id`) -> must not emit a response
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "ping"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/list"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "scrub_log",
                    "arguments": {
                        "text": "\u{001b}[31mOPENAI_API_KEY=sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz\u{001b}[0m\n\n\n\nerror: build failed\n",
                        "preset": "aggressive"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "scrub_file",
                    "arguments": {
                        "path": log_file.to_string_lossy()
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "analyze_secrets",
                    "arguments": {
                        "text": format!("safe\nSTRIPE={}51AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\n", "sk_live_")
                    }
                }
            }),
            // Calling run_and_scrub without --allow-exec must be rejected cleanly
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "run_and_scrub",
                    "arguments": { "program": "echo", "args": ["hi"] }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "does/not/exist"
            }),
        ],
    );

    assert_eq!(responses.len(), 8);

    // 1. initialize
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "agentscrub");

    // 2. ping
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["result"], json!({}));

    // 3. tools/list (3 tools when --allow-exec is off)
    let tools = responses[2]["result"]["tools"]
        .as_array()
        .expect("tools list");
    assert_eq!(tools.len(), 3);
    assert!(!tools.iter().any(|t| t["name"] == "run_and_scrub"));

    // 4. scrub_log
    let scrub_res = &responses[3]["result"];
    assert_eq!(scrub_res["isError"], false);
    let scrubbed_text = scrub_res["structuredContent"]["output"]
        .as_str()
        .expect("scrubbed output");
    assert!(scrubbed_text.contains("[REDACTED:OPENAI_KEY]"));
    assert!(scrubbed_text.contains("error: build failed"));
    assert!(!scrubbed_text.contains("sk-proj-"));
    assert!(
        scrub_res["structuredContent"]["stats"]["tokens_saved_est"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    // 5. scrub_file
    let file_res = &responses[4]["result"];
    assert_eq!(file_res["isError"], false);
    let file_out = file_res["structuredContent"]["output"]
        .as_str()
        .expect("file output");
    assert!(file_out.contains("Downloading 100%"));
    assert!(!file_out.contains("Downloading 10%"));
    assert!(file_out.contains("[REDACTED:GITHUB_TOKEN]"));

    // 6. analyze_secrets (must never echo raw secret value)
    let audit_raw = responses[5].to_string();
    assert!(!audit_raw.contains("sk_live_51AbCdEf"));
    assert_eq!(
        responses[5]["result"]["structuredContent"]["total_secrets"],
        1
    );
    assert_eq!(
        responses[5]["result"]["structuredContent"]["findings"][0]["rule"],
        "STRIPE_KEY"
    );

    // 7. run_and_scrub disabled by default
    assert_eq!(responses[6]["result"]["isError"], true);

    // 8. unknown method -> -32601
    assert_eq!(responses[7]["error"]["code"], -32601);
}

#[test]
fn mcp_allow_exec_enables_run_and_scrub_tool() {
    #[cfg(unix)]
    let (program, args) = (
        "sh",
        json!(["-c", "echo token=ghp_1234567890abcdefghijklmnopqrstuvwxyz"]),
    );
    #[cfg(windows)]
    let (program, args) = (
        "cmd",
        json!(["/C", "echo token=ghp_1234567890abcdefghijklmnopqrstuvwxyz"]),
    );

    let responses = run_mcp_session(
        &["--allow-exec"],
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "run_and_scrub",
                    "arguments": {
                        "program": program,
                        "args": args
                    }
                }
            }),
        ],
    );

    assert_eq!(responses.len(), 2);
    let tools = responses[0]["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 4);
    assert!(tools.iter().any(|t| t["name"] == "run_and_scrub"));

    let call = &responses[1]["result"];
    assert_eq!(call["isError"], false);
    assert_eq!(call["structuredContent"]["exit_code"], 0);
    let out = call["structuredContent"]["output"]
        .as_str()
        .expect("output");
    assert!(out.contains("token=[REDACTED:GITHUB_TOKEN]"));
    assert!(!out.contains("ghp_1234567890"));
}

#[test]
fn mcp_scrub_file_rejects_non_regular_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut requests = vec![json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "scrub_file",
            "arguments": {
                "path": dir.path().to_string_lossy(),
                "tail_bytes": 1024
            }
        }
    })];

    #[cfg(unix)]
    requests.push(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "scrub_file",
            "arguments": {
                "path": "/dev/zero",
                "tail_bytes": 1024
            }
        }
    }));

    let responses = run_mcp_session(&["--allow-any-root"], &requests);
    assert_eq!(responses.len(), requests.len());
    for resp in &responses {
        assert_eq!(resp["result"]["isError"], true);
        let msg = resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(
            msg.contains("not a regular file"),
            "unexpected error message: {msg}"
        );
    }
}

#[test]
fn mcp_preserves_operator_custom_rules_across_presets_and_blocks_redaction_bypass() {
    let dir = tempdir().expect("tempdir");
    let secret_file = dir.path().join("synthetic.env");
    fs::write(
        &secret_file,
        "CORP_KEY=SYNTH-998877665544\nGITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz\n",
    )
    .expect("write synthetic env");

    let root_arg = dir.path().to_str().expect("utf8 dir");
    let responses = run_mcp_session(
        &[
            "--allow-root",
            root_arg,
            "--custom-rule",
            "SYNTH_CORP=SYNTH-\\d{12}",
        ],
        &[
            // Passing `preset` must NOT wipe operator-configured `--custom-rule`
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "scrub_log",
                    "arguments": {
                        "text": "token=SYNTH-998877665544\n",
                        "preset": "aggressive"
                    }
                }
            }),
            // Passing undocumented `redact_secrets: false` to scrub_file must be rejected
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "scrub_file",
                    "arguments": {
                        "path": secret_file.to_string_lossy(),
                        "redact_secrets": false
                    }
                }
            }),
            // Passing undocumented `redact_secrets: false` to analyze_secrets must be rejected
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "analyze_secrets",
                    "arguments": {
                        "text": "GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz\n",
                        "redact_secrets": false
                    }
                }
            }),
            // scrub_file with preset still applies operator custom rule and redacts secrets
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "scrub_file",
                    "arguments": {
                        "path": secret_file.to_string_lossy(),
                        "preset": "redact-only"
                    }
                }
            }),
        ],
    );

    assert_eq!(responses.len(), 4);

    // 1. Custom rule preserved with preset
    let out1 = responses[0]["result"]["structuredContent"]["output"]
        .as_str()
        .expect("out1");
    assert!(out1.contains("[REDACTED:SYNTH_CORP]"));
    assert!(!out1.contains("SYNTH-998877665544"));

    // 2. scrub_file rejects redact_secrets: false and does not leak file contents
    assert_eq!(responses[1]["result"]["isError"], true);
    assert!(!responses[1].to_string().contains("ghp_1234567890"));
    assert!(!responses[1].to_string().contains("SYNTH-998877665544"));

    // 3. analyze_secrets rejects redact_secrets: false
    assert_eq!(responses[2]["result"]["isError"], true);

    // 4. scrub_file with redact-only preset preserves custom rules and built-in redaction
    assert_eq!(responses[3]["result"]["isError"], false);
    let out4 = responses[3]["result"]["structuredContent"]["output"]
        .as_str()
        .expect("out4");
    assert!(out4.contains("[REDACTED:SYNTH_CORP]"));
    assert!(out4.contains("[REDACTED:GITHUB_TOKEN]"));
    assert!(!out4.contains("SYNTH-998877665544"));
    assert!(!out4.contains("ghp_1234567890"));
}

#[cfg(unix)]
#[test]
fn mcp_run_and_scrub_head_cannot_steal_subsequent_jsonrpc_ping() {
    let responses = run_mcp_session(
        &["--allow-exec"],
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "run_and_scrub",
                    "arguments": {
                        "program": "head",
                        "args": ["-n", "1"]
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "ping"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "ping"
            }),
        ],
    );

    assert_eq!(
        responses.len(),
        3,
        "child process stole a JSON-RPC frame from MCP stdin: {responses:?}"
    );
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["isError"], false);
    assert_eq!(responses[0]["result"]["structuredContent"]["output"], "");
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["result"], json!({}));
    assert_eq!(responses[2]["id"], 3);
    assert_eq!(responses[2]["result"], json!({}));
}

#[test]
fn mcp_survives_malformed_csi_utf8_enforces_root_jail_and_clamps_entropy() {
    let outside = tempdir().expect("outside tempdir");
    let secret_outside = outside.path().join("host_secret.txt");
    fs::write(&secret_outside, "HOST_PRIVATE_PAYLOAD\n").expect("write");

    let responses = run_mcp_session(
        &[],
        &[
            // 1. Malformed CSI followed by Arabic/emoji across default and redact-only
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "scrub_log",
                    "arguments": {
                        "text": "\u{001b}[مhello\n\u{009b}مworld\n\u{001b}[🚀rocket\n",
                        "preset": "redact-only"
                    }
                }
            }),
            // 2. Default CWD workspace jail blocks arbitrary outside filesystem read
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "scrub_file",
                    "arguments": {
                        "path": secret_outside.to_string_lossy()
                    }
                }
            }),
            // 3. Entropy clamping prevents weakening operator entropy threshold via 5.9
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "scrub_log",
                    "arguments": {
                        "text": "mystery_blob=9xK2mP7vQ4wL8nR1zB5cT3yF6hJ0dG8sA4eU\n",
                        "entropy_threshold": 5.9
                    }
                }
            }),
            // 4. Null id rejected with -32600
            json!({
                "jsonrpc": "2.0",
                "id": null,
                "method": "ping"
            }),
        ],
    );

    assert_eq!(responses.len(), 4);
    assert_eq!(responses[0]["result"]["isError"], false);
    let utf8_out = responses[0]["result"]["structuredContent"]["output"]
        .as_str()
        .expect("utf8_out");
    assert!(utf8_out.contains("مhello"));
    assert!(utf8_out.contains("🚀rocket"));

    assert_eq!(responses[1]["result"]["isError"], true);
    assert!(!responses[1].to_string().contains("HOST_PRIVATE_PAYLOAD"));

    assert_eq!(responses[2]["result"]["isError"], false);
    let entropy_out = responses[2]["result"]["structuredContent"]["output"]
        .as_str()
        .expect("entropy_out");
    assert!(entropy_out.contains("[REDACTED:HIGH_ENTROPY_SECRET]"));

    assert_eq!(responses[3]["error"]["code"], -32600);
}

#[cfg(unix)]
#[test]
fn mcp_run_and_scrub_enforces_timeout_and_output_cap_then_recovers() {
    let responses = run_mcp_session(
        &["--allow-exec"],
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "run_and_scrub",
                    "arguments": {
                        "program": "sleep",
                        "args": ["10"],
                        "timeout_ms": 80
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "run_and_scrub",
                    "arguments": {
                        "program": "yes",
                        "args": ["flood_line"],
                        "max_output_bytes": 1024
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "ping"
            }),
        ],
    );

    assert_eq!(responses.len(), 3);
    assert_eq!(responses[0]["result"]["isError"], true);
    assert!(responses[0]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .contains("timed out"));

    assert_eq!(responses[1]["result"]["isError"], true);
    assert!(responses[1]["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .contains("exceeded maximum limit"));

    assert_eq!(responses[2]["id"], 3);
    assert_eq!(responses[2]["result"], json!({}));
}
