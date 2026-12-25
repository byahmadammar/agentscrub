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

    let responses = run_mcp_session(
        &[],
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
