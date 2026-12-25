//! Optional Model Context Protocol (MCP) JSON-RPC 2.0 stdio server.
//!
//! Enabled via the default `mcp` Cargo feature and launched with `agentscrub mcp`.
//! Communicates over newline-delimited JSON-RPC 2.0 on `stdin`/`stdout` (never writes
//! diagnostic output to `stdout`).
//!
//! Exposed MCP tools:
//! - `scrub_log`: Compress and redact raw terminal log text.
//! - `scrub_file`: Read and scrub a local log file (supports `tail_bytes` for large logs).
//! - `analyze_secrets`: Report secret categories and line numbers without exposing secret values.
//! - `run_and_scrub`: Execute a command and return its scrubbed output (opt-in via `--allow-exec`).

use crate::cli::run_command_merged;
use crate::config::{Preset, RedactStyle, ScrubConfig, ScrubError, TokenEstimatorMode};
use crate::pipeline::Scrubber;
use serde_json::{json, Value};
use std::fs::File;
use std::io::{self, BufRead, BufWriter, Read, Seek, SeekFrom, Write};

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const DEFAULT_MAX_FILE_BYTES: usize = 8 * 1024 * 1024; // 8 MiB safety cap per tool call

/// Runtime options for the MCP stdio server.
#[derive(Debug, Clone, Default)]
pub struct McpServerConfig {
    /// Base [`ScrubConfig`] used when tool callers omit optional overrides.
    pub base_config: ScrubConfig,
    /// Explicitly allow the `run_and_scrub` command execution tool (disabled by default for safety).
    pub allow_exec: bool,
}

/// Stateful MCP JSON-RPC 2.0 stdio server.
#[derive(Debug, Clone)]
pub struct McpServer {
    config: McpServerConfig,
}

impl McpServer {
    /// Creates a new [`McpServer`] with the given [`McpServerConfig`].
    pub fn new(config: McpServerConfig) -> Self {
        Self { config }
    }

    /// Runs the MCP server loop over standard input and standard output until EOF.
    pub fn serve_stdio(&self) -> Result<(), ScrubError> {
        let stdin = io::stdin();
        let stdout = io::stdout();
        self.serve_io(stdin.lock(), BufWriter::new(stdout.lock()))
    }

    /// Runs the MCP server loop over arbitrary buffered reader and writer streams.
    pub fn serve_io<R: BufRead, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
    ) -> Result<(), ScrubError> {
        let mut line = String::new();
        loop {
            line.clear();
            let bytes_read = reader.read_line(&mut line)?;
            if bytes_read == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if let Some(response) = self.handle_raw_line(trimmed) {
                serde_json::to_writer(&mut writer, &response)?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    /// Processes a single JSON-RPC 2.0 message line and returns an optional response object.
    /// Notifications (requests without `id`) intentionally return `None`.
    pub fn handle_raw_line(&self, raw: &str) -> Option<Value> {
        let req: Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(err) => {
                return Some(jsonrpc_error(
                    &Value::Null,
                    -32700,
                    &format!("Parse error: {err}"),
                ));
            }
        };

        let Some(obj) = req.as_object() else {
            return Some(jsonrpc_error(
                &Value::Null,
                -32600,
                "Invalid Request: expected JSON object",
            ));
        };

        let id = obj.get("id");
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return id.map(|req_id| {
                jsonrpc_error(req_id, -32600, "Invalid Request: missing string `method`")
            });
        };
        let params = obj.get("params").unwrap_or(&Value::Null);

        // Notifications have no `id` and must not receive a JSON-RPC response.
        let req_id = id?;

        Some(self.dispatch_request(req_id, method, params))
    }

    fn dispatch_request(&self, id: &Value, method: &str, params: &Value) -> Value {
        match method {
            "initialize" => handle_initialize(id, params),
            "ping" => jsonrpc_ok(id, &json!({})),
            "tools/list" => self.handle_tools_list(id),
            "tools/call" => self.handle_tools_call(id, params),
            _ => jsonrpc_error(id, -32601, &format!("Method not found: {method}")),
        }
    }

    fn handle_tools_list(&self, id: &Value) -> Value {
        let mut tools = vec![
            json!({
                "name": "scrub_log",
                "description": "Compress and redact noisy coding-agent terminal log text. Strips ANSI escapes, collapses progress bars and spinners, deduplicates repeated lines while preserving error context, redacts API keys/tokens/secrets via regex + Shannon entropy, and reports estimated tokens saved.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": {
                            "type": "string",
                            "description": "Raw terminal log text to compress and redact."
                        },
                        "preset": {
                            "type": "string",
                            "enum": ["default", "aggressive", "conservative", "redact-only"],
                            "description": "Optional scrubbing preset."
                        },
                        "strip_ansi": { "type": "boolean" },
                        "collapse_progress": { "type": "boolean" },
                        "deduplicate": { "type": "boolean" },
                        "redact_secrets": { "type": "boolean" },
                        "redact_entropy": { "type": "boolean" },
                        "redact_style": {
                            "type": "string",
                            "enum": ["labeled", "indexed", "minimal"]
                        },
                        "max_lines": {
                            "type": "integer",
                            "minimum": 1
                        },
                        "context_before": {
                            "type": "integer",
                            "minimum": 0
                        },
                        "context_after": {
                            "type": "integer",
                            "minimum": 0
                        },
                        "entropy_threshold": {
                            "type": "number",
                            "minimum": 2.0,
                            "maximum": 6.5
                        },
                        "summary_footer": { "type": "boolean" }
                    },
                    "required": ["text"]
                }
            }),
            json!({
                "name": "scrub_file",
                "description": "Read a local log file (optionally reading only the last `tail_bytes` for large logs) and return its compressed, secret-redacted output with token savings metrics.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Path to the log file to read and scrub."
                        },
                        "tail_bytes": {
                            "type": "integer",
                            "minimum": 1024,
                            "description": "Optional byte limit to read from the end of a large log file (defaults to 8 MiB)."
                        },
                        "preset": {
                            "type": "string",
                            "enum": ["default", "aggressive", "conservative", "redact-only"]
                        },
                        "max_lines": {
                            "type": "integer",
                            "minimum": 1
                        },
                        "summary_footer": { "type": "boolean" }
                    },
                    "required": ["path"]
                }
            }),
            json!({
                "name": "analyze_secrets",
                "description": "Audit terminal log text for leaked API keys, tokens, private keys, and high-entropy secrets. Returns rule names, counts, and 1-based line numbers without exposing raw secret values.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": {
                            "type": "string",
                            "description": "Log text to scan for secrets."
                        },
                        "redact_entropy": { "type": "boolean" },
                        "entropy_threshold": {
                            "type": "number",
                            "minimum": 2.0,
                            "maximum": 6.5
                        }
                    },
                    "required": ["text"]
                }
            }),
        ];

        if self.config.allow_exec {
            tools.push(json!({
                "name": "run_and_scrub",
                "description": "Execute a program with explicit arguments (no shell expansion), capture combined stdout/stderr, and return the exit code plus compressed, secret-redacted terminal output and token savings stats.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "program": {
                            "type": "string",
                            "description": "Executable name or path (e.g. `cargo`, `pytest`, `npm`)."
                        },
                        "args": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Command-line arguments passed directly to the program."
                        },
                        "cwd": {
                            "type": "string",
                            "description": "Optional working directory."
                        },
                        "preset": {
                            "type": "string",
                            "enum": ["default", "aggressive", "conservative", "redact-only"]
                        },
                        "max_lines": {
                            "type": "integer",
                            "minimum": 1
                        },
                        "summary_footer": { "type": "boolean" }
                    },
                    "required": ["program"]
                }
            }));
        }

        jsonrpc_ok(id, &json!({ "tools": tools }))
    }

    fn handle_tools_call(&self, id: &Value, params: &Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return jsonrpc_error(id, -32602, "Invalid params: missing `name`");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        match name {
            "scrub_log" => self.tool_scrub_log(id, &args),
            "scrub_file" => self.tool_scrub_file(id, &args),
            "analyze_secrets" => self.tool_analyze_secrets(id, &args),
            "run_and_scrub" => {
                if !self.config.allow_exec {
                    return tool_error(
                        id,
                        "Tool `run_and_scrub` is disabled. Start the server with `agentscrub mcp --allow-exec` to enable command execution.",
                    );
                }
                self.tool_run_and_scrub(id, &args)
            }
            _ => jsonrpc_error(id, -32602, &format!("Unknown tool: {name}")),
        }
    }

    fn tool_scrub_log(&self, id: &Value, args: &Value) -> Value {
        let Some(text) = args.get("text").and_then(Value::as_str) else {
            return jsonrpc_error(id, -32602, "Invalid params: `text` string is required");
        };

        let cfg = match self.config_from_args(args) {
            Ok(c) => c,
            Err(msg) => return tool_error(id, &msg),
        };
        let scrubber = match Scrubber::new(cfg) {
            Ok(s) => s,
            Err(e) => return tool_error(id, &e.to_string()),
        };

        let res = scrubber.scrub(text);
        let footer = res.stats.format_footer();
        let display_text = if res.output.contains("[AgentScrub:") {
            res.output.clone()
        } else if res.output.is_empty() {
            footer
        } else {
            format!("{}\n{footer}", res.output.trim_end_matches('\n'))
        };

        jsonrpc_ok(
            id,
            &json!({
                "content": [{ "type": "text", "text": display_text }],
                "structuredContent": {
                    "output": res.output,
                    "stats": res.stats,
                    "findings": res.findings
                },
                "isError": false
            }),
        )
    }

    fn tool_scrub_file(&self, id: &Value, args: &Value) -> Value {
        let Some(path) = args.get("path").and_then(Value::as_str) else {
            return jsonrpc_error(id, -32602, "Invalid params: `path` string is required");
        };
        let tail_bytes = args
            .get("tail_bytes")
            .and_then(Value::as_u64)
            .map_or(DEFAULT_MAX_FILE_BYTES, |v| {
                usize::try_from(v).unwrap_or(DEFAULT_MAX_FILE_BYTES)
            });

        let raw = match read_file_tail_utf8(path, tail_bytes) {
            Ok(content) => content,
            Err(e) => return tool_error(id, &format!("Failed to read `{path}`: {e}")),
        };

        let cfg = match self.config_from_args(args) {
            Ok(c) => c,
            Err(msg) => return tool_error(id, &msg),
        };
        let scrubber = match Scrubber::new(cfg) {
            Ok(s) => s,
            Err(e) => return tool_error(id, &e.to_string()),
        };

        let res = scrubber.scrub(&raw);
        let footer = res.stats.format_footer();
        let display_text = if res.output.contains("[AgentScrub:") {
            res.output.clone()
        } else {
            format!("{}\n{footer}", res.output.trim_end_matches('\n'))
        };

        jsonrpc_ok(
            id,
            &json!({
                "content": [{ "type": "text", "text": display_text }],
                "structuredContent": {
                    "path": path,
                    "output": res.output,
                    "stats": res.stats,
                    "findings": res.findings
                },
                "isError": false
            }),
        )
    }

    fn tool_analyze_secrets(&self, id: &Value, args: &Value) -> Value {
        let Some(text) = args.get("text").and_then(Value::as_str) else {
            return jsonrpc_error(id, -32602, "Invalid params: `text` string is required");
        };

        let cfg = match self.config_from_args(args) {
            Ok(c) => c,
            Err(msg) => return tool_error(id, &msg),
        };
        let scrubber = match Scrubber::new(cfg) {
            Ok(s) => s,
            Err(e) => return tool_error(id, &e.to_string()),
        };

        let analysis = scrubber.analyze_secrets(text);
        let summary = serde_json::to_string_pretty(&analysis).unwrap_or_else(|_| "{}".to_string());

        jsonrpc_ok(
            id,
            &json!({
                "content": [{ "type": "text", "text": summary }],
                "structuredContent": analysis,
                "isError": false
            }),
        )
    }

    fn tool_run_and_scrub(&self, id: &Value, args: &Value) -> Value {
        let Some(program) = args.get("program").and_then(Value::as_str) else {
            return jsonrpc_error(id, -32602, "Invalid params: `program` string is required");
        };
        let cmd_args: Vec<String> = args
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let cwd = args.get("cwd").and_then(Value::as_str);

        let cfg = match self.config_from_args(args) {
            Ok(c) => c,
            Err(msg) => return tool_error(id, &msg),
        };
        let scrubber = match Scrubber::new(cfg) {
            Ok(s) => s,
            Err(e) => return tool_error(id, &e.to_string()),
        };

        let (exit_code, raw_output) = match run_command_merged(program, &cmd_args, cwd) {
            Ok(res) => res,
            Err(e) => return tool_error(id, &format!("Failed to execute `{program}`: {e}")),
        };

        let res = scrubber.scrub(&raw_output);
        let footer = res.stats.format_footer();
        let display_text = format!(
            "exit_code={exit_code}\n{}\n{footer}",
            res.output.trim_end_matches('\n')
        );

        jsonrpc_ok(
            id,
            &json!({
                "content": [{ "type": "text", "text": display_text }],
                "structuredContent": {
                    "exit_code": exit_code,
                    "output": res.output,
                    "stats": res.stats,
                    "findings": res.findings
                },
                "isError": false
            }),
        )
    }

    fn config_from_args(&self, args: &Value) -> Result<ScrubConfig, String> {
        let mut cfg = if let Some(preset_str) = args.get("preset").and_then(Value::as_str) {
            let preset = match preset_str {
                "default" => Preset::Default,
                "aggressive" => Preset::Aggressive,
                "conservative" => Preset::Conservative,
                "redact-only" => Preset::RedactOnly,
                other => return Err(format!("Unknown preset `{other}`")),
            };
            ScrubConfig::from_preset(preset)
        } else {
            self.config.base_config.clone()
        };

        if let Some(v) = args.get("strip_ansi").and_then(Value::as_bool) {
            cfg.strip_ansi = v;
        }
        if let Some(v) = args.get("collapse_progress").and_then(Value::as_bool) {
            cfg.collapse_progress = v;
        }
        if let Some(v) = args.get("deduplicate").and_then(Value::as_bool) {
            cfg.deduplicate = v;
        }
        if let Some(v) = args.get("redact_secrets").and_then(Value::as_bool) {
            cfg.redact_secrets = v;
        }
        if let Some(v) = args.get("redact_entropy").and_then(Value::as_bool) {
            cfg.redact_entropy = v;
        }
        if let Some(v) = args.get("redact_style").and_then(Value::as_str) {
            cfg.redact_style = match v {
                "labeled" => RedactStyle::Labeled,
                "indexed" => RedactStyle::Indexed,
                "minimal" => RedactStyle::Minimal,
                other => return Err(format!("Unknown redact_style `{other}`")),
            };
        }
        if let Some(v) = args.get("max_lines").and_then(Value::as_u64) {
            cfg.max_lines = Some(usize::try_from(v).map_err(|_| "max_lines overflow")?);
        }
        if let Some(v) = args.get("context_before").and_then(Value::as_u64) {
            cfg.context_before = usize::try_from(v).map_err(|_| "context_before overflow")?;
        }
        if let Some(v) = args.get("context_after").and_then(Value::as_u64) {
            cfg.context_after = usize::try_from(v).map_err(|_| "context_after overflow")?;
        }
        if let Some(v) = args.get("entropy_threshold").and_then(Value::as_f64) {
            cfg.entropy_threshold = v;
        }
        if let Some(v) = args.get("summary_footer").and_then(Value::as_bool) {
            cfg.summary_footer = v;
        }
        if let Some(v) = args.get("token_estimator").and_then(Value::as_str) {
            cfg.token_estimator = match v {
                "bpe-approx" => TokenEstimatorMode::BpeApprox,
                "chars4" => TokenEstimatorMode::Chars4,
                other => return Err(format!("Unknown token_estimator `{other}`")),
            };
        }

        cfg.validate().map_err(|e| e.to_string())?;
        Ok(cfg)
    }
}

fn handle_initialize(id: &Value, params: &Value) -> Value {
    let client_version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);

    let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&client_version) {
        client_version
    } else {
        DEFAULT_PROTOCOL_VERSION
    };

    jsonrpc_ok(
        id,
        &json!({
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": {
                    "listChanged": false
                }
            },
            "serverInfo": {
                "name": "agentscrub",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": "AgentScrub compresses and redacts noisy coding-agent terminal logs: strips ANSI codes, collapses progress/spinner rewrites, deduplicates repeated lines while keeping error context, redacts API keys/tokens/secrets, and reports estimated tokens saved."
        }),
    )
}

fn read_file_tail_utf8(path: &str, max_bytes: usize) -> io::Result<String> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if len > cap {
        file.seek(SeekFrom::Start(len - cap))?;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    // If we sought into the middle of a file, skip past the first partial line for clean output.
    let slice = if len > cap {
        buf.iter()
            .position(|&b| b == b'\n')
            .map_or(buf.as_slice(), |pos| &buf[pos + 1..])
    } else {
        buf.as_slice()
    };
    Ok(String::from_utf8_lossy(slice).into_owned())
}

fn jsonrpc_ok(id: &Value, result: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: &Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn tool_error(id: &Value, message: &str) -> Value {
    jsonrpc_ok(
        id,
        &json!({
            "content": [{ "type": "text", "text": message }],
            "isError": true
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn handles_initialize_ping_list_and_scrub_tool() {
        let server = McpServer::new(McpServerConfig::default());
        let requests = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"scrub_log","arguments":{"text":"\u001b[31mOPENAI_API_KEY=sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz\u001b[0m\n"}}}"#,
            "\n"
        );

        let mut output = Vec::new();
        server
            .serve_io(Cursor::new(requests.as_bytes()), &mut output)
            .expect("serve_io");

        let lines: Vec<Value> = String::from_utf8(output)
            .expect("utf8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("json"))
            .collect();

        // 4 requests with `id` produce 4 responses (notification produces 0).
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "agentscrub");
        assert_eq!(lines[1]["id"], 2);

        let tools = lines[2]["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 3); // run_and_scrub hidden when allow_exec=false

        let call_res = &lines[3]["result"];
        assert_eq!(call_res["isError"], false);
        let scrubbed = call_res["structuredContent"]["output"]
            .as_str()
            .expect("output str");
        assert!(scrubbed.contains("[REDACTED:OPENAI_KEY]"));
        assert!(!scrubbed.contains("sk-proj-"));
    }

    #[test]
    fn returns_parse_error_and_method_not_found() {
        let server = McpServer::new(McpServerConfig::default());
        let bad = server.handle_raw_line("{not json").expect("err response");
        assert_eq!(bad["error"]["code"], -32700);

        let unknown = server
            .handle_raw_line(r#"{"jsonrpc":"2.0","id":9,"method":"unknown/op"}"#)
            .expect("err response");
        assert_eq!(unknown["error"]["code"], -32601);
    }
}
