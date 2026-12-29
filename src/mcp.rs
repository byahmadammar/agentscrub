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

use crate::cli::{run_command_merged, CommandRunOptions};
use crate::config::{Preset, RedactStyle, ScrubConfig, ScrubError, TokenEstimatorMode};
use crate::pipeline::{ScrubResult, Scrubber};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::fs::File;
use std::io::{self, BufRead, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";
const DEFAULT_MAX_FILE_BYTES: usize = 8 * 1024 * 1024; // 8 MiB default tail window per tool call
const MIN_TAIL_BYTES: usize = 1024;
const MAX_FILE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB hard cap per scrub_file call
const MAX_MCP_FRAME_BYTES: usize = 16 * 1024 * 1024; // 16 MiB hard cap per JSON-RPC stdio line
const RETAINED_LINE_BUF_CAPACITY: usize = 64 * 1024;
const DEFAULT_EXEC_TIMEOUT_MS: u64 = 60_000;
const MAX_EXEC_TIMEOUT_MS: u64 = 300_000;
const DEFAULT_MAX_EXEC_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_EXEC_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_RPC_ID_BYTES: usize = 512;
const MAX_ERROR_TEXT_CHARS: usize = 1024;

/// Runtime options for the MCP stdio server.
#[derive(Debug, Clone, Default)]
pub struct McpServerConfig {
    /// Base [`ScrubConfig`] used when tool callers omit optional overrides.
    pub base_config: ScrubConfig,
    /// Explicitly allow the `run_and_scrub` command execution tool (disabled by default for safety).
    pub allow_exec: bool,
    /// Allowed workspace root directories for `scrub_file` and `run_and_scrub` `cwd`.
    /// When empty and `allow_any_root` is `false`, defaults to the current working directory.
    pub allowed_roots: Vec<PathBuf>,
    /// Disable workspace root restriction for `scrub_file` and `run_and_scrub` `cwd`.
    pub allow_any_root: bool,
}

/// Stateful MCP JSON-RPC 2.0 stdio server.
#[derive(Debug, Clone)]
pub struct McpServer {
    config: McpServerConfig,
    base_scrubber: Option<Scrubber>,
    error_redactor: Option<crate::redact::Redactor>,
    effective_roots: Option<Vec<PathBuf>>,
}

impl McpServer {
    /// Creates a new [`McpServer`] with the given [`McpServerConfig`].
    pub fn new(config: McpServerConfig) -> Self {
        let base_scrubber = Scrubber::new(config.base_config.clone()).ok();
        let error_redactor = if config.base_config.redact_secrets {
            crate::redact::Redactor::from_config(&config.base_config)
                .or_else(|_| crate::redact::Redactor::from_config(&ScrubConfig::default()))
                .ok()
        } else {
            None
        };
        let effective_roots = if config.allow_any_root {
            None
        } else if !config.allowed_roots.is_empty() {
            Some(
                config
                    .allowed_roots
                    .iter()
                    .filter_map(|p| std::fs::canonicalize(p).ok())
                    .filter(|p| p.is_dir())
                    .collect(),
            )
        } else {
            Some(
                std::env::current_dir()
                    .and_then(std::fs::canonicalize)
                    .into_iter()
                    .collect(),
            )
        };
        Self {
            config,
            base_scrubber,
            error_redactor,
            effective_roots,
        }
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
        self.serve_io_with_max_line(&mut reader, &mut writer, MAX_MCP_FRAME_BYTES)
    }

    fn serve_io_with_max_line<R: BufRead, W: Write>(
        &self,
        reader: &mut R,
        writer: &mut W,
        max_line_bytes: usize,
    ) -> Result<(), ScrubError> {
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match read_bounded_line(reader, &mut buf, max_line_bytes)? {
                LineRead::Eof => break,
                LineRead::Oversized => {
                    let response = self.rpc_error(
                        &Value::Null,
                        -32600,
                        &format!(
                            "Invalid Request: message exceeds maximum frame size of {max_line_bytes} bytes"
                        ),
                    );
                    serde_json::to_writer(&mut *writer, &response)?;
                    writer.write_all(b"\n")?;
                    writer.flush()?;
                }
                LineRead::Line => {
                    let response = match std::str::from_utf8(&buf) {
                        Ok(line) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                None
                            } else {
                                self.handle_raw_line(trimmed)
                            }
                        }
                        Err(_) => Some(self.rpc_error(
                            &Value::Null,
                            -32700,
                            "Parse error: request is not valid UTF-8",
                        )),
                    };
                    if let Some(resp) = response {
                        serde_json::to_writer(&mut *writer, &resp)?;
                        writer.write_all(b"\n")?;
                        writer.flush()?;
                    }
                }
            }
            if buf.capacity() > RETAINED_LINE_BUF_CAPACITY {
                buf = Vec::new();
            }
        }
        Ok(())
    }

    /// Processes a single JSON-RPC 2.0 message line and returns an optional response object.
    /// Notifications (valid requests without `id`) intentionally return `None`.
    pub fn handle_raw_line(&self, raw: &str) -> Option<Value> {
        let req: Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(err) => {
                return Some(self.rpc_error(&Value::Null, -32700, &format!("Parse error: {err}")));
            }
        };

        let Some(obj) = req.as_object() else {
            return Some(self.rpc_error(
                &Value::Null,
                -32600,
                "Invalid Request: expected JSON object",
            ));
        };

        let raw_id = obj.get("id");
        if let Some(id_val) = raw_id {
            if !is_valid_rpc_id(id_val) {
                return Some(self.rpc_error(
                    &Value::Null,
                    -32600,
                    "Invalid Request: `id` must be a bounded non-control string or integer and must not be null",
                ));
            }
        }
        let err_id = raw_id.unwrap_or(&Value::Null);

        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(self.rpc_error(
                err_id,
                -32600,
                "Invalid Request: `jsonrpc` version must be \"2.0\"",
            ));
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Some(self.rpc_error(
                err_id,
                -32600,
                "Invalid Request: missing string `method`",
            ));
        };

        if let Some(p) = obj.get("params") {
            if !(p.is_object() || p.is_array() || p.is_null()) {
                return Some(self.rpc_error(
                    err_id,
                    -32600,
                    "Invalid Request: `params` must be an object or array",
                ));
            }
        }
        let params = obj.get("params").unwrap_or(&Value::Null);

        // Notifications have no `id` and must not receive a JSON-RPC response.
        let req_id = raw_id?;

        Some(self.dispatch_request(req_id, method, params))
    }

    fn dispatch_request(&self, id: &Value, method: &str, params: &Value) -> Value {
        match method {
            "initialize" => handle_initialize(id, params),
            "ping" => jsonrpc_ok(id, &json!({})),
            "tools/list" => self.handle_tools_list(id),
            "tools/call" => self.handle_tools_call(id, params),
            _ => self.rpc_error(id, -32601, &format!("Method not found: {method}")),
        }
    }

    fn sanitize_error_text(&self, raw_msg: &str) -> String {
        let term_clean = crate::ansi::sanitize_terminal_text(raw_msg);
        let redacted = if let Some(ref redactor) = self.error_redactor {
            redactor.redact(&term_clean).text
        } else {
            term_clean
        };
        truncate_chars(&redacted, MAX_ERROR_TEXT_CHARS)
    }

    fn rpc_error(&self, id: &Value, code: i32, message: &str) -> Value {
        jsonrpc_error(id, code, &self.sanitize_error_text(message))
    }

    fn tool_err(&self, id: &Value, message: &str) -> Value {
        tool_error(id, &self.sanitize_error_text(message))
    }

    fn handle_tools_list(&self, id: &Value) -> Value {
        let mut tools = vec![
            json!({
                "name": "scrub_log",
                "description": "Compress and redact noisy coding-agent terminal log text. Strips ANSI escapes, collapses progress bars and spinners, deduplicates repeated lines while preserving error context, redacts API keys/tokens/secrets via regex + Shannon entropy, and reports estimated tokens saved.",
                "annotations": {
                    "title": "Scrub Terminal Log",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                },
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
                            "maximum": 6.0
                        },
                        "token_estimator": {
                            "type": "string",
                            "enum": ["bpe-approx", "chars4"]
                        },
                        "summary_footer": { "type": "boolean" }
                    },
                    "required": ["text"]
                }
            }),
            json!({
                "name": "scrub_file",
                "description": "Read a local log file within allowed workspace roots (optionally reading only the last `tail_bytes` for large logs) and return its compressed, secret-redacted output with token savings metrics.",
                "annotations": {
                    "title": "Scrub Local Log File",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Path to the log file to read and scrub (must reside within an allowed workspace root)."
                        },
                        "tail_bytes": {
                            "type": "integer",
                            "minimum": 1024,
                            "maximum": 16_777_216,
                            "description": "Optional byte limit to read from the end of a large log file (defaults to 8 MiB, max 16 MiB)."
                        },
                        "preset": {
                            "type": "string",
                            "enum": ["default", "aggressive", "conservative", "redact-only"]
                        },
                        "strip_ansi": { "type": "boolean" },
                        "collapse_progress": { "type": "boolean" },
                        "deduplicate": { "type": "boolean" },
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
                            "maximum": 6.0
                        },
                        "token_estimator": {
                            "type": "string",
                            "enum": ["bpe-approx", "chars4"]
                        },
                        "summary_footer": { "type": "boolean" }
                    },
                    "required": ["path"]
                }
            }),
            json!({
                "name": "analyze_secrets",
                "description": "Audit terminal log text for leaked API keys, tokens, private keys, and high-entropy secrets. Returns rule names, counts, and 1-based line numbers without exposing raw secret values.",
                "annotations": {
                    "title": "Analyze Log for Secrets",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                },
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
                            "maximum": 6.0
                        }
                    },
                    "required": ["text"]
                }
            }),
        ];

        if self.config.allow_exec {
            tools.push(json!({
                "name": "run_and_scrub",
                "description": "Execute a program with explicit arguments (no shell expansion, null stdin, bounded timeout and output size), capture combined stdout/stderr, and return the exit code plus compressed, secret-redacted terminal output and token savings stats.",
                "annotations": {
                    "title": "Run Command and Scrub Output",
                    "readOnlyHint": false,
                    "destructiveHint": true,
                    "idempotentHint": false,
                    "openWorldHint": true
                },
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
                            "description": "Optional working directory (must reside within an allowed workspace root)."
                        },
                        "timeout_ms": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 300_000,
                            "description": "Execution timeout in milliseconds (defaults to 60000, max 300000)."
                        },
                        "max_output_bytes": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 16_777_216,
                            "description": "Maximum combined stdout/stderr bytes captured before terminating the child (defaults to 16 MiB, max 16 MiB)."
                        },
                        "preset": {
                            "type": "string",
                            "enum": ["default", "aggressive", "conservative", "redact-only"]
                        },
                        "strip_ansi": { "type": "boolean" },
                        "collapse_progress": { "type": "boolean" },
                        "deduplicate": { "type": "boolean" },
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
                            "maximum": 6.0
                        },
                        "token_estimator": {
                            "type": "string",
                            "enum": ["bpe-approx", "chars4"]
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
            return self.rpc_error(id, -32602, "Invalid params: missing `name`");
        };
        let args = match params.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(v) if v.is_object() => v.clone(),
            Some(_) => {
                return self.rpc_error(id, -32602, "Invalid params: `arguments` must be an object");
            }
        };

        match name {
            "scrub_log" => self.tool_scrub_log(id, &args),
            "scrub_file" => self.tool_scrub_file(id, &args),
            "analyze_secrets" => self.tool_analyze_secrets(id, &args),
            "run_and_scrub" => {
                if !self.config.allow_exec {
                    return self.tool_err(
                        id,
                        "Tool `run_and_scrub` is disabled. Start the server with `agentscrub mcp --allow-exec` to enable command execution.",
                    );
                }
                self.tool_run_and_scrub(id, &args)
            }
            _ => self.rpc_error(id, -32602, &format!("Unknown tool: {name}")),
        }
    }

    fn tool_scrub_log(&self, id: &Value, args: &Value) -> Value {
        let Some(text) = args.get("text").and_then(Value::as_str) else {
            return self.rpc_error(id, -32602, "Invalid params: `text` string is required");
        };

        let scrubber = match self.scrubber_for_args(args) {
            Ok(s) => s,
            Err(msg) => return self.tool_err(id, &msg),
        };

        let res = scrubber.scrub(text);
        let display_text = format_scrub_display_text(&res, scrubber.config().summary_footer);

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
            return self.rpc_error(id, -32602, "Invalid params: `path` string is required");
        };
        if let Err(msg) = reject_unsafe_raw_path(path, "path") {
            return self.tool_err(id, &msg);
        }

        let tail_bytes = match args.get("tail_bytes") {
            None | Some(Value::Null) => DEFAULT_MAX_FILE_BYTES,
            Some(val) => {
                let Some(raw_bytes) = val.as_u64() else {
                    return self.tool_err(
                        id,
                        "`tail_bytes` must be a positive integer between 1024 and 16777216",
                    );
                };
                let Ok(parsed) = usize::try_from(raw_bytes) else {
                    return self.tool_err(
                        id,
                        "`tail_bytes` exceeds the 16 MiB (16777216 byte) safety limit",
                    );
                };
                if !(MIN_TAIL_BYTES..=MAX_FILE_BYTES).contains(&parsed) {
                    return self.tool_err(
                        id,
                        &format!(
                            "`tail_bytes` must be between {MIN_TAIL_BYTES} and {MAX_FILE_BYTES} bytes (got {parsed})"
                        ),
                    );
                }
                parsed
            }
        };

        let scrubber = match self.scrubber_for_args(args) {
            Ok(s) => s,
            Err(msg) => return self.tool_err(id, &msg),
        };

        let validated_path = match self.validate_workspace_path(Path::new(path)) {
            Ok(p) => p,
            Err(msg) => return self.tool_err(id, &msg),
        };

        let raw =
            match read_file_tail_utf8(&validated_path, tail_bytes, self.effective_roots.as_deref())
            {
                Ok(content) => content,
                Err(e) => return self.tool_err(id, &format!("Failed to read `{path}`: {e}")),
            };

        let res = scrubber.scrub(&raw);
        let display_text = format_scrub_display_text(&res, scrubber.config().summary_footer);
        let safe_echo_path = self.sanitize_error_text(path);

        jsonrpc_ok(
            id,
            &json!({
                "content": [{ "type": "text", "text": display_text }],
                "structuredContent": {
                    "path": safe_echo_path,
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
            return self.rpc_error(id, -32602, "Invalid params: `text` string is required");
        };

        let scrubber = match self.scrubber_for_args(args) {
            Ok(s) => s,
            Err(msg) => return self.tool_err(id, &msg),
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
            return self.rpc_error(id, -32602, "Invalid params: `program` string is required");
        };
        if program.trim().is_empty() || program.contains('\0') {
            return self.tool_err(
                id,
                "Invalid `program`: executable name must be non-empty and must not contain NUL bytes",
            );
        }

        let cmd_args: Vec<String> = match args.get("args") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(arr)) => {
                let mut parsed = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return self.rpc_error(
                            id,
                            -32602,
                            "Invalid params: every element of `args` must be a string",
                        );
                    };
                    if s.contains('\0') {
                        return self
                            .tool_err(id, "Invalid `args`: arguments must not contain NUL bytes");
                    }
                    parsed.push(s.to_string());
                }
                parsed
            }
            Some(_) => {
                return self.rpc_error(
                    id,
                    -32602,
                    "Invalid params: `args` must be an array of strings",
                );
            }
        };

        let explicit_cwd: Option<&str> = match args.get("cwd") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                if let Err(msg) = reject_unsafe_raw_path(s, "cwd") {
                    return self.tool_err(id, &msg);
                }
                Some(s.as_str())
            }
            Some(_) => {
                return self.rpc_error(id, -32602, "Invalid params: `cwd` must be a string");
            }
        };

        let timeout_ms = match args.get("timeout_ms") {
            None | Some(Value::Null) => DEFAULT_EXEC_TIMEOUT_MS,
            Some(val) => {
                let Some(ms) = val.as_u64() else {
                    return self.tool_err(
                        id,
                        &format!(
                            "`timeout_ms` must be an integer between 1 and {MAX_EXEC_TIMEOUT_MS}"
                        ),
                    );
                };
                if !(1..=MAX_EXEC_TIMEOUT_MS).contains(&ms) {
                    return self.tool_err(
                        id,
                        &format!(
                            "`timeout_ms` must be between 1 and {MAX_EXEC_TIMEOUT_MS} ms (got {ms})"
                        ),
                    );
                }
                ms
            }
        };

        let max_output_bytes = match args.get("max_output_bytes") {
            None | Some(Value::Null) => DEFAULT_MAX_EXEC_OUTPUT_BYTES,
            Some(val) => {
                let Some(raw_bytes) = val.as_u64() else {
                    return self.tool_err(
                        id,
                        &format!(
                            "`max_output_bytes` must be an integer between 1 and {MAX_EXEC_OUTPUT_BYTES}"
                        ),
                    );
                };
                let Ok(parsed) = usize::try_from(raw_bytes) else {
                    return self.tool_err(
                        id,
                        &format!(
                            "`max_output_bytes` exceeds the {MAX_EXEC_OUTPUT_BYTES} byte safety limit"
                        ),
                    );
                };
                if !(1..=MAX_EXEC_OUTPUT_BYTES).contains(&parsed) {
                    return self.tool_err(
                        id,
                        &format!(
                            "`max_output_bytes` must be between 1 and {MAX_EXEC_OUTPUT_BYTES} bytes (got {parsed})"
                        ),
                    );
                }
                parsed
            }
        };

        let scrubber = match self.scrubber_for_args(args) {
            Ok(s) => s,
            Err(msg) => return self.tool_err(id, &msg),
        };

        let resolved_cwd: Option<PathBuf> = match explicit_cwd {
            Some(dir_str) => match self.validate_workspace_path(Path::new(dir_str)) {
                Ok(canon) => {
                    if !canon.is_dir() {
                        return self.tool_err(
                            id,
                            &format!("Invalid `cwd`: `{dir_str}` is not a directory"),
                        );
                    }
                    Some(canon)
                }
                Err(msg) => return self.tool_err(id, &msg),
            },
            None => match self.effective_roots {
                None => None,
                Some(ref roots) => {
                    if roots.is_empty() {
                        return self
                            .tool_err(id, "Access denied: no valid workspace root is configured");
                    }
                    let cwd_in_roots = std::env::current_dir()
                        .and_then(std::fs::canonicalize)
                        .is_ok_and(|cur| roots.iter().any(|r| cur.starts_with(r)));
                    if cwd_in_roots {
                        None
                    } else {
                        Some(roots[0].clone())
                    }
                }
            },
        };

        let run_opts = CommandRunOptions {
            cwd: resolved_cwd.as_deref(),
            inherit_stdin: false,
            timeout: Some(Duration::from_millis(timeout_ms)),
            max_output_bytes: Some(max_output_bytes),
        };

        let (exit_code, raw_output) = match run_command_merged(program, &cmd_args, run_opts) {
            Ok(res) => res,
            Err(e) => return self.tool_err(id, &format!("Failed to execute `{program}`: {e}")),
        };

        let res = scrubber.scrub(&raw_output);
        let body_with_footer = format_scrub_display_text(&res, scrubber.config().summary_footer);
        let display_text = format!("exit_code={exit_code}\n{body_with_footer}");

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

    fn validate_workspace_path(&self, raw_path: &Path) -> Result<PathBuf, String> {
        let Some(ref roots) = self.effective_roots else {
            return Ok(raw_path.to_path_buf());
        };
        if roots.is_empty() {
            return Err("Access denied: no valid workspace root is configured".to_string());
        }

        let abs_candidate = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| format!("Failed to resolve current directory: {e}"))?
                .join(raw_path)
        };

        match std::fs::canonicalize(&abs_candidate) {
            Ok(canonical) => {
                if roots.iter().any(|root| canonical.starts_with(root)) {
                    Ok(canonical)
                } else {
                    Err(format!(
                        "Access denied: `{}` resolves outside allowed workspace roots (use `--allow-root <DIR>` to grant access)",
                        raw_path.display()
                    ))
                }
            }
            Err(err) => {
                if !ancestor_is_within_roots(&abs_candidate, roots) {
                    return Err(format!(
                        "Access denied: `{}` resolves outside allowed workspace roots (use `--allow-root <DIR>` to grant access)",
                        raw_path.display()
                    ));
                }
                if std::fs::symlink_metadata(&abs_candidate)
                    .is_ok_and(|m| m.file_type().is_symlink())
                {
                    return Err(format!(
                        "Access denied: `{}` is a dangling or unresolvable symbolic link",
                        raw_path.display()
                    ));
                }
                Err(format!("Failed to read `{}`: {err}", raw_path.display()))
            }
        }
    }

    fn scrubber_for_args(&self, args: &Value) -> Result<Cow<'_, Scrubber>, String> {
        if !has_config_overrides(args) {
            if let Some(ref base) = self.base_scrubber {
                return Ok(Cow::Borrowed(base));
            }
        }
        let cfg = self.config_from_args(args)?;
        Scrubber::new(cfg)
            .map(Cow::Owned)
            .map_err(|e| e.to_string())
    }

    fn config_from_args(&self, args: &Value) -> Result<ScrubConfig, String> {
        let operator_enforces_entropy =
            self.config.base_config.redact_secrets && self.config.base_config.redact_entropy;

        let mut cfg = if let Some(preset_str) = parse_optional_str(args, "preset")? {
            let preset = match preset_str {
                "default" => Preset::Default,
                "aggressive" => Preset::Aggressive,
                "conservative" => Preset::Conservative,
                "redact-only" => Preset::RedactOnly,
                other => return Err(format!("Unknown preset `{other}`")),
            };
            // Preserve operator-configured redaction policy (`custom_rules`, `allowlist`,
            // `redact_style`, `token_estimator`, and entropy floor) when applying a preset.
            let mut preset_cfg = ScrubConfig::from_preset(preset);
            preset_cfg
                .custom_rules
                .clone_from(&self.config.base_config.custom_rules);
            preset_cfg
                .allowlist
                .clone_from(&self.config.base_config.allowlist);
            preset_cfg.redact_style = self.config.base_config.redact_style;
            preset_cfg.token_estimator = self.config.base_config.token_estimator;
            preset_cfg.redact_secrets = self.config.base_config.redact_secrets;
            preset_cfg.redact_entropy = self.config.base_config.redact_entropy;
            if operator_enforces_entropy {
                preset_cfg.entropy_threshold = preset_cfg
                    .entropy_threshold
                    .min(self.config.base_config.entropy_threshold);
            }
            preset_cfg
        } else {
            self.config.base_config.clone()
        };

        if let Some(v) = parse_optional_bool(args, "strip_ansi")? {
            cfg.strip_ansi = v;
        }
        if let Some(v) = parse_optional_bool(args, "collapse_progress")? {
            cfg.collapse_progress = v;
        }
        if let Some(v) = parse_optional_bool(args, "deduplicate")? {
            cfg.deduplicate = v;
        }
        if let Some(v) = parse_optional_bool(args, "redact_secrets")? {
            if !v && self.config.base_config.redact_secrets {
                return Err(
                    "Disabling `redact_secrets` over MCP is not permitted unless the server was started with `--no-redact`"
                        .to_string(),
                );
            }
            cfg.redact_secrets = v;
        }
        if let Some(v) = parse_optional_bool(args, "redact_entropy")? {
            if !v && operator_enforces_entropy {
                return Err(
                    "Disabling `redact_entropy` over MCP is not permitted unless the server was started with `--no-entropy` or `--no-redact`"
                        .to_string(),
                );
            }
            cfg.redact_entropy = v;
        }
        if let Some(v) = parse_optional_str(args, "redact_style")? {
            cfg.redact_style = match v {
                "labeled" => RedactStyle::Labeled,
                "indexed" => RedactStyle::Indexed,
                "minimal" => RedactStyle::Minimal,
                other => return Err(format!("Unknown redact_style `{other}`")),
            };
        }
        if let Some(v) = parse_optional_usize(args, "max_lines")? {
            cfg.max_lines = Some(v);
        }
        if let Some(v) = parse_optional_usize(args, "context_before")? {
            cfg.context_before = v;
        }
        if let Some(v) = parse_optional_usize(args, "context_after")? {
            cfg.context_after = v;
        }
        if let Some(val) = args.get("entropy_threshold") {
            if !val.is_null() {
                let Some(raw_thresh) = val.as_f64() else {
                    return Err(
                        "`entropy_threshold` must be a number between 2.0 and 6.0".to_string()
                    );
                };
                if !(2.0..=6.0).contains(&raw_thresh) {
                    return Err(format!(
                        "invalid configuration: entropy_threshold must be between 2.0 and 6.0 (got {raw_thresh})"
                    ));
                }
                cfg.entropy_threshold = if operator_enforces_entropy {
                    raw_thresh.min(self.config.base_config.entropy_threshold)
                } else {
                    raw_thresh
                };
            }
        }
        if let Some(v) = parse_optional_bool(args, "summary_footer")? {
            cfg.summary_footer = v;
        }
        if let Some(v) = parse_optional_str(args, "token_estimator")? {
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

fn parse_optional_bool(args: &Value, key: &str) -> Result<Option<bool>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("`{key}` must be a boolean")),
    }
}

fn parse_optional_str<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn parse_optional_usize(args: &Value, key: &str) -> Result<Option<usize>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => {
            let Some(raw) = val.as_u64() else {
                return Err(format!("`{key}` must be a non-negative integer"));
            };
            usize::try_from(raw)
                .map(Some)
                .map_err(|_| format!("`{key}` value overflows platform usize"))
        }
    }
}

fn is_valid_rpc_id(id_val: &Value) -> bool {
    if id_val.is_i64() || id_val.is_u64() {
        return true;
    }
    let Some(s) = id_val.as_str() else {
        return false;
    };
    s.len() <= MAX_RPC_ID_BYTES
        && !s.chars().any(|c| {
            c.is_control()
                || crate::ansi::is_bidi_control(c)
                || matches!(c, '\u{2028}' | '\u{2029}')
        })
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out = String::with_capacity(max_chars + 3);
    for ch in s.chars().take(max_chars) {
        out.push(ch);
    }
    out.push_str("...");
    out
}

fn reject_unsafe_raw_path(raw: &str, field: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("Invalid `{field}`: path must not be empty"));
    }
    if raw.contains('\0') {
        return Err(format!(
            "Invalid `{field}`: path must not contain NUL bytes"
        ));
    }
    let b = trimmed.as_bytes();
    let is_sep = |c: u8| c == b'/' || c == b'\\';
    if b.len() >= 4
        && ((is_sep(b[0]) && is_sep(b[1]) && matches!(b[2], b'.' | b'?') && is_sep(b[3]))
            || (is_sep(b[0]) && b[1] == b'?' && b[2] == b'?' && is_sep(b[3])))
    {
        return Err(format!(
            "Access denied: `{field}` device namespace paths are not permitted"
        ));
    }

    // Strip any leading drive prefix (`C:` in `C:NUL` or `C:\dir\CON:stream`) and inspect every
    // path segment across both `.` and `:` (ADS / trailing colon) separators.
    let without_drive = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        &trimmed[2..]
    } else {
        trimmed
    };

    for seg in without_drive.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        let stem = seg.split(['.', ':']).next().unwrap_or("").trim();
        if is_windows_dos_device_stem(stem) {
            return Err(format!(
                "Access denied: `{field}` targets a reserved device node"
            ));
        }
    }
    Ok(())
}

fn is_windows_dos_device_stem(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) {
        return true;
    }
    if let Some(rest) = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
    {
        return matches!(
            rest,
            "1" | "2"
                | "3"
                | "4"
                | "5"
                | "6"
                | "7"
                | "8"
                | "9"
                | "\u{00B9}"
                | "\u{00B2}"
                | "\u{00B3}"
        );
    }
    false
}

fn ancestor_is_within_roots(abs_path: &Path, roots: &[PathBuf]) -> bool {
    let comps: Vec<Component<'_>> = abs_path.components().collect();
    for split in (1..=comps.len()).rev() {
        let prefix: PathBuf = comps[..split].iter().collect();
        if let Ok(mut resolved) = std::fs::canonicalize(&prefix) {
            for &comp in &comps[split..] {
                match comp {
                    Component::Normal(seg) => resolved.push(seg),
                    Component::CurDir => {}
                    Component::ParentDir => {
                        if !resolved.pop() {
                            return false;
                        }
                    }
                    Component::RootDir | Component::Prefix(_) => return false,
                }
            }
            return roots.iter().any(|root| resolved.starts_with(root));
        }
    }
    false
}

fn format_scrub_display_text(res: &ScrubResult, summary_footer_in_output: bool) -> String {
    if summary_footer_in_output {
        res.output.trim_end_matches('\n').to_string()
    } else {
        let footer = res.stats.format_footer();
        let body = res.output.trim_end_matches('\n');
        if body.is_empty() {
            footer
        } else {
            format!("{body}\n{footer}")
        }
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

fn has_config_overrides(args: &Value) -> bool {
    const OVERRIDE_KEYS: &[&str] = &[
        "preset",
        "strip_ansi",
        "collapse_progress",
        "deduplicate",
        "redact_secrets",
        "redact_entropy",
        "redact_style",
        "max_lines",
        "context_before",
        "context_after",
        "entropy_threshold",
        "summary_footer",
        "token_estimator",
    ];
    args.as_object()
        .is_some_and(|map| OVERRIDE_KEYS.iter().any(|key| map.contains_key(*key)))
}

enum LineRead {
    Eof,
    Line,
    Oversized,
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<LineRead> {
    let mut read_any = false;
    let mut oversized = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return if !read_any {
                Ok(LineRead::Eof)
            } else if oversized {
                Ok(LineRead::Oversized)
            } else {
                Ok(LineRead::Line)
            };
        }
        read_any = true;
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=nl_pos];
            if !oversized {
                if buf.len().saturating_add(chunk.len()) > max_bytes {
                    oversized = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(chunk);
                }
            }
            reader.consume(nl_pos + 1);
            return Ok(if oversized {
                LineRead::Oversized
            } else {
                LineRead::Line
            });
        }
        let len = available.len();
        if !oversized {
            if buf.len().saturating_add(len) > max_bytes {
                oversized = true;
                buf.clear();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }
}

fn read_file_tail_utf8(
    path: &Path,
    max_bytes: usize,
    enforced_roots: Option<&[PathBuf]>,
) -> io::Result<String> {
    let pre_meta = std::fs::metadata(path)?;
    if !pre_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    if let Some(roots) = enforced_roots {
        let post_canon = std::fs::canonicalize(path)?;
        if !roots.iter().any(|root| post_canon.starts_with(root)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "path resolved outside allowed workspace roots",
            ));
        }
    }
    let len = meta.len();
    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if len > cap {
        file.seek(SeekFrom::Start(len - cap))?;
    }
    let initial_cap = usize::try_from(len.min(cap)).unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    file.take(cap).read_to_end(&mut buf)?;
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

    #[test]
    fn oversized_rpc_frame_returns_error_and_keeps_serving_next_request() {
        let server = McpServer::new(McpServerConfig::default());
        let huge = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{}\"}}\n{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}\n",
            "x".repeat(512)
        );
        let mut cursor = Cursor::new(huge.as_bytes());
        let mut output = Vec::new();
        server
            .serve_io_with_max_line(&mut cursor, &mut output, 128)
            .expect("serve_io_with_max_line");

        let lines: Vec<Value> = String::from_utf8(output)
            .expect("utf8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("json"))
            .collect();

        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["error"]["code"], -32600);
        assert_eq!(lines[1]["id"], 2);
        assert!(lines[1]["result"].is_object());
    }

    #[test]
    fn scrub_file_rejects_excessive_tail_bytes_and_caps_reads() {
        let server = McpServer::new(McpServerConfig::default());
        let req = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "scrub_file",
                "arguments": {
                    "path": "/nonexistent",
                    "tail_bytes": (MAX_FILE_BYTES as u64) + 1
                }
            }
        });
        let resp = server
            .handle_raw_line(&req.to_string())
            .expect("tool error response");
        assert_eq!(resp["result"]["isError"], true);
    }

    #[test]
    fn mcp_blocks_disabling_secret_redaction_unless_server_opted_out() {
        let server = McpServer::new(McpServerConfig::default());
        let req = r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"scrub_log","arguments":{"text":"OPENAI_API_KEY=sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz\n","redact_secrets":false}}}"#;
        let resp = server.handle_raw_line(req).expect("response");
        assert_eq!(resp["result"]["isError"], true);
        let msg = resp["result"]["content"][0]["text"].as_str().expect("text");
        assert!(msg.contains("redact_secrets"));
        assert!(!msg.contains("sk-proj-"));

        // Operator-configured `--no-redact` preserves explicit opt-out.
        let mut opt_out_cfg = McpServerConfig::default();
        opt_out_cfg.base_config.redact_secrets = false;
        let opt_out_server = McpServer::new(opt_out_cfg);
        let resp_ok = opt_out_server.handle_raw_line(req).expect("response");
        assert_eq!(resp_ok["result"]["isError"], false);
    }

    #[test]
    fn mcp_enforces_tail_bytes_bounds_and_regular_file_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("sample.log");
        std::fs::write(&file, "hello world\n").expect("write");

        let server = McpServer::new(McpServerConfig {
            allowed_roots: vec![dir.path().to_path_buf()],
            ..McpServerConfig::default()
        });
        // Over 16 MiB cap
        let too_large = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "scrub_file",
                "arguments": {
                    "path": file.to_string_lossy(),
                    "tail_bytes": 64 * 1024 * 1024
                }
            }
        });
        let resp = server
            .handle_raw_line(&too_large.to_string())
            .expect("response");
        assert_eq!(resp["result"]["isError"], true);

        // Under 1024 byte minimum
        let too_small = json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "scrub_file",
                "arguments": {
                    "path": file.to_string_lossy(),
                    "tail_bytes": 16
                }
            }
        });
        let resp_small = server
            .handle_raw_line(&too_small.to_string())
            .expect("response");
        assert_eq!(resp_small["result"]["isError"], true);

        // Directory rejected by regular-file check
        let dir_call = json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "scrub_file",
                "arguments": {
                    "path": dir.path().to_string_lossy()
                }
            }
        });
        let resp_dir = server
            .handle_raw_line(&dir_call.to_string())
            .expect("response");
        assert_eq!(resp_dir["result"]["isError"], true);
        assert!(resp_dir["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .contains("not a regular file"));
    }

    #[test]
    fn read_bounded_line_rejects_oversized_frame_and_recovers_on_next_line() {
        let mut input = vec![b'a'; 64];
        input.push(b'\n');
        input.extend_from_slice(b"{\"ok\":true}\n");

        let mut cursor = Cursor::new(input);
        let mut buf = Vec::new();
        let first = read_bounded_line(&mut cursor, &mut buf, 32).expect("read1");
        assert!(matches!(first, LineRead::Oversized));
        assert_eq!(buf, [] as [u8; 0]);

        buf.clear();
        let second = read_bounded_line(&mut cursor, &mut buf, 32).expect("read2");
        assert!(matches!(second, LineRead::Line));
        assert_eq!(buf, b"{\"ok\":true}\n");
    }

    #[test]
    fn enforces_jsonrpc_version_non_null_id_strict_args_and_2025_06_18_annotations() {
        let server = McpServer::new(McpServerConfig {
            allow_exec: true,
            ..McpServerConfig::default()
        });

        // Missing or wrong jsonrpc version -> -32600
        let wrong_ver = server
            .handle_raw_line(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#)
            .expect("resp");
        assert_eq!(wrong_ver["error"]["code"], -32600);
        assert_eq!(wrong_ver["id"], 1);

        let missing_ver = server
            .handle_raw_line(r#"{"id":2,"method":"ping"}"#)
            .expect("resp");
        assert_eq!(missing_ver["error"]["code"], -32600);
        assert_eq!(missing_ver["id"], 2);

        // Explicit null id -> -32600
        let null_id = server
            .handle_raw_line(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#)
            .expect("resp");
        assert_eq!(null_id["error"]["code"], -32600);

        // Non-string element in run_and_scrub `args` -> -32602
        let bad_args = server
            .handle_raw_line(
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_and_scrub","arguments":{"program":"echo","args":["ok",123,true]}}}"#,
            )
            .expect("resp");
        assert_eq!(bad_args["error"]["code"], -32602);

        // Protocol 2025-06-18 negotiation & tool annotations
        let init = server
            .handle_raw_line(
                r#"{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            )
            .expect("resp");
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");

        let list = server
            .handle_raw_line(r#"{"jsonrpc":"2.0","id":5,"method":"tools/list"}"#)
            .expect("resp");
        let tools = list["result"]["tools"].as_array().expect("tools");
        assert_eq!(tools.len(), 4);
        for tool in tools {
            assert!(tool["annotations"].is_object());
        }
        let scrub_log = tools.iter().find(|t| t["name"] == "scrub_log").unwrap();
        assert_eq!(scrub_log["annotations"]["readOnlyHint"], true);
        let run_tool = tools.iter().find(|t| t["name"] == "run_and_scrub").unwrap();
        assert_eq!(run_tool["annotations"]["readOnlyHint"], false);
        assert_eq!(run_tool["annotations"]["destructiveHint"], true);
    }

    #[test]
    fn clamps_mcp_entropy_threshold_and_fixes_empty_or_duplicate_footers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let empty_file = dir.path().join("empty.log");
        std::fs::write(&empty_file, "").expect("write empty");

        let server = McpServer::new(McpServerConfig {
            allowed_roots: vec![dir.path().to_path_buf()],
            ..McpServerConfig::default()
        });

        // 1. Out-of-range entropy_threshold 6.5 is rejected
        let over_max = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "scrub_log",
                "arguments": {
                    "text": "mystery_blob=9xK2mP7vQ4wL8nR1zB5cT3yF6hJ0dG8sA4eU\n",
                    "entropy_threshold": 6.5
                }
            }
        });
        let r1 = server.handle_raw_line(&over_max.to_string()).expect("r1");
        assert_eq!(r1["result"]["isError"], true);

        // 2. High valid entropy_threshold (5.9 > base 4.5) is clamped to base 4.5 so secret is redacted
        let clamped = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "scrub_log",
                "arguments": {
                    "text": "mystery_blob=9xK2mP7vQ4wL8nR1zB5cT3yF6hJ0dG8sA4eU\n",
                    "entropy_threshold": 5.9
                }
            }
        });
        let r2 = server.handle_raw_line(&clamped.to_string()).expect("r2");
        assert_eq!(r2["result"]["isError"], false);
        let out2 = r2["result"]["structuredContent"]["output"]
            .as_str()
            .expect("out2");
        assert!(out2.contains("[REDACTED:HIGH_ENTROPY_SECRET]"));
        assert!(!out2.contains("9xK2mP7vQ4wL8nR1zB5cT3yF6hJ0dG8sA4eU"));

        // 3. Empty file display_text has no leading newline; summary_footer=true has no duplicate footer
        let empty_call = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "scrub_file",
                "arguments": {
                    "path": empty_file.to_string_lossy()
                }
            }
        });
        let r3 = server.handle_raw_line(&empty_call.to_string()).expect("r3");
        let disp3 = r3["result"]["content"][0]["text"].as_str().expect("disp3");
        assert!(
            !disp3.starts_with('\n'),
            "empty file display_text had leading newline: {disp3:?}"
        );

        let footer_call = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "scrub_log",
                "arguments": {
                    "text": "note mentioning [AgentScrub: literal]\n",
                    "summary_footer": true
                }
            }
        });
        let r4 = server
            .handle_raw_line(&footer_call.to_string())
            .expect("r4");
        let disp4 = r4["result"]["content"][0]["text"].as_str().expect("disp4");
        // 1 literal mention in input + 1 actual summary footer (not 2 footers)
        assert_eq!(disp4.matches("[AgentScrub:").count(), 2);
    }

    #[test]
    fn enforces_workspace_root_jail_and_blocks_symlink_escapes() {
        let allowed_dir = tempfile::tempdir().expect("allowed tempdir");
        let outside_dir = tempfile::tempdir().expect("outside tempdir");

        let allowed_file = allowed_dir.path().join("inside.log");
        let outside_file = outside_dir.path().join("outside.log");
        std::fs::write(&allowed_file, "inside ok\n").expect("write inside");
        std::fs::write(&outside_file, "TOP_SECRET_HOST_DATA\n").expect("write outside");

        let server = McpServer::new(McpServerConfig {
            allow_exec: true,
            allowed_roots: vec![allowed_dir.path().to_path_buf()],
            ..McpServerConfig::default()
        });

        // Inside root succeeds
        let ok_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "scrub_file",
                "arguments": { "path": allowed_file.to_string_lossy() }
            }
        });
        let ok_resp = server.handle_raw_line(&ok_req.to_string()).expect("ok");
        assert_eq!(ok_resp["result"]["isError"], false);

        // Outside root rejected without leaking content
        let bad_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "scrub_file",
                "arguments": { "path": outside_file.to_string_lossy() }
            }
        });
        let bad_resp = server.handle_raw_line(&bad_req.to_string()).expect("bad");
        assert_eq!(bad_resp["result"]["isError"], true);
        assert!(!bad_resp.to_string().contains("TOP_SECRET_HOST_DATA"));

        // Outside `cwd` in run_and_scrub rejected
        let bad_cwd = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "run_and_scrub",
                "arguments": {
                    "program": "echo",
                    "args": ["hi"],
                    "cwd": outside_dir.path().to_string_lossy()
                }
            }
        });
        let cwd_resp = server.handle_raw_line(&bad_cwd.to_string()).expect("cwd");
        assert_eq!(cwd_resp["result"]["isError"], true);

        #[cfg(unix)]
        {
            let escape_link = allowed_dir.path().join("escape.log");
            std::os::unix::fs::symlink(&outside_file, &escape_link).expect("symlink");
            let sym_req = json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "scrub_file",
                    "arguments": { "path": escape_link.to_string_lossy() }
                }
            });
            let sym_resp = server.handle_raw_line(&sym_req.to_string()).expect("sym");
            assert_eq!(sym_resp["result"]["isError"], true);
            assert!(!sym_resp.to_string().contains("TOP_SECRET_HOST_DATA"));
        }
    }
}
