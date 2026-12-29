//! Cross-platform command-line interface for `AgentScrub`.

use crate::config::{CustomRule, Preset, RedactStyle, ScrubConfig, ScrubError, TokenEstimatorMode};
use crate::pipeline::Scrubber;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const CLI_AFTER_HELP: &str = "\
Examples:
  cargo test --color=always 2>&1 | agentscrub --stats
  agentscrub exec --stats -- pytest -vv
  agentscrub build.log -o clean.log --preset aggressive --max-lines 150
  agentscrub audit --fail-on-secrets transcript.log
  agentscrub mcp --allow-root .";

/// Cross-platform coding-agent log compressor and secret redactor.
#[derive(Debug, Parser)]
#[command(
    name = "agentscrub",
    version,
    about = "Compress and redact noisy coding-agent terminal logs (CLI + optional MCP stdio server).",
    long_about = "AgentScrub cleans noisy coding-agent terminal logs by stripping ANSI/C1/BiDi controls, collapsing progress bars and spinners, deduplicating repeated lines while preserving error context, redacting API keys/tokens/secrets with regex + Shannon entropy rules, and reporting estimated LLM tokens saved.",
    after_help = CLI_AFTER_HELP
)]
pub struct Cli {
    /// Optional subcommand (`exec`, `audit`, or `mcp` when built with the `mcp` feature).
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// Input log files to scrub (reads from stdin if omitted or `-`).
    #[arg(value_name = "FILE")]
    pub files: Vec<PathBuf>,

    /// Shared scrubbing and reporting options.
    #[command(flatten)]
    pub scrub: ScrubArgs,
}

/// Available `agentscrub` subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Execute a command cross-platform, capture combined stdout/stderr, scrub output, and preserve exit code.
    Exec(ExecArgs),

    /// Audit log input for leaked secrets without printing raw secret values.
    Audit(AuditArgs),

    /// Start the optional Model Context Protocol (MCP) JSON-RPC 2.0 stdio server.
    #[cfg(feature = "mcp")]
    Mcp(McpArgs),
}

/// Arguments for `agentscrub exec [OPTIONS] -- <COMMAND> [ARGS...]`.
#[derive(Debug, Args)]
pub struct ExecArgs {
    /// Redirect child stdin from `/dev/null` (`NUL` on Windows) instead of inheriting stdin.
    #[arg(long)]
    pub stdin_null: bool,

    /// Maximum execution time in milliseconds before terminating the child process.
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,

    /// Maximum combined stdout/stderr bytes captured before terminating the child process.
    #[arg(long, value_name = "BYTES")]
    pub max_output_bytes: Option<usize>,

    /// Command and arguments to run (place after `--`).
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

/// Arguments for `agentscrub audit`.
#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Input log files to audit (reads from stdin if omitted or `-`).
    #[arg(value_name = "FILE")]
    pub files: Vec<PathBuf>,

    /// Exit with status code 2 if one or more secrets are detected.
    #[arg(long)]
    pub fail_on_secrets: bool,
}

/// Arguments for `agentscrub mcp`.
#[cfg(feature = "mcp")]
#[derive(Debug, Args)]
pub struct McpArgs {
    /// Enable the opt-in `run_and_scrub` MCP tool for executing commands.
    #[arg(long)]
    pub allow_exec: bool,

    /// Allowed workspace root directory for `scrub_file` and `run_and_scrub` `cwd`
    /// (repeatable; defaults to the current working directory when omitted).
    #[arg(long = "allow-root", value_name = "DIR")]
    pub allow_roots: Vec<PathBuf>,

    /// Disable workspace root path restriction for `scrub_file` and `run_and_scrub` `cwd`.
    #[arg(long)]
    pub allow_any_root: bool,
}

/// CLI preset selector.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliPreset {
    /// Balanced compression, error context preservation, and full secret redaction.
    Default,
    /// Maximum token savings with tighter context windows and stricter deduplication.
    Aggressive,
    /// Minimal safe compression (ANSI + progress + exact consecutive dedup) with wider error context.
    Conservative,
    /// Only redact secrets without compressing or stripping ANSI codes.
    RedactOnly,
}

impl From<CliPreset> for Preset {
    fn from(value: CliPreset) -> Self {
        match value {
            CliPreset::Default => Self::Default,
            CliPreset::Aggressive => Self::Aggressive,
            CliPreset::Conservative => Self::Conservative,
            CliPreset::RedactOnly => Self::RedactOnly,
        }
    }
}

/// CLI redaction placeholder style.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliRedactStyle {
    /// `[REDACTED:RULE_NAME]`
    Labeled,
    /// `[REDACTED:RULE_NAME#1]` (deterministic per-run correlation index)
    Indexed,
    /// `[REDACTED]`
    Minimal,
}

impl From<CliRedactStyle> for RedactStyle {
    fn from(value: CliRedactStyle) -> Self {
        match value {
            CliRedactStyle::Labeled => Self::Labeled,
            CliRedactStyle::Indexed => Self::Indexed,
            CliRedactStyle::Minimal => Self::Minimal,
        }
    }
}

/// CLI token estimator mode.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliTokenEstimator {
    /// BPE-aware heuristic approximating modern LLM tokenizers.
    BpeApprox,
    /// Classic `ceil(chars / 4)` baseline.
    Chars4,
}

impl From<CliTokenEstimator> for TokenEstimatorMode {
    fn from(value: CliTokenEstimator) -> Self {
        match value {
            CliTokenEstimator::BpeApprox => Self::BpeApprox,
            CliTokenEstimator::Chars4 => Self::Chars4,
        }
    }
}

/// Shared scrubbing, redaction, and output-reporting CLI flags.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct ScrubArgs {
    /// Scrubbing preset (`default`, `aggressive`, `conservative`, `redact-only`).
    #[arg(
        short,
        long,
        value_enum,
        default_value_t = CliPreset::Default,
        global = true,
        help_heading = "Compression & Context"
    )]
    pub preset: CliPreset,

    /// Write scrubbed output to a file instead of stdout.
    #[arg(
        short,
        long,
        value_name = "PATH",
        global = true,
        help_heading = "Output & Reporting"
    )]
    pub output: Option<PathBuf>,

    /// Print a tabular token-savings and redaction report to stderr.
    #[arg(short, long, global = true, help_heading = "Output & Reporting")]
    pub stats: bool,

    /// Print machine-readable JSON stats to stderr (keeps stdout clean for piping).
    #[arg(long, global = true, help_heading = "Output & Reporting")]
    pub stats_json: bool,

    /// Emit a single JSON object `{ "output", "stats", "findings" }` to stdout.
    #[arg(long, global = true, help_heading = "Output & Reporting")]
    pub json: bool,

    /// Append a compact one-line `[AgentScrub: ...]` savings footer to scrubbed output.
    #[arg(long, global = true, help_heading = "Output & Reporting")]
    pub summary_footer: bool,

    /// Disable ANSI color accents in reports and diagnostics (also honors `NO_COLOR`).
    #[arg(long, global = true, help_heading = "Output & Reporting")]
    pub no_color: bool,

    /// Disable ANSI escape sequence stripping.
    #[arg(long, global = true, help_heading = "Compression & Context")]
    pub no_ansi: bool,

    /// Disable progress-bar and spinner collapsing.
    #[arg(long, global = true, help_heading = "Compression & Context")]
    pub no_progress: bool,

    /// Disable line deduplication.
    #[arg(long, global = true, help_heading = "Compression & Context")]
    pub no_dedup: bool,

    /// Disable fuzzy/structural duplicate collapsing (keeps exact consecutive dedup).
    #[arg(long, global = true, help_heading = "Compression & Context")]
    pub no_fuzzy_dedup: bool,

    /// Disable all secret redaction.
    #[arg(long, global = true, help_heading = "Secret Redaction")]
    pub no_redact: bool,

    /// Disable Shannon entropy secret detection (keeps regex rules active).
    #[arg(long, global = true, help_heading = "Secret Redaction")]
    pub no_entropy: bool,

    /// Lines preserved before each detected error/panic/failure line.
    #[arg(
        long,
        value_name = "N",
        global = true,
        help_heading = "Compression & Context"
    )]
    pub context_before: Option<usize>,

    /// Lines preserved after each detected error/panic/failure line.
    #[arg(
        long,
        value_name = "N",
        global = true,
        help_heading = "Compression & Context"
    )]
    pub context_after: Option<usize>,

    /// Hard maximum output lines (prioritizing protected error context and summaries).
    #[arg(
        long,
        value_name = "N",
        global = true,
        help_heading = "Compression & Context"
    )]
    pub max_lines: Option<usize>,

    /// Shannon entropy threshold (bits/char) for high-entropy token detection (2.0..=6.0).
    #[arg(
        long,
        value_name = "BITS",
        global = true,
        help_heading = "Secret Redaction"
    )]
    pub entropy_threshold: Option<f64>,

    /// Placeholder style for redacted secrets (`labeled`, `indexed`, `minimal`).
    #[arg(long, value_enum, global = true, help_heading = "Secret Redaction")]
    pub redact_style: Option<CliRedactStyle>,

    /// Add a custom redaction regex in `NAME=REGEX` format (repeatable).
    #[arg(
        long = "custom-rule",
        value_name = "NAME=REGEX",
        global = true,
        help_heading = "Secret Redaction"
    )]
    pub custom_rules: Vec<String>,

    /// Add a regex pattern for values that must never be redacted (repeatable).
    #[arg(
        long = "allowlist",
        value_name = "REGEX",
        global = true,
        help_heading = "Secret Redaction"
    )]
    pub allowlist: Vec<String>,

    /// Token estimation algorithm (`bpe-approx` or `chars4`).
    #[arg(long, value_enum, global = true, help_heading = "Token Estimation")]
    pub token_estimator: Option<CliTokenEstimator>,
}

impl ScrubArgs {
    /// Builds a validated [`ScrubConfig`] from parsed CLI flags.
    pub fn to_config(&self) -> Result<ScrubConfig, ScrubError> {
        let mut cfg = ScrubConfig::from_preset(self.preset.into());

        if self.no_ansi {
            cfg.strip_ansi = false;
        }
        if self.no_progress {
            cfg.collapse_progress = false;
        }
        if self.no_dedup {
            cfg.deduplicate = false;
            cfg.fuzzy_dedup = false;
            cfg.collapse_cycles = false;
        }
        if self.no_fuzzy_dedup {
            cfg.fuzzy_dedup = false;
        }
        if self.no_redact {
            cfg.redact_secrets = false;
        }
        if self.no_entropy {
            cfg.redact_entropy = false;
        }
        if let Some(n) = self.context_before {
            cfg.context_before = n;
        }
        if let Some(n) = self.context_after {
            cfg.context_after = n;
        }
        if let Some(n) = self.max_lines {
            cfg.max_lines = Some(n);
        }
        if let Some(t) = self.entropy_threshold {
            cfg.entropy_threshold = t;
        }
        if let Some(style) = self.redact_style {
            cfg.redact_style = style.into();
        }
        if let Some(est) = self.token_estimator {
            cfg.token_estimator = est.into();
        }
        if self.summary_footer {
            cfg.summary_footer = true;
        }

        for raw_rule in &self.custom_rules {
            let Some((name, pattern)) = raw_rule.split_once('=') else {
                return Err(ScrubError::InvalidConfig(format!(
                    "custom rule `{raw_rule}` must use `NAME=REGEX` format"
                )));
            };
            cfg.custom_rules.push(CustomRule {
                name: name.trim().to_string(),
                pattern: pattern.to_string(),
            });
        }
        cfg.allowlist.clone_from(&self.allowlist);

        cfg.validate()?;
        Ok(cfg)
    }
}

/// Entry point invoked by `main.rs`.
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let no_color = cli.scrub.no_color;
    let no_redact = cli.scrub.no_redact;
    match execute(cli) {
        Ok(code) => code,
        Err(err) => {
            let use_color = crate::stats::stderr_supports_color(no_color);
            let formatted = format_cli_diagnostic(&err.to_string(), !no_redact, use_color);
            let _ = writeln!(io::stderr(), "{formatted}");
            ExitCode::FAILURE
        }
    }
}

/// Formats a CLI error diagnostic safely, stripping terminal escape/`BiDi` injection and redacting
/// accidental secret tokens while applying restrained Aegis Native styling only on color TTYs.
pub(crate) fn format_cli_diagnostic(raw_msg: &str, redact_secrets: bool, color: bool) -> String {
    let sanitized = crate::ansi::sanitize_terminal_text(raw_msg);
    let safe_msg = if redact_secrets {
        crate::redact::Redactor::from_config(&ScrubConfig::default())
            .map_or(sanitized.clone(), |r| r.redact(&sanitized).text)
    } else {
        sanitized
    };
    let clean = safe_msg.replace('\n', " ");
    if color {
        format!("\x1b[1magentscrub\x1b[0m: \x1b[31merror\x1b[0m: {clean}")
    } else {
        format!("agentscrub: error: {clean}")
    }
}

fn execute(cli: Cli) -> Result<ExitCode, ScrubError> {
    let config = cli.scrub.to_config()?;

    match cli.command {
        None => {
            let input = read_inputs(&cli.files)?;
            let scrubber = Scrubber::new(config)?;
            let result = scrubber.scrub(&input);
            emit_result(&result, &cli.scrub)?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Commands::Exec(exec_args)) => {
            if exec_args.timeout_ms == Some(0) {
                return Err(ScrubError::InvalidConfig(
                    "timeout_ms must be at least 1 when specified".to_string(),
                ));
            }
            if exec_args.max_output_bytes == Some(0) {
                return Err(ScrubError::InvalidConfig(
                    "max_output_bytes must be at least 1 when specified".to_string(),
                ));
            }
            let program = &exec_args.command[0];
            let args = &exec_args.command[1..];
            let run_opts = CommandRunOptions {
                cwd: None,
                inherit_stdin: !exec_args.stdin_null,
                timeout: exec_args.timeout_ms.map(Duration::from_millis),
                max_output_bytes: exec_args.max_output_bytes,
            };
            let (child_code, raw_output) = run_command_merged(program, args, run_opts)?;
            let scrubber = Scrubber::new(config)?;
            let result = scrubber.scrub(&raw_output);
            emit_result(&result, &cli.scrub)?;
            Ok(u8::try_from(child_code).map_or(ExitCode::FAILURE, ExitCode::from))
        }
        Some(Commands::Audit(audit_args)) => {
            let input = read_inputs(&audit_args.files)?;
            let scrubber = Scrubber::new(config)?;
            let analysis = scrubber.analyze_secrets(&input);

            let mut payload = Vec::new();
            if cli.scrub.json {
                serde_json::to_writer_pretty(&mut payload, &analysis)?;
                writeln!(payload)?;
            } else {
                let use_color = cli.scrub.output.is_none()
                    && crate::stats::stdout_supports_color(cli.scrub.no_color);
                let formatted = crate::stats::format_audit_human(&analysis, use_color);
                payload.extend_from_slice(formatted.as_bytes());
            }

            if let Some(ref out_path) = cli.scrub.output {
                write_file_atomic(out_path, &payload)?;
            } else {
                let mut out = io::stdout().lock();
                out.write_all(&payload)?;
                out.flush()?;
            }

            if audit_args.fail_on_secrets && analysis.total_secrets > 0 {
                Ok(ExitCode::from(2))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        #[cfg(feature = "mcp")]
        Some(Commands::Mcp(mcp_args)) => {
            let mut allowed_roots = Vec::with_capacity(mcp_args.allow_roots.len());
            for root in &mcp_args.allow_roots {
                let canonical = fs::canonicalize(root).map_err(|e| {
                    ScrubError::InvalidConfig(format!(
                        "invalid `--allow-root` directory `{}`: {e}",
                        root.display()
                    ))
                })?;
                if !canonical.is_dir() {
                    return Err(ScrubError::InvalidConfig(format!(
                        "`--allow-root` path `{}` is not a directory",
                        root.display()
                    )));
                }
                allowed_roots.push(canonical);
            }
            let server = crate::mcp::McpServer::new(crate::mcp::McpServerConfig {
                base_config: config,
                allow_exec: mcp_args.allow_exec,
                allowed_roots,
                allow_any_root: mcp_args.allow_any_root,
            });
            server.serve_stdio()?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn emit_result(result: &crate::pipeline::ScrubResult, args: &ScrubArgs) -> Result<(), ScrubError> {
    let payload = if args.json {
        format!("{}\n", serde_json::to_string_pretty(result)?)
    } else {
        result.output.clone()
    };

    if let Some(ref out_path) = args.output {
        write_file_atomic(out_path, payload.as_bytes())?;
    } else {
        let mut stdout = io::stdout().lock();
        stdout.write_all(payload.as_bytes())?;
        stdout.flush()?;
    }

    if args.stats_json {
        let mut stderr = io::stderr().lock();
        serde_json::to_writer(&mut stderr, &result.stats)?;
        writeln!(stderr)?;
    } else if args.stats {
        let use_color = crate::stats::stderr_supports_color(args.no_color);
        let mut stderr = io::stderr().lock();
        write!(stderr, "{}", result.stats.format_human_styled(use_color))?;
    }

    Ok(())
}

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomically writes `bytes` to `path` via a unique sibling temp file, `sync_all`, and `rename`.
///
/// Pre-existing files at `path` (including in-place input/output or symlink targets) are preserved
/// intact if writing or syncing fails, and temporary staging files are removed on error.
fn write_file_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let pid = std::process::id();

    let (tmp_path, mut tmp_file) = loop {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.agentscrub-tmp-{pid}-{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    };

    let write_res = (|| -> io::Result<()> {
        tmp_file.write_all(bytes)?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn read_inputs(files: &[PathBuf]) -> Result<String, ScrubError> {
    if files.is_empty() {
        return read_stdin_lossy();
    }

    let mut combined = String::new();
    for path in files {
        if path.as_os_str() == "-" {
            combined.push_str(&read_stdin_lossy()?);
        } else {
            let bytes = fs::read(path)?;
            combined.push_str(&String::from_utf8_lossy(&bytes));
        }
        if !combined.is_empty() && !combined.ends_with('\n') && files.len() > 1 {
            combined.push('\n');
        }
    }
    Ok(combined)
}

fn read_stdin_lossy() -> Result<String, ScrubError> {
    let mut buf = Vec::new();
    io::stdin().lock().read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct CommandRunOptions<'a> {
    pub cwd: Option<&'a Path>,
    pub inherit_stdin: bool,
    pub timeout: Option<Duration>,
    pub max_output_bytes: Option<usize>,
}

fn read_stream_chunks<R: Read>(mut reader: R, tx: &mpsc::SyncSender<Vec<u8>>) -> io::Result<()> {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                if tx.send(buf[..n].to_vec()).is_err() {
                    return Ok(());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

fn join_reader_on_abort(handle: Option<JoinHandle<io::Result<()>>>) {
    let Some(h) = handle else {
        return;
    };
    for _ in 0..10 {
        if h.is_finished() {
            let _ = h.join();
            return;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

pub(crate) fn run_command_merged(
    program: &str,
    args: &[String],
    options: CommandRunOptions<'_>,
) -> io::Result<(i32, String)> {
    let mut cmd = Command::new(program);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if !options.inherit_stdin {
        cmd.stdin(Stdio::null());
    }
    if let Some(dir) = options.cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd.spawn()?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(32);

    let out_handle = stdout.map(|out| {
        let tx_out = tx.clone();
        std::thread::spawn(move || read_stream_chunks(out, &tx_out))
    });

    let err_handle = stderr.map(|err| {
        let tx_err = tx.clone();
        std::thread::spawn(move || read_stream_chunks(err, &tx_err))
    });

    drop(tx);

    let started = Instant::now();
    let mut combined = Vec::new();
    let mut abort_err: Option<io::Error> = None;

    loop {
        let next_chunk = if let Some(timeout) = options.timeout {
            let elapsed = started.elapsed();
            if elapsed >= timeout {
                abort_err = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("command timed out after {} ms", timeout.as_millis()),
                ));
                break;
            }
            match rx.recv_timeout(timeout.saturating_sub(elapsed)) {
                Ok(chunk) => Some(chunk),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    abort_err = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("command timed out after {} ms", timeout.as_millis()),
                    ));
                    break;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => None,
            }
        } else {
            rx.recv().ok()
        };

        let Some(chunk) = next_chunk else {
            break;
        };

        if let Some(max_bytes) = options.max_output_bytes {
            if combined.len().saturating_add(chunk.len()) > max_bytes {
                abort_err = Some(io::Error::other(format!(
                    "command output exceeded maximum limit of {max_bytes} bytes"
                )));
                break;
            }
        }
        combined.extend_from_slice(&chunk);
    }

    if let Some(err) = abort_err {
        drop(rx);
        let _ = child.kill();
        let _ = child.wait();
        join_reader_on_abort(out_handle);
        join_reader_on_abort(err_handle);
        return Err(err);
    }

    drop(rx);

    if let Some(handle) = out_handle {
        handle.join().map_err(|_| {
            io::Error::other("stdout reader thread panicked while capturing command output")
        })??;
    }
    if let Some(handle) = err_handle {
        handle.join().map_err(|_| {
            io::Error::other("stderr reader thread panicked while capturing command output")
        })??;
    }

    let status = if let Some(timeout) = options.timeout {
        loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if started.elapsed() >= timeout {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("command timed out after {} ms", timeout.as_millis()),
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    } else {
        child.wait()?
    };

    let code = status.code().unwrap_or(1);
    Ok((code, String::from_utf8_lossy(&combined).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct ScriptedReader {
        steps: VecDeque<io::Result<Vec<u8>>>,
    }

    impl Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.steps.pop_front() {
                None => Ok(0),
                Some(Ok(bytes)) => {
                    let n = bytes.len().min(buf.len());
                    buf[..n].copy_from_slice(&bytes[..n]);
                    Ok(n)
                }
                Some(Err(err)) => Err(err),
            }
        }
    }

    #[test]
    fn read_stream_chunks_retries_eintr_and_preserves_all_bytes() {
        let reader = ScriptedReader {
            steps: VecDeque::from([
                Ok(b"hello ".to_vec()),
                Err(io::Error::new(io::ErrorKind::Interrupted, "EINTR")),
                Ok(b"world".to_vec()),
            ]),
        };
        let (tx, rx) = mpsc::sync_channel(8);
        read_stream_chunks(reader, &tx).expect("EINTR should be retried");
        drop(tx);
        let collected: Vec<u8> = rx.into_iter().flatten().collect();
        assert_eq!(collected, b"hello world");
    }

    #[test]
    fn read_stream_chunks_propagates_non_eintr_errors() {
        let reader = ScriptedReader {
            steps: VecDeque::from([
                Ok(b"partial".to_vec()),
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "pipe read failed",
                )),
            ]),
        };
        let (tx, _rx) = mpsc::sync_channel(8);
        let err = read_stream_chunks(reader, &tx).expect_err("non-EINTR read error must propagate");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn write_file_atomic_preserves_existing_directory_and_cleans_up_temp() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target_dir = dir.path().join("cannot_replace_dir");
        fs::create_dir(&target_dir).expect("create dir");
        let err = write_file_atomic(&target_dir, b"payload").expect_err("cannot overwrite dir");
        assert!(matches!(
            err.kind(),
            io::ErrorKind::IsADirectory
                | io::ErrorKind::PermissionDenied
                | io::ErrorKind::AlreadyExists
                | io::ErrorKind::Other
        ));
        let leftover: Vec<_> = fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains("agentscrub-tmp"))
            .collect();
        assert!(leftover.is_empty(), "temp file leaked: {leftover:?}");
    }

    #[cfg(unix)]
    #[test]
    fn run_command_merged_enforces_null_stdin_timeout_and_output_cap() {
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Null stdin returns EOF immediately for `head -n 1`
        let (code, out) = run_command_merged(
            "head",
            &["-n".to_string(), "1".to_string()],
            CommandRunOptions {
                cwd: Some(dir.path()),
                inherit_stdin: false,
                timeout: Some(Duration::from_secs(2)),
                max_output_bytes: Some(4096),
            },
        )
        .expect("head with null stdin");
        assert_eq!(code, 0);
        assert_eq!(out, "");

        // 2. Timeout terminates hung command
        let timeout_err = run_command_merged(
            "sleep",
            &["10".to_string()],
            CommandRunOptions {
                cwd: None,
                inherit_stdin: false,
                timeout: Some(Duration::from_millis(80)),
                max_output_bytes: Some(4096),
            },
        )
        .expect_err("sleep must time out");
        assert_eq!(timeout_err.kind(), io::ErrorKind::TimedOut);

        // 3. Output byte cap terminates runaway output flood
        let overflow_err = run_command_merged(
            "yes",
            &["flood_line_payload".to_string()],
            CommandRunOptions {
                cwd: None,
                inherit_stdin: false,
                timeout: Some(Duration::from_secs(5)),
                max_output_bytes: Some(1024),
            },
        )
        .expect_err("yes must trigger max_output_bytes");
        assert!(overflow_err
            .to_string()
            .contains("exceeded maximum limit of 1024 bytes"));
    }
}
