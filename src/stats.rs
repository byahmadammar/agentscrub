//! Statistics and Aegis Native terminal formatting helpers for compression and redaction reports.

use crate::ansi::sanitize_terminal_text;
use crate::config::TokenEstimatorMode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::IsTerminal as _;

const SGR_RESET: &str = "\x1b[0m";
const SGR_BOLD: &str = "\x1b[1m";
const SGR_DIM: &str = "\x1b[2m";
const SGR_GREEN: &str = "\x1b[32m";
const SGR_AMBER: &str = "\x1b[33m";

/// Determines whether restrained ANSI styling is permitted for a stream given its TTY status,
/// explicit `--no-color` override, and environment variables (`NO_COLOR`, `TERM=dumb`).
pub fn color_enabled_for_env(
    is_tty: bool,
    force_no_color: bool,
    no_color_env_present: bool,
    term_env: Option<&str>,
) -> bool {
    if force_no_color || !is_tty || no_color_env_present {
        return false;
    }
    if term_env.is_some_and(|t| t.eq_ignore_ascii_case("dumb")) {
        return false;
    }
    true
}

/// Returns `true` when `stderr` is an interactive TTY, `NO_COLOR` is unset, `CLICOLOR != "0"`,
/// `TERM != "dumb"`, and `--no-color` was not passed.
pub fn stderr_supports_color(force_no_color: bool) -> bool {
    let no_color_present =
        std::env::var_os("NO_COLOR").is_some() || std::env::var("CLICOLOR").is_ok_and(|v| v == "0");
    let term = std::env::var("TERM").ok();
    color_enabled_for_env(
        std::io::stderr().is_terminal(),
        force_no_color,
        no_color_present,
        term.as_deref(),
    )
}

/// Returns `true` when `stdout` is an interactive TTY, `NO_COLOR` is unset, `CLICOLOR != "0"`,
/// `TERM != "dumb"`, and `--no-color` was not passed.
pub fn stdout_supports_color(force_no_color: bool) -> bool {
    let no_color_present =
        std::env::var_os("NO_COLOR").is_some() || std::env::var("CLICOLOR").is_ok_and(|v| v == "0");
    let term = std::env::var("TERM").ok();
    color_enabled_for_env(
        std::io::stdout().is_terminal(),
        force_no_color,
        no_color_present,
        term.as_deref(),
    )
}

#[inline]
fn paint(text: &str, sgr: &str, color: bool) -> String {
    if color {
        format!("{sgr}{text}{SGR_RESET}")
    } else {
        text.to_string()
    }
}

/// Detailed compression, token savings, and secret redaction metrics for a scrub run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScrubStats {
    /// Raw input size in bytes.
    pub input_bytes: usize,
    /// Scrubbed output size in bytes.
    pub output_bytes: usize,
    /// Net bytes saved (`input_bytes.saturating_sub(output_bytes)`).
    pub bytes_saved: usize,
    /// Percentage of bytes saved (`0.0..=100.0`).
    pub bytes_saved_pct: f64,

    /// Raw input line count.
    pub input_lines: usize,
    /// Scrubbed output line count.
    pub output_lines: usize,
    /// Net lines saved.
    pub lines_saved: usize,
    /// Percentage of lines saved (`0.0..=100.0`).
    pub lines_saved_pct: f64,

    /// Token estimator used for the estimates below.
    pub token_estimator: TokenEstimatorMode,
    /// Estimated LLM tokens before scrubbing.
    pub input_tokens_est: usize,
    /// Estimated LLM tokens after scrubbing.
    pub output_tokens_est: usize,
    /// Estimated LLM tokens saved.
    pub tokens_saved_est: usize,
    /// Percentage of estimated tokens saved (`0.0..=100.0`).
    pub tokens_saved_pct: f64,

    /// Number of ANSI/terminal escape sequences stripped.
    pub ansi_sequences_stripped: usize,
    /// Number of inline `\r`/cursor-up rewrites and progress/spinner frames collapsed.
    pub progress_rewrites_collapsed: usize,
    /// Number of redundant lines collapsed by deduplication / max-lines budgeting.
    pub duplicate_lines_collapsed: usize,
    /// Number of lines explicitly preserved inside error/summary context windows.
    pub error_context_lines_preserved: usize,
    /// Total number of secret occurrences redacted.
    pub secrets_redacted_total: usize,
    /// Redacted secret counts grouped by rule name.
    pub redactions_by_rule: BTreeMap<String, usize>,
    /// Total processing latency in microseconds.
    pub elapsed_us: u64,
}

impl ScrubStats {
    /// Renders a multi-line plain-text Aegis Native tabular report (zero ANSI escape codes).
    pub fn format_human(&self) -> String {
        self.format_human_styled(false)
    }

    /// Renders a multi-line Aegis Native tabular report for `stderr`, applying restrained ANSI
    /// accents only when `color` is `true` (TTY + `NO_COLOR` unset).
    pub fn format_human_styled(&self, color: bool) -> String {
        let in_lines = format_num(self.input_lines);
        let out_lines = format_num(self.output_lines);
        let sav_lines = format_saved(self.lines_saved);
        let pct_lines = format!("{:.1}%", self.lines_saved_pct);

        let in_bytes = format_num(self.input_bytes);
        let out_bytes = format_num(self.output_bytes);
        let sav_bytes = format_saved(self.bytes_saved);
        let pct_bytes = format!("{:.1}%", self.bytes_saved_pct);

        let in_tokens = format_num(self.input_tokens_est);
        let out_tokens = format_num(self.output_tokens_est);
        let sav_tokens = format_saved(self.tokens_saved_est);
        let pct_tokens = format!("{:.1}%", self.tokens_saved_pct);

        let label_w = 10usize;
        let in_w = [in_lines.len(), in_bytes.len(), in_tokens.len(), 8]
            .into_iter()
            .max()
            .unwrap_or(8);
        let out_w = [out_lines.len(), out_bytes.len(), out_tokens.len(), 8]
            .into_iter()
            .max()
            .unwrap_or(8);
        let sav_w = [sav_lines.len(), sav_bytes.len(), sav_tokens.len(), 9]
            .into_iter()
            .max()
            .unwrap_or(9);
        let pct_w = [pct_lines.len(), pct_bytes.len(), pct_tokens.len(), 8]
            .into_iter()
            .max()
            .unwrap_or(8);

        // Exact width of the tabular metrics block (`10 + in_w + 6 + out_w + 3 + sav_w + 2 + pct_w`).
        let rule_w = label_w + in_w + 6 + out_w + 3 + sav_w + 2 + pct_w;
        let hairline_raw = "─".repeat(rule_w);
        let hairline = paint(&hairline_raw, SGR_DIM, color);

        let mut out = String::with_capacity(512);
        let _ = writeln!(out, "{}", paint("AgentScrub Report", SGR_BOLD, color));
        let _ = writeln!(out, "  {hairline}");

        let header_raw = format!(
            "{:<label_w$}{:>in_w$}      {:>out_w$}   {:>sav_w$}  {:>pct_w$}",
            "Metric", "Input", "Output", "Saved", "Savings"
        );
        let _ = writeln!(out, "  {}", paint(&header_raw, SGR_DIM, color));

        write_metric_row(
            &mut out,
            MetricRow {
                label: "Lines:",
                input: &in_lines,
                output: &out_lines,
                saved: &sav_lines,
                pct: &pct_lines,
                has_savings: self.lines_saved > 0,
                label_w,
                in_w,
                out_w,
                sav_w,
                pct_w,
                color,
            },
        );
        write_metric_row(
            &mut out,
            MetricRow {
                label: "Bytes:",
                input: &in_bytes,
                output: &out_bytes,
                saved: &sav_bytes,
                pct: &pct_bytes,
                has_savings: self.bytes_saved > 0,
                label_w,
                in_w,
                out_w,
                sav_w,
                pct_w,
                color,
            },
        );
        write_metric_row(
            &mut out,
            MetricRow {
                label: "Tokens~:",
                input: &in_tokens,
                output: &out_tokens,
                saved: &sav_tokens,
                pct: &pct_tokens,
                has_savings: self.tokens_saved_est > 0,
                label_w,
                in_w,
                out_w,
                sav_w,
                pct_w,
                color,
            },
        );

        let _ = writeln!(out, "  {hairline}");

        let dot = paint("·", SGR_DIM, color);
        let stages_label = paint(&format!("{:<label_w$}", "Stages:"), SGR_DIM, color);
        let _ = writeln!(
            out,
            "  {stages_label}{} {}  {dot}  {} {}  {dot}  {} {}  {dot}  {} {}",
            paint("ANSI", SGR_DIM, color),
            format_num(self.ansi_sequences_stripped),
            paint("Progress", SGR_DIM, color),
            format_num(self.progress_rewrites_collapsed),
            paint("Dedup", SGR_DIM, color),
            format_num(self.duplicate_lines_collapsed),
            paint("ErrorCtx", SGR_DIM, color),
            format_num(self.error_context_lines_preserved),
        );

        let secrets_label = paint(&format!("{:<label_w$}", "Secrets:"), SGR_DIM, color);
        if self.secrets_redacted_total > 0 {
            let breakdown = self
                .redactions_by_rule
                .iter()
                .map(|(k, v)| {
                    let safe_rule = sanitize_single_line_token(k);
                    format!("{safe_rule}={v}")
                })
                .collect::<Vec<_>>()
                .join(", ");
            let count_badge = paint(
                &format!("{} redacted", format_num(self.secrets_redacted_total)),
                SGR_AMBER,
                color,
            );
            let details = paint(&format!("({breakdown})"), SGR_DIM, color);
            let _ = writeln!(out, "  {secrets_label}{count_badge}  {details}");
        } else {
            let _ = writeln!(out, "  {secrets_label}0 redacted");
        }

        let elapsed_label = paint(&format!("{:<label_w$}", "Elapsed:"), SGR_DIM, color);
        let estimator_name = match self.token_estimator {
            TokenEstimatorMode::BpeApprox => "bpe-approx",
            TokenEstimatorMode::Chars4 => "chars4",
        };
        let estimator_meta = paint(&format!("estimator: {estimator_name}"), SGR_DIM, color);
        let _ = writeln!(
            out,
            "  {elapsed_label}{:.2} ms  {dot}  {estimator_meta}",
            (self.elapsed_us as f64) / 1000.0
        );

        out
    }

    /// Renders a compact one-line summary footer suitable for appending to scrubbed output.
    pub fn format_footer(&self) -> String {
        format!(
            "[AgentScrub: {} -> {} lines | ~{} -> ~{} tokens (-{:.1}%) | {} secret(s) redacted]",
            format_num(self.input_lines),
            format_num(self.output_lines),
            format_num(self.input_tokens_est),
            format_num(self.output_tokens_est),
            self.tokens_saved_pct,
            format_num(self.secrets_redacted_total)
        )
    }
}

#[derive(Clone, Copy)]
struct MetricRow<'a> {
    label: &'a str,
    input: &'a str,
    output: &'a str,
    saved: &'a str,
    pct: &'a str,
    has_savings: bool,
    label_w: usize,
    in_w: usize,
    out_w: usize,
    sav_w: usize,
    pct_w: usize,
    color: bool,
}

fn write_metric_row(out: &mut String, row: MetricRow<'_>) {
    let label_pad = format!("{:<w$}", row.label, w = row.label_w);
    let in_pad = format!("{:>w$}", row.input, w = row.in_w);
    let out_pad = format!("{:>w$}", row.output, w = row.out_w);
    let sav_pad = format!("{:>w$}", row.saved, w = row.sav_w);
    let pct_pad = format!("{:>w$}", row.pct, w = row.pct_w);

    let label_cell = paint(&label_pad, SGR_DIM, row.color);
    let arrow_cell = paint("  ->  ", SGR_DIM, row.color);
    let sav_cell = paint(&sav_pad, SGR_DIM, row.color);
    let pct_cell = if row.has_savings {
        paint(&pct_pad, SGR_GREEN, row.color)
    } else {
        paint(&pct_pad, SGR_DIM, row.color)
    };

    let _ = writeln!(
        out,
        "  {label_cell}{in_pad}{arrow_cell}{out_pad}   {sav_cell}  {pct_cell}"
    );
}

fn format_saved(saved: usize) -> String {
    if saved == 0 {
        "0".to_string()
    } else {
        format!("-{}", format_num(saved))
    }
}

fn sanitize_single_line_token(raw: &str) -> String {
    sanitize_terminal_text(raw).replace(['\n', '\t'], " ")
}

/// Renders an Aegis Native human-readable secret audit report (`agentscrub audit`).
pub fn format_audit_human(analysis: &crate::pipeline::SecretAnalysis, color: bool) -> String {
    let dot = paint("·", SGR_DIM, color);
    let title = paint("AgentScrub Audit", SGR_BOLD, color);

    if analysis.total_secrets == 0 {
        let status = paint("0 secrets detected", SGR_GREEN, color);
        return format!("{title}  {dot}  {status}\n");
    }

    let mut out = String::with_capacity(256 + analysis.findings.len() * 64);
    let status = paint(
        &format!("{} secret(s) detected", format_num(analysis.total_secrets)),
        SGR_AMBER,
        color,
    );
    let _ = writeln!(out, "{title}  {dot}  {status}");

    let sanitized_rows: Vec<(String, String, String)> = analysis
        .findings
        .iter()
        .map(|f| {
            (
                format_num(f.line),
                sanitize_single_line_token(&f.rule),
                sanitize_single_line_token(&f.placeholder),
            )
        })
        .collect();

    let line_w = sanitized_rows
        .iter()
        .map(|(l, _, _)| l.chars().count())
        .max()
        .unwrap_or(4)
        .max(6);
    let rule_w = sanitized_rows
        .iter()
        .map(|(_, r, _)| r.chars().count())
        .max()
        .unwrap_or(4)
        .max(18);
    let ph_w = sanitized_rows
        .iter()
        .map(|(_, _, p)| p.chars().count())
        .max()
        .unwrap_or(11)
        .max(24);

    let divider_w = (line_w + 2 + rule_w + 2 + ph_w).max(54);
    let hairline = paint(&"─".repeat(divider_w), SGR_DIM, color);
    let _ = writeln!(out, "  {hairline}");

    let header_raw = format!(
        "{:>line_w$}  {:<rule_w$}  {}",
        "Line", "Rule", "Placeholder"
    );
    let _ = writeln!(out, "  {}", paint(&header_raw, SGR_DIM, color));

    for (line_str, rule_str, ph_str) in sanitized_rows {
        let line_pad = format!("{line_str:>line_w$}");
        let rule_pad = format!("{rule_str:<rule_w$}");
        let line_cell = paint(&line_pad, SGR_DIM, color);
        let ph_cell = paint(&ph_str, SGR_DIM, color);
        let _ = writeln!(out, "  {line_cell}  {rule_pad}  {ph_cell}");
    }

    out
}

/// Computes percentage reduction `(saved / original) * 100.0`, returning `0.0` if `original == 0`.
pub fn reduction_pct(original: usize, saved: usize) -> f64 {
    if original == 0 {
        0.0
    } else {
        (saved as f64 / original as f64) * 100.0
    }
}

/// Formats an integer with ASCII thousands separators (e.g., `12_345` -> `"12,345"`).
pub fn format_num(n: usize) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (bytes.len() - idx) % 3 == 0 {
            out.push(',');
        }
        out.push(char::from(b));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_stats() -> ScrubStats {
        let mut by_rule = BTreeMap::new();
        by_rule.insert("GITHUB_TOKEN".to_string(), 1);
        by_rule.insert("OPENAI_KEY".to_string(), 2);
        ScrubStats {
            input_bytes: 21_524,
            output_bytes: 701,
            bytes_saved: 20_823,
            bytes_saved_pct: 96.74,
            input_lines: 248,
            output_lines: 15,
            lines_saved: 233,
            lines_saved_pct: 93.95,
            token_estimator: TokenEstimatorMode::BpeApprox,
            input_tokens_est: 9_908,
            output_tokens_est: 290,
            tokens_saved_est: 9_618,
            tokens_saved_pct: 97.07,
            ansi_sequences_stripped: 604,
            progress_rewrites_collapsed: 139,
            duplicate_lines_collapsed: 194,
            error_context_lines_preserved: 10,
            secrets_redacted_total: 3,
            redactions_by_rule: by_rule,
            elapsed_us: 840,
        }
    }

    #[test]
    fn formats_thousands_separators() {
        assert_eq!(format_num(0), "0");
        assert_eq!(format_num(999), "999");
        assert_eq!(format_num(1_000), "1,000");
        assert_eq!(format_num(1_234_567), "1,234,567");
    }

    #[test]
    fn reduction_pct_handles_zero() {
        assert!((reduction_pct(0, 0) - 0.0).abs() < 1e-9);
        assert!((reduction_pct(200, 150) - 75.0).abs() < 1e-9);
    }

    #[test]
    fn plain_human_report_has_exact_tabular_alignment_and_zero_ansi() {
        let report = sample_stats().format_human();
        assert!(!report.contains('\x1b'));
        assert!(report.contains("AgentScrub Report"));
        assert!(report.contains("Tokens~:"));
        assert!(report.contains("Secrets:  3 redacted  (GITHUB_TOKEN=1, OPENAI_KEY=2)"));

        let lines: Vec<&str> = report.lines().collect();
        // Hairline rules, header row, and all 3 metric rows must have identical visual char width.
        let expected_width = lines[1].chars().count();
        for (idx, line) in lines.iter().enumerate().take(7).skip(1) {
            assert_eq!(
                line.chars().count(),
                expected_width,
                "row {idx} misaligned: `{line}`"
            );
        }
        // Arrows `->` must align in the exact same column across Lines, Bytes, and Tokens~.
        let arrow_cols: Vec<Option<usize>> = lines[3..=5].iter().map(|l| l.find("->")).collect();
        assert!(arrow_cols[0].is_some());
        assert_eq!(arrow_cols[0], arrow_cols[1]);
        assert_eq!(arrow_cols[1], arrow_cols[2]);
    }

    #[test]
    fn styled_report_respects_no_color_and_sanitizes_untrusted_rule_names() {
        assert!(!color_enabled_for_env(
            false,
            false,
            false,
            Some("xterm-256color")
        ));
        assert!(!color_enabled_for_env(
            true,
            true,
            false,
            Some("xterm-256color")
        ));
        assert!(!color_enabled_for_env(
            true,
            false,
            true,
            Some("xterm-256color")
        ));
        assert!(!color_enabled_for_env(true, false, false, Some("dumb")));
        assert!(color_enabled_for_env(
            true,
            false,
            false,
            Some("xterm-256color")
        ));

        let mut stats = sample_stats();
        stats
            .redactions_by_rule
            .insert("EVIL\x1b]52;c;SGVsbG8=\x07\u{202E}RULE".to_string(), 1);

        let plain = stats.format_human_styled(false);
        assert!(!plain.contains('\x1b'));
        assert!(!plain.contains('\u{202E}'));
        assert!(!plain.contains("52;c;"));
        assert!(plain.contains("EVILRULE=1"));

        let colored = stats.format_human_styled(true);
        assert!(colored.contains("\x1b[1mAgentScrub Report\x1b[0m"));
        assert!(!colored.contains('\u{202E}'));
        assert!(!colored.contains("52;c;"));
    }
}
