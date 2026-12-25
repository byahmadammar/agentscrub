//! Statistics and formatting helpers for compression and redaction reports.

use crate::config::TokenEstimatorMode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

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
    /// Renders a multi-line human-readable report suitable for `stderr`.
    pub fn format_human(&self) -> String {
        let mut out = String::new();
        out.push_str("AgentScrub Report\n");
        let _ = writeln!(
            out,
            "  Lines:    {} -> {} (-{}, {:.1}%)",
            format_num(self.input_lines),
            format_num(self.output_lines),
            format_num(self.lines_saved),
            self.lines_saved_pct
        );
        let _ = writeln!(
            out,
            "  Bytes:    {} -> {} (-{}, {:.1}%)",
            format_num(self.input_bytes),
            format_num(self.output_bytes),
            format_num(self.bytes_saved),
            self.bytes_saved_pct
        );
        let _ = writeln!(
            out,
            "  Tokens~:  {} -> {} (-{}, {:.1}%)",
            format_num(self.input_tokens_est),
            format_num(self.output_tokens_est),
            format_num(self.tokens_saved_est),
            self.tokens_saved_pct
        );
        let _ = writeln!(
            out,
            "  Stages:   ANSI={} | Progress={} | Dedup={} | ErrorCtx={}",
            format_num(self.ansi_sequences_stripped),
            format_num(self.progress_rewrites_collapsed),
            format_num(self.duplicate_lines_collapsed),
            format_num(self.error_context_lines_preserved),
        );
        if self.secrets_redacted_total > 0 {
            let breakdown = self
                .redactions_by_rule
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                out,
                "  Secrets:  {} redacted ({breakdown})",
                format_num(self.secrets_redacted_total)
            );
        } else {
            out.push_str("  Secrets:  0 redacted\n");
        }
        let _ = writeln!(
            out,
            "  Elapsed:  {:.2} ms",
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
}
