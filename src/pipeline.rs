//! End-to-end log scrubbing pipeline orchestrator.

use crate::ansi::process_ansi;
use crate::config::{ScrubConfig, ScrubError};
use crate::dedup::deduplicate_lines;
use crate::progress::collapse_progress_lines;
use crate::redact::{Redactor, SecretFinding};
use crate::stats::{reduction_pct, ScrubStats};
use crate::tokens::estimate_tokens;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Instant;

/// Full result returned by [`Scrubber::scrub`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScrubResult {
    /// Cleaned, compressed, and redacted terminal log output.
    pub output: String,
    /// Compression, token savings, and redaction metrics.
    pub stats: ScrubStats,
    /// Detailed secret findings (rule name, line number, placeholder — never raw secrets).
    pub findings: Vec<SecretFinding>,
}

/// Secret-only audit report returned by [`Scrubber::analyze_secrets`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretAnalysis {
    /// Total number of secrets detected.
    pub total_secrets: usize,
    /// Counts grouped by rule name.
    pub by_rule: BTreeMap<String, usize>,
    /// Line-level findings without exposing raw secret text.
    pub findings: Vec<SecretFinding>,
}

/// Compiled, reusable log scrubber executing the complete `AgentScrub` pipeline:
/// 1. ANSI stripping & virtual terminal `\r`/cursor-up overwrite resolution.
/// 2. Newline-delimited progress-bar & spinner collapsing.
/// 3. Error-aware line deduplication & optional line budgeting.
/// 4. Comprehensive regex + Shannon entropy secret redaction.
/// 5. Token savings estimation & metrics reporting.
#[derive(Debug, Clone)]
pub struct Scrubber {
    config: ScrubConfig,
    redactor: Redactor,
}

impl Scrubber {
    /// Builds a new [`Scrubber`] after validating configuration and compiling regex rules.
    pub fn new(config: ScrubConfig) -> Result<Self, ScrubError> {
        config.validate()?;
        let redactor = Redactor::from_config(&config)?;
        Ok(Self { config, redactor })
    }

    /// Returns a reference to the active [`ScrubConfig`].
    pub fn config(&self) -> &ScrubConfig {
        &self.config
    }

    /// Scrubs a raw terminal log string end-to-end and returns cleaned output, stats, and findings.
    pub fn scrub(&self, input: &str) -> ScrubResult {
        let started = Instant::now();
        let input_bytes = input.len();
        let input_lines = count_lines(input);
        let input_tokens_est = estimate_tokens(input, self.config.token_estimator);

        // Stage 1: ANSI escape stripping & inline terminal overwrite resolution (`\r`, cursor-up).
        let ansi_out = process_ansi(input, self.config.strip_ansi, self.config.collapse_progress);

        // Stage 2: Newline-delimited progress-bar & spinner collapsing.
        let (after_progress, newline_progress_collapsed) = if self.config.collapse_progress {
            let p = collapse_progress_lines(&ansi_out.text);
            (p.text, p.progress_lines_collapsed)
        } else {
            (ansi_out.text, 0)
        };

        let progress_rewrites_collapsed =
            ansi_out.inline_rewrites_collapsed + newline_progress_collapsed;

        // Stage 3: Error-aware deduplication, blank collapsing, and optional line budgeting.
        let dedup_out = if self.config.deduplicate
            || self.config.collapse_blank_lines
            || self.config.max_lines.is_some()
        {
            deduplicate_lines(&after_progress, &self.config)
        } else {
            crate::dedup::DedupOutput {
                text: after_progress,
                lines_collapsed: 0,
                error_context_lines_preserved: 0,
            }
        };

        // Stage 4: Comprehensive regex + Shannon entropy secret redaction.
        // Note: Running redaction after compression is faster AND prevents secrets inside
        // collapsed progress/duplicate lines from surviving in kept lines while ensuring final
        // output has zero unredacted leaks.
        let redact_out = self.redactor.redact(&dedup_out.text);

        let mut output = redact_out.text;
        let output_bytes_core = output.len();
        let output_lines_core = count_lines(&output);
        let output_tokens_est = estimate_tokens(&output, self.config.token_estimator);

        let bytes_saved = input_bytes.saturating_sub(output_bytes_core);
        let lines_saved = input_lines.saturating_sub(output_lines_core);
        let tokens_saved_est = input_tokens_est.saturating_sub(output_tokens_est);

        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);

        let stats = ScrubStats {
            input_bytes,
            output_bytes: output_bytes_core,
            bytes_saved,
            bytes_saved_pct: reduction_pct(input_bytes, bytes_saved),
            input_lines,
            output_lines: output_lines_core,
            lines_saved,
            lines_saved_pct: reduction_pct(input_lines, lines_saved),
            token_estimator: self.config.token_estimator,
            input_tokens_est,
            output_tokens_est,
            tokens_saved_est,
            tokens_saved_pct: reduction_pct(input_tokens_est, tokens_saved_est),
            ansi_sequences_stripped: ansi_out.ansi_sequences_stripped,
            progress_rewrites_collapsed,
            duplicate_lines_collapsed: dedup_out.lines_collapsed,
            error_context_lines_preserved: dedup_out.error_context_lines_preserved,
            secrets_redacted_total: redact_out.total_redactions,
            redactions_by_rule: redact_out.redactions_by_rule,
            elapsed_us,
        };

        if self.config.summary_footer {
            if !output.is_empty() && !output.ends_with('\n') {
                output.push('\n');
            }
            output.push_str(&stats.format_footer());
            output.push('\n');
        }

        ScrubResult {
            output,
            stats,
            findings: redact_out.findings,
        }
    }

    /// Scans `input` (after optional ANSI stripping) and reports secret metadata without leaking raw values.
    pub fn analyze_secrets(&self, input: &str) -> SecretAnalysis {
        let normalized = if self.config.strip_ansi {
            process_ansi(input, true, false).text
        } else {
            input.to_string()
        };
        let redacted = self.redactor.redact(&normalized);
        SecretAnalysis {
            total_secrets: redacted.total_redactions,
            by_rule: redacted.redactions_by_rule,
            findings: redacted.findings,
        }
    }
}

fn count_lines(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        text.lines().count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Preset;

    #[test]
    fn full_pipeline_compresses_and_redacts_realistic_log() {
        use std::fmt::Write as _;
        let mut raw = String::new();
        raw.push_str("\x1b[32m⠋ Installing dependencies...\x1b[0m\r");
        raw.push_str("\x1b[32m⠙ Installing dependencies...\x1b[0m\r");
        raw.push_str("\x1b[32m✓ Dependencies installed\x1b[0m\n");
        for i in 1..=25 {
            let _ = writeln!(
                raw,
                "\x1b[90m2026-12-25T10:00:{i:02}Z\x1b[0m INFO worker={i} synced cache in {i}ms"
            );
        }
        raw.push_str("Using OPENAI_API_KEY=sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz\n");
        raw.push_str("\x1b[1;31merror[E0425]\x1b[0m: cannot find value `foo` in this scope\n");
        raw.push_str("  --> src/lib.rs:12:5\n");
        raw.push_str("   |\n");
        raw.push_str("12 |     foo();\n");
        raw.push_str("   |     ^^^ not found in this scope\n");

        let scrubber = Scrubber::new(ScrubConfig::default()).expect("scrubber");
        let res = scrubber.scrub(&raw);

        assert!(!res.output.contains('\x1b'));
        assert!(!res.output.contains("sk-proj-"));
        assert!(res.output.contains("[REDACTED:OPENAI_KEY]"));
        assert!(res.output.contains("error[E0425]"));
        assert!(res.output.contains("src/lib.rs:12:5"));
        assert!(res.stats.ansi_sequences_stripped > 0);
        assert!(res.stats.progress_rewrites_collapsed >= 2);
        assert!(res.stats.duplicate_lines_collapsed > 0);
        assert_eq!(res.stats.secrets_redacted_total, 1);
        assert!(res.stats.tokens_saved_est > 0);
        assert!(res.stats.tokens_saved_pct > 30.0);
    }

    #[test]
    fn redact_only_preset_keeps_ansi_and_lines() {
        let raw = "\x1b[31msecret=ghp_1234567890abcdefghijklmnopqrstuvwxyz\x1b[0m\n";
        let scrubber =
            Scrubber::new(ScrubConfig::from_preset(Preset::RedactOnly)).expect("scrubber");
        let res = scrubber.scrub(raw);
        assert!(res.output.contains('\x1b'));
        assert!(res.output.contains("[REDACTED:GITHUB_TOKEN]"));
        assert!(!res.output.contains("ghp_"));
    }

    #[test]
    fn summary_footer_is_appended_when_enabled() {
        let cfg = ScrubConfig {
            summary_footer: true,
            ..ScrubConfig::default()
        };
        let scrubber = Scrubber::new(cfg).expect("scrubber");
        let res = scrubber.scrub("hello\nworld\n");
        assert!(res.output.contains("[AgentScrub:"));
    }

    #[test]
    fn redact_only_redacts_adjacent_ansi_secrets_and_max_lines_truncated_pem() {
        let raw_ansi = "\x1b[31mghp_1234567890abcdefghijklmnopqrstuvwxyz\x1b[0m\n";
        let scrubber =
            Scrubber::new(ScrubConfig::from_preset(Preset::RedactOnly)).expect("scrubber");
        let res = scrubber.scrub(raw_ansi);
        assert!(res
            .output
            .contains("\x1b[31m[REDACTED:GITHUB_TOKEN]\x1b[0m"));
        assert!(!res.output.contains("ghp_123456"));

        let analysis = scrubber.analyze_secrets(raw_ansi);
        assert_eq!(analysis.total_secrets, 1);

        let pem_truncated_cfg = ScrubConfig {
            max_lines: Some(3),
            ..ScrubConfig::default()
        };
        let pem_scrubber = Scrubber::new(pem_truncated_cfg).expect("pem scrubber");
        let pem_log = "\
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA7p0/example/key/material+1234567890==
ABCDEF1234567890/abcdef/1234567890+xyz==
ZXhhbXBsZVNlY3JldEtleUJ5dGVzMTIzNDU2Nzg5MC+/==
-----END RSA PRIVATE KEY-----
";
        let pem_res = pem_scrubber.scrub(pem_log);
        assert!(pem_res.output.contains("[REDACTED:PRIVATE_KEY]"));
        assert!(!pem_res.output.contains("MIIEowIBAAKCAQEA"));
    }
}
