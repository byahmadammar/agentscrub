//! Configuration types, presets, and error definitions for `AgentScrub`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors that can occur during configuration, scrubbing, CLI execution, or MCP serving.
#[derive(Debug, Error)]
pub enum ScrubError {
    /// A user-provided regular expression failed to compile.
    #[error("invalid regex for rule `{name}`: {source}")]
    InvalidRegex {
        /// Rule or pattern label.
        name: String,
        /// Underlying regex compilation error.
        #[source]
        source: regex::Error,
    },

    /// A configuration parameter was out of valid bounds.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// Standard I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Built-in scrubbing presets for common coding-agent workflows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Preset {
    /// Balanced log compression, error context preservation, and full secret redaction.
    #[default]
    Default,
    /// Maximum token savings with tighter context windows and stricter deduplication.
    Aggressive,
    /// Safe minimal compression (ANSI + progress + exact consecutive dedup) with wider error context.
    Conservative,
    /// Disables log compression and only performs secret redaction.
    RedactOnly,
}

/// Formatting style for redacted secret placeholders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RedactStyle {
    /// Emits `[REDACTED:RULE_NAME]` (e.g., `[REDACTED:OPENAI_KEY]`).
    #[default]
    Labeled,
    /// Emits `[REDACTED:RULE_NAME#1]` with per-run deterministic correlation IDs
    /// so coding agents can tell whether two redacted values matched without leaking any digest.
    Indexed,
    /// Emits `[REDACTED]`.
    Minimal,
}

/// Token estimation algorithm used for before/after token savings reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenEstimatorMode {
    /// BPE-aware heuristic approximating modern LLM tokenizers (`cl100k_base` / `o200k_base` / Claude).
    #[default]
    BpeApprox,
    /// Classic baseline approximation (`ceil(chars / 4)`).
    Chars4,
}

/// User-defined secret redaction rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRule {
    /// Uppercase or descriptive rule name shown in `[REDACTED:<NAME>]`.
    pub name: String,
    /// Regular expression pattern to redact.
    pub pattern: String,
}

/// Complete configuration for the `AgentScrub` log-scrubbing pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)]
pub struct ScrubConfig {
    /// Strip ANSI escape sequences (CSI, OSC, DCS, 2-byte ESC) and stray control bytes.
    pub strip_ansi: bool,
    /// Collapse carriage-return overwrites, cursor-up redraws, progress bars, and spinner frames.
    pub collapse_progress: bool,
    /// Deduplicate repeated lines while protecting error context windows.
    pub deduplicate: bool,
    /// Collapse runs of structurally identical non-error lines (ignoring volatile timestamps/numbers/IDs).
    pub fuzzy_dedup: bool,
    /// Collapse repeating 2..=4 line non-error cycles.
    pub collapse_cycles: bool,
    /// Collapse consecutive blank lines to at most one blank line.
    pub collapse_blank_lines: bool,
    /// Minimum consecutive fuzzy matches required before collapsing.
    pub fuzzy_min_run: usize,
    /// Maximum times an identical non-error line may appear globally before being summarized.
    /// Set to `0` to disable non-consecutive global frequency capping.
    pub max_non_error_occurrences: usize,
    /// Number of lines preserved before any detected error/panic/failure line.
    pub context_before: usize,
    /// Number of lines preserved after any detected error/panic/failure line.
    pub context_after: usize,
    /// Optional hard maximum number of output lines (prioritizing error context, summaries, head, and tail).
    pub max_lines: Option<usize>,
    /// Enable secret redaction (built-in regex rules + custom rules).
    pub redact_secrets: bool,
    /// Enable Shannon entropy secret detection in addition to regex rules.
    pub redact_entropy: bool,
    /// Shannon entropy threshold (bits/char) for mixed/base64 high-entropy tokens (default: `4.5`).
    pub entropy_threshold: f64,
    /// Minimum token length considered by the entropy detector (default: `20`).
    pub min_entropy_length: usize,
    /// Placeholder formatting style for redacted values.
    pub redact_style: RedactStyle,
    /// Additional user-provided redaction rules (`NAME=REGEX`).
    pub custom_rules: Vec<CustomRule>,
    /// Regex patterns for values that should never be redacted.
    pub allowlist: Vec<String>,
    /// Token estimation algorithm for reporting tokens saved.
    pub token_estimator: TokenEstimatorMode,
    /// Append a compact one-line compression/redaction summary footer to scrubbed output.
    pub summary_footer: bool,
}

impl Default for ScrubConfig {
    fn default() -> Self {
        Self::from_preset(Preset::Default)
    }
}

impl ScrubConfig {
    /// Creates a [`ScrubConfig`] initialized from a built-in [`Preset`].
    pub fn from_preset(preset: Preset) -> Self {
        match preset {
            Preset::Default => Self {
                strip_ansi: true,
                collapse_progress: true,
                deduplicate: true,
                fuzzy_dedup: true,
                collapse_cycles: true,
                collapse_blank_lines: true,
                fuzzy_min_run: 3,
                max_non_error_occurrences: 5,
                context_before: 5,
                context_after: 10,
                max_lines: None,
                redact_secrets: true,
                redact_entropy: true,
                entropy_threshold: 4.5,
                min_entropy_length: 20,
                redact_style: RedactStyle::Labeled,
                custom_rules: Vec::new(),
                allowlist: Vec::new(),
                token_estimator: TokenEstimatorMode::BpeApprox,
                summary_footer: false,
            },
            Preset::Aggressive => Self {
                fuzzy_min_run: 3,
                max_non_error_occurrences: 2,
                context_before: 3,
                context_after: 6,
                entropy_threshold: 4.3,
                ..Self::from_preset(Preset::Default)
            },
            Preset::Conservative => Self {
                fuzzy_dedup: false,
                collapse_cycles: false,
                max_non_error_occurrences: 0,
                context_before: 8,
                context_after: 15,
                entropy_threshold: 4.7,
                ..Self::from_preset(Preset::Default)
            },
            Preset::RedactOnly => Self {
                strip_ansi: false,
                collapse_progress: false,
                deduplicate: false,
                fuzzy_dedup: false,
                collapse_cycles: false,
                collapse_blank_lines: false,
                ..Self::from_preset(Preset::Default)
            },
        }
    }

    /// Validates configuration bounds before compiling the pipeline.
    pub fn validate(&self) -> Result<(), ScrubError> {
        if !(2.0..=6.0).contains(&self.entropy_threshold) {
            return Err(ScrubError::InvalidConfig(format!(
                "entropy_threshold must be between 2.0 and 6.0 (got {})",
                self.entropy_threshold
            )));
        }
        if self.min_entropy_length < 8 {
            return Err(ScrubError::InvalidConfig(format!(
                "min_entropy_length must be at least 8 (got {})",
                self.min_entropy_length
            )));
        }
        if self.fuzzy_min_run < 2 {
            return Err(ScrubError::InvalidConfig(format!(
                "fuzzy_min_run must be at least 2 (got {})",
                self.fuzzy_min_run
            )));
        }
        if let Some(max) = self.max_lines {
            if max == 0 {
                return Err(ScrubError::InvalidConfig(
                    "max_lines must be at least 1 when specified".to_string(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        assert!(ScrubConfig::default().validate().is_ok());
        let aggressive = ScrubConfig::from_preset(Preset::Aggressive);
        assert!(aggressive.validate().is_ok());
        assert_eq!(aggressive.fuzzy_min_run, 3);
        assert!(ScrubConfig::from_preset(Preset::Conservative)
            .validate()
            .is_ok());
        assert!(ScrubConfig::from_preset(Preset::RedactOnly)
            .validate()
            .is_ok());
    }

    #[test]
    fn invalid_bounds_rejected() {
        for bad_entropy in [1.9, 6.01, 6.5, 9.0, f64::NAN, f64::INFINITY] {
            let cfg = ScrubConfig {
                entropy_threshold: bad_entropy,
                ..ScrubConfig::default()
            };
            assert!(
                cfg.validate().is_err(),
                "expected entropy_threshold={bad_entropy} to be rejected"
            );
        }

        let max_valid = ScrubConfig {
            entropy_threshold: 6.0,
            ..ScrubConfig::default()
        };
        assert!(max_valid.validate().is_ok());

        let cfg = ScrubConfig {
            min_entropy_length: 4,
            ..ScrubConfig::default()
        };
        assert!(cfg.validate().is_err());

        let cfg = ScrubConfig {
            max_lines: Some(0),
            ..ScrubConfig::default()
        };
        assert!(cfg.validate().is_err());
    }
}
