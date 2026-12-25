//! `AgentScrub`: cross-platform coding-agent terminal log compressor, secret redactor,
//! token-savings estimator, and optional MCP stdio server.
//!
//! # Quick Start
//! ```rust
//! use agentscrub::{ScrubConfig, Scrubber};
//!
//! let raw = "\x1b[32mDownloading 50%\rDownloading 100%\x1b[0m\nOPENAI_API_KEY=sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz\n";
//! let scrubber = Scrubber::new(ScrubConfig::default()).unwrap();
//! let result = scrubber.scrub(raw);
//!
//! assert!(!result.output.contains('\x1b'));
//! assert!(result.output.contains("[REDACTED:OPENAI_KEY]"));
//! assert!(result.stats.tokens_saved_est > 0);
//! ```

pub mod ansi;
pub mod cli;
pub mod config;
pub mod dedup;
#[cfg(feature = "mcp")]
pub mod mcp;
pub mod pipeline;
pub mod progress;
pub mod redact;
pub mod stats;
pub mod tokens;

pub use config::{CustomRule, Preset, RedactStyle, ScrubConfig, ScrubError, TokenEstimatorMode};
pub use pipeline::{ScrubResult, Scrubber, SecretAnalysis};
pub use redact::{Redactor, SecretFinding};
pub use stats::ScrubStats;
pub use tokens::estimate_tokens;
