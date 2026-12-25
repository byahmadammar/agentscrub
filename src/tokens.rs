//! Fast, zero-dependency token estimation for LLM cost and context-window savings reports.
//!
//! Provides two estimators:
//! - [`TokenEstimatorMode::BpeApprox`] (default): a BPE-aware heuristic modeled on modern
//!   tokenizers (`cl100k_base` / `o200k_base` / Claude). Properly accounts for ANSI escape
//!   overhead, 3-digit numeric chunking, punctuation runs, whitespace runs, and non-ASCII scripts
//!   (Arabic, CJK, emoji) rather than undercounting noisy terminal sequences.
//! - [`TokenEstimatorMode::Chars4`]: classic `ceil(chars / 4)` baseline.

use crate::config::TokenEstimatorMode;

/// Estimates the number of LLM tokens in `text` using the selected [`TokenEstimatorMode`].
pub fn estimate_tokens(text: &str, mode: TokenEstimatorMode) -> usize {
    if text.is_empty() {
        return 0;
    }

    match mode {
        TokenEstimatorMode::Chars4 => text.chars().count().div_ceil(4),
        TokenEstimatorMode::BpeApprox => estimate_bpe_approx(text),
    }
}

/// BPE-aware heuristic tuned for developer terminal logs, code, ANSI escapes, and Unicode text.
fn estimate_bpe_approx(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut tokens = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];

        // ANSI ESC byte (`0x1B`): typically 1 token for ESC + CSI syntax tokens following it.
        if b == 0x1B {
            tokens += 1;
            i += 1;
            continue;
        }

        // ASCII alphabetic word run (common identifiers/words average ~4 chars per BPE token).
        if b.is_ascii_alphabetic() {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            let len = i - start;
            tokens += len.div_ceil(4);
            continue;
        }

        // ASCII digits (cl100k/o200k chunk digits in groups of up to 3).
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let len = i - start;
            tokens += len.div_ceil(3);
            continue;
        }

        // Newlines: runs of newlines merge into 1 token per 2 newlines (minimum 1).
        if b == b'\n' || b == b'\r' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i] == b'\n' || bytes[i] == b'\r') {
                i += 1;
            }
            let len = i - start;
            tokens += len.div_ceil(2);
            continue;
        }

        // Horizontal whitespace: single spaces usually attach to the next word in BPE,
        // while long indentation/padding runs add ~1 token per 4 spaces.
        if b == b' ' || b == b'\t' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            let len = i - start;
            if len > 1 {
                tokens += (len - 1).div_ceil(4);
            }
            continue;
        }

        // ASCII punctuation/symbols (runs of identical punctuation like `====` or `----` merge).
        if b.is_ascii() {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] == b {
                i += 1;
            }
            let run = i - start;
            tokens += if run <= 2 { 1 } else { run.div_ceil(4) };
            continue;
        }

        // Non-ASCII UTF-8 character (Arabic, CJK, emoji, Braille spinners).
        let ch = text[i..].chars().next().unwrap_or('\0');
        let ch_len = ch.len_utf8();
        tokens += match ch_len {
            2 => 1, // e.g., Arabic, Latin-ext, Cyrillic (~1 token per char/subword)
            _ => 2, // e.g., CJK, Braille spinners, box drawing, 4-byte emoji
        };
        i += ch_len;
    }

    tokens.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_string_is_zero_tokens() {
        assert_eq!(estimate_tokens("", TokenEstimatorMode::BpeApprox), 0);
        assert_eq!(estimate_tokens("", TokenEstimatorMode::Chars4), 0);
    }

    #[test]
    fn ansi_codes_cost_significantly_more_tokens_than_plain_text() {
        let plain = "error: build failed\n";
        let noisy = "\x1b[1;38;5;196merror\x1b[0m: \x1b[31mbuild failed\x1b[0m\n";
        let plain_tok = estimate_tokens(plain, TokenEstimatorMode::BpeApprox);
        let noisy_tok = estimate_tokens(noisy, TokenEstimatorMode::BpeApprox);
        assert!(noisy_tok > plain_tok * 2);
    }

    #[test]
    fn chars4_matches_ceil_div_4() {
        assert_eq!(estimate_tokens("abcd", TokenEstimatorMode::Chars4), 1);
        assert_eq!(estimate_tokens("abcde", TokenEstimatorMode::Chars4), 2);
    }

    #[test]
    fn handles_arabic_and_emoji_utf8() {
        let ar = "خطأ في البناء 🚀";
        assert!(estimate_tokens(ar, TokenEstimatorMode::BpeApprox) >= 8);
    }
}
