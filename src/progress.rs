//! Newline-delimited progress-bar and spinner rewrite collapsing.
//!
//! Many CI runners, piped commands, and coding-agent tool harnesses emit each progress update
//! on its own newline instead of rewriting in place with `\r`. This module detects consecutive
//! and interleaved progress series (braille/Unicode/ASCII spinners, ASCII/block progress bars,
//! percentage/ratio counters, and Docker layer streams) and collapses them to their final frame
//! while never touching error or diagnostic lines.

use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

/// Output of the progress-bar and spinner collapsing stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressOutput {
    /// Text with redundant progress and spinner frames collapsed.
    pub text: String,
    /// Number of redundant progress/spinner lines collapsed.
    pub progress_lines_collapsed: usize,
}

/// Logical key identifying a progress stream (e.g., a specific download, layer, or spinner task).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProgressSignature {
    kind: &'static str,
    key: String,
}

static ERROR_GUARD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(error|fatal|panic|panicked|traceback|exception|segmentation fault|assert(?:ion)?\s+failed)\b|error\[E\d+\]|^\s*FAILED\b")
        .expect("valid error guard regex")
});

static BRACKET_BAR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\[[=#\-\.>\|*•:\s]{4,}\]|\|[=#\-\.>*•\s]{6,}\|").expect("valid bracket bar regex")
});

static BLOCK_BAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[█▓▒░━╸╺■□▪▫▬▰▱]{4,}").expect("valid block bar regex"));

static PERCENT_PROGRESS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?P<prefix>.{2,80}?)\s+(?:\d{1,3}(?:\.\d+)?%|\(\d+/\d+\)|\[\d+/\d+\]|\d+(?:\.\d+)?\s*[KMGT]?i?B\s*/\s*\d+(?:\.\d+)?\s*[KMGT]?i?B)(?:\s|,|;|\.|$).*$",
    )
    .expect("valid percent progress regex")
});

static PROGRESS_ACTION_HINT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(download|upload|fetch|pull|push|extract|unpack|install|compil|build|link|copy|sync|transfer|receiv|resolv|compress|count|index|wait|load|progress|step|layer|chunk|bundle|migrat|scan|verify|check|process|updating|fetching|building|running|writing|reading)\w*",
    )
    .expect("valid progress action hint regex")
});

static DOCKER_LAYER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?P<id>[0-9a-f]{8,16}):\s+(?P<state>Downloading|Extracting|Pushing|Waiting|Verifying Checksum|Pulling fs layer|Download complete|Pull complete|Pushed)\b",
    )
    .expect("valid docker layer regex")
});

/// Collapses newline-delimited progress bars and spinner updates.
pub fn collapse_progress_lines(input: &str) -> ProgressOutput {
    if input.is_empty() {
        return ProgressOutput {
            text: String::new(),
            progress_lines_collapsed: 0,
        };
    }

    let trailing_newline = input.ends_with('\n');
    let raw_lines: Vec<&str> = input.lines().collect();

    // Pass 1: Collapse consecutive ASCII spinner runs (`| msg`, `/ msg`, `- msg`, `\ msg`).
    // Requiring alternating spinner characters with the same normalized label prevents false
    // positives on Markdown lists (`- item`) or unified diffs (`- removed line`).
    let (after_ascii, ascii_collapsed) = collapse_ascii_spinners(&raw_lines);

    // Pass 2: Collapse contiguous blocks of progress lines (including interleaved multi-stream
    // progress like Docker layers or parallel downloads) by keeping the latest frame per signature.
    let mut output: Vec<String> = Vec::with_capacity(after_ascii.len());
    let mut collapsed = ascii_collapsed;

    // Active contiguous progress block: Vec<(latest_line, frame_count)> + O(1) signature index.
    let mut active_block: Vec<(String, usize)> = Vec::new();
    let mut active_index: HashMap<ProgressSignature, usize> = HashMap::new();

    for line in after_ascii {
        if let Some(sig) = classify_progress_line(&line) {
            if let Some(&idx) = active_index.get(&sig) {
                active_block[idx].0 = line;
                active_block[idx].1 += 1;
            } else {
                let idx = active_block.len();
                active_index.insert(sig, idx);
                active_block.push((line, 1));
            }
        } else {
            flush_progress_block(
                &mut active_block,
                &mut active_index,
                &mut output,
                &mut collapsed,
            );
            output.push(line);
        }
    }
    flush_progress_block(
        &mut active_block,
        &mut active_index,
        &mut output,
        &mut collapsed,
    );

    let mut text = output.join("\n");
    if trailing_newline && (!text.is_empty() || input == "\n") {
        text.push('\n');
    }

    ProgressOutput {
        text,
        progress_lines_collapsed: collapsed,
    }
}

fn flush_progress_block(
    block: &mut Vec<(String, usize)>,
    index: &mut HashMap<ProgressSignature, usize>,
    output: &mut Vec<String>,
    collapsed: &mut usize,
) {
    index.clear();
    for (latest_line, count) in block.drain(..) {
        if count > 1 {
            *collapsed += count - 1;
        }
        output.push(latest_line);
    }
}

/// Detects consecutive lines forming an ASCII spinner (`|`, `/`, `-`, `\`) with the same task label.
fn collapse_ascii_spinners(lines: &[&str]) -> (Vec<String>, usize) {
    let mut out = Vec::with_capacity(lines.len());
    let mut collapsed = 0usize;
    let mut i = 0usize;

    while i < lines.len() {
        if let Some((spin_ch, label_key)) = parse_ascii_spinner(lines[i]) {
            let mut end = i + 1;
            let mut saw_different_frame = false;
            while end < lines.len() {
                if let Some((next_ch, next_key)) = parse_ascii_spinner(lines[end]) {
                    if next_key == label_key {
                        if next_ch != spin_ch {
                            saw_different_frame = true;
                        }
                        end += 1;
                        continue;
                    }
                }
                break;
            }

            if end - i >= 2 && saw_different_frame {
                out.push(lines[end - 1].to_string());
                collapsed += (end - i) - 1;
                i = end;
                continue;
            }
        }
        out.push(lines[i].to_string());
        i += 1;
    }

    (out, collapsed)
}

fn parse_ascii_spinner(line: &str) -> Option<(char, String)> {
    let trimmed = line.trim_start();
    let mut chars = trimmed.chars();
    let first = chars.next()?;
    if !matches!(first, '|' | '/' | '-' | '\\') {
        return None;
    }
    let second = chars.next()?;
    if !second.is_whitespace() {
        return None;
    }
    let rest = chars.as_str().trim();
    if rest.is_empty() || is_protected_error_line(line) {
        return None;
    }
    Some((first, normalize_progress_key(rest)))
}

/// Classifies a single line as a progress or Unicode spinner update, returning its stream signature.
fn classify_progress_line(line: &str) -> Option<ProgressSignature> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_protected_error_line(trimmed) {
        return None;
    }

    // 1. Docker layer progress stream (`a1b2c3d4e5f6: Downloading [===> ] 12MB/40MB`)
    if let Some(caps) = DOCKER_LAYER_RE.captures(trimmed) {
        let id = caps.name("id")?.as_str();
        let state = caps.name("state")?.as_str();
        // Keep distinct phase transitions like Downloading -> Extracting, collapse frames within each phase.
        let phase = match state {
            "Downloading" | "Download complete" => "download",
            "Extracting" | "Pull complete" => "extract",
            "Pushing" | "Pushed" => "push",
            _ => state,
        };
        return Some(ProgressSignature {
            kind: "docker",
            key: format!("{id}:{phase}"),
        });
    }

    // 2. Unicode spinner prefix (Braille, quarter-circle, block spinners)
    if let Some(first) = trimmed.chars().next() {
        if is_unicode_spinner_char(first) {
            let rest = trimmed[first.len_utf8()..].trim();
            return Some(ProgressSignature {
                kind: "spinner",
                key: normalize_progress_key(rest),
            });
        }
    }

    // 3. Explicit graphical progress bar (`[====>    ]` or `█████░░░░░`)
    if let Some(m) = BRACKET_BAR_RE.find(trimmed) {
        // Ensure the bracket content actually has progress bar characters and isn't just `[   ]`
        if m.as_str()
            .chars()
            .any(|c| matches!(c, '=' | '#' | '>' | '*' | '•' | '-'))
        {
            let prefix = trimmed[..m.start()].trim();
            return Some(ProgressSignature {
                kind: "bar",
                key: normalize_progress_key(prefix),
            });
        }
    }
    if let Some(m) = BLOCK_BAR_RE.find(trimmed) {
        let prefix = trimmed[..m.start()].trim();
        return Some(ProgressSignature {
            kind: "block_bar",
            key: normalize_progress_key(prefix),
        });
    }

    // 4. Action-prefixed percentage or ratio updates (`Receiving objects: 45% (450/1000)`)
    if let Some(caps) = PERCENT_PROGRESS_RE.captures(trimmed) {
        let prefix = caps.name("prefix")?.as_str().trim();
        if PROGRESS_ACTION_HINT_RE.is_match(prefix) {
            return Some(ProgressSignature {
                kind: "percent",
                key: normalize_progress_key(prefix),
            });
        }
    }

    None
}

fn is_unicode_spinner_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{2801}'
            ..='\u{28FF}'
                | '◐'
                | '◓'
                | '◑'
                | '◒'
                | '◴'
                | '◷'
                | '◶'
                | '◵'
                | '▖'
                | '▘'
                | '▝'
                | '▗'
    )
}

fn is_protected_error_line(line: &str) -> bool {
    ERROR_GUARD_RE.is_match(line)
}

fn normalize_progress_key(text: &str) -> String {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let mut normalized: Vec<String> = Vec::with_capacity(tokens.len());
    let mut idx = 0usize;

    while idx < tokens.len() {
        let raw_tok = tokens[idx];
        let (lead, core, trail) = split_affix_punct(raw_tok);

        if is_volatile_progress_metric(core) {
            normalized.push(format!("{lead}#{trail}"));
            idx += 1;
            continue;
        }

        if is_pure_decimal(core) && trail.is_empty() && idx + 1 < tokens.len() {
            let (next_lead, next_core, next_trail) = split_affix_punct(tokens[idx + 1]);
            if next_lead.is_empty() && is_progress_unit(next_core) {
                normalized.push(format!("{lead}#{next_trail}"));
                idx += 2;
                continue;
            }
        }

        normalized.push(raw_tok.to_lowercase());
        idx += 1;
    }

    normalized.join(" ")
}

fn split_affix_punct(token: &str) -> (&str, &str, &str) {
    let bytes = token.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() && matches!(bytes[start], b'(' | b'[') {
        start += 1;
    }
    let mut end = bytes.len();
    while end > start && matches!(bytes[end - 1], b')' | b']' | b',' | b';' | b':') {
        end -= 1;
    }
    (&token[..start], &token[start..end], &token[end..])
}

fn is_volatile_progress_metric(core: &str) -> bool {
    if core.is_empty() {
        return false;
    }
    if let Some((lhs, rhs)) = core.split_once('/') {
        return is_number_or_unit_number(lhs) && is_number_or_unit_number(rhs);
    }
    is_number_with_unit(core)
}

fn is_number_or_unit_number(s: &str) -> bool {
    is_pure_decimal(s) || is_number_with_unit(s)
}

fn is_pure_decimal(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut saw_digit = false;
    let mut saw_dot = false;
    for b in s.bytes() {
        if b.is_ascii_digit() {
            saw_digit = true;
        } else if b == b'.' && !saw_dot && saw_digit {
            saw_dot = true;
        } else {
            return false;
        }
    }
    saw_digit && !s.ends_with('.')
}

fn is_number_with_unit(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut saw_digit = false;
    let mut saw_dot = false;
    while idx < bytes.len() {
        let b = bytes[idx];
        if b.is_ascii_digit() {
            saw_digit = true;
            idx += 1;
        } else if b == b'.' && !saw_dot && saw_digit {
            saw_dot = true;
            idx += 1;
        } else {
            break;
        }
    }
    if !saw_digit || idx == 0 || bytes[idx - 1] == b'.' || idx >= bytes.len() {
        return false;
    }
    is_progress_unit(&s[idx..])
}

fn is_progress_unit(unit: &str) -> bool {
    if unit == "%" || unit == "µs" || unit == "μs" {
        return true;
    }
    matches!(
        unit.to_ascii_lowercase().as_str(),
        "ns" | "us"
            | "ms"
            | "s"
            | "sec"
            | "secs"
            | "m"
            | "min"
            | "mins"
            | "h"
            | "b"
            | "kb"
            | "mb"
            | "gb"
            | "tb"
            | "kib"
            | "mib"
            | "gib"
            | "tib"
            | "b/s"
            | "kb/s"
            | "mb/s"
            | "gb/s"
            | "tb/s"
            | "kib/s"
            | "mib/s"
            | "gib/s"
            | "tib/s"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collapses_braille_spinner_lines() {
        let input = "\
⠋ Installing packages (1.0s)
⠙ Installing packages (1.5s)
⠹ Installing packages (2.0s)
⠸ Installing packages (2.5s)
Installed 42 packages in 2.6s.
";
        let res = collapse_progress_lines(input);
        assert_eq!(
            res.text,
            "⠸ Installing packages (2.5s)\nInstalled 42 packages in 2.6s.\n"
        );
        assert_eq!(res.progress_lines_collapsed, 3);
    }

    #[test]
    fn collapses_ascii_spinner_without_touching_markdown_or_diffs() {
        let input = "\
| Building bundle...
/ Building bundle...
- Building bundle...
\\ Building bundle...
- old line in diff
- another old line in diff
";
        let res = collapse_progress_lines(input);
        assert_eq!(
            res.text,
            "\\ Building bundle...\n- old line in diff\n- another old line in diff\n"
        );
        assert_eq!(res.progress_lines_collapsed, 3);
    }

    #[test]
    fn collapses_git_percent_progress_series() {
        let input = "\
Cloning into 'repo'...
Receiving objects:  10% (100/1000)
Receiving objects:  50% (500/1000)
Receiving objects: 100% (1000/1000), done.
Resolving deltas:  25% (25/100)
Resolving deltas: 100% (100/100), done.
";
        let res = collapse_progress_lines(input);
        assert_eq!(
            res.text,
            "\
Cloning into 'repo'...
Receiving objects: 100% (1000/1000), done.
Resolving deltas: 100% (100/100), done.
"
        );
        assert_eq!(res.progress_lines_collapsed, 3);
    }

    #[test]
    fn collapses_interleaved_docker_layer_downloads() {
        let input = "\
a1b2c3d4e5f6: Downloading [=>        ]  5.0MB/50.0MB
112233445566: Downloading [==>       ] 10.0MB/40.0MB
a1b2c3d4e5f6: Downloading [=====>    ] 25.0MB/50.0MB
112233445566: Downloading [=========>] 40.0MB/40.0MB
a1b2c3d4e5f6: Download complete
112233445566: Download complete
";
        let res = collapse_progress_lines(input);
        assert_eq!(
            res.text,
            "a1b2c3d4e5f6: Download complete\n112233445566: Download complete\n"
        );
        assert_eq!(res.progress_lines_collapsed, 4);
    }

    #[test]
    fn never_collapses_error_lines() {
        let input = "\
Downloading [=====>    ] 50%
ERROR: Downloading [=====>    ] 50% failed with HTTP 503
Downloading [=====>    ] 50%
";
        let res = collapse_progress_lines(input);
        assert!(res.text.contains("ERROR: Downloading"));
    }

    #[test]
    fn preserves_distinct_numbered_artifacts_while_collapsing_same_artifact_frames() {
        let input = "\
file_1.bin [==>  ]  50%
file_1.bin [====] 100%
file_2.bin [====] 100%
file_3.bin [====] 100%
";
        let res = collapse_progress_lines(input);
        assert_eq!(
            res.text,
            "\
file_1.bin [====] 100%
file_2.bin [====] 100%
file_3.bin [====] 100%
"
        );
        assert_eq!(res.progress_lines_collapsed, 1);
    }
}
