//! Error-aware log deduplication and line-budgeting engine.
//!
//! Compresses repetitive terminal output via:
//! 1. Error, stack-trace, diagnostic, and summary classification with configurable context windows.
//! 2. Blank-line normalization.
//! 3. Exact consecutive duplicate collapsing (with infinite-recursion protection for stack traces).
//! 4. Multi-line repeating cycle collapsing (2..=4 line patterns).
//! 5. Structural/fuzzy consecutive duplicate collapsing (normalizing timestamps, numbers, UUIDs).
//! 6. Non-consecutive noisy line frequency capping.
//! 7. Optional `--max-lines` budgeting that prioritizes protected error context and final summaries.

use crate::config::ScrubConfig;
use regex::Regex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::LazyLock;

/// Output of the deduplication stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupOutput {
    /// Deduplicated log text.
    pub text: String,
    /// Number of lines collapsed or omitted by deduplication / line budgeting.
    pub lines_collapsed: usize,
    /// Number of lines explicitly preserved inside error/summary context windows.
    pub error_context_lines_preserved: usize,
}

/// Semantic importance of a single log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    /// Blank or whitespace-only line.
    Blank,
    /// Critical error, panic, exception, or test failure line.
    Error,
    /// Stack frame, Rust/compiler diagnostic arrow/gutter, or traceback continuation.
    ErrorContinuation,
    /// High-value summary line (test totals, finished status, exit code).
    Summary,
    /// Regular non-error log line.
    Normal,
}

#[derive(Debug, Clone, Default)]
struct TaggedLine {
    text: String,
    protected: bool,
    is_error_anchor: bool,
    is_primary_error: bool,
}

static STRONG_ERROR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        (?:^|\s|\[)ERROR(?:\]|:|\s|$)
        | (?i:\[error\]|\blevel\s*[:=]\s*[\x22']?error\b|[\x22'](?:level|severity)[\x22']\s*:\s*[\x22']error[\x22'])
        | \bpanicked\s+at\b
        | ^thread\s+'[^']+'\s+panicked
        | ^panic:
        | ^goroutine\s+\d+\s+\[
        | (?:^|\s)\S+\.go:\d+:\d+:
        | ^Traceback\s+\(most\s+recent\s+call\s+last\):
        | ^Exception\s+in\s+thread\b
        | \b[A-Z][A-Za-z0-9_.]*(?:Exception|Error):
        | \b(?:SyntaxError|TypeError|ValueError|KeyError|AttributeError|ImportError|ModuleNotFoundError|RuntimeError|AssertionError|ReferenceError|RangeError|ZeroDivisionError|NullPointerException|IllegalStateException|IllegalArgumentException|IOException|OutOfMemoryError|StackOverflowError|Segfault)\b
        | \bUnhandledPromiseRejection\b
        | ^npm\s+ERR!
        | ^FAILED\s+
        | ^---\s+FAIL:
        | ^FAIL(?:\s+|\t)
        | \btest\s+\S+\s+\.\.\.\s+FAILED\b
        | ^E\s{4,}
        | (?i:\bfatal\s+error:)
        | \bundefined\s+reference\s+to\b
        | (?i:\bsegmentation\s+fault\b)
        | \bAddressSanitizer\b
        | (?i:\bassertion\s+(?:[`'][^`'\r\n]+[`']\s+)?failed\b)
        | (?i:\b(?:FATAL|CRITICAL|SEVERE)\b)
        | (?i:\bexit\s+(?:code|status):?\s*[1-9]\d*\b)
        | (?i:\b(?:build|compilation|command)\s+failed\b)
        ",
    )
    .expect("valid strong error regex")
});

static COLON_ERROR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|\s)(?i:error)(?:\[[A-Z0-9]+\])?:").expect("valid colon error regex")
});

static BENIGN_COLON_ERROR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:no|0|zero|without)\s+errors?:").expect("valid benign colon error regex")
});

static CONTINUATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?x)
        ^\s+at\s+\S+
        | ^\s+\.\.\.\s+\d+\s+more\b
        | ^\t\S+\.go:\d+
        | ^\s+File\s+"[^"]+",\s+line\s+\d+
        | ^\s*\d+:\s+(?:0x[0-9a-fA-F]+|[a-zA-Z_][\w:<>]+)
        | ^\s*-->\s+\S+:\d+:\d+
        | ^\s*\d*\s*\|
        | ^\s*=\s*(?:note|help):
        | ^\s*(?:note|help):
        | ^\s*[\^~]{2,}
        | ^Caused\s+by:
        | ^During\s+handling\s+of\s+the\s+above\s+exception
        | ^stack\s+backtrace:
        "#,
    )
    .expect("valid continuation regex")
});

static SUMMARY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        ^test\s+result:
        | ^\s*Finished\s+
        | ^Test\s+Suites:\s+
        | ^Tests:\s+
        | ^={3,}\s+.*\b(?:passed|failed|error)\b.*={3,}$
        | ^Done\s+in\s+\d
        | ^Successfully\s+(?:built|tagged|deployed)\b
        ",
    )
    .expect("valid summary regex")
});

static ISO_TS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
        .expect("valid iso ts regex")
});

static TIME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b").expect("valid time regex"));

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
        .expect("valid uuid regex")
});

static HEX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b0x[0-9a-fA-F]+\b|\b[0-9a-f]{12,64}\b").expect("valid hex regex")
});

static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b").expect("valid ipv4 regex")
});

static NUM_UNIT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b\d+(?:\.\d+)?(?:ms|us|µs|ns|s|m|h|[KMGT]?i?B(?:/s)?|%)?\b")
        .expect("valid num regex")
});

/// Classifies a single terminal log line into a [`LineKind`].
pub fn classify_line(line: &str) -> LineKind {
    if line.trim().is_empty() {
        return LineKind::Blank;
    }
    if SUMMARY_RE.is_match(line) {
        return LineKind::Summary;
    }
    if STRONG_ERROR_RE.is_match(line)
        || (COLON_ERROR_RE.is_match(line) && !BENIGN_COLON_ERROR_RE.is_match(line))
    {
        return LineKind::Error;
    }
    if CONTINUATION_RE.is_match(line) {
        return LineKind::ErrorContinuation;
    }
    LineKind::Normal
}

/// Runs error-aware deduplication and optional line budgeting on normalized terminal output.
pub fn deduplicate_lines(input: &str, config: &ScrubConfig) -> DedupOutput {
    if input.is_empty() {
        return DedupOutput {
            text: String::new(),
            lines_collapsed: 0,
            error_context_lines_preserved: 0,
        };
    }

    let trailing_newline = input.ends_with('\n');
    let raw_lines: Vec<&str> = input.lines().collect();
    let initial_count = raw_lines.len();

    // 1. Classify and compute protected error/summary context mask.
    let kinds: Vec<LineKind> = raw_lines.iter().map(|l| classify_line(l)).collect();
    let mut protected = vec![false; raw_lines.len()];
    let mut error_anchor = vec![false; raw_lines.len()];
    let mut primary_error = vec![false; raw_lines.len()];

    for (idx, &kind) in kinds.iter().enumerate() {
        match kind {
            LineKind::Error => {
                error_anchor[idx] = true;
                primary_error[idx] = true;
                let start = idx.saturating_sub(config.context_before);
                let mut end = (idx + config.context_after).min(raw_lines.len().saturating_sub(1));

                // Extend past contiguous stack frames / compiler diagnostic blocks.
                let mut scan = idx + 1;
                while scan < raw_lines.len() {
                    if matches!(kinds[scan], LineKind::ErrorContinuation | LineKind::Error)
                        || (raw_lines[scan].starts_with("    ")
                            && scan > idx
                            && matches!(
                                kinds[scan - 1],
                                LineKind::Error | LineKind::ErrorContinuation
                            ))
                    {
                        end = end.max(scan);
                        scan += 1;
                    } else {
                        break;
                    }
                }

                for slot in &mut protected[start..=end] {
                    *slot = true;
                }
            }
            LineKind::Summary => {
                protected[idx] = true;
                error_anchor[idx] = true;
            }
            LineKind::Blank | LineKind::ErrorContinuation | LineKind::Normal => {}
        }
    }

    let mut lines: Vec<TaggedLine> = raw_lines
        .into_iter()
        .enumerate()
        .map(|(i, s)| TaggedLine {
            text: s.to_string(),
            protected: protected[i],
            is_error_anchor: error_anchor[i],
            is_primary_error: primary_error[i],
        })
        .collect();

    // 2. Collapse consecutive blank lines to at most 1.
    if config.collapse_blank_lines {
        lines = collapse_blank_runs(lines);
    }

    if config.deduplicate {
        // 3. Exact consecutive duplicate collapsing (preserving short protected runs, capping crash loops).
        lines = collapse_exact_consecutive(lines);

        // 4. Multi-line repeating cycle collapsing (2..=4 line non-protected blocks).
        if config.collapse_cycles {
            lines = collapse_repeating_cycles(lines);
        }

        // 5. Fuzzy / structural template consecutive collapsing on non-protected lines.
        if config.fuzzy_dedup {
            lines = collapse_fuzzy_consecutive(lines, config.fuzzy_min_run);
        }

        // 6. Global frequency cap for scattered repeated non-protected lines.
        if config.max_non_error_occurrences > 0 {
            lines = cap_global_non_error_repeats(lines, config.max_non_error_occurrences);
        }
    }

    // 7. Enforce hard max-lines budget if requested, prioritizing error context & summaries.
    if let Some(limit) = config.max_lines {
        if lines.len() > limit {
            lines = apply_max_lines_budget(lines, limit);
        }
    }

    let error_context_lines_preserved = lines.iter().filter(|l| l.protected).count();
    let final_count = lines.len();
    let lines_collapsed = initial_count.saturating_sub(final_count);

    let mut text = lines
        .into_iter()
        .map(|l| l.text)
        .collect::<Vec<_>>()
        .join("\n");
    if trailing_newline && (!text.is_empty() || input == "\n") {
        text.push('\n');
    }

    DedupOutput {
        text,
        lines_collapsed,
        error_context_lines_preserved,
    }
}

fn collapse_blank_runs(lines: Vec<TaggedLine>) -> Vec<TaggedLine> {
    let mut out = Vec::with_capacity(lines.len());
    let mut prev_blank = false;
    for line in lines {
        let is_blank = line.text.trim().is_empty();
        if is_blank && prev_blank {
            continue;
        }
        prev_blank = is_blank;
        out.push(line);
    }
    out
}

fn collapse_exact_consecutive(mut lines: Vec<TaggedLine>) -> Vec<TaggedLine> {
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0usize;

    while i < lines.len() {
        let mut end = i + 1;
        while end < lines.len()
            && lines[end].text == lines[i].text
            && lines[end].protected == lines[i].protected
        {
            end += 1;
        }
        let run_len = end - i;
        let is_blank = lines[i].text.trim().is_empty();

        if is_blank || run_len == 1 {
            out.push(std::mem::take(&mut lines[i]));
        } else if lines[i].protected {
            // Preserve short protected repeats verbatim; cap runaway identical recursion/crash loops.
            if run_len <= 6 {
                for slot in &mut lines[i..end] {
                    out.push(std::mem::take(slot));
                }
            } else {
                for slot in &mut lines[i..i + 3] {
                    out.push(std::mem::take(slot));
                }
                let omitted = run_len - 6;
                out.push(TaggedLine {
                    text: format!("  ... [{omitted} identical lines omitted]"),
                    protected: true,
                    is_error_anchor: false,
                    is_primary_error: false,
                });
                for slot in &mut lines[end - 3..end] {
                    out.push(std::mem::take(slot));
                }
            }
        } else if run_len == 2 && lines[i].text.len() < 36 {
            // Keep 2 short identical lines verbatim because a marker wouldn't save tokens.
            for slot in &mut lines[i..end] {
                out.push(std::mem::take(slot));
            }
        } else {
            out.push(std::mem::take(&mut lines[i]));
            let extra = run_len - 1;
            out.push(TaggedLine {
                text: format!("  ... [repeated {extra} more {}]", plural_time(extra)),
                protected: false,
                is_error_anchor: false,
                is_primary_error: false,
            });
        }

        i = end;
    }

    out
}

fn collapse_repeating_cycles(mut lines: Vec<TaggedLine>) -> Vec<TaggedLine> {
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0usize;

    while i < lines.len() {
        if lines[i].protected {
            out.push(std::mem::take(&mut lines[i]));
            i += 1;
            continue;
        }

        let mut matched_cycle: Option<(usize, usize)> = None;
        for period in 2..=4 {
            if i + period * 2 > lines.len() {
                continue;
            }
            if lines[i..i + period].iter().any(|l| l.protected) {
                continue;
            }
            // Count how many consecutive repetitions of `lines[i..i+period]` follow.
            let mut reps = 1usize;
            while i + (reps + 1) * period <= lines.len() {
                let block = &lines[i + reps * period..i + (reps + 1) * period];
                if block.iter().any(|l| l.protected) {
                    break;
                }
                let matches = block
                    .iter()
                    .enumerate()
                    .all(|(k, l)| l.text == lines[i + k].text);
                if matches {
                    reps += 1;
                } else {
                    break;
                }
            }
            if reps >= 2 {
                matched_cycle = Some((period, reps));
                break;
            }
        }

        if let Some((period, reps)) = matched_cycle {
            for slot in &mut lines[i..i + period] {
                out.push(std::mem::take(slot));
            }
            let extra = reps - 1;
            out.push(TaggedLine {
                text: format!(
                    "  ... [above {period}-line block repeated {extra} more {}]",
                    plural_time(extra)
                ),
                protected: false,
                is_error_anchor: false,
                is_primary_error: false,
            });
            i += period * reps;
        } else {
            out.push(std::mem::take(&mut lines[i]));
            i += 1;
        }
    }

    out
}

fn collapse_fuzzy_consecutive(mut lines: Vec<TaggedLine>, min_run: usize) -> Vec<TaggedLine> {
    let templates: Vec<Option<String>> = lines
        .iter()
        .map(|l| {
            if l.protected || l.text.trim().is_empty() || is_marker_line(&l.text) {
                None
            } else {
                structural_template(&l.text)
            }
        })
        .collect();

    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0usize;

    while i < lines.len() {
        if let Some(ref tpl) = templates[i] {
            let mut end = i + 1;
            while end < lines.len() && templates[end].as_deref() == Some(tpl.as_str()) {
                end += 1;
            }
            let run_len = end - i;
            if run_len >= min_run {
                out.push(std::mem::take(&mut lines[i]));
                if run_len == 2 {
                    out.push(TaggedLine {
                        text: "  ... [1 similar line collapsed]".to_string(),
                        protected: false,
                        is_error_anchor: false,
                        is_primary_error: false,
                    });
                } else {
                    let middle = run_len - 2;
                    out.push(TaggedLine {
                        text: format!(
                            "  ... [{middle} similar {} collapsed]",
                            if middle == 1 { "line" } else { "lines" }
                        ),
                        protected: false,
                        is_error_anchor: false,
                        is_primary_error: false,
                    });
                    out.push(std::mem::take(&mut lines[end - 1]));
                }
                i = end;
                continue;
            }
        }

        out.push(std::mem::take(&mut lines[i]));
        i += 1;
    }

    out
}

fn cap_global_non_error_repeats(lines: Vec<TaggedLine>, max_occurrences: usize) -> Vec<TaggedLine> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut out = Vec::with_capacity(lines.len());
    let mut suppressed_run = 0usize;

    let flush_suppressed = |suppressed: &mut usize, dest: &mut Vec<TaggedLine>| {
        if *suppressed > 0 {
            let n = *suppressed;
            dest.push(TaggedLine {
                text: format!(
                    "  ... [{n} repeated noisy {} omitted]",
                    if n == 1 { "line" } else { "lines" }
                ),
                protected: false,
                is_error_anchor: false,
                is_primary_error: false,
            });
            *suppressed = 0;
        }
    };

    for line in lines {
        if line.protected || line.text.trim().is_empty() || is_marker_line(&line.text) {
            flush_suppressed(&mut suppressed_run, &mut out);
            out.push(line);
            continue;
        }

        let key = line.text.trim().to_string();
        let entry = counts.entry(key).or_insert(0);
        *entry += 1;

        if *entry <= max_occurrences {
            flush_suppressed(&mut suppressed_run, &mut out);
            out.push(line);
        } else {
            suppressed_run += 1;
        }
    }
    flush_suppressed(&mut suppressed_run, &mut out);

    out
}

fn marginal_budget_cost(keep: &[bool], idx: usize) -> usize {
    let total = keep.len();
    let left_kept = idx == 0 || keep[idx - 1];
    let right_kept = idx + 1 == total || keep[idx + 1];
    match (left_kept, right_kept) {
        (true, true) => 0,
        (true, false) | (false, true) => 1,
        (false, false) => 2,
    }
}

fn try_keep_line(
    keep: &mut [bool],
    cost: &mut usize,
    kept_count: &mut usize,
    limit: usize,
    idx: usize,
) -> bool {
    if keep[idx] {
        return false;
    }
    let delta = marginal_budget_cost(keep, idx);
    if *cost + delta <= limit {
        keep[idx] = true;
        *cost += delta;
        *kept_count += 1;
        true
    } else {
        false
    }
}

/// Trims lines down to at most `limit` total output lines (counting omission markers inside `limit`),
/// preserving the earliest root-cause error anchor alongside latest error/summary anchors, protected
/// context, and head/tail lines.
fn apply_max_lines_budget(lines: Vec<TaggedLine>, limit: usize) -> Vec<TaggedLine> {
    let total = lines.len();
    if total <= limit {
        return lines;
    }

    let mut keep = vec![false; total];
    // `cost` tracks exact emitted lines `K + G` (kept lines + maximal unkept gap markers).
    // Initially 0 lines are kept and 1 full-range gap exists, so `cost = 1`.
    let mut cost = 1usize;
    let mut kept_count = 0usize;

    // Priority 1a: Preserve earliest root-cause `LineKind::Error` anchor so cascading errors
    // never push the initial failure out of the budget.
    let first_primary_error = lines.iter().position(|l| l.is_primary_error);
    if let Some(root_idx) = first_primary_error {
        try_keep_line(&mut keep, &mut cost, &mut kept_count, limit, root_idx);
    }

    // Priority 1b: Latest error and summary anchors (scanning bottom-up so final failures/summaries win).
    for i in (0..total).rev() {
        if lines[i].is_error_anchor {
            try_keep_line(&mut keep, &mut cost, &mut kept_count, limit, i);
        }
    }

    // Small-limit error anchor fallback (`limit <= 2` when all error/summary anchors are strictly
    // interior so `1 + 2 > limit`): emit the highest-priority error anchor BEFORE Priority 2b can
    // consume the budget with a trailing `protected` context line at `total - 1`.
    if kept_count == 0 {
        if let Some(best_idx) =
            first_primary_error.or_else(|| (0..total).rev().find(|&i| lines[i].is_error_anchor))
        {
            return emit_small_limit_single_line(&lines, total, limit, best_idx);
        }
    }

    // Priority 2a: Immediate forward diagnostic/location lines right after the root-cause error
    // (capped to half of remaining budget so latest error context also gets space).
    if let Some(root_idx) = first_primary_error {
        if keep[root_idx] {
            let root_ctx_cap = limit.saturating_sub(cost) / 2;
            let mut added = 0usize;
            for (i, line) in lines.iter().enumerate().skip(root_idx + 1) {
                if added >= root_ctx_cap || !line.protected {
                    break;
                }
                if try_keep_line(&mut keep, &mut cost, &mut kept_count, limit, i) {
                    added += 1;
                }
            }
        }
    }

    // Priority 2b: Protected context lines around errors (preferring lines adjacent to kept anchors
    // first since they cost +1 instead of +2, then remaining protected lines bottom-up).
    for i in (0..total).rev() {
        if lines[i].protected && marginal_budget_cost(&keep, i) <= 1 {
            try_keep_line(&mut keep, &mut cost, &mut kept_count, limit, i);
        }
    }
    for i in (0..total).rev() {
        if lines[i].protected {
            try_keep_line(&mut keep, &mut cost, &mut kept_count, limit, i);
        }
    }

    if kept_count == 0 {
        if let Some(best_idx) = (0..total).rev().find(|&i| lines[i].protected) {
            return emit_small_limit_single_line(&lines, total, limit, best_idx);
        }
    }

    // Priority 3: Split remaining line budget between head (30%) and tail (70%).
    let remaining = limit.saturating_sub(cost);
    let head_budget = remaining * 3 / 10;

    let mut head_taken = 0usize;
    for i in 0..total {
        if head_taken >= head_budget {
            break;
        }
        if try_keep_line(&mut keep, &mut cost, &mut kept_count, limit, i) {
            head_taken += 1;
        }
    }

    for i in (0..total).rev() {
        if cost >= limit {
            break;
        }
        try_keep_line(&mut keep, &mut cost, &mut kept_count, limit, i);
    }

    // Priority 4: Close any 1-line unkept gap (`marginal_budget_cost == 0`) with the actual line
    // instead of wasting a line on `... [1 line omitted by max-lines budget]`.
    for i in 0..total {
        if !keep[i] && marginal_budget_cost(&keep, i) == 0 {
            try_keep_line(&mut keep, &mut cost, &mut kept_count, limit, i);
        }
    }

    if kept_count == 0 {
        return emit_small_limit_single_line(&lines, total, limit, 0);
    }

    // Assemble output, inserting compact omission markers where gaps occurred.
    let mut result = Vec::with_capacity(limit);
    let mut prev_idx: Option<usize> = None;

    for (idx, &is_kept) in keep.iter().enumerate() {
        if !is_kept {
            continue;
        }
        if let Some(prev) = prev_idx {
            let gap = idx - prev - 1;
            if gap > 0 {
                result.push(TaggedLine {
                    text: format!(
                        "... [{gap} {} omitted by max-lines budget]",
                        if gap == 1 { "line" } else { "lines" }
                    ),
                    protected: false,
                    is_error_anchor: false,
                    is_primary_error: false,
                });
            }
        } else if idx > 0 {
            result.push(TaggedLine {
                text: format!(
                    "... [{idx} {} omitted by max-lines budget]",
                    if idx == 1 { "line" } else { "lines" }
                ),
                protected: false,
                is_error_anchor: false,
                is_primary_error: false,
            });
        }
        result.push(lines[idx].clone());
        prev_idx = Some(idx);
    }

    if let Some(last) = prev_idx {
        let trailing_gap = total - 1 - last;
        if trailing_gap > 0 {
            result.push(TaggedLine {
                text: format!(
                    "... [{trailing_gap} {} omitted by max-lines budget]",
                    if trailing_gap == 1 { "line" } else { "lines" }
                ),
                protected: false,
                is_error_anchor: false,
                is_primary_error: false,
            });
        }
    }

    debug_assert!(result.len() <= limit);
    result
}

fn emit_small_limit_single_line(
    lines: &[TaggedLine],
    total: usize,
    limit: usize,
    best_idx: usize,
) -> Vec<TaggedLine> {
    if limit <= 1 {
        return vec![lines[best_idx].clone()];
    }
    let omitted = total - 1;
    let marker = TaggedLine {
        text: format!(
            "... [{omitted} {} omitted by max-lines budget]",
            if omitted == 1 { "line" } else { "lines" }
        ),
        protected: false,
        is_error_anchor: false,
        is_primary_error: false,
    };
    if best_idx >= total - 1 - best_idx {
        vec![marker, lines[best_idx].clone()]
    } else {
        vec![lines[best_idx].clone(), marker]
    }
}

/// Produces a structural template key by normalizing timestamps, UUIDs, hex values, IPs, and numbers.
/// Returns `None` if too little static structure remains to safely deduplicate.
fn structural_template(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let bytes = trimmed.as_bytes();
    let has_digit = bytes.iter().any(u8::is_ascii_digit);
    let mut s: Cow<'_, str> = Cow::Borrowed(trimmed);

    if has_digit && bytes.contains(&b':') {
        if bytes.contains(&b'-') {
            if let Cow::Owned(owned) = ISO_TS_RE.replace_all(&s, "<TS>") {
                s = Cow::Owned(owned);
            }
        }
        if let Cow::Owned(owned) = TIME_RE.replace_all(&s, "<TIME>") {
            s = Cow::Owned(owned);
        }
    }
    if bytes.len() >= 36 && bytes.contains(&b'-') {
        if let Cow::Owned(owned) = UUID_RE.replace_all(&s, "<UUID>") {
            s = Cow::Owned(owned);
        }
    }
    if has_digit && bytes.contains(&b'.') {
        if let Cow::Owned(owned) = IPV4_RE.replace_all(&s, "<IP>") {
            s = Cow::Owned(owned);
        }
    }
    if bytes.len() >= 12 || (has_digit && bytes.contains(&b'x')) {
        if let Cow::Owned(owned) = HEX_RE.replace_all(&s, "<HEX>") {
            s = Cow::Owned(owned);
        }
    }
    if has_digit {
        if let Cow::Owned(owned) = NUM_UNIT_RE.replace_all(&s, "<N>") {
            s = Cow::Owned(owned);
        }
    }

    // Ensure sufficient static alphabetic content so unrelated numeric-only lines don't collapse.
    if count_static_alpha(&s) < 6 {
        return None;
    }

    Some(s.into_owned())
}

fn count_static_alpha(template: &str) -> usize {
    const TAGS: &[&str] = &["<TS>", "<TIME>", "<UUID>", "<IP>", "<HEX>", "<N>"];
    let bytes = template.as_bytes();
    let mut i = 0usize;
    let mut count = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            let rest = &template[i..];
            if let Some(tag) = TAGS.iter().find(|&&t| rest.starts_with(t)) {
                i += tag.len();
                continue;
            }
        }
        if let Some(ch) = template[i..].chars().next() {
            if ch.is_alphabetic() {
                count += 1;
            }
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    count
}

fn is_marker_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("... [") && trimmed.ends_with(']')
}

fn plural_time(n: usize) -> &'static str {
    if n == 1 {
        "time"
    } else {
        "times"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collapses_exact_consecutive_duplicates() {
        let input = "\
Starting worker
INFO polling queue for jobs from broker...
INFO polling queue for jobs from broker...
INFO polling queue for jobs from broker...
INFO polling queue for jobs from broker...
Worker stopped
";
        let res = deduplicate_lines(input, &ScrubConfig::default());
        assert!(res.text.contains("repeated 3 more times"));
        assert!(res.text.contains("Starting worker"));
        assert!(res.text.contains("Worker stopped"));
        assert!(res.lines_collapsed >= 2);
    }

    #[test]
    fn collapses_fuzzy_timestamped_runs_keeping_first_and_last() {
        use std::fmt::Write as _;
        let mut input = String::new();
        for i in 1..=20 {
            let _ = writeln!(
                input,
                "2026-12-25T10:00:{i:02}Z INFO worker={i} processed batch in {i}ms"
            );
        }
        let res = deduplicate_lines(&input, &ScrubConfig::default());
        assert!(res.text.contains("worker=1"));
        assert!(res.text.contains("worker=20"));
        assert!(res.text.contains("18 similar lines collapsed"));
    }

    #[test]
    fn preserves_error_and_surrounding_context() {
        let mut lines = Vec::new();
        for i in 1..=12 {
            lines.push(format!("2026-12-25T10:00:{i:02}Z INFO step {i} running"));
        }
        lines.push("error[E0382]: borrow of moved value: `payload`".to_string());
        lines.push("  --> src/main.rs:42:18".to_string());
        lines.push("   |".to_string());
        lines.push("42 |     println!(\"{payload}\");".to_string());
        lines.push("   |               ^^^^^^^ value borrowed here after move".to_string());

        let input = format!("{}\n", lines.join("\n"));
        let cfg = ScrubConfig {
            context_before: 2,
            context_after: 5,
            ..ScrubConfig::default()
        };
        let res = deduplicate_lines(&input, &cfg);

        // Steps 11 and 12 are within context_before=2 of the error and must be preserved verbatim.
        assert!(res.text.contains("step 11 running"));
        assert!(res.text.contains("step 12 running"));
        assert!(res.text.contains("error[E0382]"));
        assert!(res.text.contains("src/main.rs:42:18"));
        assert!(res.text.contains("value borrowed here after move"));
        // Earlier noisy steps 1..=10 should collapse.
        assert!(res.text.contains("similar lines collapsed"));
        assert!(res.error_context_lines_preserved >= 7);
    }

    #[test]
    fn collapses_repeating_multiline_cycles() {
        let input = "\
Checking health endpoint...
Waiting 500ms before retry...
Checking health endpoint...
Waiting 500ms before retry...
Checking health endpoint...
Waiting 500ms before retry...
Service ready!
";
        let res = deduplicate_lines(input, &ScrubConfig::default());
        assert!(res
            .text
            .contains("above 2-line block repeated 2 more times"));
        assert!(res.text.contains("Service ready!"));
    }

    #[test]
    fn caps_runaway_identical_error_stack_overflow() {
        let mut input = String::from("thread 'main' panicked at 'stack overflow'\n");
        for _ in 0..50 {
            input.push_str("   at recursive_fn (src/lib.rs:10:5)\n");
        }
        let res = deduplicate_lines(&input, &ScrubConfig::default());
        assert!(res.text.contains("44 identical lines omitted"));
    }

    #[test]
    fn enforces_max_lines_while_keeping_errors() {
        let mut lines = Vec::new();
        for i in 0..100 {
            lines.push(format!(
                "normal log line number {i} with unique text alpha_{i}"
            ));
        }
        lines[50] = "FATAL: database connection refused on port 5432".to_string();
        let input = format!("{}\n", lines.join("\n"));

        let cfg = ScrubConfig {
            fuzzy_dedup: false,
            max_lines: Some(15),
            context_before: 1,
            context_after: 1,
            ..ScrubConfig::default()
        };
        let res = deduplicate_lines(&input, &cfg);
        assert!(res
            .text
            .contains("FATAL: database connection refused on port 5432"));
        assert!(res.text.contains("omitted by max-lines budget"));
    }

    #[test]
    fn preserves_full_python_traceback_and_node_stack() {
        let input = "\
Traceback (most recent call last):
  File \"app/server.py\", line 42, in handle
    return compute(x)
  File \"app/math.py\", line 10, in compute
    return 10 / x
ZeroDivisionError: division by zero
";
        let cfg = ScrubConfig {
            context_before: 1,
            context_after: 1,
            ..ScrubConfig::default()
        };
        let res = deduplicate_lines(input, &cfg);
        assert!(res.text.contains("Traceback (most recent call last):"));
        assert!(res.text.contains("File \"app/math.py\", line 10"));
        assert!(res.text.contains("ZeroDivisionError: division by zero"));
    }

    #[test]
    fn caps_scattered_global_noisy_repeats_without_touching_errors() {
        let mut lines = Vec::new();
        for i in 0..10 {
            lines.push("WARN deprecation: legacy config key ignored".to_string());
            lines.push(format!("distinct event alpha_{i} happened cleanly"));
        }
        let input = format!("{}\n", lines.join("\n"));
        let cfg = ScrubConfig {
            fuzzy_dedup: false,
            max_non_error_occurrences: 2,
            ..ScrubConfig::default()
        };
        let res = deduplicate_lines(&input, &cfg);
        assert_eq!(
            res.text
                .matches("WARN deprecation: legacy config key ignored")
                .count(),
            2
        );
        assert!(res.text.contains("repeated noisy line omitted"));
    }

    #[test]
    fn max_lines_strictly_honors_budget_and_preserves_root_cause_error() {
        let mut lines = vec!["ERROR: root cause failure at startup".to_string()];
        for i in 1..=34 {
            if i % 5 == 0 && i <= 25 {
                lines.push(format!("ERROR: cascade failure #{i}"));
            } else {
                lines.push(format!("INFO routine background step {i} completed"));
            }
        }
        let input = format!("{}\n", lines.join("\n"));

        for limit in 1..=12 {
            let cfg = ScrubConfig {
                fuzzy_dedup: false,
                max_lines: Some(limit),
                context_before: 1,
                context_after: 1,
                ..ScrubConfig::default()
            };
            let res = deduplicate_lines(&input, &cfg);
            let out_count = res.text.lines().count();
            assert!(
                out_count <= limit,
                "max_lines={limit} violated: got {out_count} lines:\n{}",
                res.text
            );
            assert!(
                res.text.contains("ERROR: root cause failure at startup"),
                "root-cause error dropped at max_lines={limit}:\n{}",
                res.text
            );
            if limit >= 4 {
                assert!(
                    res.text.contains("ERROR: cascade failure #25"),
                    "latest cascade error dropped at max_lines={limit}:\n{}",
                    res.text
                );
            }
        }
    }

    #[test]
    fn classifies_go_java_assertions_and_ignores_benign_no_error_prose() {
        assert_eq!(
            classify_line("INFO 1: No error found in module_1"),
            LineKind::Normal
        );
        assert_eq!(
            classify_line("2026-12-28 INFO check completed with 0 errors"),
            LineKind::Normal
        );
        assert_eq!(classify_line("goroutine 1 [running]:"), LineKind::Error);
        assert_eq!(
            classify_line("main.go:42:5: undefined: runWorker"),
            LineKind::Error
        );
        assert_eq!(
            classify_line("\t/workspace/cmd/server/main.go:42 +0x1a"),
            LineKind::ErrorContinuation
        );
        assert_eq!(
            classify_line("Exception in thread \"main\" java.lang.IllegalStateException: closed"),
            LineKind::Error
        );
        assert_eq!(
            classify_line("java.io.IOException: Broken pipe"),
            LineKind::Error
        );
        assert_eq!(
            classify_line("assertion failed: count > 0"),
            LineKind::Error
        );

        // Verify fuzzy dedup collapses repeated benign "No error found" and lowercase "error handler" lines.
        let mut benign = String::new();
        for i in 1..=8 {
            use std::fmt::Write as _;
            let _ = writeln!(benign, "INFO {i}: No error found in module={i}");
        }
        let res = deduplicate_lines(&benign, &ScrubConfig::default());
        assert!(
            res.text.contains("similar lines collapsed"),
            "benign 'No error' prose prevented fuzzy deduplication:\n{}",
            res.text
        );

        let mut handler_lines = String::new();
        for i in 1..=8 {
            use std::fmt::Write as _;
            let _ = writeln!(
                handler_lines,
                "INFO {i}: initialized error handler for module={i}"
            );
        }
        let handler_res = deduplicate_lines(&handler_lines, &ScrubConfig::default());
        assert!(
            handler_res.text.contains("similar lines collapsed"),
            "lowercase 'error handler' prose leaked (?i) flag and blocked fuzzy dedup:\n{}",
            handler_res.text
        );

        // Real failures mentioning "0 errors" or "no error" must still be classified as LineKind::Error.
        assert_eq!(
            classify_line("AssertionError: expected 0 errors, got 5"),
            LineKind::Error
        );
        assert_eq!(
            classify_line("panic: expected no error, got EOF"),
            LineKind::Error
        );
    }

    #[test]
    fn max_lines_two_preserves_strictly_interior_root_cause_error() {
        let input = "\
INFO starting
INFO loading
ERROR: root cause failure
INFO shutting down
INFO bye
";
        for (ctx_before, ctx_after) in [(0usize, 0usize), (5, 10)] {
            for limit in [1usize, 2, 3] {
                let cfg = ScrubConfig {
                    fuzzy_dedup: false,
                    max_lines: Some(limit),
                    context_before: ctx_before,
                    context_after: ctx_after,
                    ..ScrubConfig::default()
                };
                let res = deduplicate_lines(input, &cfg);
                assert!(
                    res.text.lines().count() <= limit,
                    "limit={limit} (ctx {ctx_before}/{ctx_after}) exceeded:\n{}",
                    res.text
                );
                assert!(
                    res.text.contains("ERROR: root cause failure"),
                    "interior root-cause error dropped at limit={limit} (ctx {ctx_before}/{ctx_after}):\n{}",
                    res.text
                );
            }
        }
    }
}
