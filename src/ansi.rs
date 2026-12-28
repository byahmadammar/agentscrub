//! ANSI escape sequence stripping and virtual terminal overwrite resolution.
//!
//! This module processes raw terminal output in a single UTF-8-safe pass:
//! - Strips CSI (`ESC [`), OSC (`ESC ]`), DCS (`ESC P`), SOS/PM/APC, 2-byte `ESC` sequences,
//!   and 8-bit C1 CSI (`U+009B`).
//! - Optionally interprets carriage-return (`\r`) line rewrites, backspace (`\x08`),
//!   line/screen erasures (`CSI K`, `CSI J`), and cursor-up redraws (`CSI <n> A` / `CSI <n> F`)
//!   used by interactive progress bars and spinners (`cargo`, `docker`, `npm`, `indicatif`, `vitest`).

/// Maximum number of lines a cursor-up sequence can rewind to collapse multi-line redraws.
const MAX_CURSOR_UP_WINDOW: usize = 32;

/// Output of the ANSI stripping and inline terminal normalization stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnsiOutput {
    /// Normalized UTF-8 text with ANSI codes stripped and inline overwrites resolved.
    pub text: String,
    /// Number of ANSI/terminal escape sequences stripped.
    pub ansi_sequences_stripped: usize,
    /// Number of inline `\r` / cursor-up / erase line rewrites collapsed.
    pub inline_rewrites_collapsed: usize,
}

/// Strips ANSI sequences and optionally collapses terminal line rewrites.
pub fn process_ansi(input: &str, strip_ansi: bool, collapse_inline_rewrites: bool) -> AnsiOutput {
    if !strip_ansi && !collapse_inline_rewrites {
        return AnsiOutput {
            text: input.to_string(),
            ansi_sequences_stripped: 0,
            inline_rewrites_collapsed: 0,
        };
    }

    if !collapse_inline_rewrites {
        return strip_ansi_only(input);
    }

    process_with_virtual_terminal(input, strip_ansi)
}

/// Strips ANSI/C1 escape sequences while returning a byte-offset map from each byte in the
/// stripped output back to its exact byte index in `input`.
///
/// Unlike [`strip_ansi_only`], this preserves all non-escape bytes verbatim (including `\r`, `\n`,
/// and multi-byte UTF-8 sequences) so byte spans matched on the stripped view map cleanly onto
/// valid UTF-8 character boundaries in `input`.
pub(crate) fn strip_ansi_with_byte_map(input: &str) -> (String, Vec<usize>) {
    let bytes = input.as_bytes();
    let mut stripped = String::with_capacity(input.len());
    let mut byte_map = Vec::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == 0x1B {
            if let Some((next_idx, _)) = parse_escape_sequence(bytes, i) {
                i = next_idx;
                continue;
            }
            i += 1;
            continue;
        }
        // 8-bit C1 CSI encoded in UTF-8 as 0xC2 0x9B (U+009B)
        if bytes[i] == 0xC2 && i + 1 < bytes.len() && bytes[i + 1] == 0x9B {
            let (next_idx, _) = parse_csi_body(bytes, i + 2);
            i = next_idx;
            continue;
        }
        let ch = next_char(input, i);
        let ch_len = ch.len_utf8();
        stripped.push(ch);
        for offset in 0..ch_len {
            byte_map.push(i + offset);
        }
        i += ch_len;
    }

    (stripped, byte_map)
}

/// Fast single-pass ANSI stripper when inline rewrite collapsing is disabled.
fn strip_ansi_only(input: &str) -> AnsiOutput {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut stripped = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == 0x1B {
            if let Some((next_idx, _)) = parse_escape_sequence(bytes, i) {
                stripped += 1;
                i = next_idx;
                continue;
            }
            i += 1;
            continue;
        }
        // 8-bit C1 CSI encoded in UTF-8 as 0xC2 0x9B (U+009B)
        if bytes[i] == 0xC2 && i + 1 < bytes.len() && bytes[i + 1] == 0x9B {
            let (next_idx, _) = parse_csi_body(bytes, i + 2);
            stripped += 1;
            i = next_idx;
            continue;
        }
        // Normalize CRLF to LF
        if bytes[i] == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                out.push('\n');
                i += 2;
            } else {
                out.push('\n');
                i += 1;
            }
            continue;
        }
        // Copy UTF-8 character safely, skipping stray NUL/non-printable control chars
        let ch = next_char(input, i);
        let ch_len = ch.len_utf8();
        if is_printable_or_whitespace(ch) {
            out.push(ch);
        }
        i += ch_len;
    }

    AnsiOutput {
        text: out,
        ansi_sequences_stripped: stripped,
        inline_rewrites_collapsed: 0,
    }
}

/// Processes input through a lightweight virtual line buffer that resolves `\r` overwrites,
/// backspaces, clear-line/clear-display commands, and cursor-up multi-line progress redraws.
fn process_with_virtual_terminal(input: &str, strip_ansi: bool) -> AnsiOutput {
    let bytes = input.as_bytes();
    let mut lines: Vec<String> = vec![String::new()];
    let mut cursor_row: usize = 0;
    let mut rewriting_line = false;
    let mut line_just_erased = false;
    let mut ansi_stripped = 0usize;
    let mut rewrites_collapsed = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];

        // ESC sequence
        if b == 0x1B {
            if let Some((next_idx, action)) = parse_escape_sequence(bytes, i) {
                if strip_ansi {
                    ansi_stripped += 1;
                } else if matches!(action, EscAction::Other) {
                    // Preserve raw ANSI styling sequence if strip_ansi is false.
                    if let Ok(seq) = std::str::from_utf8(&bytes[i..next_idx]) {
                        prepare_write(
                            &mut lines,
                            cursor_row,
                            &mut rewriting_line,
                            &mut line_just_erased,
                            &mut rewrites_collapsed,
                        );
                        lines[cursor_row].push_str(seq);
                    }
                    i = next_idx;
                    continue;
                } else {
                    // Control movement/erase sequence is interpreted to collapse progress redraws.
                    ansi_stripped += 1;
                }

                apply_esc_action(
                    action,
                    &mut lines,
                    &mut cursor_row,
                    &mut rewriting_line,
                    &mut line_just_erased,
                    &mut rewrites_collapsed,
                );
                i = next_idx;
                continue;
            }
            i += 1;
            continue;
        }

        // UTF-8 C1 CSI (U+009B -> 0xC2 0x9B)
        if b == 0xC2 && i + 1 < bytes.len() && bytes[i + 1] == 0x9B {
            let (next_idx, action) = parse_csi_body(bytes, i + 2);
            if strip_ansi {
                ansi_stripped += 1;
            } else if matches!(action, EscAction::Other) {
                if let Ok(seq) = std::str::from_utf8(&bytes[i..next_idx]) {
                    prepare_write(
                        &mut lines,
                        cursor_row,
                        &mut rewriting_line,
                        &mut line_just_erased,
                        &mut rewrites_collapsed,
                    );
                    lines[cursor_row].push_str(seq);
                }
                i = next_idx;
                continue;
            } else {
                ansi_stripped += 1;
            }
            apply_esc_action(
                action,
                &mut lines,
                &mut cursor_row,
                &mut rewriting_line,
                &mut line_just_erased,
                &mut rewrites_collapsed,
            );
            i = next_idx;
            continue;
        }

        // Carriage return
        if b == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                // Standard Windows CRLF newline
                advance_newline(
                    &mut lines,
                    &mut cursor_row,
                    &mut rewriting_line,
                    &mut line_just_erased,
                );
                i += 2;
            } else {
                // Bare CR rewinds to column 0 of the active line
                rewriting_line = true;
                i += 1;
            }
            continue;
        }

        // Line feed
        if b == b'\n' {
            advance_newline(
                &mut lines,
                &mut cursor_row,
                &mut rewriting_line,
                &mut line_just_erased,
            );
            i += 1;
            continue;
        }

        // Backspace (0x08)
        if b == 0x08 {
            if !rewriting_line {
                lines[cursor_row].pop();
            }
            i += 1;
            continue;
        }

        // Regular UTF-8 character
        let ch = next_char(input, i);
        let ch_len = ch.len_utf8();
        if is_printable_or_whitespace(ch) {
            prepare_write(
                &mut lines,
                cursor_row,
                &mut rewriting_line,
                &mut line_just_erased,
                &mut rewrites_collapsed,
            );
            lines[cursor_row].push(ch);
        }
        i += ch_len;
    }

    // Reconstruct normalized output preserving trailing newline semantics cleanly.
    let had_trailing_newline = input.ends_with('\n');
    while lines.len() > 1 && lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }

    let mut text = if lines.len() == 1 && lines[0].is_empty() && !had_trailing_newline {
        String::new()
    } else {
        lines.join("\n")
    };

    if had_trailing_newline
        && ((!text.is_empty() && !text.ends_with('\n'))
            || (text.is_empty() && input.chars().all(|c| c == '\n' || c == '\r')))
    {
        text.push('\n');
    }

    AnsiOutput {
        text,
        ansi_sequences_stripped: ansi_stripped,
        inline_rewrites_collapsed: rewrites_collapsed,
    }
}

/// Ensures the active line is cleared if a rewrite was pending before writing new content.
fn prepare_write(
    lines: &mut [String],
    cursor_row: usize,
    rewriting_line: &mut bool,
    line_just_erased: &mut bool,
    rewrites_collapsed: &mut usize,
) {
    if *rewriting_line {
        if !lines[cursor_row].is_empty() {
            lines[cursor_row].clear();
            *rewrites_collapsed += 1;
        }
        *rewriting_line = false;
    }
    *line_just_erased = false;
}

/// Moves the virtual cursor down to the next line.
fn advance_newline(
    lines: &mut Vec<String>,
    cursor_row: &mut usize,
    rewriting_line: &mut bool,
    line_just_erased: &mut bool,
) {
    if *line_just_erased && lines[*cursor_row].is_empty() {
        // Avoid leaving phantom blank lines left behind by erased transient spinners (`\r\x1b[K\n`).
        *line_just_erased = false;
        *rewriting_line = false;
        return;
    }
    *cursor_row += 1;
    if *cursor_row >= lines.len() {
        lines.push(String::new());
        *rewriting_line = false;
    } else {
        // Stepping onto an already-populated line from a cursor-up redraw prepares it for overwrite.
        *rewriting_line = !lines[*cursor_row].is_empty();
    }
    *line_just_erased = false;
}

/// Terminal control actions relevant to progress-bar redraw resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscAction {
    /// Cursor up `n` lines (CUU / CPL).
    CursorUp(usize),
    /// Cursor down `n` lines (CUD / CNL).
    CursorDown(usize),
    /// Cursor forward `n` columns (CUF).
    CursorForward(usize),
    /// Move cursor to column 1 (CHA with n <= 1).
    CarriageReturn,
    /// Erase entire line (`CSI 2 K`) or from cursor to EOL (`CSI K` / `CSI 0 K`).
    EraseLine { full: bool },
    /// Erase from cursor to end of display (`CSI J` / `CSI 0 J`).
    EraseToEndOfDisplay,
    /// Any other ANSI sequence (colors, styles, OSC titles/hyperlinks, private modes).
    Other,
}

fn apply_esc_action(
    action: EscAction,
    lines: &mut Vec<String>,
    cursor_row: &mut usize,
    rewriting_line: &mut bool,
    line_just_erased: &mut bool,
    rewrites_collapsed: &mut usize,
) {
    match action {
        EscAction::CursorUp(n) => {
            let delta = n.clamp(1, MAX_CURSOR_UP_WINDOW);
            *cursor_row = cursor_row.saturating_sub(delta);
            *rewriting_line = true;
            *line_just_erased = false;
        }
        EscAction::CursorDown(n) => {
            let delta = n.clamp(1, MAX_CURSOR_UP_WINDOW);
            let target = (*cursor_row + delta).min(lines.len().saturating_sub(1));
            *cursor_row = target;
            *rewriting_line = !lines[*cursor_row].is_empty();
            *line_just_erased = false;
        }
        EscAction::CursorForward(n) => {
            if n > 0 && !*rewriting_line {
                let line = &mut lines[*cursor_row];
                if !line.is_empty() && !line.ends_with(' ') {
                    line.push(' ');
                }
            }
        }
        EscAction::CarriageReturn => {
            *rewriting_line = true;
        }
        EscAction::EraseLine { full } => {
            if full || *rewriting_line {
                if !lines[*cursor_row].is_empty() {
                    lines[*cursor_row].clear();
                    *rewrites_collapsed += 1;
                    *line_just_erased = true;
                }
                *rewriting_line = false;
            }
        }
        EscAction::EraseToEndOfDisplay => {
            if *rewriting_line && !lines[*cursor_row].is_empty() {
                lines[*cursor_row].clear();
                *rewrites_collapsed += 1;
                *line_just_erased = true;
            }
            if *cursor_row + 1 < lines.len() {
                let removed = lines
                    .drain((*cursor_row + 1)..)
                    .filter(|l| !l.is_empty())
                    .count();
                *rewrites_collapsed += removed;
            }
            *rewriting_line = false;
        }
        EscAction::Other => {}
    }
}

/// Parses an ANSI escape sequence starting at `bytes[start] == 0x1B`.
/// Returns `(next_index, EscAction)` if a valid escape sequence was consumed.
fn parse_escape_sequence(bytes: &[u8], start: usize) -> Option<(usize, EscAction)> {
    let next = start + 1;
    if next >= bytes.len() {
        return Some((next, EscAction::Other));
    }

    match bytes[next] {
        // CSI: ESC [
        b'[' => Some(parse_csi_body(bytes, next + 1)),
        // OSC: ESC ] ... (BEL | ST)
        b']' => Some((
            skip_string_terminated(bytes, next + 1, true),
            EscAction::Other,
        )),
        // DCS (P), SOS (X), PM (^), APC (_) ... ST
        b'P' | b'X' | b'^' | b'_' => Some((
            skip_string_terminated(bytes, next + 1, false),
            EscAction::Other,
        )),
        // nF / Charset designators: ESC ( <x>, ESC ) <x>, ESC # <x>, etc.
        0x20..=0x2F => {
            let mut idx = next;
            while idx < bytes.len() && (0x20..=0x2F).contains(&bytes[idx]) {
                idx += 1;
            }
            if idx < bytes.len() && (0x30..=0x7E).contains(&bytes[idx]) {
                idx += 1;
            }
            Some((idx, EscAction::Other))
        }
        // Standard 2-byte ESC sequence (e.g., ESC 7, ESC 8, ESC =, ESC >, ESC c, ESC M)
        0x30..=0x7E => Some((next + 1, EscAction::Other)),
        _ => None,
    }
}

/// Parses a CSI parameter/intermediate/final body starting right after `ESC [` or `U+009B`.
fn parse_csi_body(bytes: &[u8], mut idx: usize) -> (usize, EscAction) {
    let param_start = idx;
    while idx < bytes.len() && (0x30..=0x3F).contains(&bytes[idx]) {
        idx += 1;
    }
    let param_end = idx;
    while idx < bytes.len() && (0x20..=0x2F).contains(&bytes[idx]) {
        idx += 1;
    }
    if idx < bytes.len() && (0x40..=0x7E).contains(&bytes[idx]) {
        let final_byte = bytes[idx];
        idx += 1;

        let params = &bytes[param_start..param_end];
        let action = interpret_csi(params, final_byte);
        return (idx, action);
    }

    // Malformed or truncated CSI sequence: leave non-CSI bytes (including multi-byte UTF-8 lead
    // bytes) intact so iteration remains on valid UTF-8 character boundaries.
    (idx, EscAction::Other)
}

/// Interprets a CSI sequence's parameters and final byte into a lightweight [`EscAction`].
fn interpret_csi(params: &[u8], final_byte: u8) -> EscAction {
    // Private-mode sequences (e.g., `?25l`, `?2004h`) are never cursor/erase line edits.
    if params.starts_with(b"?") || params.starts_with(b">") || params.starts_with(b"<") {
        return EscAction::Other;
    }

    let first_num = parse_first_csi_param(params);

    match final_byte {
        b'A' | b'F' => EscAction::CursorUp(first_num.unwrap_or(1).max(1)),
        b'B' | b'E' => EscAction::CursorDown(first_num.unwrap_or(1).max(1)),
        b'C' => EscAction::CursorForward(first_num.unwrap_or(1)),
        b'G' => {
            if first_num.unwrap_or(1) <= 1 {
                EscAction::CarriageReturn
            } else {
                EscAction::Other
            }
        }
        b'K' => match first_num.unwrap_or(0) {
            0 => EscAction::EraseLine { full: false },
            2 => EscAction::EraseLine { full: true },
            _ => EscAction::Other,
        },
        b'J' => match first_num.unwrap_or(0) {
            0 => EscAction::EraseToEndOfDisplay,
            _ => EscAction::Other,
        },
        _ => EscAction::Other,
    }
}

/// Parses the first decimal parameter of a CSI parameter slice.
fn parse_first_csi_param(params: &[u8]) -> Option<usize> {
    if params.is_empty() {
        return None;
    }
    let mut val: usize = 0;
    let mut saw_digit = false;
    for &b in params {
        if b.is_ascii_digit() {
            saw_digit = true;
            val = val.saturating_mul(10).saturating_add(usize::from(b - b'0'));
        } else {
            break;
        }
    }
    saw_digit.then_some(val)
}

/// Skips an OSC/DCS/APC string until ST (`ESC \`), optional BEL (`\x07`), or UTF-8 C1 ST (`0xC2 0x9C`).
fn skip_string_terminated(bytes: &[u8], mut idx: usize, allow_bel: bool) -> usize {
    while idx < bytes.len() {
        let b = bytes[idx];
        if allow_bel && b == 0x07 {
            return idx + 1;
        }
        if b == 0x1B && idx + 1 < bytes.len() && bytes[idx + 1] == b'\\' {
            return idx + 2;
        }
        if b == 0xC2 && idx + 1 < bytes.len() && bytes[idx + 1] == 0x9C {
            return idx + 2;
        }
        // Guard against malformed unterminated OSC/DCS spanning across newlines in broken logs
        if b == b'\n' {
            return idx;
        }
        idx += 1;
    }
    idx
}

#[inline]
fn next_char(s: &str, byte_idx: usize) -> char {
    s[byte_idx..].chars().next().unwrap_or('\0')
}

#[inline]
fn is_printable_or_whitespace(ch: char) -> bool {
    ch == '\t' || ch == '\n' || (!ch.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_sgr_colors_and_preserves_utf8_arabic() {
        let raw = "\x1b[1;31merror[E0382]\x1b[0m: مرحبا بالعالم 🚀 \x1b[38;5;208mwarn\x1b[0m\n";
        let res = process_ansi(raw, true, true);
        assert_eq!(res.text, "error[E0382]: مرحبا بالعالم 🚀 warn\n");
        assert_eq!(res.ansi_sequences_stripped, 4);
        assert_eq!(res.inline_rewrites_collapsed, 0);
    }

    #[test]
    fn strips_osc8_hyperlinks_preserving_visible_text() {
        let raw = "See \x1b]8;;https://example.com/docs\x07documentation\x1b]8;;\x07 for help.\n";
        let res = process_ansi(raw, true, true);
        assert_eq!(res.text, "See documentation for help.\n");
        assert_eq!(res.ansi_sequences_stripped, 2);
    }

    #[test]
    fn collapses_carriage_return_progress_bar() {
        let raw = "Downloading 10%\rDownloading 50%\rDownloading 100%\nDone.\n";
        let res = process_ansi(raw, true, true);
        assert_eq!(res.text, "Downloading 100%\nDone.\n");
        assert_eq!(res.inline_rewrites_collapsed, 2);
    }

    #[test]
    fn preserves_crlf_without_counting_as_rewrite() {
        let raw = "line one\r\nline two\r\n";
        let res = process_ansi(raw, true, true);
        assert_eq!(res.text, "line one\nline two\n");
        assert_eq!(res.inline_rewrites_collapsed, 0);
    }

    #[test]
    fn collapses_multiline_cursor_up_redraws() {
        let raw = "Task A: 10%\nTask B: 20%\n\x1b[2A\x1b[2KTask A: 100%\n\x1b[2KTask B: 100%\n";
        let res = process_ansi(raw, true, true);
        assert_eq!(res.text, "Task A: 100%\nTask B: 100%\n");
        assert!(res.inline_rewrites_collapsed >= 2);
    }

    #[test]
    fn handles_erased_spinner_before_result() {
        let raw = "⠋ Compiling...\r\x1b[KCompiled successfully!\n";
        let res = process_ansi(raw, true, true);
        assert_eq!(res.text, "Compiled successfully!\n");
        assert_eq!(res.inline_rewrites_collapsed, 1);
    }

    #[test]
    fn handles_backspace_editing() {
        let raw = "helloo\x08 world\n";
        let res = process_ansi(raw, true, true);
        assert_eq!(res.text, "hello world\n");
    }

    #[test]
    fn handles_utf8_c1_csi_safely() {
        let raw = "\u{009B}31mFAIL\u{009B}0m\n";
        let res = process_ansi(raw, true, true);
        assert_eq!(res.text, "FAIL\n");
        assert_eq!(res.ansi_sequences_stripped, 2);
    }

    #[test]
    fn strips_dcs_charset_private_modes_and_handles_unterminated_esc() {
        let raw = "\x1b[?25l\x1b(B\x1bP1$r0m\x1b\\hello\x1b[2Cworld\x1b[?25h\x1b";
        let res = process_ansi(raw, true, true);
        assert_eq!(res.text, "hello world");
        assert!(res.ansi_sequences_stripped >= 5);
    }

    #[test]
    fn strip_ansi_without_collapsing_rewrites_keeps_all_frames() {
        let raw = "\x1b[32m10%\r50%\r100%\x1b[0m\n";
        let res = process_ansi(raw, true, false);
        assert_eq!(res.text, "10%\n50%\n100%\n");
        assert_eq!(res.inline_rewrites_collapsed, 0);
        assert_eq!(res.ansi_sequences_stripped, 2);
    }

    #[test]
    fn erase_to_end_of_display_clears_stale_multiline_frames() {
        let raw = "frame1\nframe2\nframe3\n\x1b[3A\x1b[Jdone\n";
        let res = process_ansi(raw, true, true);
        assert_eq!(res.text, "done\n");
        assert!(res.inline_rewrites_collapsed >= 3);
    }

    #[test]
    fn malformed_csi_followed_by_multibyte_utf8_never_panics() {
        let cases = [
            ("\x1b[مhello\n", "مhello\n"),
            ("\u{009B}مhello\n", "مhello\n"),
            ("\x1b[🚀hello\n", "🚀hello\n"),
            ("\u{009B}🚀hello\n", "🚀hello\n"),
            ("\x1b[12;3⠋spinner\n", "⠋spinner\n"),
            ("\x1b[漢字\n", "漢字\n"),
        ];

        for (raw, expected_stripped) in cases {
            // 1. Virtual terminal path (strip_ansi = true)
            let vt_stripped = process_ansi(raw, true, true);
            assert_eq!(vt_stripped.text, expected_stripped);

            // 2. Fast strip_ansi_only path (collapse_inline_rewrites = false)
            let fast_stripped = process_ansi(raw, true, false);
            assert_eq!(fast_stripped.text, expected_stripped);

            // 3. Virtual terminal path preserving ANSI (strip_ansi = false)
            let vt_preserved = process_ansi(raw, false, true);
            assert!(vt_preserved.text.ends_with(expected_stripped));

            // 4. Byte-mapped ANSI stripper used by Redactor under --preset redact-only / --no-ansi
            let (mapped_text, byte_map) = strip_ansi_with_byte_map(raw);
            assert_eq!(mapped_text, expected_stripped);
            assert_eq!(byte_map.len(), mapped_text.len());
            for (&orig_idx, stripped_byte) in byte_map.iter().zip(mapped_text.bytes()) {
                assert_eq!(raw.as_bytes()[orig_idx], stripped_byte);
            }
        }
    }

    #[test]
    fn preserves_c1_csi_styling_when_strip_ansi_is_false() {
        let raw = "\u{009B}31mRED\u{009B}0m\n";
        let res = process_ansi(raw, false, true);
        assert_eq!(res.text, "\u{009B}31mRED\u{009B}0m\n");
        assert_eq!(res.ansi_sequences_stripped, 0);
    }
}
