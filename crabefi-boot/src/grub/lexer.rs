//! Panic-free GRUB configuration lexer, word expander, and path normalizer.
//!
//! Designed as small, pure primitives so Kani can verify panic-freedom,
//! progress/termination, and path-normalization invariants directly.
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used
    )
)]

use crate::bounded;
use alloc::string::String;

/// Error returned when a GRUB word or path exceeds its bound or is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LexError;

/// Whether word expansion rejects overflow or truncates at a UTF-8 boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpandMode {
    Exact,
    Truncate,
}

/// A raw (unexpanded) lexical token from `grub.cfg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawToken<'a> {
    Word(&'a str),
    LBrace,
    RBrace,
    Semicolon,
    Newline,
}

fn is_var_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_word_delimiter(b: u8) -> bool {
    // Per GRUB/sh lexical rules, `#` only starts a comment at the start of a word,
    // not inside a word like `foo#bar`.
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{' | b'}')
}

/// Skip horizontal whitespace (` `, `\t`, `\r`), line continuations (`\\\n`, `\\\r\n`),
/// and `# ...` comments (stopping before `\n`).
fn skip_ws_and_comments(mut s: &str) -> &str {
    loop {
        let bytes = s.as_bytes();
        match bytes.first() {
            Some(b' ' | b'\t' | b'\r') => {
                s = s.get(1..).unwrap_or("");
            }
            Some(b'\\') if bytes.get(1) == Some(&b'\n') => {
                s = s.get(2..).unwrap_or("");
            }
            Some(b'\\') if bytes.get(1) == Some(&b'\r') && bytes.get(2) == Some(&b'\n') => {
                s = s.get(3..).unwrap_or("");
            }
            Some(b'#') => {
                let nl = bytes.iter().position(|&b| b == b'\n');
                match nl {
                    Some(pos) => s = s.get(pos..).unwrap_or(""),
                    None => return "",
                }
            }
            _ => return s,
        }
    }
}

/// Scan the next raw token from `input`, returning `(token, remaining_input)`.
///
/// Guarantees strict progress: whenever `Some((_, rest))` is returned,
/// `rest.len() < input.len()`.
pub fn next_raw_token(input: &str) -> Option<(RawToken<'_>, &str)> {
    let s = skip_ws_and_comments(input);
    let bytes = s.as_bytes();
    let &first = bytes.first()?;

    match first {
        b'\n' => Some((RawToken::Newline, s.get(1..).unwrap_or(""))),
        b';' => Some((RawToken::Semicolon, s.get(1..).unwrap_or(""))),
        b'{' => Some((RawToken::LBrace, s.get(1..).unwrap_or(""))),
        b'}' => Some((RawToken::RBrace, s.get(1..).unwrap_or(""))),
        _ => {
            let end = scan_word_end(s);
            let min_step = utf8_char_len(first);
            let end = end.max(min_step).min(s.len());
            let word = s.get(..end)?;
            let rest = s.get(end..).unwrap_or("");
            Some((RawToken::Word(word), rest))
        }
    }
}

/// UTF-8 byte length of a character from its leading byte.
fn utf8_char_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first < 0xE0 {
        2
    } else if first < 0xF0 {
        3
    } else {
        4
    }
}

/// Return the byte length of one GRUB shell word starting at `s` (which is
/// guaranteed not to start with an unquoted delimiter).
///
/// Implemented as a single flat loop (no nested loops) over raw UTF-8 bytes so
/// CBMC/Kani unwinds it linearly in O(N).
fn scan_word_end(s: &str) -> usize {
    #[derive(Clone, Copy)]
    enum State {
        Plain,
        SingleQuote,
        DoubleQuote,
        VarBrace,
    }

    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut state = State::Plain;

    while let Some(&b) = bytes.get(i) {
        match state {
            State::Plain => {
                if is_word_delimiter(b) {
                    break;
                }
                match b {
                    b'\'' => {
                        state = State::SingleQuote;
                        i = i.saturating_add(1);
                    }
                    b'"' => {
                        state = State::DoubleQuote;
                        i = i.saturating_add(1);
                    }
                    b'\\' => {
                        if bytes.get(i.saturating_add(1)) == Some(&b'\r')
                            && bytes.get(i.saturating_add(2)) == Some(&b'\n')
                        {
                            i = i.saturating_add(3);
                        } else if let Some(&next_b) = bytes.get(i.saturating_add(1)) {
                            i = i.saturating_add(1).saturating_add(utf8_char_len(next_b));
                        } else {
                            i = i.saturating_add(1);
                        }
                    }
                    b'$' if bytes.get(i.saturating_add(1)) == Some(&b'{') => {
                        state = State::VarBrace;
                        i = i.saturating_add(2);
                    }
                    _ => {
                        i = i.saturating_add(utf8_char_len(b));
                    }
                }
            }
            State::SingleQuote => {
                i = i.saturating_add(1);
                if b == b'\'' {
                    state = State::Plain;
                }
            }
            State::DoubleQuote => {
                if b == b'\\' {
                    if let Some(&next_b) = bytes.get(i.saturating_add(1)) {
                        i = i.saturating_add(1).saturating_add(utf8_char_len(next_b));
                    } else {
                        i = i.saturating_add(1);
                    }
                } else {
                    i = i.saturating_add(1);
                    if b == b'"' {
                        state = State::Plain;
                    }
                }
            }
            State::VarBrace => {
                i = i.saturating_add(1);
                if b == b'}' {
                    state = State::Plain;
                }
            }
        }
    }

    i.min(bytes.len())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuoteState {
    Unquoted,
    Single,
    Double,
}

/// Expand a raw GRUB word (unquoting and substituting `$var` / `${var}` via `lookup`).
pub fn expand_word_into<'env>(
    raw: &str,
    lookup: &dyn Fn(&str) -> Option<&'env str>,
    out: &mut String,
    max_len: usize,
    mode: ExpandMode,
) -> Result<(), LexError> {
    out.clear();
    let truncate = mode == ExpandMode::Truncate;
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut quote = QuoteState::Unquoted;

    let emit_char = |out: &mut String, ch: char| -> Result<(), LexError> {
        match bounded::push_char(out, ch, max_len) {
            Ok(()) => Ok(()),
            Err(_) if truncate => Ok(()),
            Err(_) => Err(LexError),
        }
    };

    while let Some(&b) = bytes.get(i) {
        match quote {
            QuoteState::Single => {
                if b == b'\'' {
                    quote = QuoteState::Unquoted;
                    i = i.saturating_add(1);
                } else if let Some(ch) = raw.get(i..).and_then(|t| t.chars().next()) {
                    emit_char(out, ch)?;
                    i = i.saturating_add(ch.len_utf8());
                } else {
                    break;
                }
            }
            QuoteState::Double => match b {
                b'"' => {
                    quote = QuoteState::Unquoted;
                    i = i.saturating_add(1);
                }
                b'\\' => {
                    let next_i = i.saturating_add(1);
                    match bytes.get(next_i) {
                        Some(b'\n') => {
                            i = next_i.saturating_add(1);
                        }
                        Some(b'\r') if bytes.get(next_i.saturating_add(1)) == Some(&b'\n') => {
                            i = next_i.saturating_add(2);
                        }
                        // Per GRUB/POSIX, inside double quotes `\` escapes only `"`, `\`, `$`.
                        Some(b'"' | b'\\' | b'$') => {
                            if let Some(ch) = raw.get(next_i..).and_then(|t| t.chars().next()) {
                                emit_char(out, ch)?;
                                i = next_i.saturating_add(ch.len_utf8());
                            } else {
                                i = next_i;
                            }
                        }
                        _ => {
                            emit_char(out, '\\')?;
                            i = next_i;
                        }
                    }
                }
                b'$' => {
                    let (name, next_i) = parse_var_ref(raw, i);
                    i = next_i;
                    if let Some(var_name) = name {
                        if let Some(val) = lookup(var_name) {
                            bounded::push_str(out, val, max_len, truncate).map_err(|_| LexError)?;
                        }
                    } else {
                        emit_char(out, '$')?;
                    }
                }
                _ => {
                    if let Some(ch) = raw.get(i..).and_then(|t| t.chars().next()) {
                        emit_char(out, ch)?;
                        i = i.saturating_add(ch.len_utf8());
                    } else {
                        break;
                    }
                }
            },
            QuoteState::Unquoted => match b {
                b'\'' => {
                    quote = QuoteState::Single;
                    i = i.saturating_add(1);
                }
                b'"' => {
                    quote = QuoteState::Double;
                    i = i.saturating_add(1);
                }
                b'\\' => {
                    let next_i = i.saturating_add(1);
                    if bytes.get(next_i) == Some(&b'\n') {
                        i = next_i.saturating_add(1);
                    } else if bytes.get(next_i) == Some(&b'\r')
                        && bytes.get(next_i.saturating_add(1)) == Some(&b'\n')
                    {
                        i = next_i.saturating_add(2);
                    } else if let Some(ch) = raw.get(next_i..).and_then(|t| t.chars().next()) {
                        emit_char(out, ch)?;
                        i = next_i.saturating_add(ch.len_utf8());
                    } else {
                        i = next_i;
                    }
                }
                b'$' => {
                    let (name, next_i) = parse_var_ref(raw, i);
                    i = next_i;
                    if let Some(var_name) = name {
                        if let Some(val) = lookup(var_name) {
                            bounded::push_str(out, val, max_len, truncate).map_err(|_| LexError)?;
                        }
                    } else {
                        emit_char(out, '$')?;
                    }
                }
                _ => {
                    if let Some(ch) = raw.get(i..).and_then(|t| t.chars().next()) {
                        emit_char(out, ch)?;
                        i = i.saturating_add(ch.len_utf8());
                    } else {
                        break;
                    }
                }
            },
        }
    }

    Ok(())
}

/// Parse `$var` or `${var}` starting at `dollar_pos` (where `raw.as_bytes()[dollar_pos] == b'$'`).
/// Returns `(Some(var_name), next_byte_index)`, or `(None, dollar_pos + 1)` for a lone `$`.
pub(crate) fn parse_var_ref(raw: &str, dollar_pos: usize) -> (Option<&str>, usize) {
    let bytes = raw.as_bytes();
    let after = dollar_pos.saturating_add(1);
    if bytes.get(after) == Some(&b'{') {
        let name_start = after.saturating_add(1);
        let mut cur = name_start;
        while let Some(&b) = bytes.get(cur) {
            if b == b'}' {
                let name = raw.get(name_start..cur).unwrap_or("");
                let next = cur.saturating_add(1);
                return (if name.is_empty() { None } else { Some(name) }, next);
            }
            cur = cur.saturating_add(1);
        }
        return (None, bytes.len());
    }

    let mut cur = after;
    while let Some(&b) = bytes.get(cur) {
        if is_var_char(b) {
            cur = cur.saturating_add(1);
        } else {
            break;
        }
    }
    if cur == after {
        (None, after)
    } else {
        (raw.get(after..cur), cur)
    }
}

/// Strip matching outer single/double quotes from a raw word for leading-variable inspection.
fn strip_outer_quotes(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2
        && ((bytes.first() == Some(&b'"') && bytes.last() == Some(&b'"'))
            || (bytes.first() == Some(&b'\'') && bytes.last() == Some(&b'\'')))
    {
        raw.get(1..bytes.len().saturating_sub(1)).unwrap_or(raw)
    } else {
        raw
    }
}

/// Whether a raw (pre-expansion) GRUB path starts with an explicit `(...)` device
/// specifier (even when outer-quoted, e.g. `(hd0,gpt1)/vmlinuz` or `"($v)/vmlinuz"`).
pub(crate) fn has_explicit_device_prefix(raw: &str) -> bool {
    let raw = strip_outer_quotes(raw);
    let bytes = raw.as_bytes();
    bytes.first() == Some(&b'(') && bytes.get(1..).is_some_and(|b| b.contains(&b')'))
}

/// If a raw (pre-expansion) path starts with `($var)` or `(${var})` (even when
/// outer-quoted, e.g. `"($drive1)/vmlinuz"`), return `Some("var")`.
pub fn extract_device_var(raw: &str) -> Option<&str> {
    let raw = strip_outer_quotes(raw);
    let bytes = raw.as_bytes();
    if bytes.first() != Some(&b'(') {
        return None;
    }
    let close = bytes.get(1..)?.iter().position(|&b| b == b')')?;
    let mut start = 1usize;
    let mut end = 1usize.saturating_add(close);
    while start < end && matches!(bytes.get(start), Some(b'\'' | b'"')) {
        start = start.saturating_add(1);
    }
    while end > start && matches!(bytes.get(end.saturating_sub(1)), Some(b'\'' | b'"')) {
        end = end.saturating_sub(1);
    }
    let dev = bytes.get(start..end)?;
    let (var_start, var_end) = if dev.len() >= 3
        && dev.first() == Some(&b'$')
        && dev.get(1) == Some(&b'{')
        && dev.last() == Some(&b'}')
    {
        (start.saturating_add(2), end.saturating_sub(1))
    } else if dev.first() == Some(&b'$') {
        (start.saturating_add(1), end)
    } else {
        return None;
    };
    let var_bytes = bytes.get(var_start..var_end)?;
    if var_bytes.is_empty() || !var_bytes.iter().all(|&b| is_var_char(b)) {
        return None;
    }
    raw.get(var_start..var_end)
}

/// If a raw path starts with `$var` or `${var}` (optionally outer-quoted), return `Some("var")`.
pub(crate) fn leading_var_name(raw: &str) -> Option<&str> {
    let raw = strip_outer_quotes(raw);
    if raw.as_bytes().first() != Some(&b'$') {
        return None;
    }
    parse_var_ref(raw, 0).0
}

/// Pure, allocation-free byte-level core of [`normalize_grub_path`].
///
/// Since every delimiter (`(`, `)`, `/`, `\`, `.`, `\0`) is ASCII (`< 0x80`),
/// byte-level normalization preserves UTF-8 validity whenever `path` is valid UTF-8.
/// Returns the number of normalized bytes written into `out`.
pub fn normalize_grub_path_bytes(path: &[u8], out: &mut [u8]) -> Result<usize, LexError> {
    let start = if path.first() == Some(&b'(') {
        if let Some(close) = path
            .get(1..)
            .and_then(|b| b.iter().position(|&c| c == b')'))
        {
            close.saturating_add(2)
        } else {
            0
        }
    } else {
        0
    };
    let rest = path.get(start..).unwrap_or(&[]);

    let mut len = 0usize;
    let mut prev_slash = true;
    for &b in rest {
        if b == 0 {
            return Err(LexError);
        }
        let c = if b == b'\\' { b'/' } else { b };
        if c == b'/' {
            if prev_slash {
                continue;
            }
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        let slot = out.get_mut(len).ok_or(LexError)?;
        *slot = c;
        len = len.saturating_add(1);
    }

    while len > 0 && out.get(len.saturating_sub(1)) == Some(&b'/') {
        len = len.saturating_sub(1);
    }

    let written = out.get(..len).unwrap_or(&[]);
    if written.is_empty() || written.split(|&b| b == b'/').any(|part| part == b"..") {
        return Err(LexError);
    }

    Ok(len)
}

/// Normalize an expanded GRUB path into `out`:
/// - Strips a leading `(...)` GRUB device specifier (e.g. `(hd0,gpt1)`, `()`).
/// - Converts `\` to `/`, strips leading `/`, and collapses repeated `//` into `/`.
/// - Rejects empty paths, NUL bytes, `..` traversal components, and paths over `max_len`.
pub fn normalize_grub_path(path: &str, out: &mut String, max_len: usize) -> Result<(), LexError> {
    out.clear();
    let cap = path.len().min(max_len);
    let mut buf = bounded::alloc_zeroed(cap).ok_or(LexError)?;
    let len = normalize_grub_path_bytes(path.as_bytes(), &mut buf)?;
    let normalized = core::str::from_utf8(buf.get(..len).ok_or(LexError)?).map_err(|_| LexError)?;
    out.try_reserve(normalized.len()).map_err(|_| LexError)?;
    out.push_str(normalized);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexes_quotes_braces_and_var_braces() {
        let input = "menuentry 'It'\\''s NixOS' --id \"nixos-1\" {\n\tlinux ${prefix}/vmlinuz # comment { }\n}\n";
        let mut words = alloc::vec::Vec::new();
        let mut rest = input;
        while let Some((tok, next)) = next_raw_token(rest) {
            assert!(next.len() < rest.len());
            words.push(tok);
            rest = next;
        }
        assert_eq!(words[0], RawToken::Word("menuentry"));
        assert_eq!(words[1], RawToken::Word("'It'\\''s NixOS'"));
        assert_eq!(words[2], RawToken::Word("--id"));
        assert_eq!(words[3], RawToken::Word("\"nixos-1\""));
        assert_eq!(words[4], RawToken::LBrace);
        assert_eq!(words[5], RawToken::Newline);
        assert_eq!(words[6], RawToken::Word("linux"));
        assert_eq!(words[7], RawToken::Word("${prefix}/vmlinuz"));
        assert_eq!(words[8], RawToken::Newline);
        assert_eq!(words[9], RawToken::RBrace);
    }

    #[test]
    fn expands_escaped_apostrophe_variables_and_double_quote_backslashes() {
        let mut out = String::new();
        let lookup = |k: &str| match k {
            "prefix" => Some("/boot/grub"),
            "root" => Some("hd0,gpt2"),
            _ => None,
        };
        expand_word_into(
            "'It'\\''s NixOS'",
            &lookup,
            &mut out,
            128,
            ExpandMode::Exact,
        )
        .unwrap();
        assert_eq!(out, "It's NixOS");

        expand_word_into(
            "($root)'/boot/grub'",
            &lookup,
            &mut out,
            128,
            ExpandMode::Exact,
        )
        .unwrap();
        assert_eq!(out, "(hd0,gpt2)/boot/grub");

        expand_word_into(
            "${prefix}/grub.cfg",
            &lookup,
            &mut out,
            128,
            ExpandMode::Exact,
        )
        .unwrap();
        assert_eq!(out, "/boot/grub/grub.cfg");

        // Double quotes keep backslashes before non-special chars (e.g. `\n`, `\a`).
        expand_word_into(
            "\"a\\nb \\\"q\\\" \\$x\"",
            &lookup,
            &mut out,
            128,
            ExpandMode::Exact,
        )
        .unwrap();
        assert_eq!(out, "a\\nb \"q\" $x");
    }

    #[test]
    fn normalizes_paths_and_rejects_traversal() {
        let mut out = String::new();
        normalize_grub_path("($drive1)//kernels//vmlinuz", &mut out, 128).unwrap();
        assert_eq!(out, "kernels/vmlinuz");

        assert!(normalize_grub_path("/boot/../etc/shadow", &mut out, 128).is_err());
        assert!(normalize_grub_path("(a)/..", &mut out, 128).is_err());
        assert!(normalize_grub_path("a/../b", &mut out, 128).is_err());
        assert!(normalize_grub_path("(hd0,gpt1)/", &mut out, 128).is_err());
        assert!(normalize_grub_path("/boot/vm\0linuz", &mut out, 128).is_err());
    }

    #[test]
    fn extracts_device_variable_unquoted_and_quoted() {
        assert_eq!(
            extract_device_var("($drive1)//kernels/vmlinuz"),
            Some("drive1")
        );
        assert_eq!(
            extract_device_var("\"($drive1)//kernels/vmlinuz\""),
            Some("drive1")
        );
        assert_eq!(
            extract_device_var("(${root})/boot/grub/grub.cfg"),
            Some("root")
        );
        assert_eq!(extract_device_var("(hd0,gpt2)/vmlinuz"), None);
    }
}
