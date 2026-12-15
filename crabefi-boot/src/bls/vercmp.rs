//! Natural version comparison following the UAPI Boot Loader Specification.
//!
//! Reference: <https://uapi-group.org/specifications/specs/version_format_specification/>
//!
//! Pure `&[u8]` comparison using integer indices with zero allocations and no
//! panicking indexing so it verifies quickly with Kani.
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used
)]

use core::cmp::Ordering;

/// Valid characters per the UAPI Version Format Specification: `[a-zA-Z0-9~^.-]`.
/// All other bytes (including `_`, spaces, and non-ASCII bytes) are skipped as separators.
fn is_valid_version_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'~' | b'^' | b'.' | b'-')
}

/// Advance `idx` past any bytes that are not valid version characters.
fn skip_invalid(s: &[u8], mut idx: usize) -> usize {
    while let Some(&b) = s.get(idx) {
        if is_valid_version_byte(b) {
            break;
        }
        idx = idx.saturating_add(1);
    }
    idx
}

/// Advance `idx` while bytes satisfy `pred`, returning the end index.
fn scan_while(s: &[u8], mut idx: usize, pred: fn(u8) -> bool) -> usize {
    while let Some(&b) = s.get(idx) {
        if !pred(b) {
            break;
        }
        idx = idx.saturating_add(1);
    }
    idx
}

/// Advance `idx` past leading ASCII `'0'` bytes within `idx..end`.
fn skip_leading_zeros(s: &[u8], mut idx: usize, end: usize) -> usize {
    while idx < end && s.get(idx) == Some(&b'0') {
        idx = idx.saturating_add(1);
    }
    idx
}

/// Compare two equal-length subranges `a[ia..ia+len]` and `b[ib..ib+len]` byte-by-byte.
fn cmp_subrange(
    a: &[u8],
    mut ia: usize,
    b: &[u8],
    mut ib: usize,
    mut remaining: usize,
) -> Ordering {
    while remaining > 0 {
        let ord = a.get(ia).cmp(&b.get(ib));
        if ord != Ordering::Equal {
            return ord;
        }
        ia = ia.saturating_add(1);
        ib = ib.saturating_add(1);
        remaining = remaining.saturating_sub(1);
    }
    Ordering::Equal
}

/// Compare two version strings using UAPI / systemd natural version ordering.
///
/// Precedence order per the UAPI Version Format Specification:
/// `~` < end-of-string < `-` < `^` < `.` < letters (`A-Z`, `a-z`) < digits (`0-9`).
/// Digit runs are compared numerically (`Generation 9 < Generation 10`, `01 == 1`).
pub fn vercmp(a: &str, b: &str) -> Ordering {
    vercmp_bytes(a.as_bytes(), b.as_bytes())
}

/// Byte-slice entry point for [`vercmp`].
pub fn vercmp_bytes(a: &[u8], b: &[u8]) -> Ordering {
    let (mut ia, mut ib) = (0usize, 0usize);

    loop {
        ia = skip_invalid(a, ia);
        ib = skip_invalid(b, ib);

        match (a.get(ia), b.get(ib)) {
            (None, None) => return Ordering::Equal,
            // 1. `~` sorts before everything, including end-of-string.
            (Some(b'~'), Some(b'~')) => {
                ia = ia.saturating_add(1);
                ib = ib.saturating_add(1);
            }
            (Some(b'~'), _) => return Ordering::Less,
            (_, Some(b'~')) => return Ordering::Greater,
            // 2. End-of-string sorts before everything except `~`.
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            // 3. `-` sorts before `^`, `.`, letters, and digits.
            (Some(b'-'), Some(b'-')) => {
                ia = ia.saturating_add(1);
                ib = ib.saturating_add(1);
            }
            (Some(b'-'), _) => return Ordering::Less,
            (_, Some(b'-')) => return Ordering::Greater,
            // 4. `^` sorts before `.`, letters, and digits.
            (Some(b'^'), Some(b'^')) => {
                ia = ia.saturating_add(1);
                ib = ib.saturating_add(1);
            }
            (Some(b'^'), _) => return Ordering::Less,
            (_, Some(b'^')) => return Ordering::Greater,
            // 5. `.` sorts before letters and digits.
            (Some(b'.'), Some(b'.')) => {
                ia = ia.saturating_add(1);
                ib = ib.saturating_add(1);
            }
            (Some(b'.'), _) => return Ordering::Less,
            (_, Some(b'.')) => return Ordering::Greater,
            // 6. Digit runs vs digit runs (numeric comparison).
            (Some(ba), Some(bb)) if ba.is_ascii_digit() && bb.is_ascii_digit() => {
                let end_a = scan_while(a, ia, |c| c.is_ascii_digit());
                let end_b = scan_while(b, ib, |c| c.is_ascii_digit());
                let nz_a = skip_leading_zeros(a, ia, end_a);
                let nz_b = skip_leading_zeros(b, ib, end_b);
                let len_a = end_a.saturating_sub(nz_a);
                let len_b = end_b.saturating_sub(nz_b);
                let ord = len_a
                    .cmp(&len_b)
                    .then_with(|| cmp_subrange(a, nz_a, b, nz_b, len_a));
                if ord != Ordering::Equal {
                    return ord;
                }
                ia = end_a;
                ib = end_b;
            }
            // Digits sort after letters (per UAPI spec).
            (Some(ba), Some(bb)) if ba.is_ascii_digit() && !bb.is_ascii_digit() => {
                return Ordering::Greater;
            }
            (Some(ba), Some(bb)) if !ba.is_ascii_digit() && bb.is_ascii_digit() => {
                return Ordering::Less;
            }
            // 7. Letter runs vs letter runs (lexicographical ASCII).
            (Some(_), Some(_)) => {
                let end_a = scan_while(a, ia, |c| c.is_ascii_alphabetic());
                let end_b = scan_while(b, ib, |c| c.is_ascii_alphabetic());
                let len_a = end_a.saturating_sub(ia);
                let len_b = end_b.saturating_sub(ib);
                let ord =
                    cmp_subrange(a, ia, b, ib, len_a.min(len_b)).then_with(|| len_a.cmp(&len_b));
                if ord != Ordering::Equal {
                    return ord;
                }
                ia = end_a;
                ib = end_b;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_uapi_version_format_spec_examples() {
        // Equal pairs from the UAPI Version Format Specification.
        for (a, b) in [
            ("11", "11"),
            ("systemd-123", "systemd-123"),
            ("11\u{03b1}", "11\u{03b2}"),
            ("1_", "1"),
            ("_1", "1"),
            ("6.12.01", "6.12.1"),
        ] {
            assert_eq!(vercmp(a, b), Ordering::Equal, "{a:?} == {b:?}");
        }

        // Strictly ordered pairs from the UAPI Version Format Specification.
        for (a, b) in [
            ("bar-123", "foo-123"),
            ("123", "123a"),
            ("123", "123.a"),
            ("123.a", "123.b"),
            ("123.a", "123a"),
            ("B", "a"),
            ("~", ""),
            ("", "0"),
            ("0", "0."),
            ("0", "0.0"),
            ("123-1.1", "123^post1"),
            ("1_", "1.2"),
            ("1.0~rc1", "1.0"),
            ("1.0", "1.0^git1"),
            ("1.0^git1", "1.0.1"),
            ("6.12.9", "6.12.10"),
            (
                "Generation 9 NixOS 25.05, Linux Kernel 6.12.28",
                "Generation 10 NixOS 25.05, Linux Kernel 6.12.28",
            ),
            ("nixos-generation-9", "nixos-generation-428"),
        ] {
            assert_eq!(vercmp(a, b), Ordering::Less, "{a:?} < {b:?}");
            assert_eq!(vercmp(b, a), Ordering::Greater, "{b:?} > {a:?}");
        }
    }
}
