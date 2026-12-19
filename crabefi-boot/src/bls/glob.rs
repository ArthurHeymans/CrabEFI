//! Byte glob matching for the default BLS entry.

#[cfg(verus_only)]
use vstd::prelude::*;

#[cfg(verus_only)]
verus! {
    // The specification tries both meanings of '*': consume nothing, or
    // consume one byte and leave the star in place. Firmware never recurses.
    pub open spec fn matches_from(pat: Seq<u8>, text: Seq<u8>, p: int, t: int) -> bool
        recommends 0 <= p <= pat.len(), 0 <= t <= text.len(),
        decreases pat.len() - p + text.len() - t,
    {
        if p < 0 || t < 0 || t > text.len() { false }
        else if p >= pat.len() { p == pat.len() && t == text.len() }
        else if pat[p] == b'*' {
            matches_from(pat, text, p + 1, t)
                || (t < text.len() && matches_from(pat, text, p, t + 1))
        } else {
            t < text.len() && (pat[p] == b'?' ||
                vstd::std_specs::char::to_ascii_lowercase(pat[p] as char)
                == vstd::std_specs::char::to_ascii_lowercase(text[t] as char))
                && matches_from(pat, text, p + 1, t + 1)
        }
    }

    // A later match of a star-free segment reaches the next star later too.
    // That next star can consume the difference. At the end of the text,
    // no later placement of the segment could fit.
    proof fn earlier_star(pat: Seq<u8>, text: Seq<u8>, p: int, t: int, later: int)
        requires
            0 <= p < pat.len(), pat[p] == b'*', 0 <= t <= later <= text.len(),
            matches_from(pat, text, p, later),
        ensures matches_from(pat, text, p, t),
        decreases later - t,
    {
        if t < later { earlier_star(pat, text, p, t + 1, later); }
    }

    proof fn later_segment(pat: Seq<u8>, text: Seq<u8>, p: int, t: int, end: int, later: int)
        requires
            0 <= p <= end <= pat.len(), 0 <= t < later <= text.len(),
            forall|i: int| p <= i < end ==> pat[i] != b'*',
            t + end - p == text.len() || (end < pat.len() && pat[end] == b'*'),
            matches_from(pat, text, p, later),
        ensures matches_from(pat, text, end, t + end - p),
        decreases end - p,
    {
        if p < end {
            assert(pat[p] != b'*');
            later_segment(pat, text, p + 1, t + 1, end, later + 1);
        } else {
            earlier_star(pat, text, p, t, later);
        }
    }

    proof fn discard_retry(pat: Seq<u8>, text: Seq<u8>, s: int, base: int, p: int, later: int)
        requires
            0 <= s < p <= pat.len(), pat[s] == b'*', 0 <= base < later <= text.len(),
            forall|i: int| s < i < p ==> pat[i] != b'*',
            base + p - s - 1 == text.len() || (p < pat.len() && pat[p] == b'*'),
            matches_from(pat, text, s, later),
        ensures matches_from(pat, text, p, base + p - s - 1),
        decreases text.len() - later,
    {
        if matches_from(pat, text, s + 1, later) {
            later_segment(pat, text, s + 1, base, p, later);
        } else {
            discard_retry(pat, text, s, base, p, later + 1);
        }
    }
}

/// The last `*` and the text position where the following segment starts.
#[derive(Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
struct Star {
    at: usize,
    base: usize,
}

/// Match `*` (any run) and `?` (any byte), ignoring ASCII case.
#[cfg_attr(verus_only, verus_spec(result =>
    ensures result == matches_from(pattern@, text@, 0, 0),
))]
pub fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<Star> = None;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            p <= pattern.len(), t <= text.len(),
            star matches Some(Star { at: s, base }) ==> s < p && pattern@[s as int] == b'*'
                && base <= t && t == base + p - s - 1
                && (forall|i: int| s < i < p ==> pattern@[i] != b'*'),
            matches_from(pattern@, text@, 0, 0) == (matches_from(pattern@, text@, p as int, t as int)
                || (star matches Some(Star { at: s, base }) && base < text.len()
                    && matches_from(pattern@, text@, s as int, base + 1))),
        decreases text.len() - (match star { Some(s) => s.base as int, None => 0int }), pattern.len() - p,
    ))]
    loop {
        #[cfg(verus_only)]
        proof! {
            reveal_with_fuel(matches_from, 2);
            if t == text.len() || (p < pattern.len() && pattern@[p as int] == b'*') {
                if let Some(Star { at: s, base }) = star {
                    if base < text.len() && matches_from(pattern@, text@, s as int, base + 1) {
                        discard_retry(pattern@, text@, s as int, base as int, p as int, base + 1);
                    }
                }
            }
        }
        if let Some(b'*') = pattern.get(p) {
            star = Some(Star { at: p, base: t });
            p += 1;
            continue;
        }
        let Some(&byte) = text.get(t) else {
            return p == pattern.len();
        };
        // Verus specifies ASCII folding on char. Widening a byte preserves
        // its value, including non-ASCII bytes, which compare literally.
        match pattern.get(p) {
            Some(&c) if c == b'?' || (c as char).eq_ignore_ascii_case(&(byte as char)) => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some(previous) => {
                    // A retry gives one more byte to the last star.
                    t = previous.base + 1;
                    star = Some(Star {
                        base: t,
                        ..previous
                    });
                    p = previous.at + 1;
                }
                None => return false,
            },
        }
    }
}
