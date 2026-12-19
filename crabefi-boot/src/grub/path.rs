//! Allocation-free normalization of expanded GRUB paths.

#[cfg(verus_only)]
use vstd::prelude::*;

/// Error returned when a GRUB word or path exceeds its bound or is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub struct LexError;

#[cfg(verus_only)]
verus! {
    // Only the first closing parenthesis terminates a leading device name.
    pub open spec fn after_device(s: Seq<u8>, start: int) -> bool {
        if start == 0 {
            s.len() == 0 || s[0] != b'(' || forall|i: int| 1 <= i < s.len() ==> s[i] != b')'
        } else {
            2 <= start <= s.len() && s[0] == b'(' && s[start - 1] == b')'
                && forall|i: int| 1 <= i < start - 1 ==> s[i] != b')'
        }
    }

    pub open spec fn offset(s: Seq<u8>) -> int {
        choose|i: int| after_device(s, i)
    }

    proof fn unique_offset(s: Seq<u8>, start: int)
        requires after_device(s, start),
        ensures offset(s) == start,
    {
        let other = offset(s);
        assert(after_device(s, other));
        if start > other {
            assert(s[start - 1] == b')');
            if other > 0 { assert(s[other - 1] == b')'); }
        } else if other > start {
            assert(s[other - 1] == b')');
            if start > 0 { assert(s[start - 1] == b')'); }
        }
    }

    pub open spec fn separator(b: u8) -> bool { b == b'/' || b == b'\\' }

    // Keep every ordinary byte and one slash after each nonempty component.
    pub open spec fn collapse(s: Seq<u8>, start: int, end: int) -> Seq<u8>
        recommends 0 <= start <= end <= s.len(),
        decreases end - start,
    {
        if end <= start { Seq::empty() } else {
            let prefix = collapse(s, start, end - 1);
            if !separator(s[end - 1]) { prefix.push(s[end - 1]) }
            else if end == start + 1 || separator(s[end - 2]) { prefix }
            else { prefix.push(b'/') }
        }
    }

    proof fn prefix_fits(s: Seq<u8>, start: int, i: int, end: int)
        requires 0 <= start <= i <= end <= s.len(),
        ensures collapse(s, start, i).len() <= collapse(s, start, end).len(),
        decreases end - i,
    {
        if end > i { prefix_fits(s, start, i, end - 1); }
    }

    pub open spec fn normalized(s: Seq<u8>) -> Seq<u8> {
        let bytes = collapse(s, offset(s), s.len() as int);
        if bytes.len() > 0 && bytes.last() == b'/' { bytes.drop_last() } else { bytes }
    }

    // The scratch buffer must hold the collapsed path before the final slash
    // is trimmed. This matters when callers pass a buffer shorter than `s`.
    pub open spec fn accepts(s: Seq<u8>, capacity: nat) -> bool {
        &&& collapse(s, offset(s), s.len() as int).len() <= capacity
        &&& forall|i: int| offset(s) <= i < s.len() ==> s[i] != 0
        &&& normalized(s).len() > 0
        &&& forall|i: int| !parent_at(normalized(s), i)
    }

    pub open spec fn parent_at(s: Seq<u8>, i: int) -> bool {
        0 <= i && i + 1 < s.len() && s[i] == b'.' && s[i + 1] == b'.'
            && (i == 0 || s[i - 1] == b'/') && (i + 2 == s.len() || s[i + 2] == b'/')
    }

    pub open spec fn canonical(s: Seq<u8>) -> bool {
        &&& s.len() > 0 && s[0] != b'/' && s.last() != b'/'
        &&& forall|i: int| 0 <= i < s.len() ==> #[trigger] s[i] != 0 && s[i] != b'\\'
            && (i == 0 || s[i] != b'/' || s[i - 1] != b'/')
        &&& forall|i: int| !parent_at(s, i)
    }
}

#[cfg_attr(verus_only, verus_spec(start =>
    ensures start <= path.len(), after_device(path@, start as int),
))]
fn path_start(path: &[u8]) -> usize {
    if !matches!(path.first(), Some(b'(')) {
        return 0;
    }
    let mut i = 1;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            1 <= i <= path.len(), path@[0] == b'(',
            forall|j: int| 1 <= j < i ==> path@[j] != b')',
        decreases path.len() - i,
    ))]
    while i < path.len() {
        if matches!(path.get(i), Some(b')')) {
            return i + 1;
        }
        i += 1;
    }
    0
}

#[cfg_attr(verus_only, verus_spec(found =>
    ensures found == (exists|i: int| parent_at(path@, i)),
))]
fn has_parent(path: &[u8]) -> bool {
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= path.len(),
            forall|j: int| j < i ==> !parent_at(path@, j),
        decreases path.len() - i,
    ))]
    while path.len() - i >= 2 {
        if matches!(path.get(i), Some(b'.'))
            && matches!(path.get(i + 1), Some(b'.'))
            && (i == 0 || matches!(path.get(i - 1), Some(b'/')))
            && (i + 2 == path.len() || matches!(path.get(i + 2), Some(b'/')))
        {
            #[cfg(verus_only)]
            proof! { assert(parent_at(path@, i as int)); }
            return true;
        }
        i += 1;
    }
    false
}

/// Normalize into `out`, returning the length of the usable prefix.
/// All delimiters are ASCII, so normalization preserves valid UTF-8.
#[cfg_attr(verus_only, verus_spec(result =>
    ensures
        after_device(path@, offset(path@)),
        result.is_ok() == accepts(path@, old(out)@.len()),
        result matches Ok(n) ==> n <= final(out).len() && n <= path.len()
            && canonical(final(out)@.take(n as int))
            && final(out)@.take(n as int) == normalized(path@),
))]
pub fn normalize_grub_path_bytes(path: &[u8], out: &mut [u8]) -> Result<usize, LexError> {
    let start = path_start(path);
    #[cfg(verus_only)]
    proof! { unique_offset(path@, start as int); }
    let mut i = start;
    let mut len = 0;
    let mut prev_slash = true;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            start <= i <= path.len(), len <= out.len(), len <= i - start,
            after_device(path@, start as int), start == offset(path@),
            out.len() == old(out).len(),
            forall|j: int| start <= j < i ==> path@[j] != 0,
            prev_slash == (i == start || separator(path@[i - 1])),
            prev_slash == (len == 0 || out@[len - 1] == b'/'),
            out@.take(len as int) == collapse(path@, start as int, i as int),
            len > 0 ==> out@[0] != b'/',
            forall|j: int| 0 <= j < len ==> #[trigger] out@[j] != 0 && out@[j] != b'\\'
                && (j == 0 || out@[j] != b'/' || out@[j - 1] != b'/'),
        decreases path.len() - i,
    ))]
    while i < path.len() {
        let Some(&b) = path.get(i) else {
            return Err(LexError);
        };
        if b == 0 {
            return Err(LexError);
        }
        let slash = b == b'/' || b == b'\\';
        #[cfg(verus_only)]
        proof! { reveal_with_fuel(collapse, 2); }
        if !slash || !prev_slash {
            let Some(slot) = out.get_mut(len) else {
                #[cfg(verus_only)]
                proof! { prefix_fits(path@, start as int, i + 1, path@.len() as int); }
                return Err(LexError);
            };
            *slot = if slash { b'/' } else { b };
            len += 1;
        }
        prev_slash = slash;
        i += 1;
    }
    if len > 0 && prev_slash {
        len -= 1;
    }
    let Some(written) = out.get(..len) else {
        return Err(LexError);
    };
    #[cfg(verus_only)]
    proof! {
        assert(written@ =~= normalized(path@));
        assert(collapse(path@, offset(path@), path@.len() as int).len() <= old(out)@.len());
        assert forall|j: int| offset(path@) <= j < path@.len() implies path@[j] != 0 by {};
    }
    if len == 0 || has_parent(written) {
        return Err(LexError);
    }
    Ok(len)
}
