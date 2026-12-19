//! Standalone checks on the boot parsers used by firmware.

#![no_std]
#![feature(proc_macro_hygiene)]
#![verus::untrusted]

#[path = "src/bls/glob.rs"]
mod glob;
#[path = "src/grub/path.rs"]
mod path;

use vstd::prelude::*;

verus! {

// A literal BLS entry ID matches itself. A bare star matches every ID.
proof fn literal_id(id: Seq<u8>, i: int)
    requires 0 <= i <= id.len(), forall|j: int| i <= j < id.len() ==> id[j] != b'*',
    ensures glob::matches_from(id, id, i, i),
    decreases id.len() - i,
{
    if i < id.len() {
        assert(id[i] != b'*');
        literal_id(id, i + 1);
    }
}

proof fn all_ids(pattern: Seq<u8>, id: Seq<u8>, i: int)
    requires 0 <= i <= id.len(), pattern.len() == 1, pattern[0] == b'*',
    ensures glob::matches_from(pattern, id, 0, i),
    decreases id.len() - i,
{
    reveal_with_fuel(glob::matches_from, 2);
    if i < id.len() { all_ids(pattern, id, i + 1); }
}

fn bls_entry_match(pattern: &[u8], text: &[u8]) {
    let matched = glob::glob_match(pattern, text);
    assert(matched == glob::matches_from(pattern@, text@, 0, 0));
    proof {
        if pattern@ == text@ && (forall|j: int| 0 <= j < text.len() ==> text@[j] != b'*') {
            literal_id(text@, 0);
            assert(matched);
        }
        if pattern.len() == 1 && pattern@[0] == b'*' {
            all_ids(pattern@, text@, 0);
            assert(matched);
        }
        if pattern.len() == 1 && pattern@[0] == b'?' {
            reveal_with_fuel(glob::matches_from, 2);
            assert(matched == (text.len() == 1));
        }
    }
}

fn normalized_paths(input: &[u8], out: &mut [u8]) {
    let capacity = out.len();
    let result = path::normalize_grub_path_bytes(input, out);
    assert(path::after_device(input@, path::offset(input@)));
    assert(result.is_ok() == path::accepts(input@, capacity as nat));
    if let Ok(n) = result {
        assert(out@.take(n as int) == path::normalized(input@));
        assert(0 < n <= out.len());
        assert(n <= input.len());
        assert(out@[0] != b'/' && out@[n - 1] != b'/');
        assert forall|i: int| 0 <= i < n implies #[trigger] out@[i] != 0 && out@[i] != b'\\'
            && (i == 0 || out@[i] != b'/' || out@[i - 1] != b'/') by {
            assert(out@.take(n as int)[i] == out@[i]);
        }
        assert forall|i: int| 0 <= i && i + 1 < n && (i == 0 || out@[i - 1] == b'/')
            && (i + 2 == n || out@[i + 2] == b'/') implies
            #[trigger] out@[i] != b'.' || out@[i + 1] != b'.' by {
            assert(!path::parent_at(out@.take(n as int), i));
        }
    }
}

}
