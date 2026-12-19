//! Standalone checks on the boot parsers used by firmware.

#![no_std]
#![feature(proc_macro_hygiene)]
#![verus::untrusted]

#[path = "src/grub/path.rs"]
mod path;

use vstd::prelude::*;

verus! {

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
