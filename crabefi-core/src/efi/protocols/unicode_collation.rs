//! EFI Unicode Collation Protocol
//!
//! This module implements the Unicode Collation Protocol which provides
//! string comparison and FAT filename handling services.

use core::ffi::c_void;
use r_efi::efi::{Boolean, Char8, Char16, Guid};

use crate::cell::StaticMut;

/// Unicode Collation Protocol GUID (version 2)
pub const UNICODE_COLLATION_PROTOCOL2_GUID: Guid = Guid::from_fields(
    0xa4c751fc,
    0x23ae,
    0x4c3e,
    0x92,
    0xe9,
    &[0x49, 0x64, 0xcf, 0x63, 0xf3, 0x49],
);

/// Unicode Collation Protocol (legacy version 1)
pub const UNICODE_COLLATION_PROTOCOL_GUID: Guid = Guid::from_fields(
    0x1d85cd7f,
    0xf43d,
    0x11d2,
    0x9a,
    0x0c,
    &[0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);

/// Unicode Collation Protocol structure
#[repr(C)]
pub struct UnicodeCollationProtocol {
    pub stri_coll: extern "efiapi" fn(
        this: *mut UnicodeCollationProtocol,
        s1: *mut Char16,
        s2: *mut Char16,
    ) -> isize,
    pub metai_match: extern "efiapi" fn(
        this: *mut UnicodeCollationProtocol,
        string: *mut Char16,
        pattern: *mut Char16,
    ) -> Boolean,
    pub str_lwr: extern "efiapi" fn(this: *mut UnicodeCollationProtocol, string: *mut Char16),
    pub str_upr: extern "efiapi" fn(this: *mut UnicodeCollationProtocol, string: *mut Char16),
    pub fat_to_str: extern "efiapi" fn(
        this: *mut UnicodeCollationProtocol,
        fat_size: usize,
        fat: *mut Char8,
        string: *mut Char16,
    ),
    pub str_to_fat: extern "efiapi" fn(
        this: *mut UnicodeCollationProtocol,
        string: *mut Char16,
        fat_size: usize,
        fat: *mut Char8,
    ) -> Boolean,
    pub supported_languages: *const Char8,
}

// Static storage for supported language strings.
//
// The legacy Unicode Collation Protocol uses packed ISO 639-2 three-letter
// language codes, while Unicode Collation 2 uses semicolon-delimited RFC 4646
// language codes. EDK2 Shell opens Unicode Collation 2 during startup and
// parses this field before it produces console output, so installing a legacy
// `eng` string under the v2 GUID can make shell startup fail very early.
//
// The v2 list also carries the bare `en`. The UEFI SCT support library walks
// this list three bytes at a time and compares each window against "en", so
// with `en-US` alone it never finds a collation protocol and later calls
// through a NULL pointer. "en-" and "US;" are harmless windows, and the
// last one is "en" plus its terminator.
static SUPPORTED_LANGUAGES_V1: [u8; 4] = *b"eng\0";
static SUPPORTED_LANGUAGES_V2: [u8; 9] = *b"en-US;en\0";

/// Static legacy Unicode Collation Protocol instance.
static UNICODE_COLLATION_V1: StaticMut<UnicodeCollationProtocol> =
    StaticMut::new(UnicodeCollationProtocol {
        stri_coll,
        metai_match,
        str_lwr,
        str_upr,
        fat_to_str,
        str_to_fat,
        supported_languages: SUPPORTED_LANGUAGES_V1.as_ptr() as *const Char8,
    });

/// Static Unicode Collation 2 Protocol instance.
static UNICODE_COLLATION_V2: StaticMut<UnicodeCollationProtocol> =
    StaticMut::new(UnicodeCollationProtocol {
        stri_coll,
        metai_match,
        str_lwr,
        str_upr,
        fat_to_str,
        str_to_fat,
        supported_languages: SUPPORTED_LANGUAGES_V2.as_ptr() as *const Char8,
    });

/// Get the legacy Unicode Collation Protocol.
pub fn get_protocol() -> *mut UnicodeCollationProtocol {
    UNICODE_COLLATION_V1.get()
}

/// Get the Unicode Collation 2 Protocol.
pub fn get_protocol2() -> *mut UnicodeCollationProtocol {
    UNICODE_COLLATION_V2.get()
}

/// Get the legacy Unicode Collation Protocol as a void pointer.
pub fn get_protocol_void() -> *mut c_void {
    get_protocol() as *mut c_void
}

/// Get the Unicode Collation 2 Protocol as a void pointer.
pub fn get_protocol2_void() -> *mut c_void {
    get_protocol2() as *mut c_void
}

// Convert a UTF-16 character to uppercase (ASCII only for now)
fn char_to_upper(c: u16) -> u16 {
    if c >= b'a' as u16 && c <= b'z' as u16 {
        c - 32
    } else {
        c
    }
}

// Convert a UTF-16 character to lowercase (ASCII only for now)
fn char_to_lower(c: u16) -> u16 {
    if c >= b'A' as u16 && c <= b'Z' as u16 {
        c + 32
    } else {
        c
    }
}

/// Case-insensitive string comparison
extern "efiapi" fn stri_coll(
    _this: *mut UnicodeCollationProtocol,
    s1: *mut Char16,
    s2: *mut Char16,
) -> isize {
    log::debug!("UnicodeCollation.StriColl()");
    if s1.is_null() || s2.is_null() {
        return 0;
    }

    let mut p1 = s1;
    let mut p2 = s2;

    unsafe {
        loop {
            let c1 = char_to_upper(*p1);
            let c2 = char_to_upper(*p2);

            if c1 != c2 {
                return (c1 as isize) - (c2 as isize);
            }

            if c1 == 0 {
                return 0;
            }

            p1 = p1.add(1);
            p2 = p2.add(1);
        }
    }
}

/// Pattern matching with wildcards
extern "efiapi" fn metai_match(
    _this: *mut UnicodeCollationProtocol,
    string: *mut Char16,
    pattern: *mut Char16,
) -> Boolean {
    log::debug!("UnicodeCollation.MetaiMatch()");
    if string.is_null() || pattern.is_null() {
        return Boolean::FALSE;
    }
    // SAFETY: the caller passes NUL-terminated strings that nobody changes
    // during the call.
    let (string, pattern) = unsafe { (terminated(string), terminated(pattern)) };
    matches(string, pattern).into()
}

/// The characters of a string before its NUL.
///
/// # Safety
/// `string` must be an aligned, NUL-terminated string that stays unchanged for
/// `'a`.
unsafe fn terminated<'a>(string: *const Char16) -> &'a [Char16] {
    // SAFETY: reading stops at the NUL, and all before it is initialized.
    unsafe {
        let len = (0..).take_while(|&i| *string.add(i) != 0).count();
        core::slice::from_raw_parts(string, len)
    }
}

/// Match `*` (any run), `?` (any character) and `[a-z_]` (one of a set),
/// ignoring ASCII case. The proven `glob_match` of the BLS menu has neither
/// sets nor UTF-16.
fn matches(mut string: &[Char16], mut pattern: &[Char16]) -> bool {
    // What follows the last `*`, and the string from where it was last tried.
    // An earlier `*` need not be tried again: the last one can take over
    // whatever it would have skipped.
    let mut retry: Option<(&[Char16], &[Char16])> = None;
    loop {
        if let Some(rest) = pattern.strip_prefix(&[STAR]) {
            pattern = rest;
            retry = Some((rest, string));
            continue;
        }
        let step = match string.split_first() {
            None if pattern.is_empty() => return true,
            // Trying later leaves even less of the string.
            None => return false,
            Some((&c, rest)) => match_one(c, pattern).map(|pattern| (rest, pattern)),
        };
        (string, pattern) = match (step, &mut retry) {
            (Some(next), _) => next,
            (None, Some((after_star, tried))) => {
                *tried = &tried[1..];
                (*tried, *after_star)
            }
            (None, None) => return false,
        };
    }
}

const STAR: Char16 = b'*' as Char16;

/// Match one character with the start of `pattern`, and return the rest of it.
fn match_one(c: Char16, pattern: &[Char16]) -> Option<&[Char16]> {
    const ANY: Char16 = b'?' as Char16;
    const SET: Char16 = b'[' as Char16;
    const SET_END: Char16 = b']' as Char16;
    const RANGE: Char16 = b'-' as Char16;

    let c = char_to_upper(c);
    let (&first, rest) = pattern.split_first()?;
    if first != SET {
        return (first == ANY || char_to_upper(first) == c).then_some(rest);
    }
    let end = rest.iter().position(|&unit| unit == SET_END)?;
    let mut set = &rest[..end];
    let mut found = false;
    while let Some((&low, after)) = set.split_first() {
        let high = match after {
            [RANGE, high, ..] => {
                set = &after[2..];
                *high
            }
            _ => {
                set = after;
                low
            }
        };
        found |= (char_to_upper(low)..=char_to_upper(high)).contains(&c);
    }
    found.then_some(&rest[end + 1..])
}

/// Convert string to lowercase
extern "efiapi" fn str_lwr(_this: *mut UnicodeCollationProtocol, string: *mut Char16) {
    if string.is_null() {
        return;
    }

    let mut p = string;
    unsafe {
        while *p != 0 {
            *p = char_to_lower(*p);
            p = p.add(1);
        }
    }
}

/// Convert string to uppercase
extern "efiapi" fn str_upr(_this: *mut UnicodeCollationProtocol, string: *mut Char16) {
    if string.is_null() {
        return;
    }

    let mut p = string;
    unsafe {
        while *p != 0 {
            *p = char_to_upper(*p);
            p = p.add(1);
        }
    }
}

/// Convert FAT 8.3 filename to Unicode
extern "efiapi" fn fat_to_str(
    _this: *mut UnicodeCollationProtocol,
    fat_size: usize,
    fat: *mut Char8,
    string: *mut Char16,
) {
    log::debug!("UnicodeCollation.FatToStr(size={})", fat_size);
    if fat.is_null() || string.is_null() {
        return;
    }

    unsafe {
        for i in 0..fat_size {
            let c = *fat.add(i);
            if c == 0 {
                *string.add(i) = 0;
                return;
            }
            // Simple ASCII conversion
            *string.add(i) = c as u16;
        }
        // Without a NUL in `fat` the caller has room for one more.
        *string.add(fat_size) = 0;
    }
}

/// Convert Unicode string to FAT 8.3 filename
extern "efiapi" fn str_to_fat(
    _this: *mut UnicodeCollationProtocol,
    string: *mut Char16,
    fat_size: usize,
    fat: *mut Char8,
) -> Boolean {
    log::debug!("UnicodeCollation.StrToFat(size={})", fat_size);
    if string.is_null() || fat.is_null() {
        return Boolean::FALSE;
    }

    let mut has_illegal = Boolean::FALSE;
    let illegal = b"+,<=>:;\"/\\|?*[]\x7f";

    unsafe {
        let mut i = 0;
        let mut ps = string;

        while i < fat_size && *ps != 0 {
            let c = *ps as u32;
            ps = ps.add(1);

            // Skip spaces and periods
            if c == b' ' as u32 || c == b'.' as u32 {
                continue;
            }

            // Convert to uppercase
            let c = if c >= b'a' as u32 && c <= b'z' as u32 {
                c - 32
            } else {
                c
            };

            // Check for illegal characters or non-ASCII
            if !(0x20..128).contains(&c) || illegal.contains(&(c as u8)) {
                *fat.add(i) = b'_' as Char8;
                has_illegal = Boolean::TRUE;
            } else {
                *fat.add(i) = c as Char8;
            }

            i += 1;
        }

        // Null terminate
        if i < fat_size {
            *fat.add(i) = 0;
        }
    }

    has_illegal
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn fat_to_str_writes_no_more_than_the_name() {
        let mut fat = *b"BOOT\0";
        let mut out = [0xffff_u16; 6];
        fat_to_str(
            core::ptr::null_mut(),
            fat.len(),
            fat.as_mut_ptr().cast(),
            out.as_mut_ptr(),
        );
        assert!(out[..5].iter().copied().eq("BOOT\0".encode_utf16()));
        assert_eq!(out[5], 0xffff);
    }

    fn check(string: &str, pattern: &str) -> bool {
        let units = |text: &str| text.encode_utf16().collect::<Vec<_>>();
        matches(&units(string), &units(pattern))
    }

    #[test]
    fn shell_patterns_match() {
        for (string, pattern) in [
            ("", ""),
            ("", "*"),
            ("bootx64.efi", "BOOT*.EFI"),
            ("a.b.efi", "*.efi"),
            ("abcabd", "*ab?"),
            ("fs0", "fs[0-9]"),
            ("Fs_", "f[r-t][_x]"),
        ] {
            assert!(check(string, pattern), "{string} {pattern}");
        }
        for (string, pattern) in [
            ("a", ""),
            ("", "?"),
            ("bootx64.efi", "*.ef"),
            ("abc", "*b"),
            ("fsa", "fs[0-9]"),
            ("fs0", "fs[0-9"),
        ] {
            assert!(!check(string, pattern), "{string} {pattern}");
        }
    }

    /// Trying every combination would take longer than any test run.
    #[test]
    fn many_stars_do_not_multiply_the_work() {
        assert!(!check(&"a".repeat(200), &("a*".repeat(50) + "b")));
    }
}
