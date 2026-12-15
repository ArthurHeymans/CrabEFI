//! Bounded, fallible UTF-8 string helpers shared by BLS, `.osrel`, and GRUB parsers.
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used
    )
)]

use alloc::string::String;
use alloc::vec::Vec;

/// Error returned when a bounded string or buffer operation exceeds its cap or OOMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundError {
    TooLong,
    OutOfMemory,
}

/// Push a single character into `out` if the result stays within `max_len` bytes.
pub(crate) fn push_char(out: &mut String, ch: char, max_len: usize) -> Result<(), BoundError> {
    let needed = ch.len_utf8();
    let new_len = out.len().checked_add(needed).ok_or(BoundError::TooLong)?;
    if new_len > max_len {
        return Err(BoundError::TooLong);
    }
    out.try_reserve(needed)
        .map_err(|_| BoundError::OutOfMemory)?;
    out.push(ch);
    Ok(())
}

/// Replace `dst` with `value`, truncating at a UTF-8 boundary if `value.len() > max_len`
/// or if allocation fails. Returns `true` if the full value fit.
pub fn set_truncated(dst: &mut String, value: &str, max_len: usize) -> bool {
    dst.clear();
    let target = value.len().min(max_len);
    if dst.try_reserve(target).is_err() {
        return false;
    }
    for ch in value.chars() {
        if push_char(dst, ch, max_len).is_err() {
            return false;
        }
    }
    true
}

/// Replace `dst` with `value` without truncation, failing if `value.len() > max_len`
/// or if allocation fails.
pub(crate) fn set_exact(dst: &mut String, value: &str, max_len: usize) -> Result<(), BoundError> {
    if value.len() > max_len {
        return Err(BoundError::TooLong);
    }
    dst.clear();
    dst.try_reserve(value.len())
        .map_err(|_| BoundError::OutOfMemory)?;
    dst.push_str(value);
    Ok(())
}

/// Append `text` to `dst`, rejecting overflow (`truncate == false`) or truncating
/// at a UTF-8 boundary (`truncate == true`).
pub(crate) fn push_str(
    dst: &mut String,
    text: &str,
    max_len: usize,
    truncate: bool,
) -> Result<(), BoundError> {
    if !truncate {
        let new_len = dst
            .len()
            .checked_add(text.len())
            .ok_or(BoundError::TooLong)?;
        if new_len > max_len {
            return Err(BoundError::TooLong);
        }
        dst.try_reserve(text.len())
            .map_err(|_| BoundError::OutOfMemory)?;
        dst.push_str(text);
        return Ok(());
    }
    for ch in text.chars() {
        if push_char(dst, ch, max_len).is_err() {
            break;
        }
    }
    Ok(())
}

/// Append `word` to `dst`, inserting a single `' '` separator if `dst` is non-empty.
pub(crate) fn append_space_separated(
    dst: &mut String,
    word: &str,
    max_len: usize,
) -> Result<(), BoundError> {
    if word.is_empty() {
        return Ok(());
    }
    let sep = usize::from(!dst.is_empty());
    let added = sep.checked_add(word.len()).ok_or(BoundError::TooLong)?;
    let new_len = dst.len().checked_add(added).ok_or(BoundError::TooLong)?;
    if new_len > max_len {
        return Err(BoundError::TooLong);
    }
    dst.try_reserve(added)
        .map_err(|_| BoundError::OutOfMemory)?;
    if sep != 0 {
        dst.push(' ');
    }
    dst.push_str(word);
    Ok(())
}

/// Allocate a zeroed byte vector of `size` bytes fallibly (returns `None` on OOM).
pub fn alloc_zeroed(size: usize) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(size).ok()?;
    buf.resize(size, 0);
    Some(buf)
}
