//! Allocation-free EFI authentication types and helpers.

#![no_std]

pub mod authentication;
pub mod capsule;
pub mod crc32;
pub mod secure_boot;
pub mod varstore;

/// Compare byte strings without data-dependent early returns.
#[inline(never)]
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut result = (left.len() ^ right.len())
        .to_ne_bytes()
        .into_iter()
        .fold(0, |acc, byte| acc | byte);
    for (left, right) in left.iter().zip(right) {
        result |= left ^ right;
    }
    result == 0
}
