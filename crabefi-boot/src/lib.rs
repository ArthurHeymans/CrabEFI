//! Shared boot discovery, filesystems, BLS/GRUB parsers, and direct Linux
//! `bzImage` loading used by both `CrabEFI` and `crabios`.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod bls;
pub mod bounded;
pub mod fs;
pub mod grub;
#[cfg(target_arch = "x86_64")]
pub mod linux_boot;
#[cfg(feature = "net-boot")]
pub mod net_boot;
#[cfg(kani)]
mod proofs;
pub mod sort;
