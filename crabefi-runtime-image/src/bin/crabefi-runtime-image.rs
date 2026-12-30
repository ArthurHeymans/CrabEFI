//! The runtime image CrabEFI ships.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

// The library defines the image's entry points.
use crabefi_runtime_image as _;

#[cfg(not(target_os = "none"))]
fn main() {}
