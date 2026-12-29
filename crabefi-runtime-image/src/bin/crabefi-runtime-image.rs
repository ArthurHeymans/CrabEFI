//! The runtime image CrabEFI ships. Its platforms give the runtime services
//! nothing but values, so the boot firmware writes the variables.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

use crabefi_runtime_image::flash::NoFlash;

crabefi_runtime_image::platform_flash!(NoFlash, NoFlash);

#[cfg(not(target_os = "none"))]
fn main() {}
