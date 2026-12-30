// SPDX-License-Identifier: Apache-2.0 OR MIT
#![no_std]

pub mod amd_gpio;
pub mod designware;

/// The memory bus of this target.
#[cfg(target_pointer_width = "32")]
use tock_registers::Mmio32 as Mmio;
#[cfg(target_pointer_width = "64")]
use tock_registers::Mmio64 as Mmio;

#[cfg(test)]
extern crate std;
