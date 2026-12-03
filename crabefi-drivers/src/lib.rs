//! Firmware-agnostic hardware drivers, DMA primitives, timing, and cooperative
//! async executor shared between CrabEFI and crabios.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod arch;
pub mod barrier;
pub mod cell;
pub mod dma;
pub mod drivers;
pub mod exec;
pub mod hooks;
pub mod platform;
pub mod time;
