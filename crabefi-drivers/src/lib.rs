//! Firmware-agnostic hardware drivers, DMA primitives, timing, and cooperative
//! async executor shared between CrabEFI and crabios.

#![no_std]
// Kani 0.68 bundles nightly-2026-08-20, before `core::mem::DropGuard` stabilized.
#![cfg_attr(kani, feature(drop_guard))]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;
#[cfg(any(
    test,
    all(debug_assertions, feature = "host-test-tls", any(unix, windows))
))]
extern crate std;

pub mod acpi;
pub mod arch;
pub mod barrier;
pub mod cell;
pub mod dma;
pub mod drivers;
pub mod exec;
pub mod hooks;
pub mod platform;
pub mod time;
