//! Host tests for the payload's table parser, using the real supporting types.
#![no_std]
#![cfg(test)]
#![expect(
    dead_code,
    reason = "host test module compiles a subset of table helpers"
)]

extern crate alloc;
extern crate std;

mod acpi;
mod amd_ab;
mod framebuffer;
mod memory;
mod tables;
