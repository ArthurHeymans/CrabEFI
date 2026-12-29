#![no_std]
#![deny(unsafe_code)]

pub mod block;
pub mod dma;
pub mod mmio;

#[cfg(kani)]
mod proofs;
