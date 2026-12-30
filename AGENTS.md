# CrabEFI

- Hardware & DMA memory: use `crabefi_drivers::drivers::mmio::MmioRegion`, `crabefi_drivers::dma::DmaCell`, and `crabefi_runtime_abi::mm::CommBuffer` instead of raw `read_volatile`/`write_volatile` (enforced by `clippy.toml`).
- Device registers: describe a block with `tock_registers::register_map!` on the `Mmio` or `PortIo` bus and get it from `MmioRegion::registers`, instead of offsets and masks.
- Serialization & parsing: use `zerocopy` and the `object` crate (`crabefi-core/src/pe/`, `crabefi-core/src/efi/image_loader.rs`) instead of hand-rolled byte parsers.
- Shared types & crypto: `crabefi-efi-types`, `crabefi-pkcs7`, `crabefi-bounds`, `crabefi-hw`, `crabefi-memmap`.
- Verify with `./crabefi verify host` (plus target clippy / QEMU checks for what you changed).
