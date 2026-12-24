# CrabEFI Documentation

CrabEFI is a UEFI implementation written in Rust. It has a platform-agnostic
boot library, reusable hardware drivers, coreboot payloads for x86-64,
AArch64, and RV64, and a separately linked Runtime Services image with bounded
scratch allocation used on every architecture.

## Contents

- [The CrabEFI Book](https://arthurheymans.github.io/CrabEFI/book/) ([source](book/src/introduction.md)) — architectural overview comparing CrabEFI to EDK2 and U-Boot (build locally with `mdbook build docs/book`)
- [Building](BUILDING.md) — build and test commands; [workspace and build/test gotchas](BUILDING.md#repository-layout--buildtest-gotchas)
- [UI Testing](UI_TESTING.md) — test and screenshot the setup UI without firmware
- [Architecture](ARCHITECTURE.md) — workspace and component organization
- [Native Setup UI](UI.md) — keyboard interaction, text sizing, trust review and accessibility boundaries
- [Integration](INTEGRATION.md) — embedding the boot library and mandatory runtime image
- [x86 Entry ABIs](X86_ENTRY_ABI.md) — default coreboot entry and opt-in entry64 for u-root
- [Memory Management](MEMORY.md) — boot/runtime ownership and EFI memory map
- [Separate Runtime Image Architecture](RUNTIME_IMAGE.md) — implemented runtime boundary, loader, SVAM transaction, and current platform limitations
- [Platform Compatibility](COMPATIBILITY.md) — QEMU CI coverage per platform, time/authentication policy, and known limitations

Use `./crabefi build --arch <arch>` to build, audit, normalize and bind a fresh
Runtime Services image. Direct payload Cargo builds instead use the checked-in
runtime bundle by default. On x86, both commands retain coreboot's 32-bit entry
unless `--entry64` (wrapper) or `--features entry64` (Cargo) is explicitly selected
for u-root/LinuxBoot. See [Building](BUILDING.md) for output paths.

Verify reset, RTC, SPI compaction, and retained MMIO on each target board.
