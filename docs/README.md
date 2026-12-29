# CrabEFI Documentation

- [The CrabEFI Book](https://arthurheymans.github.io/CrabEFI/book/) ([source](book/src/introduction.md)) — architectural overview comparing CrabEFI to EDK2 and U-Boot (`mdbook build docs/book`)
- [Building](BUILDING.md) — build and test commands
- [UI Testing](UI_TESTING.md) — test and screenshot the setup UI without firmware
- [x86 Entry ABIs](X86_ENTRY_ABI.md) — default coreboot entry and opt-in `entry64` for u-root
- [UEFI Conformance](UEFI_CONFORMANCE.md) — SCT CI sequences and known gaps

Use `./crabefi build --arch <arch>` to build, audit, normalize, and bind a fresh Runtime Services image. Direct payload Cargo builds use the checked-in runtime bundle by default.
