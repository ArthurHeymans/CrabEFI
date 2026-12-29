<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logos/crabefi-dark.svg">
    <img src="docs/assets/logos/crabefi.svg" width="240" alt="CrabEFI logo: a crab with a UEFI cube for a body">
  </picture>
</p>

# CrabEFI

A UEFI implementation in Rust, built as a reusable library with dependency injection for platform hardware.

CrabEFI boots Linux via shim/GRUB2 or systemd-boot on real hardware. It ships as a coreboot payload, a platform-agnostic boot library, and a separately linked Runtime Services image.

![CrabEFI graphical boot menu](docs/screenshot.jpg)

[Try the UI in your browser](https://arthurheymans.github.io/CrabEFI/) — the same Rust screens compiled to WebAssembly.

## Documentation

Read [The CrabEFI Book](https://arthurheymans.github.io/CrabEFI/book/) for an architectural overview comparing CrabEFI to EDK2 and U-Boot, or see [docs/](docs/README.md):

- [Building](docs/BUILDING.md) - Build and test commands
- [UI Testing](docs/UI_TESTING.md) - Test and screenshot the setup UI without firmware
- [x86 Entry ABIs](docs/X86_ENTRY_ABI.md) - Default coreboot entry and opt-in `entry64`
- [UEFI Conformance](docs/UEFI_CONFORMANCE.md) - SCT CI sequences and known gaps

## Quick Start

```bash
# Enter nix development environment (provides QEMU, mtools, etc.)
nix develop

# Build the coreboot payload
./crabefi build

# Run integration tests
./crabefi test --app hello

# Run interactively in QEMU
./crabefi run --app hello

# Build for aarch64
./crabefi build --arch aarch64
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
