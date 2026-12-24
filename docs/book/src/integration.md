# UEFI as a library

EDK2 and U-Boot are both built as standalone firmware projects. Even when EDK2 runs as a coreboot payload (`UefiPayloadPkg`), coreboot hands over a binary table and EDK2 starts its own DXE world on the other side. U-Boot's `efi_loader` sits inside U-Boot's Kconfig tree and C driver model, so another firmware project cannot pull it in as a dependency.

CrabEFI is a Rust library instead. The host firmware already knows the memory map, timers, reset path, and board-specific devices. Rather than serializing that state across a binary handoff and discovering hardware twice, CrabEFI takes it directly through Rust traits.

That is the core philosophical difference: EDK2 defines an ABI for plugging in drivers and platform components, while CrabEFI defines an API.

![Three ways host firmware uses CrabEFI: fstart via Rust trait injection, and coreboot or u-root through the standalone payload wrapper.](library-injection.svg)

## Linking into fstart with dependency injection

`fstart` is a firmware framework written in Rust that handles silicon and board initialization across x86, ARM, and RISC-V, filling the same role as coreboot or early U-Boot. Because both projects are written in Rust, `fstart` does not build CrabEFI as a separate payload binary or serialize hardware state across a handoff table. It depends on `crabefi-core` directly in `Cargo.toml`.

Once `fstart` finishes bringing up the board, it wraps the hardware it already initialized in small Rust adapters and hands them to `crabefi::init_platform`:

```rust,ignore
let config = crabefi::PlatformConfig {
    memory_map: &regions,
    timer: &boot_timer,
    reset: &boot_reset,
    block_devices: &mut [&mut sd_card_adapter],
    variable_storage: crabefi::VariableStorage::Platform(&mut flash_region),
    runtime_image: crabefi::BUNDLED_RUNTIME_IMAGE,
    runtime: runtime_platform_config,
    ..defaults
};
crabefi::init_platform(config);
```

This avoids a whole layer of glue code. On an Allwinner board where storage sits behind a non-PCI SD/MMC controller, `fstart` adapts its existing SD driver to CrabEFI's `BlockDevice` trait. On boards with SPI variable storage, CMOS settings, or a live TPM 2.0 event log, `fstart` passes those across Rust traits as well. There is no custom binary ABI to version, no duplicate driver inside the payload, and if an interface changes, the compiler catches it.

Because `init_platform` never returns (`-> !`), callers do not need to leak or manufacture `'static` references for their adapters. Runtime time and reset settings are passed as plain value records rather than trait objects, so the host cannot accidentally pass a boot-time closure across `ExitBootServices`.

## Standalone payloads for coreboot and u-root

Not every host firmware is written in Rust. Coreboot is written in C and hands off to payloads through coreboot tables. Instead of maintaining a separate fork, `crabefi-coreboot` is a thin wrapper around the same `crabefi-core` library: it parses coreboot tables, implements the `PlatformConfig` traits on top of them, and calls `crabefi::init_platform`.

`u-root` and LinuxBoot reuse the same payload wrapper to chainload UEFI operating systems from Linux via `kexec`. Building the payload with `entry64` switches from coreboot's 32-bit x86 entry to a 64-bit long-mode entry marked with an ELF `PT_NOTE` header. `u-root` gathers the memory map, ACPI, SMBIOS, and optional framebuffer from Linux, builds a coreboot table in memory, and jumps straight into CrabEFI. A narrower `memory-boot` profile lets `u-root` hand over a single pre-loaded PE application so CrabEFI boots it without linking disk drivers or a boot manager.

## Reusing crates outside UEFI

Because the crate boundaries follow Rust traits rather than UEFI conventions, nothing UEFI-specific leaks into the lower layers. The hardware drivers (`crabefi-drivers`), filesystems and boot parsers (`crabefi-boot`), page-ownership allocator (`crabefi-memmap`), and setup UI (`crabefi-ui`) do not depend on `crabefi-core`.

### Legacy BIOS drivers in crabios

[crabios](https://github.com/ArthurHeymans/crabios), a legacy x86 BIOS implementation in Rust, reuses those lower crates directly without touching UEFI. The seam is a small `PageAllocator` trait: CrabEFI backs it with `BootServicesData` pages reclaimed at `ExitBootServices`, while `crabios` backs the same trait with E820-reserved memory below 4 GiB because legacy BIOS drivers stay alive across `INT 19h`. Both a UEFI firmware and a legacy BIOS share the exact same PCI, NVMe, AHCI, USB, filesystem, and Linux boot code.

![crabios boot menu reusing CrabEFI's NVMe, SATA, and BLS boot crates inside a legacy BIOS.](crabios-menu.png)

### Running the setup UI in the browser

The graphical setup menu (`crabefi-ui`) has no UEFI dependencies either. It talks to the outside world through one `Backend` trait: firmware implements it on the real framebuffer and variable store, a host test suite implements it for automated layout and pixel-exact repaint tests, and a WebAssembly build runs the exact same Rust screens in a browser. Testing a menu layout or Secure Boot dialog takes milliseconds in a browser tab instead of rebuilding a ROM and clicking through QEMU, which speeds up UI development and lets anyone [try the setup UI in the browser](https://arthurheymans.github.io/CrabEFI/) without flashing a board.

![CrabEFI setup UI compiled from the same crabefi-ui crate to WebAssembly and running in a browser.](ui-browser.png)
