# Monolithic compile-time boot vs EDK2 modules

Every UEFI implementation has to decide how memory management, drivers, filesystems, variables, and Boot Services find each other and run in the right order. EDK2 solves this at boot time with a dynamic module loader. U-Boot solves it at link time inside a monolithic C bootloader. CrabEFI solves it at compile time using standard Cargo and Rust, and reserves PE/COFF loading for guest bootloaders.

![How EDK2, U-Boot, and CrabEFI compose firmware.](composition.svg)

## Why EDK2 uses a module dispatcher

EDK2 was designed for an industry where silicon vendors, BIOS vendors, and board makers ship binary drivers independently and assemble them into one flash image. `BaseTools` compiles each driver as its own PE/COFF binary from `.inf`, `.dec`, `.dsc`, and `.fdf` metadata files and packs them into Firmware Volumes.

Early initialization builds a list of Hand-Off Blocks (HOBs) describing memory and flash volumes. When the DXE core starts, it sets up memory and protocol services, then runs `CoreDispatcher`. Each driver carries a small dependency expression (`DEPEX`) naming the protocol GUIDs it needs. Whenever a driver installs a protocol, the dispatcher checks which waiting drivers are now satisfied, loads and starts them, and repeats until nothing left can run.

```c
// EDK2: dependency declared in a separate .inf [Depex] section,
// then resolved at runtime through an untyped VOID* pointer.
EFI_BLOCK_IO_PROTOCOL *BlockIo;
Status = gBS->LocateProtocol(&gEfiBlockIoProtocolGuid, NULL, (VOID **)&BlockIo);
```

That design makes sense when you have to combine binary modules from different vendors. When you build open-source firmware from one source tree, it creates a heavy tax. Wiring is split across C headers, `.inf` files, `.dsc` overrides, and PCDs. Interfaces cross untyped `VOID*` pointers looked up by GUID. A missing dependency or wrong `DEPEX` compiles cleanly and only fails on the board when a driver silently never starts. Worse, runtime drivers are ordinary DXE modules in the same shared pool, so keeping runtime code separate from boot memory becomes a matter of convention.

## How U-Boot links everything into one binary

U-Boot skips dynamic module dispatch completely. Kconfig and U-Boot's own C driver model bring up the board first, and a single C function (`efi_init_obj_list`) wires up the UEFI tables, disks, variables, graphics, and security services in one pass.

Linking everything into one C binary makes the boot flow much easier to follow than a `DEPEX` graph. The trade-off is that U-Boot still relies on its own Kconfig tree, C preprocessor `#ifdef` guards, and linker-list macros, and both boot and runtime code share one C link unit separated only by `__efi_runtime` section attributes.

## How CrabEFI uses Cargo and Rust instead

CrabEFI does not invent a build system, a module format, or a configuration language. It uses standard Cargo features to select drivers and capabilities, and builds with ordinary `cargo`, `rustc`, `clippy`, and LTO.

In `crabefi-core/Cargo.toml`, capabilities are plain additive features (`default = []`):

```toml
[features]
default = []
xhci = ["crabefi-drivers/xhci"]
virtio = ["crabefi-drivers/virtio"]
tpm = ["dep:sha1"]
secure-boot = ["pkcs7", "crabefi-runtime-bundle?/secure-boot", "crabefi-ui/secure-boot"]
capsule-update = ["pkcs7", "variable-store"]
ext4 = ["crabefi-boot/ext4"]
cfr = ["crabefi-ui/cfr"]
ui = ["crabefi-ui/screens", "crabefi-drivers/ui"]
net = ["crabefi-drivers/net"]
net-boot = ["net", "crabefi-boot/net-boot"]
full = ["tpm", "xhci", "virtio", "spi-flash", "secure-boot", "capsule-update", "cfr"]
```

A board or payload only pays for the drivers and features it turns on. CI checks that minimal profiles do not pull in excluded crates such as USB stacks, legacy crypto, or bitmap fonts, and LTO discards anything a target does not call.

Building is just as direct. There is no `edksetup.sh`, no `BaseTools` compilation step, and no `.dsc`/`.fdf` description to maintain. Building a payload for any supported architecture is a single Cargo command (or `./crabefi build --arch <arch>` when regenerating and auditing a fresh Runtime Services image alongside it):

```sh
cargo build -p crabefi-coreboot --release --target x86_64-unknown-none
```

Instead of wiring components through GUID lookups at boot, the compiler checks every boundary ahead of time. Missing a trait implementation in `PlatformConfig`, or passing a persistent storage backend when `variable-store` is disabled, is a compile error rather than a silent failure on hardware.

CrabEFI still includes a PE/COFF loader and a protocol database, because shim, GRUB2, systemd-boot, and UEFI SCT expect them. Firmware's own components never go through that machinery.

## Comparing the three toolchains

| Concern | EDK2 | U-Boot (`efi_loader`) | CrabEFI |
| --- | --- | --- | --- |
| Build system | Custom `BaseTools` (`.dsc`, `.dec`, `.inf`, `.fdf`) | Kbuild and Kconfig | Off-the-shelf Cargo workspace |
| Configuration | PCDs, `.dsc` library overrides, `#ifdef` | Kconfig options and `#ifdef` | Standard Cargo features and Rust types |
| Component wiring | Runtime DXE dispatch, HOBs, `DEPEX` bytecode | Linker lists and `efi_init_obj_list()` | Static Rust crates and trait injection |
| Firmware drivers | Independent PE/COFF modules | U-Boot Driver Model in one ELF | Static driver table plus injected host traits |
| Guest UEFI images | Same PE/COFF loader as firmware | `efi_load_image` on top of U-Boot | PE/COFF loader reserved for guest apps only |
| Runtime isolation | Shared DXE pool and `ConvertPointer()` | `__efi_runtime` sections in same ELF | Separate `no_std` linked ELF |
