# Variables and Secure Boot

When Linux runs `efibootmgr` to change the boot order, or `fwupd` installs a new Secure Boot revocation list (`dbx`), the operating system calls `SetVariable` while the machine is already up and running.

That single call creates a real conflict on hardware. If the variable is a Secure Boot key database (`PK`, `KEK`, `db`, `dbx`), firmware has to parse a PKCS#7 envelope and verify an RSA signature before accepting the write. Then it has to commit the new value to SPI flash, even though the OS now owns the CPU and flash is usually write-protected against normal OS access.

## How EDK2 and U-Boot handle it

EDK2 solves runtime flash writes on x86 by trapping into System Management Mode (SMM). Because Secure Boot verification has to happen inside the trusted boundary, EDK2 links OpenSSL (`CryptoPkg`) and a dynamic heap directly into SMM or `VariableRuntimeDxe`. That gives full runtime persistence, at the cost of putting a huge C cryptographic library and heap allocator inside the most privileged mode on the CPU.

U-Boot takes the simpler route: during Boot Time it stores variables in a FAT file on the EFI System Partition, in SPI flash, or in RPMB, using C crypto parsers with heap allocation. Once `ExitBootServices` runs and Linux owns the disk and flash controllers, U-Boot on most boards stops accepting runtime writes and returns `EFI_UNSUPPORTED`.

![How EDK2, U-Boot, and CrabEFI handle runtime SetVariable and Secure Boot.](variables-compare.svg)

## How CrabEFI abstracts the flow

CrabEFI keeps one small, heap-free variable store inside `crabefi-runtime-image` and verifies Secure Boot signatures with a zero-`unsafe`, stack-only Rust crate (`crabefi-pkcs7`). Boot-time Authenticode checks and runtime authenticated-variable checks share that exact same parser and Montgomery RSA verifier, so neither side pulls in OpenSSL or a heap.

For persistence, CrabEFI does not assume every board has x86 SMM or one specific SPI controller. Instead, it separates variable policy from how bytes reach flash, and supports four flows depending on the phase and platform:

![Variable and Secure Boot flow across Boot Time and Runtime.](variables-flow.svg)

### Boot Time: injected `StorageBackend` trait

During Boot Time, the host firmware still owns the flash controller. It passes a `StorageBackend` implementation into CrabEFI through `PlatformConfig`:

```rust,ignore
pub trait StorageBackend: Send {
    fn name(&self) -> &str;
    fn size(&self) -> u32;
    fn program_granularity(&self) -> u32;
    fn erase_granularity(&self) -> u32;
    fn is_write_protected(&self) -> bool;
    fn read(&mut self, offset: u32, buffer: &mut [u8]) -> Result<()>;
    fn program(&mut self, offset: u32, data: &[u8]) -> Result<()>;
    fn erase(&mut self, offset: u32, size: u32) -> Result<()>;
}
```

The trait exposes only region-relative read, program, and erase (plus size, granularity, and write-protection status), never whole-chip flash unlock authority. Whether the backing store is coreboot's SMMSTORE/FMAP region or `fstart`'s SPI flash driver, CrabEFI talks to it through the same interface. When `ExitBootServices` seals the runtime image, this boot-time bridge is erased.

### Runtime with flash of the platform: injected `PlatformFlash` trait

Some platforms can write their flash while an OS runs: the flash is on a bus the OS leaves alone, or firmware at a higher privilege level writes it on request. Such a platform implements `PlatformFlash`, which is `Media` (read, program, clear bits, erase) and two calls to find the flash and to follow it to new addresses, and links it into a runtime image of its own:

```rust,ignore
crabefi_runtime_image::platform_flash!(MyFlash, MyFlash::new());
```

The runtime image then owns the variables from the first import until the machine is off. Only an enabled payload MM (below) takes precedence. It decides what may be written and in which format; the platform only moves bytes. `crabefi-runtime-build` builds the image and applies the same audits as to CrabEFI's own: no panics, no unknown indirect calls, and a bounded stack. `runtime-images/qemu-virt` is a complete example.

Pass the result as `PlatformConfig::runtime_image`, and list the device memory it uses in `RuntimePlatformConfig::external_ranges`: CrabEFI adds that to the EFI memory map, so that the OS maps it for the image. `variable_storage` is then not used, even if the flash fails. The boot goes on with volatile variables and without Secure Boot; a `secure-boot-enforced` build then starts no EFI application. Keep `variable-store` enabled, which Secure Boot setup actions need.

The audits do not isolate the flash. An OS that can write it without the runtime services can also change the Secure Boot keys in it.

### Runtime without a privileged monitor: warm-reset journal

On boards that have no isolated runtime monitor, the host can reserve a small `RuntimeServicesData` buffer whose contents survive warm reset. Runtime `SetVariable` writes are written into a bounded journal in that buffer and replayed through the host's `StorageBackend` on the next boot. That keeps `efibootmgr` working across architectures, with an honest contract that it gives warm-reset staging rather than power-loss durability. (When a platform also opts into runtime `UpdateCapsule` with a capsule backend, the same retained buffer links the staged capsule descriptor across reset for platform processing rather than replaying it through `StorageBackend`.)

### Runtime with an isolated monitor: coreboot SMM and ARM BL31

On platforms that provide a privileged execution mode capable of writing flash safely while the OS runs, the OS-facing runtime image proxies variable requests across a communication buffer into that monitor.

On x86-64 coreboot systems, CrabEFI compiles the exact same `crabefi-runtime-image` crate with its `mm` feature and injects it into coreboot-owned SMRAM. The MM image runs the same stack-only `crabefi-pkcs7` verifier and writes flash with the same variable log as the boot-time firmware, which compacts through a spare copy so power loss cannot corrupt the store. Because the variable store and Secure Boot logic are independent of the transport, the same proxy boundary stays open to ARM Trusted Firmware (BL31 / StandaloneMM) or RISC-V secure monitors without rewriting variable handling or crypto.
