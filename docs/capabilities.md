# Library capabilities and bounded persistent variables

`crabefi-core` has no default capabilities. Consumers select positive, additive
features; there is no global `minimal` switch whose meaning changes under Cargo
feature unification. Build/check the consumer package, not the entire workspace,
when measuring its dependency closure.

| Feature | Includes |
| --- | --- |
| `bundled-runtime-image` | Architecture-matched, digest-bound mandatory runtime image |
| `variable-store` | EDK2 variable persistence through a host-owned bounded backend |
| `spi-flash` | `variable-store` plus the standalone SPI/rflasher adapter |
| `tpm` | TPM transport, TCG protocols, event tables and boot measurements |
| `xhci` | USB 3 host controller implementation and dependency |
| `virtio` | Virtio block devices over PCI (modern interface), for virtual machines |
| `secure-boot` | UEFI image/key verification and authenticated-variable runtime |
| `capsule-update` | Signed firmware capsule application and bounded variable-store result persistence (no SPI dependency) |
| `pkcs7` | Shared verifier dependencies, used by Secure Boot and capsules |
| `ext4` | Experimental read-only ext2/3/4 BLS boot from trusted fixed disks on x86-64 |
| `ui` | Graphical setup, mouse support and multi-size monospace bitmap fonts |
| `full` | Standalone non-graphical capabilities (excludes `ui` and experimental `ext4`) |

The coreboot binary explicitly selects `full`; its existing `ui` switch adds the
GUI. Boot services, executable loading, FAT/simple filesystem, console, ordinary
runtime variables, time/reset and virtual-address conversion remain available
without optional authentication. SHA-256 used to bind the runtime image is **not**
UEFI Secure Boot and remains in the boot loader. Firmware/FFS signatures supplied
by an embedding host are independent of CrabEFI's UEFI authentication capability.

For a host-provided variable region, use `default-features = false` and
`features = ["bundled-runtime-image", "variable-store"]`. Without `tpm` the TCG
protocols, measurements and final-event table are not compiled/registered; without
`xhci` its PCI probe does not claim that controller. With authentication omitted,
key/enabling writes and authenticated envelopes return errors, standard status
variables remain read-only (`SecureBoot=0`, `SetupMode=1`), and no verifier
is compiled into the runtime. Previously persisted `PK`
may remain readable in the basic profile; it does not enable enforcement or
change the reported `SecureBoot=0`/`SetupMode=1`. Protected key/auth-history writes
remain denied. This is not an authenticated-variable implementation.

Authenticated `dbx` imports additionally require a durable replay floor: the
anti-downgrade check compares the update timestamp against the persisted
authenticated-variable history (including deletion records; appending updates
only need that history to be readable), so builds without
`variable-store` (or with an unreadable or malformed store) reject `dbx`
updates instead of falling back to an in-memory timestamp that a key deletion
could reset. This
is deliberate: without persisted auth history there is nothing trustworthy to
compare against. Enable `variable-store` (directly, or via `spi-flash` or
`capsule-update`) on platforms that must import `dbx` updates.

Storage drivers are currently retained: AHCI, NVMe, SDHCI and USB 1/2 storage;
PS/2 and serial console also remain. There is **no IDE/ATA driver** in CrabEFI.
A platform that exposes an IDE-class controller needs a host `BlockDevice` or a
real ATA implementation, not an AHCI feature assumption. No hardware support or
512 KiB whole-ROM fit is established by library/runtime measurements.

## Runtime bundle identity

The normalized image format is version 2. Its mandatory feature bits represent
variables, time, reset and virtual maps; an additional bit identifies Secure Boot.
The normalizer reads a kept source-owned capability marker from the linked ELF,
checks it against the requested profile, and records it in the digest-bound image.
The boot loader rejects capability mismatches **before allocating/calling the
image**. Version 1 images cannot be mistaken for basic images: they are rejected.

`secure-boot` propagates to the optional bundle dependency. Both profiles are
checked in for x86-64, AArch64 and RISC-V so an external Cargo-only consumer does
not need a hidden path patch or a local generated file:

```sh
./crabefi bundle-runtime --arch x86-64                # basic
./crabefi bundle-runtime --arch x86-64 --secure-boot  # authenticated
# Repeat for --arch aarch64 and --arch riscv64.
```

These commands build, normalize and audit the actual runtime executable. Full
standalone payload builds continue to request the authenticated image explicitly.
After changing runtime/ABI sources, regenerate both profiles for all three
architectures and run `./crabefi check-capabilities`.

The variable cache and transaction arrays are runtime RAM, not persistent media.
Their zero-initialized `user_mode` polarity allows the linker to place them in
BSS; `setup_mode()` still initially returns true. No store capacity, section
memory size or initialization obligation is removed. The loader already zeroes
all allocated image RAM before copying initialized sections and relocating it.

## Bounded boot-time variable region

`PlatformConfig.variable_storage` selects:

- `VariableStorage::None`: no persistent backend; durable writes fail.
- `VariableStorage::Platform(&mut backend)`: a host-owned bounded region.
- `VariableStorage::Spi(&locator)`: the optional standalone `spi-flash` adapter.
  This is not required for hosts that provide their own region/backend.

There is one `StorageBackend` contract, re-exported at the crate root. It exposes
name, exact size, program/erase granularity, current protection state and
region-relative `read`, `program`, `erase`. It has **no unlock/enable-writes or
whole-device access method**. `VariableStorage::Platform` is
unavailable without `variable-store`, so forgetting the feature is a compile
error rather than a silent backend downgrade. Trusted platform metadata determines the region;
mutable variable contents never determine device addresses or region bounds.
Operations are bounded and checked for overflow/alignment. EDK2 variable state
updates require byte programming: a backend advertising a larger minimum must
provide a safe byte-program adapter or is rejected. Erase requests are never
rounded into adjacent firmware. A protected backend stays protected, and partial
I/O errors propagate rather than being reported as successful durable writes.
EFI callers receive `WRITE_PROTECTED` for protection failures, distinct from
`DEVICE_ERROR` for hardware I/O failures, including EDK2 callback operations.
The standalone SPI adapter retains its explicit controller policy separately.

Every region, including standalone SPI, is initialized only if its **entire
contents are erased** (`0xff`, as required by the backend's NOR-compatible erase
contract). Bounded chunk reads inspect the whole declared region; zero bytes are
not blank. The one exception is an interrupted first format: if everything
behind the headers is erased and the headers can still be completed, they are.
Other invalid headers and checksums return `InvalidHeader` unchanged. Read failures and protected/unknown protection states
never authorize formatting. Valid existing stores mount normally. Selecting SPI
is not permission to reset corrupted storage; there is no automatic factory
reset or destructive-format opt-in. A configured backend whose mount fails
(corruption, protection or I/O errors) is logged and boot continues with
volatile variables; it never halts the platform. An explicitly absent
backend (or unavailable optional standalone SPI transport) remains distinct.
This approved initialization policy does not select an OS NV persistence policy.

An fstart integration should reserve an explicit mutable FFS/image region and
exclude its contents from outer image/directory hashes, signatures and checksums.
CrabEFI does not implement that host layout. EDK2's local FV-header checksum is
retained; it is not an image signature or variable-payload authentication. All
record lengths and ranges still require validation because the bytes are mutable
and untrusted.

Losing power during a write or a compaction keeps every committed variable, as
long as the live records and the new one together take less than half of the
region, in whole erase blocks: compaction goes through a spare copy behind the log. Builds with and
without payload MM share this code.

There are two exceptions. Boot-time writes may fill the region further, and
older firmware may have left a log with no room for a spare copy behind it. A
compaction may then have to rewrite the only copy, and **losing power during
that rewrite loses variables**. CrabEFI logs a warning before it. Payload MM
never does that and refuses such writes with `EFI_OUT_OF_RESOURCES`. Only a
boot-time rewrite by a build without payload MM makes room again.

Free space has to be erased (0xff). In a store that some tool filled with zeros,
the variables stay readable at boot, but nothing is written. Payload MM refuses
it, as before.

If the flash reports an error for a write and three attempts to read the result
back fail, too, the write or deletion returns `EFI_DEVICE_ERROR`, but may still
show after a reboot.

Upgrading keeps the variables that an older build left. An older build without
payload MM may already have lost them, if power failed during its compaction. An
older build with payload MM keeps a copy, which upgrading uses. The exception is
its first boot on a store of a build without it. If that boot lost power, boot
the older build again before upgrading.

Before going back to older firmware, boot the newer one once more. Without
payload MM, check that it does not log that it opened the store from the spare
copy. Coming from payload MM, boot a newer build without it first. Older
payload MM builds also refuse a store whose records, old values included, reach
past the middle, and then do not boot.

## Lifetime and post-ExitBootServices policy

A borrowed platform backend is used only while `init_platform() -> !` is active
and boot services remain live. The separate image receives a boot bridge address,
not a backend trait object. Sealing clears the bridge and boot-service pointers;
the core then detaches its backend before OS ownership of boot memory. Runtime
code must never dereference a boot stack, backend vtable or reclaimed boot image.

The current runtime image has **no native persistent flash driver or SMM storage
service**. With a configured retained buffer it can queue NV writes in a CRC-bound
RAM journal for replay at a later boot. Journal format v3 binds the exact runtime
capability bits into the local header CRC. A different profile returns
`UNSUPPORTED` before changing retained bytes, staging a transaction, or invoking
a replay callback. Same-profile warm-reset replay remains supported; old wire
versions retain their explicit discard-on-preparation behavior. This capability
binding is compatibility checking, not cryptographic authentication. That is retained-memory/warm-reset staging,
not power-loss durability. `DeferredBufferConfig::disabled()` explicitly passes
zero base and size together: the loader/ABI accept absence, reserve/map nothing,
and SVAM never translates address zero. Mixed-zero, overflow, alignment and
range-overlap failures remain errors. Disabled post-EBS NV writes (including
deletion) and capsule requests return `UNSUPPORTED` before staging or variable
mutation. Capsule service availability requires a configured retained buffer,
writable variable persistence for result recording, and a boot-time capsule
backend; ESRT contents are a discovery table and never disable it.
`QueryVariableInfo` still answers from the runtime RAM store when staging is
disabled, and `SetVariable` stays the authority on NV failures. Runtime-visible
volatile variables stay readable after ExitBootServices but, as UEFI requires,
are writable only before it. Existing-variable reads, time/reset and SVAM
remain available; active boot-time NV backends still perform real writes. Disabling the
retained journal is **not** native runtime persistence, and is independent of
Secure Boot and of fstart's final runtime-persistence policy. Full coreboot keeps
its explicit nonzero retained-buffer configuration. A host must explicitly decide
whether retained staging is acceptable or implement a genuinely runtime-safe
bounded persistent service. Selecting final fstart post-EBS persistence policy is
not implied by selecting Secure Boot or a basic feature profile.

## Reboot to firmware UI

`OsIndicationsSupported` advertises `EFI_OS_INDICATIONS_BOOT_TO_FW_UI` (`0x1`)
only with writable variable persistence, a successfully prepared/replayed
retained runtime NV journal (not needed when payload MM serves variables),
and either a live native bidirectional serial console or a framebuffer with a
ready keyboard (or a ready pointer with the `ui` feature). Deferred USB
controllers and an in-flight PS/2 keyboard BAT are settled before a requested
setup session. A framebuffer alone and a failed PS/2 device are not usable input
paths.
The text setup menu is always built; `ui` is not required. An arbitrary platform
`DebugOutput` alone is not assumed to accept input. Capsule capability bits are
independent and retain their existing gates.

After import/replay, a valid NV/BS/RT eight-byte `OsIndications` request is
consumed through the runtime variable facade. Only bit zero is cleared; all
other bits and the variable's attributes remain unchanged. Setup is entered
only after the persistent clear succeeds; malformed requests and clear failures
fall back to normal boot rather than creating reset loops. Setup bypasses both
BootNext and BootOrder without deleting BootNext and disables autoboot regardless
of `Timeout`. Firmware/security settings remain reachable without boot media.
A later reset follows the ordinary boot sequence.

Pre-ExitBootServices tools (GRUB `fwsetup`, systemd-boot) write through the
boot-time persistent backend. OS runtime requests use the existing retained RAM
journal and warm-reset replay; this does **not** add power-loss-safe runtime
flash persistence. Embedders without retained staging intentionally do not
advertise this feature, even if pre-ExitBootServices NV writes would work.
With payload MM, OS runtime requests go to the MM variable store in flash.
The dedicated QEMU regression is documented in [Building](BUILDING.md).

## Toolchain and validation scope

The development validation uses the workspace-pinned nightly compiler:
`rustc 1.101.0-nightly (1d81eb4ad 2026-10-07)`, LLVM 23. This is newer than fstart's
1.95 nightly pin; compatibility with that older pin is not established. Align
source/toolchain pins deliberately rather than silently substituting compilers.
Host tests and release builds are not hardware boot tests. Report normalized,
compressed, linked-payload and complete-ROM sizes separately.
