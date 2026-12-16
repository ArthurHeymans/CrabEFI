# x86 payload entries: coreboot by default, entry64 for u-root

CrabEFI supports **both callers**, selected at compile time. Default x86 builds
keep the established coreboot entry. The optional `entry64` feature selects
the long-mode entry used by u-root/LinuxBoot. Exactly one external entry is
linked into each ELF; this is not runtime mode detection or a fallback.

| Build | Caller | Entry argument | Output from wrapper |
| --- | --- | --- | --- |
| `./crabefi build` | unmodified coreboot, 32-bit protected mode | coreboot table pointer at `[esp+4]` | `target/x86_64-unknown-none/release/crabefi` |
| `./crabefi build --entry64` | u-root/LinuxBoot, 64-bit long mode | full-width coreboot table pointer in RDI | `target/entry64/x86_64-unknown-none/release/crabefi` |

The separate wrapper output prevents an entry64 build from replacing the
payload used by normal coreboot `run`, `test` and `screenshot` commands.
The original Q35 fixture and example coreboot defconfigs are unchanged; no
coreboot caller patch or firmware ABI migration is required.

## Default coreboot entry

Both build variants are ELF64 executables, because CrabEFI itself runs in
64-bit mode. The default `_start` nevertheless executes in 32-bit protected
mode, as coreboot requires. It reads the stack argument, initializes page
tables, switches to long mode, establishes its stack, clears BSS and enters
Rust. This is the existing coreboot path, not an obsolete or unsupported ABI.
It does **not** advertise the entry64 ELF note.

Direct Cargo builds retain this default:

```sh
cargo build -p crabefi-coreboot --release --target x86_64-unknown-none
```

## Memory-only EFI boot

Build `crabefi-coreboot` with `--no-default-features --features memory-boot`
for a LinuxBoot caller that already has the target EFI application. This also
selects `entry64`. CrabEFI provides UEFI services, ACPI, SMBIOS and the
inherited console (and GOP if present), but does not probe disks or network
hardware or start the boot manager. It starts just the staged application and
halts if it returns or cannot be loaded. Variables are volatile; no flash
`BootNext` is read or written and Secure Boot is not enabled in this profile.

The `entry64` registers and type-1 ELF note are unchanged. This profile also
advertises a `CrabEFI` note of type 2 with a little-endian 32-bit version `1`.
The caller supplies exactly one `LB_TAG_CBMEM_ENTRY` with ID `0x43454649`
(`CEFI`), naming a page-aligned, reserved allocation below 64 GiB. Its
allocation length is the exact record length, excluding page padding.

The allocation contains a 24-byte little-endian header followed by load options
and then the raw PE/COFF application. The header fields are `u32 version = 1`,
`u32 header_size = 24`, `u64 image_size`, `u32 load_options_size`, and
`u32 reserved = 0`. The options are empty or UTF-16LE including the terminating
NUL (at most 64 KiB); the image is nonempty and at most 512 MiB on the wire.
The PE loader's mapped-image limit still applies. CrabEFI uses the normal
buffer `LoadImage` and `StartImage` services and gives the loaded image a UEFI
memory-mapped device path, not a disk handle. Applications that need a filesystem
or UEFI networking are not supported by this profile; a kernel with an embedded
initramfs needs neither.

## Opt-in entry64 for u-root

Select the feature explicitly:

```sh
./crabefi build --arch x86-64 --entry64
# Or, using the checked-in Runtime Services bundle:
cargo build -p crabefi-coreboot --release --target x86_64-unknown-none --features entry64
```

Direct Cargo commands use the normal target path, replacing its previous ELF;
the wrapper instead keeps the two variants separate as shown above. The flag
is x86-64-only. Native coreboot `run`/`test` commands deliberately do not accept
`--entry64` and always build the default coreboot variant.

The entry64 caller jumps to `_start` with:

- Ring 0 long mode active, paging enabled, interrupts disabled, PCID and CET
  disabled. Four- and five-level paging are accepted; `CR4.LA57` is preserved.
- All identity-linked `PT_LOAD` segments loaded at their physical addresses,
  with zero-filled ELF tails. The incoming identity map must cover the complete
  segments, including writable page tables, BSS and stack, below 64 GiB.
- RDI containing the full 64-bit physical coreboot table pointer. The table and
  its references must remain valid, and its storage must be reserved rather
  than advertised as reusable firmware RAM. The table, the records it
  references, the ACPI tables and the framebuffer lie below 64 GiB: the entry
  reads them before it maps memory above that.

This entry preserves RDI in R12, establishes its own stack, initializes its own
64-GiB identity map, installs its GDT, clears BSS, enables SSE/NX and enters
`rust_main`. It never leaves long mode or returns to the caller. Its paging
structures are outside BSS; an extra PML5 is compiled only for this variant.
No caller stack, GDT or other general-purpose register contents are retained.

## Identity map

Both entries map the low 64 GiB with 2 MiB pages before entering Rust. Once
the coreboot tables are parsed, the payload maps memory up to the end of the
coreboot memory map and the framebuffer, within the CPU's physical address
width and 4 TiB: with 1 GiB pages, or with 2 MiB pages in page directories
taken from the top of RAM below 64 GiB, which the EFI memory map reports as
boot services data. EFI applications may request an exact address anywhere
in the RAM published to them, so EFI profiles leave any RAM the map cannot
cover out of the EFI memory map.

## Identifying the correct ELF

Only entry64 builds have an allocated `.note.crabefi` section in `PT_NOTE`:

| Field | Value |
| --- | --- |
| `namesz` | 8 |
| `descsz` | 4 |
| `type` | 1 (entry ABI version) |
| owner | `CrabEFI` followed by NUL |
| descriptor | little-endian `uint32` value 1 |

Notes use standard ELF four-byte alignment. Loaders inspect program headers,
not symbol or section tables. u-root requires this note and rejects a default
coreboot build with an instruction to enable `entry64`; ELFCLASS64 alone is
not enough to select the right entry contract. u-root still owns ELF loading,
firmware handoff, filesystem cleanup and kexec execution, without a Multiboot
adapter, external Rust launcher or kexec-tools dependency.

CI builds both variants, checks each with `./crabefi check-x86-entry <coreboot|entry64> <elf>`,
uploads them as separate artifacts, and keeps the normal QEMU tests on the default build.

## End-to-end validation

Both paths booted installed Windows 11 Pro 25H2 (26200.6584) on QEMU Q35/KVM,
4 GiB RAM, NVMe, networking disabled:

- Unmodified coreboot's 32-bit payload call -> default CrabEFI -> Windows.
- coreboot -> Linux 7.2.0-rc6 -> u-root's normal boot menu -> explicitly built
  entry64 CrabEFI -> Windows.

The test used a disposable disk copy and deleted success and diagnostic files
before each boot. Windows regenerated its success marker, reported `Client`
and `SYSTEMDRIVE=C:`, and recorded `explorer.exe` running. These are installed
full-OS boots, not WinPE or merely reaching Boot Manager. No Windows image or
provisioning harness is committed. Secure Boot, BitLocker, TPM continuity,
five-level execution and physical-board compatibility were not validated.
