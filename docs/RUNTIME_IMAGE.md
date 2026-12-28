# Separate Runtime Image Architecture

## Image loading

Runtime Services run from a mandatory, separately linked `no_std` image on
x86-64, AArch64, and RV64. There is no boot-side Runtime Services fallback,
dispatch hybrid, runtime variable cache, or post-EBS boot callback.

`./crabefi build --arch <arch>` builds the image, validates its normalized
format, embeds its SHA-256-pinned bytes in the payload, and builds the payload.
The generated image is loaded into independent RuntimeServicesCode and
RuntimeServicesData allocations; the embedded payload copy is boot-only.

The normalized format has page-aligned non-overlapping load sections, explicit
Absolute64 relocation slots, zero-fill section flags, and checked export
offsets. The loader validates every range before copying, zeroes zero-fill
bytes, applies physical relocations, and performs architecture cache
synchronization. ELF normalization rejects missing, zero, or inconsistent
`DT_RELASZ`/`DT_RELACOUNT` relocation metadata.

## Ownership and lifetime

The runtime image owns all Runtime Services entry points and unsupported stubs,
Runtime/System Tables, configuration storage, Runtime Properties, Memory
Attributes Table (MAT), ESRT storage, variable metadata/payload arena,
transaction buffer, manifests, phase machine, and image-local time/reset
code. The packed variable arena is 128 KiB; its
per-variable limit is 32 KiB. Large zero-initialized store state is
in `.bss`, not ROM data.

RSA verification allocates nothing: operands live in fixed stack buffers
(`[u64; 64]`, 4096-bit maximum) combined by a schoolbook Montgomery
ladder, with temporaries that cannot outlive their frame. Signed-data
assembly is allocation-free and updates SHA-256 incrementally. The runtime
image has no heap and no global allocator. This avoids the pre-split
failure mode where Runtime Services could retain a pointer into the boot
heap across EBS or address conversion.

Boot code owns drivers, persistence hardware, heap, logging, protocols, and
Boot Services. Before EBS, one typed BootActive persistence bridge may write
nonvolatile variables. It is erased during seal. A retained RuntimeServicesData
buffer holds deferred nonvolatile records and capsule staging metadata across a
warm reset; the next boot replays the journal through the temporary bridge.

The image phase sequence is:

```text
Uninitialized -> BootActive -> SealedPhysical -> Virtual
```

Initialization and import completion are one-shot. Imports after
`finish_import` are rejected. Seal clears all console, Boot Services, and
bridge pointers, recalculates table CRCs, and has a fallible client API: a seal
failure is fatal rather than silently leaving boot pointers live.

## Variables and Secure Boot policy

The image is the sole variable authority. It implements bounded create,
replace, append, delete, enumeration, and capacity queries without `alloc`.
Deletes of absent variables return `EFI_NOT_FOUND`; ordinary attribute changes
on existing variables return `EFI_INVALID_PARAMETER`; `QueryVariableInfo`
reports packed-arena capacity and validates its requested attribute class.

During BootActive, nonvolatile writes are committed to persistent storage
before their image-store commit. The EDK2 append area compacts live records
when it fills, so ordinary variable churn does not permanently exhaust the
persistent region. Compaction goes through a spare copy, so losing power keeps
the committed variables while they take less than half of it; see
[capabilities](capabilities.md) for a fuller store.

After EBS, runtime-accessible nonvolatile writes are serialized into the
retained journal before the image store commits them. Replay on the next boot
persists each record exactly once and acknowledges it only after the bridge and
image-store updates succeed.

SecureBoot and SetupMode under the EFI global variable GUID are derived,
read-only status variables. PK, KEK, db, and dbx time-based authenticated
updates, appends, and deletions are verified inside the runtime image using its
authoritative key databases, replay timestamps, and fixed stack RSA buffers.
Boot enrollment uses the same standard `SetVariable` entry point.
SecureBootEnable changes only in Setup Mode or while CrabEFI's
physical-presence setup action authorizes that exact value through the boot
bridge, and never after ExitBootServices.

Appends to PK, KEK, db, and dbx follow UEFI: signatures the database already
holds are skipped, and the envelope's timestamp may be older than the
variable's. Microsoft stamps every dbx update 2010, so successive updates only
apply this way. An older append never lowers the recorded timestamp, which
replacements and deletions must still exceed. Appends to other authenticated
variables may carry an older timestamp too. Those are private authenticated
variables: any signer creates one, and later writes need the same signer CN
and top-level issuer, recorded in EDK2's certdb/certdbv layout.

Both sides verify certificates with the shared allocation-free
`crabefi-pkcs7` crate (DER/X.509/CMS views and stack-backed schoolbook
Montgomery RSA). The runtime image applies its authenticated-variable policy in
`crabefi-runtime-image/src/auth/crypto.rs`; boot applies chain building,
dbx and Authenticode policy in `crabefi-core/src/efi/auth/`.
Both deliberately skip certificate `notBefore`/`notAfter` checks. This
preserves the pre-split `check_validity_period = false` behavior and matches
EDK2 and U-Boot Secure Boot handling, where firmware time does not gate trust
in an enrolled certificate.

The allocation-free `crabefi-efi-types` crate single-sources the EFI time
comparison, authenticated-variable and signature-list structures, and the
Secure Boot variable names and GUIDs used by boot and the runtime image. This
keeps parsing and policy identifiers identical across the image boundary.

## Virtual addressing and memory permissions

`SetVirtualAddressMap` is validate-then-commit and remains retryable after a
failed validation. It accepts legal runtime descriptors of any UEFI memory
type, rejects overlap/arithmetic errors, and requires a nonzero virtual mapping
only for image-owned sections or retained MMIO ranges it must resolve.

The packager and loader reject duplicate relocation slots and require every
section marked for relocations to be writable and non-executable. Runtime
import enforces the same rules before activation.

Before modifying the image, the runtime resolves each relocation into an
aligned physical slot and the virtual pointer to store there. The plan grows
from both ends of one stack buffer. Immediate writes occupy the prefix. The
suffix holds writes to slots whose pointers refer to code or to the base of
the runtime state, a transition atomic, the reset snapshot or the variable
store. The planner rejects a slot that overlaps the Runtime Services table
unless its pointer qualifies for deferral. It also rechecks slot uniqueness
so the CRC and the final write agree.

The runtime converts table pointers and computes the Runtime Services CRC
with the deferred bytes substituted. It releases its mutable state borrow,
applies the prefix, publishes the virtual phase and unlocks. A call-free tail
then applies the suffix. Both loops use the planned values directly.

The MAT contains only RuntimeServicesCode/Data entries and only UEFI permission
attributes. Code is RO/executable; writable data is XP; immutable data is
RO/XP. Runtime MMIO is retained for architecture mechanisms but is not emitted
as a MAT entry. Runtime allocation requests remain spec-legal during boot;
they are not globally frozen by image loading.

## Architecture mechanisms

- **x86-64:** consistent CMOS snapshots with checked BCD decoding and a
  platform-configured CF9-compatible reset port (i8042 fallback).
- **AArch64:** PSCI SMC/HVC reset and PL031 time when a retained MMIO range is
  supplied.
- **RV64:** SBI SRST reset and Goldfish RTC time when a retained MMIO range is
  supplied.

## Build and verification

The wrapper is required because a payload must be bound to the exact normalized
runtime artifact:

```bash
./crabefi build --arch x86-64
./crabefi build --arch aarch64 --machine sbsa
./crabefi build --arch aarch64 --machine virt
./crabefi build --arch riscv64
```

Artifacts under `target/runtime/<arch>/` include the ELF/image, map, symbols,
section and relocation manifests, digest, size report, disassembly, and stack
report. The reports are derived from the built image: undefined imports,
relocation metadata/counts, indirect-call bounds, native relocation domains,
and stack budget are enforced rather than represented by placeholder JSON.
When evaluating changes to the verifier, compare `size.json` for the same
architecture and capability profile: `normalized` is the packaged image size,
and `text` is the sum of executable ELF section sizes, both in bytes.

Run `cargo test -p crabefi-pkcs7` for host-only parser property tests over
arbitrary bytes, fixture prefixes, and mutated fixtures. The test dependencies
are not linked into the firmware or runtime image.

The repository verifies ABI parsing/relocation fixtures, authenticated-variable
and deferred-journal host tests, adversarial host tests for the bounded PKCS#7
DER parser and its certificate/signer/chain limits, format/lint/check/build
coverage for all supported architectures, and QEMU boot paths including
two-boot replay and capsule consumption. QEMU cannot verify board-specific reset, RTC, SPI compaction,
warm-reset retention, or platform MMIO wiring. Test these on the target board.
