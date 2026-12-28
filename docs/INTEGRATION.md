# Library Integration

`crabefi-core` provides the boot-time UEFI implementation. Every integration
must also supply the normalized separate Runtime Services image built from
`crabefi-runtime-image`.

## Cargo-only integration

Enable `crabefi-core`'s `bundled-runtime-image` feature to embed the normalized
image generated from the same CrabEFI source revision:

```toml
[dependencies]
crabefi = {
    package = "crabefi-core",
    git = "https://github.com/ArthurHeymans/CrabEFI.git",
    rev = "<pinned revision>",
    default-features = false,
    features = ["bundled-runtime-image"],
}
```

Then use `crabefi::BUNDLED_RUNTIME_IMAGE` for `PlatformConfig::runtime_image`.
This requires no xtask invocation, environment variables, or separately managed
artifact. Cargo selects the image for the compilation target. Platforms that
authenticate or provision their own image can leave the feature disabled and
construct `RuntimeImageSource` directly.

The bundled image only removes artifact-build plumbing. Runtime mechanism
selection and the optional warm-reset-retained deferred buffer remain platform-owned.
See [capabilities](capabilities.md) for additive feature selection, exact runtime
capability matching, and the bounded `variable-store` backend.

## Mandatory runtime fields

```rust,ignore
let runtime = crabefi::RuntimePlatformConfig {
    time: crabefi::RuntimeTimeConfig {
        mechanism: crabefi::time_mechanism::UNSUPPORTED,
        reserved: 0,
        io_or_mmio_base: 0,
    },
    reset: crabefi::RuntimeResetConfig {
        mechanism: crabefi::reset_mechanism::PSCI_SMC,
        reserved: 0,
        io_or_mmio_base: 0,
    },
    external_ranges: &[],
    deferred_buffer: crabefi::DeferredBufferConfig {
        base: retained_buffer_physical,
        size: retained_buffer_size,
    },
    mm_proxy: Default::default(),
};
let mut config = crabefi::PlatformConfig::new(
    &regions,
    &boot_timer,
    &boot_reset,
    &mut block_devices,
    crabefi::BUNDLED_RUNTIME_IMAGE,
    runtime,
);
// Set the fields the platform supports: tables, console, optional TPM,
// variable_storage, ...
config.acpi_rsdp = Some(rsdp);
crabefi::init_platform(config)
```

The digest must be bound by the trusted containing firmware image. A missing,
mismatched, malformed, or wrong-architecture runtime image is a fatal startup
error; there is no monolithic fallback.

## Platform discovery

Platform code can pass discovered ACPI topology through
`PlatformConfig::acpi_info`. The core copies the finalized platform memory map
into its direct-Linux handoff and parses the supplied FDT before EFI
initialization. The caller's memory map is authoritative by default; platforms
whose map omits FDT-described MMIO can set `discover_mmio` on AArch64/RISC-V. Do
not enable that option when the map already describes those windows.

## Platform mechanisms

`Timer`, `ResetHandler`, `PlatformHooks`, device traits, and loggers are
boot-only. Runtime time/reset behavior uses integer mechanism records copied
into image state. PL031 and Goldfish RTC bases must be fully contained in an
explicit retained runtime MMIO range; port-I/O, PSCI, and SBI mechanisms do not
require an MMIO range.

External ranges are retained MMIO mappings used only by image-local
architecture mechanisms. Each range must have page-aligned physical bounds and
its descriptor must retain `EFI_MEMORY_RUNTIME` plus the declared attributes.

## Firmware settings (CFR)

Enable `cfr` (also included in `full`) to use the shared settings menu. After
heap initialization, parse the platform's CFR record with `cfr::parse_cfr` and
publish it with `cfr::store_cfr`. Pass a `PlatformHooks` implementation through
`PlatformConfig::hooks`:

```rust,ignore
impl crabefi::PlatformHooks for Hooks {
    fn firmware_settings_available(&self) -> bool {
        crabefi::cfr::get_cfr().is_some_and(|info| info.total_options() != 0)
    }

    fn show_firmware_settings(&self) -> bool {
        crabefi::cfr_menu::show_cfr_menu();
        true
    }
}
```

With `ui`, also override the graphical hook to preserve sidebar navigation and
route it through the menu's unsaved-changes guard:

```rust,ignore
fn show_graphical_firmware_settings(&self) -> crabefi::ui::ScreenNav {
    crabefi::cfr_menu::show_graphical_firmware_settings()
}
```

The default graphical hook calls `show_firmware_settings()` and returns to Boot,
so existing platform providers remain compatible. A hook may return
`ScreenNav::Reset` to have CrabEFI restart the machine; `ScreenNav` is
`#[non_exhaustive]`, so match it with a wildcard arm. The graphical menu uses `B`,
`S`, and `F` for navigation, `W` for Save, `?` for Help, and `D` for a draft default.
Page Up/Down and Home/End navigate long lists. Changes remain drafts until saved;
Escape cancels dialogs, and failed writes remain editable and retryable. A
partial save commits successful writes only; Discard reverts unsaved drafts, not
already committed values.

Options normally use EFI variables under the CFR GUID. A platform that keeps
some options elsewhere, such as CMOS, can register a static `cfr::OptionStore`
once with `cfr::set_option_store`, after the heap is ready and before showing
the menu. The store must be `Sync`; synchronize mutable state internally. A kept
option that is unset uses its CFR default, not an EFI-variable override. Deleting
a kept option is unsupported; writing its default value is supported.

For reads before heap or EFI initialization (including when booting another
payload), depend only on `crabefi-efi-types` and use
`varstore::read_variable_data_from_region` with the bounded memory-mapped FV
slice, `varstore::COREBOOT_CFR_GUID`, a UTF-16 option name and an output buffer.
Numeric CFR values are little-endian `u32`; strings are NUL-terminated UTF-8.
This reads committed flash records only: a platform must separately handle its
CMOS-kept options and any pending warm-reset deferred journal.

## Retained deferred buffer

Use `DeferredBufferConfig::disabled()` (zero base and size together) to omit
retained staging. Disabled post-EBS NV writes and capsule staging return
`UNSUPPORTED`, while boot-time backend writes, reads, volatile variables and
other runtime services remain available. This is not native runtime persistence.

The buffer needs at least 12 KiB: two reserved pages followed by at least
one journal page. Its size must fit in a `u32`. When enabled, its base and
size must be nonzero and page aligned. Reserve it as `RuntimeServicesData`. It
must overlap neither the runtime image nor an external MMIO range. The runtime
image owns the range exclusively; boot code and the OS must not allocate or
reuse it. Both its contents and physical address must survive a warm reset.

After ExitBootServices, runtime nonvolatile variable writes are queued in a
bounded journal in this buffer. Success means warm-reset-retained staging,
not power-loss durability. CrabEFI replays these writes before processing
capsules and acknowledges each record only after durable completion.

Choose the capsule transport in `PlatformConfig::capsule_delivery`:

- `CapsuleDelivery::DiskOnly` processes ESP files only when `OsIndications`
  requests them. A platform that reserves the deferred buffer itself can
  retain this variable across warm reset without publishing `CapsuleUpdateData`
  or enabling runtime `UpdateCapsule()`. Without that buffer or payload MM,
  only boot services can persist the request.
- `CapsuleDelivery::RuntimeAndDisk(regions)` also accepts capsules the platform
  coalesced in RAM. The runtime prepares a reservation capsule for coreboot
  and publishes its descriptor address in `CapsuleUpdateData`. Runtime
  `UpdateCapsule()` requires `PERSIST_ACROSS_RESET` and a working backend.

Set `PlatformConfig::capsule_file_trigger` to `CapsuleFileTrigger::FilePresent`
if `OsIndications` does not survive the reset that reopens the flash. A file in
`\EFI\UpdateCapsule` then starts an update, with the same checks as before.

- It needs A/B slots. In a boot where `CapsuleBackend::firmware_slots` returns
  `None`, files wait and only `OsIndications` starts an update. CrabEFI then
  does not delete the files.
- Only a release newer than the running one installs. The running or an older
  release still needs a request in `OsIndications`.
- CrabEFI installs the newest release it finds. It first deletes that file and
  its copies on other ESPs. To repeat an update, also one that failed its
  trial or that a power cut stopped, copy the file again.
- A file that cannot be deleted is ignored, also with a request. CrabEFI cannot
  delete from FAT12, FAT16, read-only media, or an ESP that was not cleanly
  unmounted.
- Files on external disks count only if `BootPolicy::external_boot` is `Allow`,
  also with a request. CrabEFI does not start deferred USB without one.

With either trigger, a boot reads at most 32 ESPs, 16 capsule files and 128 MiB
of them. With `FilePresent` it also sends at most 8192 read commands to find and
load them. Beyond that it logs an error and reads no more.

`CapsuleBackend::lock_firmware` ends the platform's update window before
CrabEFI enters the boot manager or a staged image, even if persistence or
capsule processing failed. A lock error stops boot. Keep EFI variable storage
separate so the boot manager can still write variables.

## Variables

Enable `variable-store` and set `PlatformConfig::variable_storage` to
`VariableStorage::Platform(&mut backend)` for an exclusively bounded,
platform-owned region. `StorageBackend` reports exact capacity and program/erase
granularity and offers region-relative read/program/erase, never whole-chip
unlock authority. The optional `spi-flash` capability keeps the standalone
`VariableStoreLocator`/SPI adapter. CrabEFI imports active EDK2 records and
firmware-created boot values directly into the
runtime image before an EFI application can run. Boot writes use one audited
pre-seal persistence bridge: durable storage commit occurs before the
image-store commit. The bridge is erased at successful EBS seal.

The old `VariableBackend` and `RuntimeRegion` APIs remain removed.
`DeferredBufferConfig` is the optional, narrowly scoped contract for
warm-reset replay; runtime survival otherwise comes from the separate image and
explicit external ranges.

On x86 platforms that can boot after a processor-only CF9 reset without
reinitializing DRAM, `RuntimeResetConfig.mechanism` may select
`reset_mechanism::X86_CF9_INIT`. It applies only to `EfiResetWarm`. The caller
must run on the bootstrap processor (BSP) with the other CPUs quiesced. The
runtime writes back caches, clears the BSP's MTRR enables for early boot, and
signals CPU INIT# without resetting the host partition. A warm reset requested
from another CPU halts without asserting reset: that CPU cannot clear the BSP's
MTRRs, and the bootblock might otherwise escalate to a DRAM-losing reset. If
CPU INIT# does not complete the reset, the runtime also halts rather than
falling back to a destructive reset.

Before enabling this mechanism, verify that the OS takes the BSP warm-reset
path and that CPU INIT# returns that BSP to early firmware, which must reuse
the live memory controller and preserve the journal range. Neither other
reset paths nor power loss are covered.
