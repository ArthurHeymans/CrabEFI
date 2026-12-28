# Platform compatibility

This page lists what the repository's QEMU CI actually exercises on each
platform, and the known limits of the implementation. A row means the listed
paths run in CI; it is not a claim of support for other machines or boards.
Every platform uses CrabEFI as a coreboot payload with the separate, bundled
runtime image. The base firmware images are described in
[firmware/README.md](../firmware/README.md).

| Platform / machine | Firmware | Storage in CI | Other QEMU CI coverage | RTC |
| --- | --- | --- | --- | --- |
| x86_64 / Q35 | coreboot | USB, AHCI, NVMe, SD | GRUB + Linux, runtime image, image exit, RNG, protocol notify, capsule update, TCG with swtpm | CMOS |
| AArch64 / SBSA | TF-A + coreboot | NVMe | GRUB + Linux, RNG | None |
| AArch64 / virt | coreboot | NVMe | None | None |
| RISC-V / virt | coreboot with OpenSBI | USB | GRUB + Linux | None |

"None" in the RTC column means the coreboot payload configures no time
source: boot-time certificate code has no clock, and `GetTime()` returns an
error. The runtime image can read PL031 and Goldfish RTCs, but the payload
does not describe one yet.

Secure Boot has no QEMU CI coverage on any platform. Signature and
certificate-chain verification, dbx checks and firmware key-write timestamps
are covered only by host unit tests of `crabefi-core` with the `secure-boot`
feature.

## Authentication and time

- Secure Boot image verification does not enforce certificate
  `notBefore`/`notAfter`, matching EDK2 and U-Boot. Validity checks that are
  requested elsewhere fail when no current time is available; CrabEFI does not
  substitute a date.
- Key-database writes made by the firmware itself (default-key enrollment,
  clearing keys) do not use the RTC. Each one is timestamped one second after
  the variable's latest known timestamp, but never earlier than the date
  CrabEFI was built from (`SOURCE_DATE_EPOCH`, set by `./crabefi build` from
  the commit date). A missing or wrong clock therefore cannot block later
  signed updates.
- The RTC is not authenticated. Anything that can set it can move the clock
  used for certificate validity checks.
- Revocation goes through dbx only. Certificate revocation lists and OCSP are
  not supported: the firmware has no trusted source for them.

## USB hotplug

The boot menu discovers hot-added disks and removes entries for disconnected
disks. EFI apps can use hot-added input devices, but disks connected while an
app is running do not get new EFI Block I/O handles. QEMU covers storage behind
external hubs on xHCI, UHCI, and OHCI. QEMU's `usb-hub` is full-speed and cannot
be attached to standalone `usb-ehci`; the EHCI hotplug test uses root-attached
devices only.

UHCI, EHCI, and OHCI do not implement interrupt transfers yet, so USB keyboards
and mice on those controllers are polled with `GET_REPORT`. Many real keyboards
and mice do not report live release state through `GET_REPORT`, which can leave
keys repeating after release; xHCI reads interrupt endpoints and is unaffected.

## Not supported

- USB alternate interface settings other than the default
- xHCI interrupt queues
- SMBus/I²C-only touchpads
- IDE/ATA
- OCSP
- Power-loss-safe variable-store compaction once live variables take more than
  half of the region
- `EFI_MEMORY_ATTRIBUTE_PROTOCOL`: boot memory is mapped writable and executable.
  The Memory Attributes Table for runtime memory is published.

Runtime NV writes through the deferred buffer are warm-reset staging, not a
power-loss durability guarantee. See [capabilities](capabilities.md) for the
variable-store and runtime-image contracts.

## Hardware qualification

QEMU coverage does not establish physical-board support. Board-specific reset,
RTC, SPI flash geometry/protection, interrupt wiring, retained MMIO, and
memory-map behavior still require hardware validation before deployment.
