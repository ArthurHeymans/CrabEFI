# Storage protocol test app

The default CI mode validates the advertised Storage Security interface's
invalid-parameter handling and enumerates NVMe, ATA, and SCSI pass-through
devices. Missing hardware is a skip; protocol/open/enumeration errors fail.
Each probe has a 16-handle capacity; exceeding it fails explicitly rather than
claiming complete coverage.

Active security transfers and TCG Discovery0 require capable hardware. They take
the media ID from Block I/O on the same handle, or 0 without it. Build that mode
from the repository root with:

```sh
cargo build --release --target x86_64-unknown-uefi \
  --manifest-path test-apps/storage-security-test/Cargo.toml \
  --features hardware-security-probes
```

Copy `test-apps/storage-security-test/target/x86_64-unknown-uefi/release/storage-security-test.efi`
to an ESP and boot it manually. `./crabefi test` rebuilds the default mode.
CI compiles the hardware mode but does not run it against ordinary QEMU drives.

The `emulated-opal` feature adds commands that can lock a real drive, for the
femu suite `opal`; see `docs/BUILDING.md`. Drives that do not answer as an
emulated one do not get them.
