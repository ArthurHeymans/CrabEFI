#!/usr/bin/env bash
# Run the firmware host tests under Miri to check unsafe code. Host tests
# deliberately leak the RAM they hand the page allocator. The FAT tests are
# slow under Miri, so only a short EFI file protocol round trip runs there.
set -euo pipefail
cd "$(dirname "$0")/.."

export MIRIFLAGS="${MIRIFLAGS:-} -Zmiri-ignore-leaks"
cargo miri test --locked -p crabefi-core --lib -- --skip fat_efi_tests::
cargo miri test --locked -p crabefi-core --lib -- --exact \
    fat_efi_tests::protocol_round_trip_under_miri
cargo miri test --locked -p crabefi-drivers --lib
cargo miri test --locked -p crabefi-boot --lib -- linux_boot::tests::
