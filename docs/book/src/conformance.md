# Scope and known gaps

EDK2 implements almost the entire UEFI specification plus decades of optional protocols, shell applications, network stacks, EBC bytecode, and HII form engines. Reimplementing all of EDK2 in Rust would recreate its size and complexity.

CrabEFI aims for interoperability with real bootloaders and operating systems: shim, GRUB2, systemd-boot, Linux, and the Windows installer. Keeping that scope narrow is what makes the codebase small enough to audit, fuzz, and formally verify.

## How CrabEFI approaches UEFI conformance

Booting Linux proves the happy path, not error handling. The UEFI Self-Certification Test (SCT) is valuable because it hammers invalid arguments, null buffers, stale handles, and edge cases that ordinary bootloaders rarely trigger.

At the same time, SCT percentages are easy to game by skipping failing tests or counting repeated protocol instances as extra coverage. CrabEFI runs explicit, version-pinned SCT subsystem sequences in CI where every selected case must pass with zero errors, zero warnings, and the exact expected instance count. Required-interface gaps and spec quirks are tracked openly in the repository's conformance documentation (`docs/UEFI_CONFORMANCE.md`) rather than hidden behind checker exceptions or faked capability bits.

## What CrabEFI deliberately leaves out

Some omissions are permanent architectural choices rather than temporary gaps:

- No DXE dispatcher, Firmware Volume module loader, or `EFI_DRIVER_BINDING_PROTOCOL` for built-in firmware drivers.
- No EBC (EFI Byte Code) interpreter; CrabEFI runs native x86-64, AArch64, and RISC-V code only.
- No HII/VFR setup bytecode VM; the setup UI is native Rust in `crabefi-ui`.
- No OpenSSL and no heap allocator inside Runtime Services.

Holding that line is what makes the rest of CrabEFI's architecture possible: compile-time composition, a link-time `ExitBootServices` wall, panic-free stack-bounded runtime code, and a UEFI implementation small enough to reason about end to end.
