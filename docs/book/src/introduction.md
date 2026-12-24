# The architecture of CrabEFI

CrabEFI is a UEFI implementation written in Rust for x86-64, AArch64, and RISC-V. It implements the UEFI services needed to boot standard operating systems through shim, GRUB2, systemd-boot, or the Windows installer, while leaving silicon and board initialization to the host firmware beneath it.

## Prior art

When people talk about UEFI, they usually mean the full Platform Initialization stack implemented by EDK2. That stack starts at CPU reset and spans seven phases: security verification (SEC), early silicon and memory init (PEI), a dynamic driver framework (DXE), boot selection (BDS), transient OS loaders (TSL), and Runtime Services (RT) that remain resident after the operating system takes over.

![Traditional UEFI Platform Initialization lifecycle from SEC through Runtime Services.](uefi-pi-scope.svg)

EDK2 owns the entire timeline. It brings up the CPU, chipset, and DRAM, dispatches dozens of independent driver modules at boot, provides Boot Services and a setup interface, and leaves runtime drivers behind for the OS. That architecture exists so silicon vendors, BIOS vendors, and board makers can combine separately built binary modules into one flash image.

U-Boot takes a narrower path. Its own board code and C driver model initialize the hardware first, and `efi_loader` bolts UEFI Boot and Runtime Services on top inside the same binary. That avoids EDK2's module dispatcher, though UEFI remains an add-on inside a standalone C bootloader rather than a reusable component.

## Where CrabEFI fits

CrabEFI takes on a smaller, sharper slice of the boot timeline. It does not initialize CPUs, train DRAM, or replace a platform's silicon firmware. Host firmware such as coreboot, fstart, or LinuxBoot owns hardware initialization and hands a working machine to CrabEFI.

![The scope CrabEFI takes on: host firmware handles hardware init, CrabEFI provides Boot Services, BDS, and an isolated Runtime Services image.](crabefi-scope.svg)

From that point on, CrabEFI provides UEFI Boot Services, built-in storage and input drivers, Secure Boot, a boot manager, and a separately isolated Runtime Services image that stays behind after the OS starts. To UEFI applications and the operating system, it looks like a regular UEFI implementation. Under the hood, it looks nothing like traditional UEFI firmware.

In this book, we look at why CrabEFI is structured this way, what it borrows from EDK2 and U-Boot, where it takes a different path, and what Rust makes possible across the architecture.
