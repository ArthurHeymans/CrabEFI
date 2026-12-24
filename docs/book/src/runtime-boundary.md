# The ExitBootServices wall

UEFI divides a machine's life into two phases separated by `ExitBootServices`. During **Boot Time**, firmware owns the hardware and provides Boot Services (storage, consoles, memory allocation, image loading) alongside Runtime Services. Once the operating system calls `ExitBootServices`, the machine enters **Runtime**: Boot Services disappear, the OS takes full ownership of hardware and memory, and only Runtime Services (variables, time, reset, virtual address mapping) stay resident for the OS to call.

The handoff happens through the UEFI memory map. Firmware labels every region of RAM: free RAM is `ConventionalMemory`, boot-only firmware memory is `BootServicesCode` and `BootServicesData`, and the code and data that must survive are `RuntimeServicesCode` and `RuntimeServicesData` (alongside reserved, ACPI, and MMIO regions that the OS must also preserve). After `ExitBootServices`, the OS reclaims every `BootServices` page as ordinary free RAM and overwrites it with kernel structures, page cache, and user programs. It preserves the `RuntimeServices` regions, and usually calls `SetVirtualAddressMap` to remap them to high virtual addresses in the kernel's address space.

In traditional UEFI firmware, both the Boot Time side and the Runtime side have their own `.text`, `.data`/`.bss`, and `.heap`. If runtime code kept a pointer into reclaimed Boot Time memory, or left a global pointer holding an old physical address after remapping, nothing goes wrong during Boot Time. The bug triggers only later at Runtime, when the OS calls a runtime service such as `GetVariable` or `SetVariable`, turning a stray boot pointer into silent OS memory corruption and an unconverted pointer into a kernel page fault.

![What happens across ExitBootServices and SetVirtualAddressMap when the OS calls into Runtime Services.](ebs-failure.svg)

## Why EDK2 and U-Boot rely on discipline

In EDK2, runtime drivers are ordinary DXE modules allocated from the same allocator as boot drivers. Each runtime driver registers a virtual address change callback and converts every retained pointer by hand:

```c
// EDK2: every runtime driver must remember every pointer it kept.
VOID EFIAPI VirtualAddressChangeEvent(IN EFI_EVENT Event, IN VOID *Context) {
    gRT->ConvertPointer(0, (VOID **)&mVariableModuleGlobal);
    gRT->ConvertPointer(0, (VOID **)&mNvVariableCache);
}
```

If a driver forgets one pointer, or calls a shared library that kept a pointer into boot memory, the build still succeeds. The bug only shows up when a specific OS invokes that runtime service after boot.

U-Boot avoids dynamic runtime drivers by tagging runtime functions and globals with `__efi_runtime` linker section attributes inside the main U-Boot binary:

```c
// U-Boot: runtime functions share one C link unit with boot code.
static efi_status_t __efi_runtime EFIAPI efi_get_variable_runtime(...);
```

That is simpler than EDK2's per-driver callbacks, though both boot and runtime code still live in the same C link unit. A compiler helper, a string literal in `.rodata`, or a stray call to a normal U-Boot helper outside `__efi_runtime` still links cleanly and breaks only at runtime.

![Comparing the ExitBootServices boundary in EDK2, U-Boot, and CrabEFI.](runtime-wall.svg)

## Shifting the burden to the compiler and linker

In both EDK2 and U-Boot, keeping runtime code isolated from boot memory is a job for the programmer and the code reviewer. Someone has to remember every `ConvertPointer()` call, every `__efi_runtime` attribute, and every helper function a runtime path might reach.

CrabEFI shifts that job to the compiler and linker. All Runtime Services live in a separate, standalone `no_std` binary (`crabefi-runtime-image`) on every architecture. There is no monolithic fallback and no boot-side runtime dispatch.

Because `crabefi-runtime-image` is linked on its own, it has no dependency on `crabefi-core`, no drivers, no logging, and no global allocator. Its entire memory footprint is `.text`, `.rodata`, and `.bss`, with no runtime `.heap` at all. If a runtime service tries to call a boot function, read a boot global, or allocate from the boot heap, the build simply fails to link because those symbols do not exist.

## Sealing the boundary and switching to virtual mode

Even though Runtime Services live in their own separate binary, they already run during Boot Time. Bootloaders such as shim and GRUB call `GetVariable` and `SetVariable` before `ExitBootServices`, while writes still use a temporary bridge to reach flash.

When `ExitBootServices` runs, CrabEFI shuts down its own drivers, invokes the host platform's DMA shutdown hook (platforms are responsible for stopping any platform-owned DMA engines), and seals the runtime image. Sealing erases every remaining boot pointer (the console and the flash bridge) and locks the image to Runtime-only calls. If sealing fails, boot halts rather than handing the OS live boot pointers.

When the OS later calls `SetVirtualAddressMap`, changing pointers partway through and then hitting a bad descriptor would leave firmware half-physical and half-virtual. CrabEFI validates the entire map before modifying a single pointer, and only then rewrites its own pointers to their new virtual addresses.

Separating the binary solves isolation, but runtime code still executes inside the OS kernel's address space with a small stack. The next chapter looks at how CrabEFI prevents panics, bounds stack usage, and proves the critical runtime and memory arithmetic.
