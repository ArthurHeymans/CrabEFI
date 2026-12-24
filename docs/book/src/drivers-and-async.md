# Drivers, hardware access, and cooperative async

In EDK2, drivers are independent DXE modules discovered at runtime and coordinated with timer interrupts and Task Priority Levels (TPLs). In U-Boot, built-in drivers live in one C binary and mostly poll synchronously, which keeps them simple at the cost of running slow hardware waits one after another.

CrabEFI takes U-Boot's simplicity on driver wiring (static Rust drivers, no UEFI Driver Binding model for built-in hardware), and uses Rust's type system and interrupt-free `async`/`await` to make hardware access safer and device bring-up faster.

## Talking to hardware without raw volatile pointers

In C firmware, hardware access is a mix of raw pointer casts, volatile reads and writes, and manual bit-shift masks. A raw `write_volatile` stops the compiler from reordering an access, not the processor. On weakly ordered CPUs such as AArch64 and RISC-V, a device can observe a doorbell register write before prior RAM writes to a DMA descriptor become visible.

Rather than relying on code review to catch missing memory barriers or stray raw pointers, CrabEFI bans `read_volatile` and `write_volatile` across the workspace in `clippy.toml` and enforces that ban on every `cargo clippy` run.

In their place, register definitions use `tock-registers` so every bitfield has a Rust type tied to its register:

```rust,ignore
register_bitfields! [
    u32,
    pub CAP [
        NP   OFFSET(0)  NUMBITS(5) [], // Number of ports
        NCS  OFFSET(8)  NUMBITS(5) [], // Command slots
        SSS  OFFSET(27) NUMBITS(1) [], // Staggered spin-up
        S64A OFFSET(31) NUMBITS(1) [], // 64-bit addressing
    ]
];
```

Trying to write a bitfield from one register into another is a compile error, unlike a bare C bitmask.

Underneath those bitfields, CrabEFI separates memory-mapped registers from DMA memory with two small wrappers:

- **Register access (`MmioRegion`)** wraps a validated base address and size, rejects out-of-bounds or misaligned offsets, and gives drivers typed register access paired with explicit memory barriers (`mem-barrier`) when ordering RAM writes before a hardware doorbell.
- **DMA buffers (`DmaCell` and `DmaBuffer`)** own page-aligned memory allocated within a device's DMA address mask, give typed volatile access to shared descriptors, and expose explicit cache flush and invalidation operations for non-coherent architectures.

## Overlapping hardware waits without interrupts

Boot-time device bring-up spends most of its time waiting: USB port power-on and debounce delays, SATA link training, and NVMe controller ready bits.

EDK2 overlaps work with timer interrupts and TPLs, which introduces interrupt reentrancy across the whole DXE core. U-Boot avoids interrupts during boot, but waiting sequentially for each SATA and USB port adds up quickly.

CrabEFI gets overlapped waits with zero interrupts by using Rust `async`/`await` on a single CPU. There are no hardware timers firing mid-function and no wakers: polling simply checks each pending future in turn until it is ready.

![Sequential hardware bring-up versus cooperative async without interrupts.](async-bringup.svg)

During PCI bring-up, `bind_all` starts every matching controller's `init` future concurrently and then registers the finished controllers in their original PCI device order so disk indices stay deterministic:

```rust,ignore
let initialized = exec::block_on(exec::join_all(
    devices.iter().map(|device| Box::pin(init_device(device))).collect(),
));
```

The same pattern works inside a single controller. On AHCI, all implemented SATA ports spin up and probe concurrently via `exec::join_all` (unless the controller asks for staggered spin-up to limit inrush current). On USB, the exact same port tasks that bring up devices at boot keep running when the setup menu or EFI input loop is idle, giving CrabEFI USB hotplug (including behind external hubs) with no separate hotplug thread or interrupt handler.

Because there are no interrupts, any hardware sequence that must not interleave, such as a PCI configuration address/data pair, simply contains no `.await`. At `ExitBootServices`, the executor moves to an absorbing `Stopped` state so no background task can ever run again.

## Stopping DMA before the OS takes over

Leaving a single PCI device doing DMA after `ExitBootServices` is just as lethal as leaving a dangling runtime pointer. Once the OS reclaims `BootServicesData` pages for the kernel, an active NVMe or USB controller still holding a ring buffer in those pages will silently overwrite live OS memory.

Right before `ExitBootServices` commits the final memory map, CrabEFI shuts down DMA in an allocation-free pass:

1. Run the host platform's shutdown hook and stop every bound PCI, USB, and SDHCI controller cleanly.
2. Walk every PCI function in the bus range directly and clear bus mastering in its PCI command register (leaving display controllers and bridges leading to them enabled so the OS framebuffer stays intact).

That final PCI sweep does not trust the heap-allocated device inventory. Even if a controller failed partway through initialization or a multifunction device hid behind a missing function zero, clearing bus mastering across the bus ensures no device can write into reclaimed OS RAM after handoff.
