# Memory Ownership

CrabEFI has an explicit EBS lifetime boundary.

## Boot-owned memory

The coreboot payload linker scripts expose `__boot_code_start/end` and
`__boot_data_start/end`. The allocator marks those ranges BootServicesCode and
BootServicesData. Payload text, rodata, globals, stack, page tables, drivers,
protocol databases, event callbacks, the global heap, and allocator metadata
are reclaimable after ExitBootServices.

The 4 MiB Rust allocation heap is BootServicesData and is reclaimed after
ExitBootServices. Runtime code must never retain an object allocated from that
heap: the old in-payload Runtime Services design could otherwise carry a boot
heap pointer across EBS or SetVirtualAddressMap, after the backing pages became
conventional memory or were no longer reachable at their physical address.

The PCI inventory grows on this boot heap after allocator initialization;
large systems are not limited to a fixed number of enumerated functions.
Growth is fallible: on allocation failure enumeration stops with a warning
and preserves the devices already found. Internal readers borrow the inventory
instead of cloning it, and SPI matching uses mapped iterators. The final PCI
bus-master disable pass runs without allocating, before EBS commits. It always
scans every function in the selected PCI backend's bus ranges, independently of
the inventory: missing function zero or an unreliable multifunction flag can
hide devices even when enumeration succeeds. The sweep reads IDs and command
registers without probing BARs. Runtime Services never retain the inventory or
its backing allocation.

The NVMe, AHCI, SDHCI, virtio block and USB controller registries, NVMe namespaces, xHCI
slot table, partition results, FAT directory listings, BLS and GRUB entries,
boot menu, BootOrder, platform block devices, and handle and loaded image
registries use the boot heap instead of fixed list capacities. Hardware
limits still apply (e.g. xHCI MaxSlots and 32 AHCI ports per HBA), as do
on-disk format and parser limits (e.g. four MBR primary entries and GPT
entry-array validation). NVMe reads active NSIDs 1024 at a time until the
list ends. The event table stays at 32 slots because an event handle encodes
its slot.

Controllers themselves sit in BootServicesData pages owned by the registries.
If registration fails after hardware bring-up, the driver stops the controller
before dropping DMA buffers. If it cannot confirm the stop, it leaves the
buffers allocated rather than returning them for reuse during boot.
The last code to read any of these lists is the `ExitBootServices` DMA quiesce
(controller shutdown and USB cleanup), which runs before the allocator commits
the final map and allocates nothing. After that only the separate runtime
image runs, and it has no pointer into the boot heap, the registries, the PCI
inventory, or the EFI tables; payload MM and the variable store likewise use
only their own runtime or reserved memory. BootServicesData is therefore the
right type for all of them. An embedder that supplies its own global allocator
(fstart) must likewise back it with memory that the OS may reclaim but that
stays intact until `ExitBootServices` returns.

The separate runtime image performs RSA verification on fixed stack
buffers instead of an allocation arena. Operands are `[u64; 64]` arrays
(4096-bit maximum) always processed at full width, combined by a
schoolbook Montgomery ladder whose worst frame is about 4 KiB — enforced
by the link-time stack-sizes audit against the 16 KiB budget. (Upstream
const-generic multiplication monomorphizes Karatsuba recursion into a
~25 KiB frame at these widths and cannot be used here.) There is no heap,
no allocator, and no dynamic lifetime to manage: temporaries are plain
stack locals that cannot outlive their frame. The arithmetic contains no
`unsafe` code and handles only public data (key, signature, digest), so
no scrubbing is needed.

## Runtime image memory

The checked normalized image covers one contiguous allocation with page-aligned
RX code, RO/NX immutable data, and RW/NX mutable data sections. The loader
initially allocates RuntimeServicesData and uses a private allocator operation
to split the leading code range to RuntimeServicesCode; public
`AllocateAddress` cannot subclaim or independently free image-owned runtime
data. The loader then copies/zeros sections and applies only normalized
relocation slots. The image-owned MAT publishes the exact code/data protection
domains even where the EFI memory map merges adjacent data descriptors.

The audited release images currently reserve about 296 KiB of runtime address
space on x86_64, and one page less on AArch64:

| Mapping | Size | Contents |
| --- | ---: | --- |
| RX | 64 KiB | runtime code plus leading page/alignment space |
| RO/NX | 4 KiB | immutable data |
| RW/NX | 228 KiB | variable store, runtime state, and padding |

Normalized on-disk images are currently about 64 KiB. The dominant resident
allocation is roughly 186 KiB of variable-store state, plus under 5 KiB of
runtime state. The remainder is code, immutable data,
dynamic metadata, small synchronization globals, and page/alignment padding.

RSA stack usage is deliberately bounded. Normal certificate fixtures use
under 8 KiB of transient bigint state. A regression test executes repeated
full public exponentiations with maximum-width 4096-bit operands, and the
link-time stack-sizes audit fails the image build if any function exceeds
the 16 KiB budget (worst frame is currently under 4 KiB). Each RSA
verification allocates nothing: operands live in fixed stack buffers, so
certificate-chain and signer traversal leave no retained state behind.

Every runtime descriptor is one of:

- an image code/data section;
- an explicit external MMIO range from `RuntimePlatformConfig`; or
- the mandatory retained deferred buffer.

External MMIO ranges require a platform-declared page-aligned physical address,
size, and runtime attributes. They are not inferred from payload linker
symbols. The deferred buffer is a nonzero page-aligned, exclusively owned
`RuntimeServicesData` range whose contents and physical address survive warm
reset. It holds the bounded post-EBS variable journal, capsule staging
metadata, and CrabEFI's private reservation capsule nested in a
coreboot-compatible transport wrapper; the next boot replays or processes those
records before completing variable import.

## ExitBootServices

Before the map-key transition, the image refreshes its fixed Memory Attributes
storage from the final allocator map. On successful EBS, BootServices ranges
become ConventionalMemory while image/external Runtime ranges remain. Image
seal clears every boot table pointer and the pre-seal persistence bridge.

## SetVirtualAddressMap

The image validates the complete descriptor stream before mutation. Each
section/range resolves independently, so mappings may use distinct virtual
deltas. Explicit Absolute64 slots and image-owned table pointers are converted
through physical patch aliases; no payload GOT, state pointer, callback, or
single-delta assumption participates.
