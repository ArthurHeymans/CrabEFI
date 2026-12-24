# Why Rust is not enough: panics, stacks, and proofs

Switching from C to Rust eliminates undefined behavior from out-of-bounds reads, use-after-free, and uninitialized memory. That is a major win over EDK2 and U-Boot, where a single parser bug can silently corrupt memory.

In bare-metal firmware, however, Rust introduces its own footguns. Instead of undefined behavior, an out-of-bounds index or an accidental `unwrap()` triggers a panic. In a userspace program, a panic unwinds a thread and prints a backtrace. In UEFI Runtime Services, executing inside the Linux or Windows kernel with `panic = "abort"`, a panic halts or wedges the machine.

Safe Rust can also silently inflate stack frames through generics and monomorphization, blowing past the tiny stack an OS hands to Runtime Services. And while Rust catches memory errors, it cannot stop a subtle 64-bit arithmetic mistake in a memory allocator or virtual-address validator.

![Without build audits, a hidden panic or oversized stack frame in Runtime Services halts or corrupts the OS kernel. CrabEFI audits the linked runtime ELF for zero panics and bounded stack chains before packaging it.](runtime-audit.svg)

## Using the linker to prove the runtime cannot panic

Banning `.unwrap()` in code review does not guarantee panic-free firmware. Ordinary slice indexing (`buf[i]`), a `binary_search` followed by indexing when the optimizer cannot prove the index is in bounds, or a helper deep inside a dependency can all emit a branch to `core::panicking::panic`.

CrabEFI enforces panic freedom at the linker and binary level (a technique covered in more detail in [Panics in Rust and how to track them](https://blog.aheymans.xyz/post/don_t_panic_rust/)). The runtime image's `#[panic_handler]` calls a dedicated `#[no_mangle]` marker function:

```rust,ignore
#[panic_handler]
#[inline(never)]
fn panic(_info: &PanicInfo<'_>) -> ! {
    crabefi_runtime_panic_is_possible();
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
fn crabefi_runtime_panic_is_possible() {
    core::hint::black_box(());
}
```

When the runtime binary is linked with LTO and `--gc-sections`, the optimizer and linker garbage-collect every unreachable function. If no service path can panic, all panic helpers (`panic_bounds_check`, `panic_fmt`, `panicking`) and `crabefi_runtime_panic_is_possible` disappear from reachable code. If any path anywhere in the runtime or its dependencies can still panic, the linker keeps those symbols in the ELF, and the build audit inspects the symbol table and disassembly and fails the build immediately.

Clippy lints such as `deny(clippy::indexing_slicing, clippy::unwrap_used)` on untrusted parsers are useful icing on top because they catch mistakes early during editing, but the real guarantee comes from the linker and binary audit checking the final machine code.

## Keeping stack frames small by construction

UEFI only guarantees 4 KiB of caller stack on x86-64 and 8 KiB on AArch64 and RISC-V. In C firmware, stack usage is rarely measured systematically until a deep call chain corrupts whatever sits below the stack.

In Rust, generic crypto and formatting code can surprise you even faster. When we looked at using an upstream const-generic bigint crate for 4096-bit RSA verification inside Runtime Services, Karatsuba recursion monomorphized into a stack frame of roughly 25 KiB. That would have blown right past a UEFI runtime stack. Writing a simple schoolbook Montgomery ladder instead kept the worst runtime frame under 4 KiB.

Rather than hoping nobody reintroduces a huge stack frame later, the build reads LLVM's `.stack_sizes` metadata, walks the call graph of the linked runtime ELF, and fails if any call chain exceeds the 16 KiB budget. On x86-64, heavy runtime calls (`SetVariable` and `SetVirtualAddressMap`) also switch to a private 32 KiB stack so OS interrupts have room to land. AArch64 and RISC-V never switch stacks because Linux kernels on those architectures validate the stack pointer on exception entry and panic on an unfamiliar static stack.

## Formal verification with Kani and Verus

Unit tests check the examples you remembered to write down, not the entire 64-bit address space. To prove the arithmetic that tests miss, CrabEFI uses two Rust verification tools that complement each other:

- **Kani** is a bounded model checker for Rust. You write a function that looks like a normal test, except `kani::any()` represents every possible value of a type at once. Kani compiles the code to a SAT/SMT formula and checks every input mathematically up to a loop bound.
- **Verus** is a deductive verifier for Rust backed by an SMT solver. Instead of unrolling loops to a fixed bound, you attach `requires` and `ensures` contracts directly to Rust functions and prove properties for arbitrary input lengths and unbounded loops.

### How CrabEFI uses them and what they catch

Because CrabEFI isolates its pure arithmetic into hardware-free crates (`crabefi-memmap`, `crabefi-bounds`, `crabefi-boot`, and the validation logic in `crabefi-runtime-image`), both tools run directly on production firmware code.

Kani handles fixed-width 64-bit arithmetic, where there are no unbounded loops:

```rust,ignore
#[kani::proof]
fn svam_overlap_agrees_with_intersection() {
    let (a, b, c, d): (u64, u64, u64, u64) = kani::any();
    kani::assume(a < b && c < d);
    assert_eq!(overlaps(a, b, c, d), a.max(c) < b.min(d));
}
```

We use Kani to prove that DMA window translations, cache-line rounding, page-range splits, and `SetVirtualAddressMap` canonical-address and overlap checks hold across all `u64` inputs.

Where bounded model checking runs into state-space limits, we use Verus. For example, CrabEFI originally checked GRUB path normalization with Kani on 3-byte and 4-byte inputs, then retired those bounded checks in favor of a Verus proof that covers arbitrary input and buffer lengths. Verus also verifies page-ownership accounting across partial frees and retypes, and proves that `SetVirtualAddressMap` produces a disjoint relocation plan before committing it.

These proofs target the exact bugs that slip past normal boot tests: 64-bit wraparound near `u64::MAX - 4095`, non-canonical x86 virtual addresses under 4-level and 5-level paging, overlapping physical or virtual extents in `SetVirtualAddressMap`, page-ownership leaks on partial frees, and off-by-one buffer edges in path normalization. For parsers that consume arbitrary untrusted bytes from disks or certificates, LibFuzzer and property tests cover the input space that formal proofs do not model.
