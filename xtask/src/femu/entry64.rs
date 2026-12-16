//! Enter an `entry64` ELF the way u-root's kexec does (`docs/X86_ENTRY_ABI.md`).

use femu_bus::{Device, Width};
use femu_pc::Machine;
use femu_pc::test_board::TestBoard;
use femu_x86::{gpr, seg};

/// PML4 and PDPT of the caller's identity map, in low RAM the payload may
/// reuse once it has loaded its own tables.
const PML4: u64 = 0x2_0000;
const PDPT: u64 = PML4 + 0x1000;
/// The pages above, which the payload must not load into.
pub(crate) const SCRATCH: std::ops::Range<u64> = PML4..PDPT + 0x1000;
/// 1 GiB pages covering RAM and the MMIO below 4 GiB.
const MAPPED_GIB: u64 = 4;

const PRESENT_WRITABLE: u64 = 0b11;
const PAGE_SIZE: u64 = 1 << 7;
const CR0_PE: u64 = 1 << 0;
const CR0_ET: u64 = 1 << 4;
const CR0_PG: u64 = 1 << 31;
const CR4_PAE: u64 = 1 << 5;
const EFER_LME: u64 = 1 << 8;
const EFER_LMA: u64 = 1 << 10;
/// Flat 64-bit ring-0 code segment descriptor.
const CODE64: u64 = 0x00af_9a00_0000_ffff;

/// Turn a machine prepared for coreboot's 32-bit payload call into the
/// entry64 state: long mode, identity mapped, interrupts off, and the
/// coreboot table pointer in RDI instead of at `[esp+4]`.
pub(crate) fn enter_long_mode(machine: &mut Machine<TestBoard>) {
    let cpu = &mut machine.cpus[0];
    let ram = &mut machine.system.chipset.ram;
    let table = ram.read(cpu.gpr[gpr::SP] + 4, Width::B4);

    ram.write(PML4, Width::B8, PDPT | PRESENT_WRITABLE);
    for gib in 0..MAPPED_GIB {
        ram.write(
            PDPT + gib * 8,
            Width::B8,
            (gib << 30) | PAGE_SIZE | PRESENT_WRITABLE,
        );
    }
    // The coreboot-entry GDT has its code descriptor at selector 0x08.
    ram.write(cpu.gdtr.base + 8, Width::B8, CODE64);

    cpu.cr3 = PML4;
    cpu.cr4 = CR4_PAE;
    cpu.efer = EFER_LME | EFER_LMA;
    cpu.cr0 = CR0_PE | CR0_ET | CR0_PG;
    cpu.seg[seg::CS].long = true;
    cpu.seg[seg::CS].big = false;
    cpu.gpr[gpr::DI] = table;
}
