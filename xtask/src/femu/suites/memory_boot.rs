//! LinuxBoot memory-only handoff: the memory-boot CrabEFI ELF starts one EFI
//! application staged in a CEFI CBMEM record and drives no device.
//!
//! Needs the memory-boot ELF and `memory-boot-test.efi`:
//! `cargo build -p crabefi-coreboot --release --target x86_64-unknown-none
//! --no-default-features --features memory-boot`, then
//! `verify femu --suite memory-boot --elf <that ELF>`.

use femu_bus::{Clock, Device, Width};
use femu_nvme::{Nvme, NvmeConfig, NvmeNamespaceConfig};
use femu_pc::coreboot::{CbFramebuffer, CbmemEntry, CorebootConfig};
use femu_pc::test_board::TestBoard;
use femu_pci::Bdf;

use crate::femu::{Build, BuiltProfile, Expect, Milestone, Profile, Suite};

const RAM_BYTES: usize = 256 * 1024 * 1024;
const FB_ADDR: u64 = 0x0700_0000;
/// Page-aligned reserved allocation holding the CEFI record.
const RECORD_ADDR: u64 = 0x0800_0000;
/// CBMEM ID `CEFI` (`docs/X86_ENTRY_ABI.md`).
const CBMEM_ID_EFI_IMAGE: u32 = 0x4345_4649;
const LOAD_OPTIONS: &str = "femu memory boot";

const EFI_APP: &str =
    "test-apps/memory-boot-test/target/x86_64-unknown-uefi/release/memory-boot-test.efi";

pub(crate) const SUITE: Suite = Suite {
    name: "memory-boot",
    description: "LinuxBoot memory-only handoff: one staged EFI app, no device drivers",
    build: Build::MemoryBoot,
    efi_app: Some(EFI_APP),
    profiles: PROFILES,
};

/// The version 1 CEFI record: header, UTF-16LE load options with their NUL,
/// then the PE image.
fn cefi_record(image: &[u8]) -> Vec<u8> {
    const HEADER_SIZE: u32 = 24;
    let options: Vec<u8> = LOAD_OPTIONS
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut record = Vec::with_capacity(HEADER_SIZE as usize + options.len() + image.len());
    record.extend_from_slice(&1u32.to_le_bytes());
    record.extend_from_slice(&HEADER_SIZE.to_le_bytes());
    record.extend_from_slice(&(image.len() as u64).to_le_bytes());
    let options_len = u32::try_from(options.len()).expect("load options fit the CEFI length field");
    record.extend_from_slice(&options_len.to_le_bytes());
    record.extend_from_slice(&0u32.to_le_bytes());
    record.extend_from_slice(&options);
    record.extend_from_slice(image);
    record
}

/// Stage the app the way LinuxBoot does, next to an NVMe disk and a
/// framebuffer: memory boot must not touch the disk, and must invalidate the
/// coreboot framebuffer record at ExitBootServices.
fn build_staged_app(clock: Clock, app: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let nvme = Nvme::with_config(
        NvmeConfig::strict(),
        vec![NvmeNamespaceConfig::new_512(1, vec![0; 1 << 20])],
        Some(clock),
    );
    board.pci.add_endpoint(Bdf::new(0, 0x04, 0), Box::new(nvme));

    let record = cefi_record(app);
    for (offset, &byte) in record.iter().enumerate() {
        board
            .ram
            .write(RECORD_ADDR + offset as u64, Width::B1, u64::from(byte));
    }
    let size = u32::try_from(record.len()).expect("CEFI record fits a CBMEM entry");
    let allocation = RECORD_ADDR..RECORD_ADDR + u64::from(size).next_multiple_of(4096);
    let coreboot = CorebootConfig {
        framebuffer: Some(CbFramebuffer::xrgb32(FB_ADDR, 320, 200)),
        cbmem: vec![CbmemEntry {
            address: RECORD_ADDR,
            size,
            id: CBMEM_ID_EFI_IMAGE,
        }],
        reserved: vec![allocation],
        ..CorebootConfig::default()
    };
    BuiltProfile {
        coreboot: Some(coreboot),
        ..BuiltProfile::new(board)
    }
}

const PROFILES: &[Profile] = &[Profile {
    name: "staged-app",
    milestone: Milestone::ExitBootServices {
        pass_marker: "memory-boot-test: passed after ExitBootServices",
        fail_marker: "memory-boot-test: FAIL",
        expected_debug_exit: None,
    },
    expect: Expect::markers(&[
        "Memory boot: no disk, USB or network drivers initialized",
        "memory-boot-test: load options: femu memory boot",
        "Invalidated coreboot record",
    ])
    .with_forbidden(&["NVMe", "Showing boot menu", "PANIC"])
    .with_post_handoff_audit(),
    needs_esp: false,
    build: build_staged_app,
}];
