use crabefi_runtime_abi::{
    ABI_VERSION, HandoffError, RuntimeExternalRange, RuntimeHandoff, architecture, reset_mechanism,
    time_mechanism,
};

fn valid_handoff(architecture: u16) -> RuntimeHandoff {
    let mut handoff = RuntimeHandoff::empty();
    handoff.architecture = architecture;
    handoff.abi_version = ABI_VERSION;
    handoff.image_base = 0x10_0000;
    handoff.image_size = 0x1000;
    handoff.section_count = 1;
    handoff.sections[0].physical_base = handoff.image_base;
    handoff.sections[0].byte_len = handoff.image_size;
    handoff.deferred_buffer_base = 0x30_0000;
    handoff.deferred_buffer_size = 0x1_0000;
    handoff.reset.mechanism = match architecture {
        architecture::X86_64 => reset_mechanism::X86_LEGACY,
        architecture::AARCH64 => reset_mechanism::PSCI_SMC,
        architecture::RISCV64 => reset_mechanism::SBI_SRST,
        _ => 0,
    };
    handoff
}

#[test]
fn optional_retained_buffer_requires_both_zero_or_a_complete_valid_range() {
    let mut handoff = valid_handoff(architecture::X86_64);
    handoff.deferred_buffer_base = 0;
    handoff.deferred_buffer_size = 0;
    assert_eq!(handoff.validate(), Ok(()));
    for (base, size) in [
        (0, 12288),
        (0x30_0000, 0),
        (0x30_0001, 12288),
        (0x30_0000, 8192),
        (0x30_0000, 12289),
        (0x30_0000, 1 << 32),
        (u64::MAX - 4095, 12288),
        (handoff.image_base, 12288),
    ] {
        handoff.deferred_buffer_base = base;
        handoff.deferred_buffer_size = size;
        assert!(handoff.validate().is_err());
    }
}

#[test]
fn handoff_rejects_overlapping_external_ranges() {
    let mut handoff = valid_handoff(architecture::X86_64);
    handoff.range_count = 2;
    handoff.ranges[0] = RuntimeExternalRange {
        physical_base: 0x20_0000,
        byte_len: 0x2000,
        attributes: 1 << 63,
    };
    handoff.ranges[1] = RuntimeExternalRange {
        physical_base: 0x20_1000,
        byte_len: 0x1000,
        attributes: 1 << 63,
    };
    assert!(handoff.validate().is_err());
}

#[test]
fn handoff_rejects_section_provenance_mismatch() {
    let mut handoff = valid_handoff(architecture::X86_64);
    handoff.sections[0].physical_base = 0x20_0000;
    assert!(handoff.validate().is_err());
}

#[test]
fn handoff_reports_image_end_overflow() {
    let mut handoff = valid_handoff(architecture::X86_64);
    handoff.image_base = u64::MAX - 0xfff;
    handoff.image_size = 0x2000;
    handoff.sections[0].physical_base = handoff.image_base;
    handoff.sections[0].byte_len = 0x1000;
    assert_eq!(handoff.validate(), Err(HandoffError::Overflow));
}

#[test]
fn handoff_validates_architecture_mechanism_pairs() {
    let mut x86 = valid_handoff(architecture::X86_64);
    x86.time.mechanism = time_mechanism::X86_CMOS;
    x86.reset.io_or_mmio_base = 0xcf9;
    assert_eq!(x86.validate(), Ok(()));
    for version in [0, ABI_VERSION - 1, ABI_VERSION + 1] {
        let mut incompatible = valid_handoff(architecture::X86_64);
        incompatible.abi_version = version;
        assert_eq!(incompatible.validate(), Err(HandoffError::Version));
    }

    x86.time.mechanism = time_mechanism::PL031;
    assert_eq!(x86.validate(), Err(HandoffError::Mechanism));
    x86.time.mechanism = time_mechanism::UNSUPPORTED;
    x86.reset.mechanism = reset_mechanism::PSCI_SMC;
    assert_eq!(x86.validate(), Err(HandoffError::Mechanism));

    let arm = valid_handoff(architecture::AARCH64);
    assert_eq!(arm.validate(), Ok(()));
    let riscv = valid_handoff(architecture::RISCV64);
    assert_eq!(riscv.validate(), Ok(()));

    let unknown = valid_handoff(99);
    assert_eq!(unknown.validate(), Err(HandoffError::Mechanism));
}

#[test]
fn processor_only_reset_requires_x86() {
    for arch in [
        architecture::X86_64,
        architecture::AARCH64,
        architecture::RISCV64,
    ] {
        let mut handoff = valid_handoff(arch);
        handoff.reset.mechanism = reset_mechanism::X86_CF9_INIT;
        handoff.reset.io_or_mmio_base = 0xcf9;
        let expected = if arch == architecture::X86_64 {
            Ok(())
        } else {
            Err(HandoffError::Mechanism)
        };
        assert_eq!(handoff.validate(), expected);
    }
}

#[test]
fn handoff_requires_complete_pl031_range_containment() {
    let mut handoff = valid_handoff(architecture::AARCH64);
    handoff.time.mechanism = time_mechanism::PL031;
    handoff.time.io_or_mmio_base = 0x20_0ffc;
    assert_eq!(handoff.validate(), Err(HandoffError::Range));

    handoff.range_count = 1;
    handoff.ranges[0] = RuntimeExternalRange {
        physical_base: 0x20_0000,
        byte_len: 0x1000,
        attributes: 1 << 63,
    };
    assert_eq!(handoff.validate(), Ok(()));

    handoff.time.io_or_mmio_base += 1;
    assert_eq!(handoff.validate(), Err(HandoffError::Range));
    handoff.time.io_or_mmio_base = u64::MAX - 2;
    assert_eq!(handoff.validate(), Err(HandoffError::Overflow));
}

#[test]
fn handoff_rejects_contained_misaligned_mmio_time_bases() {
    for (arch, mechanism) in [
        (architecture::AARCH64, time_mechanism::PL031),
        (architecture::RISCV64, time_mechanism::GOLDFISH_RTC),
    ] {
        let mut handoff = valid_handoff(arch);
        handoff.time.mechanism = mechanism;
        handoff.range_count = 1;
        handoff.ranges[0] = RuntimeExternalRange {
            physical_base: 0x20_0000,
            byte_len: 0x1000,
            attributes: 1 << 63,
        };

        handoff.time.io_or_mmio_base = 0x20_0100;
        assert_eq!(handoff.validate(), Ok(()));
        for offset in 1..4 {
            handoff.time.io_or_mmio_base = 0x20_0100 + offset;
            assert_eq!(handoff.validate(), Err(HandoffError::Range));
        }
        handoff.time.io_or_mmio_base = 0x20_0104;
        assert_eq!(handoff.validate(), Ok(()));
    }
}

#[test]
fn handoff_requires_complete_goldfish_range_containment() {
    let mut handoff = valid_handoff(architecture::RISCV64);
    handoff.time.mechanism = time_mechanism::GOLDFISH_RTC;
    handoff.time.io_or_mmio_base = 0x20_0ff8;
    handoff.range_count = 1;
    handoff.ranges[0] = RuntimeExternalRange {
        physical_base: 0x20_0000,
        byte_len: 0x1000,
        attributes: 1 << 63,
    };
    assert_eq!(handoff.validate(), Ok(()));
    handoff.time.io_or_mmio_base += 1;
    assert_eq!(handoff.validate(), Err(HandoffError::Range));
}
