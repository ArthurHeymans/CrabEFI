use super::*;

const MAX_MEMORY_ENTRIES: usize = 64;
type MemoryAllocator = MemoryMap<MAX_MEMORY_ENTRIES, 64>;

#[test]
fn memory_map_null_buffer_distinguishes_query_from_invalid_output() {
    let allocator = allocator_with_ram();
    let (mut size, mut key, mut descriptor_size, mut version) = (0, 0, 0, 0);
    assert_eq!(
        allocator.get_memory_map(
            &mut size,
            None,
            &mut key,
            &mut descriptor_size,
            &mut version
        ),
        efi::Status::BUFFER_TOO_SMALL
    );
    let required = size;
    assert_eq!(required, core::mem::size_of::<MemoryDescriptor>());
    for supplied in [1, required - 1] {
        size = supplied;
        assert_eq!(
            allocator.get_memory_map(
                &mut size,
                None,
                &mut key,
                &mut descriptor_size,
                &mut version
            ),
            efi::Status::BUFFER_TOO_SMALL
        );
        assert_eq!(size, required);
    }
    assert_eq!(
        allocator.get_memory_map(
            &mut size,
            None,
            &mut key,
            &mut descriptor_size,
            &mut version
        ),
        efi::Status::INVALID_PARAMETER
    );
    assert_eq!(size, required);
    let mut map = [memory_descriptor(MemoryType::ConventionalMemory, 0, 0, 0)];
    assert_eq!(
        allocator.get_memory_map(
            &mut size,
            Some(&mut map),
            &mut key,
            &mut descriptor_size,
            &mut version
        ),
        efi::Status::SUCCESS
    );
    assert_eq!(map[0].physical_start, 0x10_0000);
}

#[test]
fn discovered_mmio_fills_only_unmapped_pages() {
    let mut map = MemoryAllocator::new();
    let base = 0x10_0000;
    map.force_add_region(base + PAGE_SIZE, 2, MemoryType::ReservedMemoryType)
        .unwrap();
    for _ in 0..2 {
        map.add_unmapped_mmio(base + 1, 4 * PAGE_SIZE - 2).unwrap();
        assert_eq!(map.descriptors().len(), 3);
        assert_eq!(map.memory_type_at(base), Some(MemoryType::MemoryMappedIo));
        assert!(map.range_has_memory_type(
            base + PAGE_SIZE,
            2 * PAGE_SIZE,
            MemoryType::ReservedMemoryType
        ));
        assert_eq!(
            map.memory_type_at(base + 3 * PAGE_SIZE),
            Some(MemoryType::MemoryMappedIo)
        );
        assert_eq!(map.memory_type_at(base + 4 * PAGE_SIZE), None);
    }
}

fn allocator_with_ram() -> MemoryAllocator {
    let mut allocator = MemoryAllocator::new();
    allocator
        .entries
        .push(memory_descriptor(
            MemoryType::ConventionalMemory,
            0x10_0000,
            32,
            attributes::EFI_MEMORY_RAM_CAPS,
        ))
        .unwrap();
    allocator
}

#[test]
fn acpi_marking_retypes_verified_platform_reserved_memory() {
    let mut allocator = allocator_with_ram();
    let reserved_start = 0x20_0000;
    allocator
        .entries
        .push(memory_descriptor(
            MemoryType::ReservedMemoryType,
            reserved_start,
            4,
            attributes::EFI_MEMORY_RAM_CAPS,
        ))
        .unwrap();

    allocator.mark_as_acpi_reclaim(reserved_start, 4).unwrap();
    allocator.mark_as_acpi_reclaim(0x10_0000, 4).unwrap();

    assert_eq!(
        allocator
            .entries
            .iter()
            .find(|entry| entry.physical_start == reserved_start)
            .and_then(MemoryDescriptorExt::get_memory_type),
        Some(MemoryType::AcpiReclaimMemory)
    );
    assert_eq!(
        allocator
            .entries
            .iter()
            .find(|entry| entry.physical_start == 0x10_0000)
            .and_then(MemoryDescriptorExt::get_memory_type),
        Some(MemoryType::AcpiReclaimMemory)
    );
}

#[test]
fn public_allocate_address_cannot_subclaim_runtime_image_data() {
    let mut allocator = allocator_with_ram();
    let mut base = 0;
    assert_eq!(
        allocator.allocate_pages(
            AllocateType::AllocateAnyPages,
            MemoryType::RuntimeServicesData,
            4,
            &mut base,
        ),
        efi::Status::SUCCESS
    );
    let mut claim = base;
    assert_eq!(
        allocator.allocate_pages(
            AllocateType::AllocateAddress,
            MemoryType::RuntimeServicesCode,
            1,
            &mut claim,
        ),
        efi::Status::NOT_FOUND
    );
}

#[test]
fn private_runtime_layout_split_preserves_runtime_attributes() {
    let mut allocator = allocator_with_ram();
    let base = allocator.allocate_runtime_image_layout(4, 1).unwrap();
    let code_descriptor = allocator
        .entries
        .iter()
        .find(|entry| entry.physical_start == base)
        .unwrap();
    assert_eq!(
        code_descriptor.get_memory_type(),
        Some(MemoryType::RuntimeServicesCode)
    );
    assert_ne!(
        code_descriptor.attribute & attributes::EFI_MEMORY_RUNTIME,
        0
    );
    assert_eq!(code_descriptor.attribute & attributes::EFI_MEMORY_XP, 0);
    let data_descriptor = allocator
        .entries
        .iter()
        .find(|entry| entry.physical_start == base + PAGE_SIZE)
        .unwrap();
    assert_eq!(
        data_descriptor.get_memory_type(),
        Some(MemoryType::RuntimeServicesData)
    );
    assert_ne!(data_descriptor.attribute & attributes::EFI_MEMORY_XP, 0);
    assert_eq!(allocator.free_pages(base, 1), efi::Status::NOT_FOUND);
    assert_eq!(
        allocator.free_pages(base + PAGE_SIZE, 3),
        efi::Status::NOT_FOUND
    );
    assert_eq!(
        allocator
            .entries
            .iter()
            .find(|entry| entry.physical_start == base)
            .and_then(MemoryDescriptorExt::get_memory_type),
        Some(MemoryType::RuntimeServicesCode)
    );
}

#[test]
fn runtime_image_layout_counts_the_merge_before_charging_capacity() {
    const RAM: u64 = 0x10_0000;
    let mut map = MemoryMap::<3, 4>::new();
    map.force_add_region(RAM, 3, MemoryType::ConventionalMemory)
        .unwrap();
    map.force_add_region(RAM + 3 * PAGE_SIZE, 1, MemoryType::RuntimeServicesData)
        .unwrap();
    let key = map.map_key();
    assert_eq!(map.allocate_runtime_image_layout(2, 1), Ok(RAM + PAGE_SIZE));
    assert_eq!(map.map_key(), key + 1);
    assert_eq!(map.entry_count(), 3);
    assert_eq!(map.descriptors()[2].number_of_pages, 2);
    assert_eq!(
        map.memory_type_at(RAM + PAGE_SIZE),
        Some(MemoryType::RuntimeServicesCode)
    );
    assert!(map.allocations().is_empty());
    map.check_well_formed().unwrap();
}

#[test]
fn runtime_image_layout_without_preference_takes_the_highest_range() {
    const LOW: u64 = 0x10_0000;
    const HIGH: u64 = 0x1_0000_0000;
    let mut map = MemoryMap::<8, 4>::new();
    map.force_add_region(LOW, 8, MemoryType::ConventionalMemory)
        .unwrap();
    map.force_add_region(HIGH, 8, MemoryType::ConventionalMemory)
        .unwrap();
    assert_eq!(
        map.allocate_runtime_image_layout(2, 1),
        Ok(HIGH + 6 * PAGE_SIZE)
    );
    map.check_well_formed().unwrap();
}

#[test]
fn runtime_image_layout_prefers_memory_below_the_limit() {
    const LOW: u64 = 0x10_0000;
    const HIGH: u64 = 0x1_0000_0000;
    let mut map = MemoryMap::<8, 4>::new();
    map.force_add_region(LOW, 8, MemoryType::ConventionalMemory)
        .unwrap();
    map.force_add_region(HIGH, 8, MemoryType::ConventionalMemory)
        .unwrap();
    assert_eq!(
        map.allocate_runtime_image_layout_preferring_below(2, 1, HIGH - 1),
        Ok(LOW + 6 * PAGE_SIZE)
    );
    map.check_well_formed().unwrap();
}

#[test]
fn runtime_image_layout_falls_back_above_the_limit() {
    const LOW: u64 = 0x10_0000;
    const HIGH: u64 = 0x1_0000_0000;
    let mut map = MemoryMap::<8, 4>::new();
    map.force_add_region(LOW, 1, MemoryType::ConventionalMemory)
        .unwrap();
    map.force_add_region(HIGH, 8, MemoryType::ConventionalMemory)
        .unwrap();
    assert_eq!(
        map.allocate_runtime_image_layout_preferring_below(2, 1, HIGH - 1),
        Ok(HIGH + 6 * PAGE_SIZE)
    );
    map.check_well_formed().unwrap();
}

#[test]
fn runtime_image_layout_falls_back_when_the_preferred_split_does_not_fit() {
    const FOUR_GIB: u64 = 0x1_0000_0000;
    const HIGH: u64 = 0x2_0000_0000;
    let mut map = MemoryMap::<4, 4>::new();
    map.force_add_region(FOUR_GIB - 3 * PAGE_SIZE, 6, MemoryType::ConventionalMemory)
        .unwrap();
    map.force_add_region(HIGH, 8, MemoryType::ConventionalMemory)
        .unwrap();
    let key = map.map_key();
    // Below 4 GiB the split needs five descriptors: head, code, data, tail
    // and the high region. Above 4 GiB it needs four.
    assert_eq!(
        map.allocate_runtime_image_layout_preferring_below(2, 1, FOUR_GIB - 1),
        Ok(HIGH + 6 * PAGE_SIZE)
    );
    assert_eq!(map.map_key(), key + 1);
    assert_eq!(
        map.memory_type_at(FOUR_GIB - 3 * PAGE_SIZE),
        Some(MemoryType::ConventionalMemory)
    );
    assert_eq!(map.descriptors()[0].number_of_pages, 6);
    map.check_well_formed().unwrap();
}

#[test]
fn adjacent_ram_is_allocatable_without_a_prior_edit() {
    const RAM: u64 = 0x10_0000;
    for (kind, mut address) in [
        (AllocateType::AllocateAnyPages, 0),
        (AllocateType::AllocateAddress, RAM + PAGE_SIZE),
    ] {
        let mut map = MemoryMap::<2, 1>::new();
        for page in [2, 0, 1] {
            map.force_add_region(RAM + page * PAGE_SIZE, 1, MemoryType::ConventionalMemory)
                .unwrap();
        }
        assert_eq!(map.entry_count(), 1);
        assert_eq!(
            map.allocate_pages(kind, MemoryType::LoaderData, 2, &mut address),
            efi::Status::SUCCESS
        );
        assert_eq!(address, RAM + PAGE_SIZE);
        map.check_well_formed().unwrap();
    }
}

#[test]
fn pe_driver_layout_is_retained_and_can_be_freed_as_one_image() {
    for (code_type, data_type) in [
        (
            MemoryType::RuntimeServicesCode,
            MemoryType::RuntimeServicesData,
        ),
        (MemoryType::BootServicesCode, MemoryType::BootServicesData),
    ] {
        let mut allocator = allocator_with_ram();
        let mut base = 0;
        assert_eq!(
            allocator.allocate_pages(
                AllocateType::AllocateAnyPages,
                MemoryType::LoaderCode,
                8,
                &mut base
            ),
            efi::Status::SUCCESS
        );
        allocator
            .retype_pe_image(base, 8, code_type, data_type, &[1..3, 5..6])
            .unwrap();
        for page in 0..8 {
            let address = base + page * PAGE_SIZE;
            let expected = if (1..3).contains(&page) || page == 5 {
                code_type
            } else {
                data_type
            };
            let descriptor = allocator
                .entries
                .iter()
                .find(|entry| {
                    entry
                        .page_range()
                        .unwrap()
                        .contains(PageRange::from_bytes(address, 1).unwrap())
                })
                .unwrap();
            assert_eq!(descriptor.get_memory_type(), Some(expected));
            if code_type == MemoryType::RuntimeServicesCode {
                assert_ne!(descriptor.attribute & attributes::EFI_MEMORY_RUNTIME, 0);
                assert_eq!(
                    descriptor.attribute & attributes::EFI_MEMORY_XP != 0,
                    expected == data_type
                );
            }
        }
        assert_eq!(allocator.free_pages(base, 8), efi::Status::NOT_FOUND);
        assert_eq!(allocator.free_pe_image(base, 8), efi::Status::SUCCESS);
        assert!(allocator.allocations.is_empty());
        assert!(allocator.entries.iter().all(|entry| entry.get_memory_type()
            == Some(MemoryType::ConventionalMemory)
            && entry.attribute == attributes::EFI_MEMORY_RAM_CAPS));
        assert_eq!(
            allocator.allocate_pages(
                AllocateType::AllocateAnyPages,
                MemoryType::LoaderCode,
                8,
                &mut base
            ),
            efi::Status::SUCCESS
        );
        allocator
            .retype_pe_image(base, 8, code_type, data_type, &[1..3, 5..6])
            .unwrap();
        assert_eq!(
            allocator.exit_boot_services(allocator.map_key()),
            efi::Status::SUCCESS
        );
        let image = PageRange::from_bytes(base, 8).unwrap();
        for descriptor in allocator
            .entries
            .iter()
            .filter(|entry| entry.page_range().unwrap().overlaps(image))
        {
            if code_type == MemoryType::RuntimeServicesCode {
                assert!(matches!(
                    descriptor.get_memory_type(),
                    Some(MemoryType::RuntimeServicesCode | MemoryType::RuntimeServicesData)
                ));
                assert_ne!(descriptor.attribute & attributes::EFI_MEMORY_RUNTIME, 0);
            } else {
                assert_eq!(
                    descriptor.get_memory_type(),
                    Some(MemoryType::ConventionalMemory)
                );
            }
        }
    }
}

#[test]
fn invalid_pe_layout_leaves_staging_allocation_owned() {
    let mut allocator = allocator_with_ram();
    let mut base = 0;
    assert_eq!(
        allocator.allocate_pages(
            AllocateType::AllocateAnyPages,
            MemoryType::LoaderCode,
            8,
            &mut base
        ),
        efi::Status::SUCCESS
    );
    let key = allocator.map_key();
    let entries = allocator.entries.clone();
    let owners = allocator.allocations.clone();
    for code in [
        &[0..1, 1..2, 2..3][..],
        &[1..3, 2..4][..],
        core::slice::from_ref(&(7..9)),
        core::slice::from_ref(&(4..4)),
    ] {
        assert_eq!(
            allocator.retype_pe_image(
                base,
                8,
                MemoryType::RuntimeServicesCode,
                MemoryType::RuntimeServicesData,
                code
            ),
            Err(efi::Status::INVALID_PARAMETER)
        );
        assert_eq!(allocator.map_key(), key);
        assert_eq!(allocator.entries, entries);
        assert_eq!(allocator.allocations, owners);
    }
    while allocator.entries.len() < MAX_MEMORY_ENTRIES {
        let address = 0x1000_0000 + allocator.entries.len() as u64 * 2 * PAGE_SIZE;
        allocator
            .entries
            .push(memory_descriptor(
                MemoryType::ReservedMemoryType,
                address,
                1,
                0,
            ))
            .unwrap();
    }
    assert_eq!(
        allocator.retype_pe_image(
            base,
            8,
            MemoryType::RuntimeServicesCode,
            MemoryType::RuntimeServicesData,
            &[1..3, 5..6]
        ),
        Err(efi::Status::OUT_OF_RESOURCES)
    );
    assert_eq!(allocator.map_key(), key);
    assert_eq!(allocator.free_pages(base, 8), efi::Status::SUCCESS);
}

#[test]
fn invalid_exit_map_key_leaves_boot_services_active() {
    let mut allocator = allocator_with_ram();
    let current = allocator.map_key();
    assert_eq!(
        allocator.exit_boot_services(current.wrapping_add(1)),
        efi::Status::INVALID_PARAMETER
    );
    assert!(!allocator.boot_services_exiting());
    assert!(!allocator.boot_services_exited());
    assert_eq!(allocator.exit_boot_services(current), efi::Status::SUCCESS);
    assert!(allocator.boot_services_exited());
}

#[test]
fn exit_freeze_blocks_platform_map_edits_as_well_as_page_operations() {
    let mut map = allocator_with_ram();
    let entries = map.entries.clone();
    let key = map.map_key();
    map.begin_exit_boot_services(key).unwrap();
    assert_eq!(
        map.begin_exit_boot_services(key),
        Err(efi::Status::INVALID_PARAMETER)
    );
    assert_eq!(
        map.force_add_region(0x20_0000, 1, MemoryType::ConventionalMemory),
        Err(efi::Status::UNSUPPORTED)
    );
    assert_eq!(
        map.mark_as_reserved(0x10_0000, 1),
        Err(efi::Status::UNSUPPORTED)
    );
    assert_eq!(
        map.reserve_region(0x10_0000, 1, MemoryType::BootServicesData),
        Err(efi::Status::UNSUPPORTED)
    );
    assert_eq!(
        map.allocate_runtime_image_layout(1, 1),
        Err(efi::Status::UNSUPPORTED)
    );
    assert_eq!(map.entries, entries);
    assert_eq!(map.map_key(), key);
    map.finish_exit_boot_services();
    assert!(map.boot_services_exited());
}

#[test]
fn loader_subclaims_remain_supported() {
    let mut allocator = allocator_with_ram();
    let mut base = 0;
    assert_eq!(
        allocator.allocate_pages(
            AllocateType::AllocateAnyPages,
            MemoryType::LoaderData,
            4,
            &mut base,
        ),
        efi::Status::SUCCESS
    );
    let mut claim = base;
    assert_eq!(
        allocator.allocate_pages(
            AllocateType::AllocateAddress,
            MemoryType::LoaderCode,
            1,
            &mut claim,
        ),
        efi::Status::SUCCESS
    );
}

#[test]
fn address_claim_cannot_span_two_loader_allocations() {
    let mut allocator = allocator_with_ram();
    let first = 0x10_0000;
    for offset in [0, 2] {
        let mut address = first + offset * PAGE_SIZE;
        assert_eq!(
            allocator.allocate_pages(
                AllocateType::AllocateAddress,
                MemoryType::LoaderData,
                2,
                &mut address,
            ),
            efi::Status::SUCCESS
        );
    }
    // Both owners now share one merged LoaderData descriptor.
    assert!(
        allocator
            .entries
            .iter()
            .any(|entry| entry.physical_start == first && entry.number_of_pages == 4)
    );
    let key = allocator.map_key();
    let mut straddle = first + PAGE_SIZE;
    assert_eq!(
        allocator.allocate_pages(
            AllocateType::AllocateAddress,
            MemoryType::LoaderCode,
            2,
            &mut straddle,
        ),
        efi::Status::NOT_FOUND
    );
    assert_eq!(allocator.map_key(), key);
    allocator.check_well_formed().unwrap();
}

#[test]
fn runtime_image_layout_fails_without_changing_the_map() {
    let ram = |map: &mut MemoryMap<2, 4>, pages| {
        map.entries
            .push(memory_descriptor(
                MemoryType::ConventionalMemory,
                0x10_0000,
                pages,
                attributes::EFI_MEMORY_RAM_CAPS,
            ))
            .unwrap();
        map.entries
            .push(memory_descriptor(
                MemoryType::ReservedMemoryType,
                0x20_0000,
                1,
                0,
            ))
            .unwrap();
    };
    // A full table still fits an all-code image in an exactly sized extent.
    let mut exact = MemoryMap::<2, 4>::new();
    ram(&mut exact, 4);
    assert!(exact.allocate_runtime_image_layout(4, 4).is_ok());
    exact.check_well_formed().unwrap();

    // A residual and a code split need two more slots: refuse up front.
    let mut tight = MemoryMap::<2, 4>::new();
    ram(&mut tight, 4);
    let (entries, key) = (tight.entries.clone(), tight.map_key());
    assert_eq!(
        tight.allocate_runtime_image_layout(2, 1),
        Err(efi::Status::OUT_OF_RESOURCES)
    );
    assert_eq!(tight.entries, entries);
    assert_eq!(tight.map_key(), key);
}

#[test]
fn tight_pe_tables_support_a_load_and_unload() {
    const RAM: u64 = 0x10_0000;
    let mut map = MemoryMap::<6, 5>::new();
    map.force_add_region(RAM, 4, MemoryType::ConventionalMemory)
        .unwrap();
    let mut base = 0;
    assert_eq!(
        map.allocate_pages(
            AllocateType::AllocateAnyPages,
            MemoryType::LoaderCode,
            3,
            &mut base
        ),
        efi::Status::SUCCESS
    );
    map.retype_pe_image(
        base,
        3,
        MemoryType::BootServicesCode,
        MemoryType::BootServicesData,
        core::slice::from_ref(&(1..2)),
    )
    .unwrap();
    assert_eq!(
        map.memory_type_at(base + PAGE_SIZE),
        Some(MemoryType::BootServicesCode)
    );
    assert_eq!(map.free_pe_image(base, 3), efi::Status::SUCCESS);
    assert_eq!(map.entry_count(), 1);
    assert!(map.allocations().is_empty());
    map.check_well_formed().unwrap();
}

#[test]
fn capacity_rejected_pe_unload_keeps_the_loaded_image() {
    const RAM: u64 = 0x10_0000;
    let address = |page| RAM + page * PAGE_SIZE;
    let mut map = MemoryMap::<64, 64>::new();
    map.force_add_region(RAM, 64, MemoryType::ConventionalMemory)
        .unwrap();
    for page in (0..=56).step_by(2).chain([63]) {
        assert_eq!(
            map.allocate_pages(
                AllocateType::AllocateAddress,
                MemoryType::LoaderCode,
                1,
                &mut address(page)
            ),
            efi::Status::SUCCESS
        );
    }
    let mut base = 0;
    assert_eq!(
        map.allocate_pages(
            AllocateType::AllocateAnyPages,
            MemoryType::LoaderCode,
            6,
            &mut base
        ),
        efi::Status::SUCCESS
    );
    assert_eq!(base, address(57));
    map.retype_pe_image(
        base,
        6,
        MemoryType::BootServicesCode,
        MemoryType::BootServicesData,
        &[1..2, 3..4],
    )
    .unwrap();
    assert_eq!(map.entry_count(), 63);
    let (entries, owners, key) = (map.entries.clone(), map.allocations.clone(), map.map_key());
    assert_eq!(map.free_pe_image(base, 6), efi::Status::OUT_OF_RESOURCES);
    assert_eq!(map.entries, entries);
    assert_eq!(map.allocations, owners);
    assert_eq!(map.map_key(), key);
    map.check_well_formed().unwrap();
}

#[test]
fn pe_retype_accepts_only_matching_code_and_data_types() {
    let mut allocator = allocator_with_ram();
    let mut base = 0;
    assert_eq!(
        allocator.allocate_pages(
            AllocateType::AllocateAnyPages,
            MemoryType::LoaderCode,
            2,
            &mut base
        ),
        efi::Status::SUCCESS
    );
    let key = allocator.map_key();
    for (code, data) in [
        (MemoryType::LoaderCode, MemoryType::ConventionalMemory),
        (
            MemoryType::RuntimeServicesCode,
            MemoryType::BootServicesData,
        ),
    ] {
        assert_eq!(
            allocator.retype_pe_image(base, 2, code, data, &[]),
            Err(efi::Status::INVALID_PARAMETER)
        );
    }
    assert_eq!(allocator.map_key(), key);
    allocator.check_well_formed().unwrap();
}

#[test]
fn fresh_map_starts_at_key_one_and_enforces_const_address_limit() {
    const LIMIT: u64 = 0x10_ffff;
    let mut map = MemoryMap::<4, 4, LIMIT>::new();
    assert_eq!(map.map_key(), 1);
    map.init_from_platform(&[MemoryRegion {
        base: 0x10_0000,
        size: 0x20_0000,
        region_type: RegionType::Ram,
    }]);
    assert_eq!(map.map_key(), 1);
    let mut addr = 0;
    assert_eq!(
        map.allocate_pages(
            AllocateType::AllocateAnyPages,
            MemoryType::LoaderData,
            1,
            &mut addr,
        ),
        efi::Status::SUCCESS
    );
    assert!(addr + PAGE_SIZE - 1 <= LIMIT);
}

#[test]
fn aligned_range_allocation_skips_r500_ramstage_reservation() {
    const MIB: u64 = 0x10_0000;
    let mut map = MemoryMap::<16, 8>::new();
    map.init_from_platform(&[
        MemoryRegion {
            base: MIB,
            size: 0x3f0_0000,
            region_type: RegionType::Ram,
        },
        MemoryRegion {
            base: 0x400_0000,
            size: 0x116_4000,
            region_type: RegionType::Reserved,
        },
        MemoryRegion {
            base: 0x516_4000,
            size: 0x7000_0000,
            region_type: RegionType::Ram,
        },
    ]);
    let kernel_pages = 0x443_a000 / PAGE_SIZE;
    let below_4g = 16 * MIB..=0xffff_ffff;

    // A NixOS kernel's 68 MiB workspace does not fit between 16 MiB and the
    // reservation, so it goes to the first 2 MiB boundary after it.
    let kernel = map.allocate_pages_in_range(
        MemoryType::LoaderData,
        kernel_pages,
        below_4g.clone(),
        2 * MIB,
        Placement::Lowest,
    );
    assert_eq!(kernel, Ok(0x520_0000));
    let small = map.allocate_pages_in_range(
        MemoryType::LoaderData,
        32 * MIB / PAGE_SIZE,
        below_4g,
        2 * MIB,
        Placement::Lowest,
    );
    assert_eq!(small, Ok(16 * MIB));

    // Highest placement fits below the inclusive limit and skips taken pages.
    let initrd = map.allocate_pages_in_range(
        MemoryType::LoaderData,
        8 * MIB / PAGE_SIZE,
        MIB..=0x37ff_ffff,
        2 * MIB,
        Placement::Highest,
    );
    assert_eq!(initrd, Ok(0x3780_0000));
    let low = map.allocate_pages_in_range(
        MemoryType::LoaderData,
        8 * MIB / PAGE_SIZE,
        MIB..=0x520_0000 - 1,
        2 * MIB,
        Placement::Highest,
    );
    assert_eq!(low, Ok(0x380_0000));

    for (alignment, placement) in [(3, Placement::Lowest), (0, Placement::Highest)] {
        let result = map.allocate_pages_in_range(
            MemoryType::LoaderData,
            1,
            0..=u64::MAX,
            alignment,
            placement,
        );
        assert_eq!(result, Err(efi::Status::INVALID_PARAMETER));
    }
    let too_high = map.allocate_pages_in_range(
        MemoryType::LoaderData,
        kernel_pages,
        0xffe0_0000..=0xffff_ffff,
        2 * MIB,
        Placement::Lowest,
    );
    assert_eq!(too_high, Err(efi::Status::OUT_OF_RESOURCES));
    map.check_well_formed().unwrap();
}
