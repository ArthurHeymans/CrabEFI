//! EFI page-allocator backend for [`crabefi_drivers::dma`].

use core::ops::RangeInclusive;

use r_efi::efi::Status;

use crate::efi::allocator::{self, AllocateType, MemoryType, Placement};

pub use crabefi_drivers::dma::{
    DmaBuffer, DmaCoherency, DmaDirection, DmaDomain, DmaError, DmaMask, PageAllocator,
};

struct EfiPageAllocator;

impl PageAllocator for EfiPageAllocator {
    fn allocate_pages(&self, pages: u64, max_address: u64) -> Option<u64> {
        let (alloc_type, mut addr) = if max_address == u64::MAX {
            (AllocateType::AllocateAnyPages, 0)
        } else {
            (AllocateType::AllocateMaxAddress, max_address)
        };
        let status =
            allocator::allocate_pages(alloc_type, MemoryType::BootServicesData, pages, &mut addr);
        (status == Status::SUCCESS).then_some(addr)
    }

    fn allocate_pages_in_range(
        &self,
        pages: u64,
        range: RangeInclusive<u64>,
        align: u64,
    ) -> Option<u64> {
        allocator::allocate_pages_in_range(
            MemoryType::BootServicesData,
            pages,
            range,
            align,
            Placement::Highest,
        )
        .ok()
    }

    fn free_pages(&self, address: u64, pages: u64) -> bool {
        allocator::release_boot_services_pages(address, pages) == Status::SUCCESS
    }
}

static EFI_PAGE_ALLOCATOR: EfiPageAllocator = EfiPageAllocator;

/// Register the EFI boot-services page allocator and driver hooks with
/// `crabefi-drivers`.
pub fn register_driver_backend() {
    crabefi_drivers::dma::set_page_allocator(&EFI_PAGE_ALLOCATOR);
    crabefi_drivers::hooks::set_usb_removed_hook(
        crate::efi::protocols::block_io::mark_usb_removed,
    );
    #[cfg(not(target_arch = "x86_64"))]
    crabefi_drivers::hooks::set_pci_dma_domain_provider(|segment| {
        let handoff = crate::handoff::get();
        handoff
            .fdt_info
            .pci_dma_domain(segment)
            .or_else(|| handoff.acpi_info.pci_dma_domain(segment))
    });
}
