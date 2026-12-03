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

#[cfg(target_arch = "x86_64")]
struct EfiLinuxMemoryBackend;

#[cfg(target_arch = "x86_64")]
impl crabefi_boot::linux_boot::LinuxMemoryBackend for EfiLinuxMemoryBackend {
    fn populate_e820(
        &self,
        params: &mut crabefi_boot::linux_boot::BootParams,
    ) -> Result<usize, crabefi_boot::linux_boot::E820MapError> {
        allocator::with_descriptors(|descriptors| params.set_efi_memory_map(descriptors))
    }

    fn claim_address(&self, mut address: u64, pages: u64) -> bool {
        allocator::allocate_pages(
            AllocateType::AllocateAddress,
            MemoryType::BootServicesData,
            pages,
            &mut address,
        ) == Status::SUCCESS
    }

    fn allocate_in_range(
        &self,
        pages: u64,
        range: RangeInclusive<u64>,
        alignment: u64,
        placement: crabefi_boot::linux_boot::Placement,
    ) -> Option<u64> {
        let efi_placement = match placement {
            crabefi_boot::linux_boot::Placement::Lowest => Placement::Lowest,
            crabefi_boot::linux_boot::Placement::Highest => Placement::Highest,
        };
        allocator::allocate_pages_in_range(
            MemoryType::BootServicesData,
            pages,
            range,
            alignment,
            efi_placement,
        )
        .ok()
    }

    fn free_pages(&self, address: u64, pages: u64) -> bool {
        allocator::free_pages(address, pages) == Status::SUCCESS
    }
}

#[cfg(target_arch = "x86_64")]
static EFI_LINUX_MEMORY: EfiLinuxMemoryBackend = EfiLinuxMemoryBackend;

#[cfg(target_arch = "x86_64")]
fn measure_linux_start(loaded: &crabefi_boot::linux_boot::LoadedLinux, cmdline: &str) {
    crate::efi::boot_services::measure_efi_application_start(true);
    #[cfg(feature = "tpm")]
    {
        use crate::efi::tcg::{measured_boot::measure_event_all, types::EV_IPL};
        measure_event_all(
            4,
            EV_IPL,
            loaded.kernel_bytes(),
            b"linux kernel",
            "linux kernel",
        );
        if let Some(initrd) = loaded.initrd_bytes() {
            measure_event_all(4, EV_IPL, initrd, b"linux initrd", "linux initrd");
        }
        measure_event_all(
            4,
            EV_IPL,
            cmdline.as_bytes(),
            b"linux command line",
            "linux command line",
        );
    }
    #[cfg(not(feature = "tpm"))]
    let _ = (loaded, cmdline);
}

/// Register the EFI boot-services page allocator and driver/boot hooks with
/// `crabefi-drivers` and `crabefi-boot`.
pub fn register_driver_backend() {
    crabefi_drivers::dma::set_page_allocator(&EFI_PAGE_ALLOCATOR);
    #[cfg(target_arch = "x86_64")]
    {
        crabefi_boot::linux_boot::set_memory_backend(&EFI_LINUX_MEMORY);
        crabefi_boot::linux_boot::set_measure_start_hook(measure_linux_start);
    }
    crabefi_drivers::hooks::set_usb_removed_hook(crate::efi::protocols::block_io::mark_usb_removed);
    #[cfg(not(target_arch = "x86_64"))]
    crabefi_drivers::hooks::set_pci_dma_domain_provider(|segment| {
        let handoff = crate::handoff::get();
        handoff
            .fdt_info
            .pci_dma_domain(segment)
            .or_else(|| handoff.acpi_info.pci_dma_domain(segment))
    });
}
