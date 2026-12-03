//! EFI page-allocator backend for [`crabefi_drivers::dma`].

use core::ops::RangeInclusive;

use r_efi::efi::Status;

use crate::efi::allocator::{self, MemoryType, PAGE_SIZE, Placement};

pub use crabefi_drivers::dma::{
    DmaBuffer, DmaCoherency, DmaDirection, DmaDomain, DmaError, DmaMask, PageAllocator,
};

struct EfiPageAllocator;

// SAFETY: range allocations reserve exclusive, identity-mapped conventional
// RAM as BootServicesData. ExitBootServices quiesces DMA before reclaiming it.
unsafe impl PageAllocator for EfiPageAllocator {
    fn allocate_pages(&self, pages: u64, max_address: u64) -> Option<u64> {
        self.allocate_pages_in_range(pages, PAGE_SIZE..=max_address, PAGE_SIZE)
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
            (*range.start()).max(PAGE_SIZE)..=*range.end(),
            align,
            Placement::Highest,
        )
        .ok()
    }

    unsafe fn free_pages(&self, address: u64, pages: u64) -> bool {
        allocator::release_boot_services_pages(address, pages) == Status::SUCCESS
    }
}

static EFI_PAGE_ALLOCATOR: EfiPageAllocator = EfiPageAllocator;

#[cfg(target_arch = "x86_64")]
struct EfiLinuxMemoryBackend;

// SAFETY: the allocator reserves nonzero, exclusive, identity-mapped RAM as
// BootServicesData. Direct boot does not reclaim the reservations before handoff.
#[cfg(target_arch = "x86_64")]
unsafe impl crabefi_boot::linux_boot::LinuxMemoryBackend for EfiLinuxMemoryBackend {
    fn populate_e820(
        &self,
        params: &mut crabefi_boot::linux_boot::BootParams,
    ) -> Result<usize, crabefi_boot::linux_boot::E820MapError> {
        allocator::with_descriptors(|descriptors| params.set_efi_memory_map(descriptors))
    }

    fn claim_address(&self, address: u64, pages: u64) -> bool {
        let last = pages
            .checked_mul(PAGE_SIZE)
            .and_then(|bytes| bytes.checked_sub(1))
            .and_then(|offset| address.checked_add(offset));
        last.is_some_and(|last| {
            self.allocate_in_range(
                pages,
                address..=last,
                PAGE_SIZE,
                crabefi_boot::linux_boot::Placement::Lowest,
            ) == Some(address)
        })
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
            (*range.start()).max(PAGE_SIZE)..=*range.end(),
            alignment,
            efi_placement,
        )
        .ok()
    }

    unsafe fn free_pages(&self, address: u64, pages: u64) -> bool {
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

/// Publish the DMA backend as soon as the platform page allocator is ready.
pub(super) fn register_page_allocator() {
    static REGISTERED: spin::Once<()> = spin::Once::new();
    REGISTERED.call_once(|| {
        assert!(
            crabefi_drivers::dma::set_page_allocator(&EFI_PAGE_ALLOCATOR),
            "CrabEFI driver page allocator already registered"
        );
    });
}

/// The Linux loader needs E820 and page reservations in both boot modes.
#[cfg(target_arch = "x86_64")]
pub(crate) fn register_linux_memory_backend() {
    crabefi_boot::linux_boot::set_memory_backend(&EFI_LINUX_MEMORY);
}

/// Install callbacks that require the EFI environment, not just its memory map.
pub(super) fn register_efi_hooks() {
    #[cfg(target_arch = "x86_64")]
    crabefi_boot::linux_boot::set_measure_start_hook(measure_linux_start);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crabefi_drivers::dma;

    #[test]
    fn platform_allocator_init_enables_dma_without_efi_startup() {
        // This fixture initializes the platform allocator, not EFI boot services.
        allocator::with_host_pages(|| {
            assert!(dma::allocate_pages(0).is_none());
            let page = dma::allocate_pages(1).unwrap();
            assert!(page.iter().all(|&byte| byte == 0));
            page.fill(0x5a);
            let address = page.as_mut_ptr() as u64;
            assert!(!dma::set_page_allocator(&EFI_PAGE_ALLOCATOR));
            // SAFETY: this test owns the allocation; its last slice use was above.
            assert!(unsafe { dma::free_pages_raw(address, 1) });
            let buffer =
                DmaBuffer::allocate(16, DmaMask::bits64(), DmaCoherency::Coherent).unwrap();
            assert_eq!(buffer.cpu_address(), address);
            assert_eq!(buffer.as_slice(), &[0; 16]);
            drop(buffer);
            assert_eq!(
                allocator::get_memory_type_at(address),
                Some(MemoryType::ConventionalMemory)
            );
        });
    }
}
