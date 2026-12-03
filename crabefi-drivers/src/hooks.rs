//! Optional firmware hooks registered by the embedding firmware (CrabEFI or crabios).

use core::num::NonZeroU64;
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;

use crate::dma::DmaDomain;

type PciDmaDomainFn = fn(u16) -> Option<DmaDomain>;
type UsbRemovedFn = fn(usize, u8, NonZeroU64);

static PCI_DMA_DOMAIN_PROVIDER: Mutex<Option<PciDmaDomainFn>> = Mutex::new(None);
static USB_REMOVED_HOOK: Mutex<Option<UsbRemovedFn>> = Mutex::new(None);
static INTERNAL_HOT_PLUG_SATA: AtomicBool = AtomicBool::new(false);

/// Register a callback returning the DMA domain for a PCI segment (non-x86_64).
pub fn set_pci_dma_domain_provider(provider: PciDmaDomainFn) {
    *PCI_DMA_DOMAIN_PROVIDER.lock() = Some(provider);
}

/// Query the registered PCI DMA domain provider, if any.
pub fn pci_dma_domain(segment: u16) -> Option<DmaDomain> {
    let provider = *PCI_DMA_DOMAIN_PROVIDER.lock();
    provider.and_then(|f| f(segment))
}

/// Register a callback invoked when a USB device is removed.
pub fn set_usb_removed_hook(hook: UsbRemovedFn) {
    *USB_REMOVED_HOOK.lock() = Some(hook);
}

/// Notify the embedding firmware that a USB device was removed.
pub fn notify_usb_removed(controller: usize, address: u8, attachment_id: NonZeroU64) {
    let hook = *USB_REMOVED_HOOK.lock();
    if let Some(f) = hook {
        f(controller, address, attachment_id);
    }
}

/// Configure whether hot-plug capable SATA ports are treated as internal.
pub fn set_internal_hot_plug_sata(enabled: bool) {
    INTERNAL_HOT_PLUG_SATA.store(enabled, Ordering::Relaxed);
}

/// Return whether hot-plug capable SATA ports are treated as internal.
pub fn internal_hot_plug_sata() -> bool {
    INTERNAL_HOT_PLUG_SATA.load(Ordering::Relaxed)
}
