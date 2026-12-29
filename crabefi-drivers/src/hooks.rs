use core::num::NonZeroU64;
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;

use crate::dma::DmaDomain;

type PciDmaDomainFn = fn(u16) -> Option<DmaDomain>;
type UsbRemovedFn = fn(usize, u8, NonZeroU64);

static PCI_DMA_DOMAIN_PROVIDER: Mutex<Option<PciDmaDomainFn>> = Mutex::new(None);
static USB_REMOVED_HOOK: Mutex<Option<UsbRemovedFn>> = Mutex::new(None);
static INTERNAL_HOT_PLUG_SATA: AtomicBool = AtomicBool::new(false);

pub fn set_pci_dma_domain_provider(provider: PciDmaDomainFn) {
    *PCI_DMA_DOMAIN_PROVIDER.lock() = Some(provider);
}

pub fn pci_dma_domain(segment: u16) -> Option<DmaDomain> {
    let provider = *PCI_DMA_DOMAIN_PROVIDER.lock();
    provider.and_then(|f| f(segment))
}

pub fn set_usb_removed_hook(hook: UsbRemovedFn) {
    *USB_REMOVED_HOOK.lock() = Some(hook);
}

pub fn notify_usb_removed(controller: usize, address: u8, attachment_id: NonZeroU64) {
    let hook = *USB_REMOVED_HOOK.lock();
    if let Some(f) = hook {
        f(controller, address, attachment_id);
    }
}

pub fn set_internal_hot_plug_sata(enabled: bool) {
    INTERNAL_HOT_PLUG_SATA.store(enabled, Ordering::Relaxed);
}

pub fn internal_hot_plug_sata() -> bool {
    INTERNAL_HOT_PLUG_SATA.load(Ordering::Relaxed)
}
