//! Shared hardware drivers.
//!
//! # Driver Model
//!
//! PCI-based drivers implement the `pci::driver::PciDriver` trait with lifecycle
//! methods (`probe`, `init`, `shutdown`). During PCI enumeration, the driver
//! registry automatically binds matching drivers to discovered devices.
//!
//! Platform drivers (serial, keyboard) are initialized directly from
//! platform-provided hardware information.
//!
//! # Storage Abstraction
//!
//! The `block` module defines the `BlockDevice` trait. The `storage` module
//! identifies every disk by a `StorageId`, enumerates them with
//! `storage::devices()` and lends one out as `&mut dyn BlockDevice` through
//! `storage::with_disk()`.

pub mod ahci;

// ---------------------------------------------------------------------------
// Generic Controller Registry
// ---------------------------------------------------------------------------

use alloc::vec::Vec;
use spin::Mutex;

/// Registry-owned handle to one controller allocation.
///
/// # Safety
///
/// The wrapped pointer must remain valid for the firmware lifetime (or until
/// [`ControllerRegistry::drain_and_free`] runs after hardware shutdown).
/// All access must be serialized through the parent `ControllerRegistry` mutex.
/// Firmware is single-threaded, so this is trivially satisfied.
struct ControllerPtr<T>(core::ptr::NonNull<T>);

// SAFETY: ownership may cross the mutex boundary only when the controller type
// itself explicitly satisfies `Send`.
unsafe impl<T: Send> Send for ControllerPtr<T> {}

/// Why [`ControllerRegistry::register`] could not keep a controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterError {
    /// No pages were left for the controller structure.
    OutOfPages,
    /// The heap could not grow the controller list.
    OutOfHeap,
}

impl core::fmt::Display for RegisterError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RegisterError::OutOfPages => write!(f, "out of pages for the controller"),
            RegisterError::OutOfHeap => write!(f, "out of heap for the controller list"),
        }
    }
}

/// Generic registry for PCI-based hardware controllers.
///
/// Encapsulates the common pattern of:
/// 1. Allocating controller structs via the registered page allocator
/// 2. Storing owned allocation handles in a `Mutex<Vec>`
/// 3. Providing lock-scoped controller access by index
///
/// The list grows from the boot-time heap, so a board has as many
/// controllers as it has memory for; there is no per-driver cap. Controllers
/// are indexed by registration order and never removed during boot, so an
/// index stays valid for the boot phase.
///
/// Both the list and the controller pages are boot-time memory: only boot-time
/// code and OS-handoff DMA quiesce (which runs before the OS owns that memory)
/// may touch them. Runtime services never do.
pub struct ControllerRegistry<T> {
    controllers: Mutex<Vec<ControllerPtr<T>>>,
    name: &'static str,
}

impl<T> ControllerRegistry<T> {
    /// Create a new empty registry.
    pub const fn new(name: &'static str) -> Self {
        Self {
            controllers: Mutex::new(Vec::new()),
            name,
        }
    }

    /// Register a newly-initialized controller.
    ///
    /// Allocates pages for the controller struct, moves it there, and stores
    /// the pointer.
    ///
    /// # Errors
    ///
    /// Fails only when memory runs out: [`RegisterError::OutOfPages`] for the
    /// controller pages, [`RegisterError::OutOfHeap`] for the list entry. On
    /// either failure, `discard` takes ownership outside the registry lock and
    /// must stop further DMA before releasing any controller-owned buffers.
    pub fn register(&self, controller: T, discard: impl FnOnce(T)) -> Result<(), RegisterError> {
        // Grow the list first, so a full heap never strands controller pages.
        let mut controllers = self.controllers.lock();
        if controllers.try_reserve(1).is_err() {
            drop(controllers);
            discard(controller);
            return Err(RegisterError::OutOfHeap);
        }

        const { assert!(core::mem::align_of::<T>() <= 4096) };
        let size = core::mem::size_of::<T>();
        let pages = size.div_ceil(4096).max(1);
        log::debug!(
            "{}: Allocating {} pages ({} bytes) for controller",
            self.name,
            pages,
            size
        );

        let Some(mem) = crate::dma::allocate_pages(pages as u64) else {
            drop(controllers);
            discard(controller);
            return Err(RegisterError::OutOfPages);
        };
        // SAFETY: the page allocator returned a nonempty mutable slice.
        let controller_box =
            unsafe { core::ptr::NonNull::new_unchecked(mem.as_mut_ptr().cast::<T>()) };
        // SAFETY: we just allocated `pages` pages (>= size_of::<T>() bytes),
        // so `controller_box` is valid, page-aligned, and non-overlapping.
        unsafe {
            controller_box.as_ptr().write(controller);
        }

        // Capacity was reserved above, so this cannot reallocate or fail.
        controllers.push(ControllerPtr(controller_box));
        Ok(())
    }

    /// Mutably access one controller while retaining the registry lock.
    pub fn with_mut<R>(&self, index: usize, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        let mut controllers = self.controllers.lock();
        let controller = controllers.get_mut(index)?;
        // SAFETY: registration creates one allocation per entry and the mutex
        // retains exclusive access for the complete closure invocation.
        Some(f(unsafe { controller.0.as_mut() }))
    }

    /// Mutably visit every registered controller under one registry lock.
    pub fn for_each_mut(&self, mut f: impl FnMut(&mut T)) {
        let mut controllers = self.controllers.lock();
        for controller in controllers.iter_mut() {
            // SAFETY: each entry owns a distinct allocation and the mutex is held.
            f(unsafe { controller.0.as_mut() });
        }
    }

    /// Number of registered controllers.
    pub fn count(&self) -> usize {
        self.controllers.lock().len()
    }

    /// Drop all registered controllers and release their backing pages.
    ///
    /// # Safety
    ///
    /// All controllers must have been shut down. Neither hardware nor firmware
    /// may continue accessing a controller or its buffers after it is dropped.
    pub unsafe fn drain_and_free(&mut self) {
        let pages = core::mem::size_of::<T>().div_ceil(4096).max(1) as u64;
        for ControllerPtr(ptr) in self.controllers.get_mut().drain(..) {
            // SAFETY: each entry uniquely owns an initialized `T` on `pages`
            // pages, and the caller guarantees that the hardware is stopped.
            unsafe {
                ptr.as_ptr().drop_in_place();
                crate::dma::free_pages_raw(ptr.as_ptr() as u64, pages);
            }
        }
    }

    /// Log the controller count during shutdown / handoff.
    pub fn shutdown_log(&self) {
        let controllers = self.controllers.lock();
        if !controllers.is_empty() {
            log::info!(
                "{}: {} controllers ready for OS handoff",
                self.name,
                controllers.len()
            );
        }
    }
}

pub mod block;
pub mod hid_descriptor;
pub mod hid_report;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod i8042;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub mod keyboard;
pub mod keyboard_common;
pub mod mmio;
#[cfg(all(feature = "ui", any(target_arch = "x86", target_arch = "x86_64")))]
pub mod mouse;
#[cfg(feature = "net")]
pub mod net;
pub mod nvme;
pub mod pci;
#[cfg(feature = "ui")]
pub mod pointer;
pub mod sdhci;
pub mod serial;
pub mod serial_regs;
pub mod storage;
pub mod usb;
#[cfg(feature = "virtio")]
pub mod virtio;

/// Stop DMA from shared firmware drivers before transferring control to an
/// operating system.
///
/// Driver shutdown handles controller-specific teardown (including MMIO-bound
/// USB and SDHCI/eMMC controllers). Clearing PCI bus mastering afterwards is
/// the final safety net for devices without complete shutdown coverage or for
/// controllers that failed to quiesce cleanly.
///
/// Embedding firmware with platform-owned DMA engines should quiesce those
/// before calling this function.
pub fn quiesce_dma_for_os_handoff() {
    pci::shutdown_drivers();
    // Stop MMIO-bound USB controllers too (no-op if PCI shutdown already ran).
    if usb::controller_count() > 0 {
        usb::shutdown();
    }
    // PCI-bound SDHCI controllers are quiesced by SdhciPciDriver::shutdown();
    // quiesce platform MMIO-bound eMMC controllers here. Unlike PCI devices,
    // platform MMIO controllers have no PCI bus-mastering safety net.
    if let Err(error) = sdhci::shutdown_mmio() {
        log::error!(
            "OS handoff: MMIO SDHCI quiesce incomplete ({:?}); interrupts, clocks, bus power, and DMA enable were cleared, but RESET_ALL did not complete",
            error,
        );
    }
    pci::disable_all_bus_mastering_for_handoff();
}
