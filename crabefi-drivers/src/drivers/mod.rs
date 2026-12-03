//! Shared hardware drivers.

pub mod ahci;

use alloc::vec::Vec;
use spin::Mutex;

struct ControllerPtr<T>(core::ptr::NonNull<T>);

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
    pub fn register(&self, controller: T, discard: impl FnOnce(T)) -> Result<(), RegisterError> {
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
        let controller_box =
            unsafe { core::ptr::NonNull::new_unchecked(mem.as_mut_ptr().cast::<T>()) };
        unsafe {
            controller_box.as_ptr().write(controller);
        }

        controllers.push(ControllerPtr(controller_box));
        Ok(())
    }

    /// Mutably access one controller while retaining the registry lock.
    pub fn with_mut<R>(&self, index: usize, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        let mut controllers = self.controllers.lock();
        let controller = controllers.get_mut(index)?;
        Some(f(unsafe { controller.0.as_mut() }))
    }

    /// Mutably visit every registered controller under one registry lock.
    pub fn for_each_mut(&self, mut f: impl FnMut(&mut T)) {
        let mut controllers = self.controllers.lock();
        for controller in controllers.iter_mut() {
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
#[cfg(target_arch = "x86_64")]
mod i8042;
#[cfg(target_arch = "x86_64")]
pub mod keyboard;
pub mod keyboard_common;
pub mod mmio;
#[cfg(all(feature = "ui", target_arch = "x86_64"))]
pub mod mouse;
pub mod nvme;
pub mod pci;
#[cfg(feature = "ui")]
pub mod pointer;
pub mod sdhci;
pub mod serial;
pub mod serial_regs;
pub mod storage;
pub mod usb;
