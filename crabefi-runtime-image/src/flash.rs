//! The platform's flash, linked into the image.
//!
//! A platform that can write its flash while an OS runs implements
//! [`PlatformFlash`] and names it in [`platform_flash!`](crate::platform_flash)
//! in the program it builds around this library. The image then keeps the
//! variables there, from boot until the machine is off.
//!
//! The implementation only moves bytes. What may be written, and in which
//! format, is decided here, the same for every platform.
//!
//! The calls are resolved at link time, like those of a global allocator: the
//! image gets no function pointers that SetVirtualAddressMap had to convert,
//! and the audits can follow every call.

use core::cell::UnsafeCell;

pub use crabefi_efi_types::varstore::log::Media;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlashError;

/// Device memory from the `external_ranges` of the platform's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub physical: u64,
    /// Where it is mapped now.
    pub address: u64,
    pub len: u64,
}

/// Size of the variable store, and of what the flash erases at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub size: u32,
    pub erase_block: u32,
}

/// Flash for variables that works with and without boot services.
///
/// It runs on the stack of the OS, of which UEFI guarantees 8 KiB in all, and
/// must not panic. The build audits check both.
pub trait PlatformFlash: Media<Error = FlashError> + Send {
    /// Whether there is any flash. Without, the linker drops all code for it.
    #[doc(hidden)]
    const EXISTS: bool = true;

    /// Find the store, before the first access. Memory is identity mapped.
    /// After an error the variables are volatile until the next boot.
    fn open(&mut self, ranges: &[Range]) -> Result<Geometry, FlashError>;

    /// The OS is about to map the ranges, and the image itself, elsewhere.
    /// Every later access uses the new addresses, so keep no reference or other
    /// address across this call. Physical addresses stay valid for firmware.
    fn relocate(&mut self, ranges: &[Range]);
}

/// Holds the platform's flash for [`platform_flash!`](crate::platform_flash).
#[doc(hidden)]
pub struct Slot<T>(UnsafeCell<T>);

// SAFETY: `get` hands out one reference at a time, by its contract.
unsafe impl<T: Send> Sync for Slot<T> {}

impl<T> Slot<T> {
    pub const fn new(flash: T) -> Self {
        Self(UnsafeCell::new(flash))
    }

    /// # Safety
    ///
    /// No other reference from this function is alive.
    #[expect(clippy::mut_from_ref, reason = "exclusive by the caller's contract")]
    pub unsafe fn get(&self) -> &mut T {
        // SAFETY: the caller guarantees exclusive access.
        unsafe { &mut *self.0.get() }
    }
}

/// Link flash of type `$flash`, which starts as the constant `$init`, into the
/// image. A program names exactly one; [`NoFlash`] if it has none.
#[macro_export]
macro_rules! platform_flash {
    ($flash:ty, $init:expr) => {
        const _: () = {
            use $crate::flash::{FlashError, Geometry, Media, PlatformFlash, Range, Slot};
            static FLASH: Slot<$flash> = Slot::new($init);
            #[unsafe(no_mangle)]
            static CRABEFI_FLASH_EXISTS: bool = <$flash as PlatformFlash>::EXISTS;

            // Only `Linked` calls these. It exists once, behind the image's
            // operation lock, so each call has the flash to itself.
            #[unsafe(no_mangle)]
            fn crabefi_flash_open(ranges: &[Range]) -> Result<Geometry, FlashError> {
                // SAFETY: see above.
                PlatformFlash::open(unsafe { FLASH.get() }, ranges)
            }
            #[unsafe(no_mangle)]
            fn crabefi_flash_relocate(ranges: &[Range]) {
                // SAFETY: see above.
                PlatformFlash::relocate(unsafe { FLASH.get() }, ranges)
            }
            #[unsafe(no_mangle)]
            fn crabefi_flash_read(offset: u32, buffer: &mut [u8]) -> Result<(), FlashError> {
                // SAFETY: see above.
                Media::read(unsafe { FLASH.get() }, offset, buffer)
            }
            #[unsafe(no_mangle)]
            fn crabefi_flash_program(offset: u32, data: &[u8]) -> Result<(), FlashError> {
                // SAFETY: see above.
                Media::program(unsafe { FLASH.get() }, offset, data)
            }
            #[unsafe(no_mangle)]
            fn crabefi_flash_clear_bits(offset: u32, value: u8) -> Result<(), FlashError> {
                // SAFETY: see above.
                Media::clear_bits(unsafe { FLASH.get() }, offset, value)
            }
            #[unsafe(no_mangle)]
            fn crabefi_flash_erase(offset: u32, len: u32) -> Result<(), FlashError> {
                // SAFETY: see above.
                Media::erase(unsafe { FLASH.get() }, offset, len)
            }
        };
    };
}

pub struct NoFlash;

impl Media for NoFlash {
    type Error = FlashError;

    fn read(&mut self, _: u32, _: &mut [u8]) -> Result<(), FlashError> {
        Err(FlashError)
    }

    fn program(&mut self, _: u32, _: &[u8]) -> Result<(), FlashError> {
        Err(FlashError)
    }

    fn clear_bits(&mut self, _: u32, _: u8) -> Result<(), FlashError> {
        Err(FlashError)
    }

    fn erase(&mut self, _: u32, _: u32) -> Result<(), FlashError> {
        Err(FlashError)
    }
}

impl PlatformFlash for NoFlash {
    const EXISTS: bool = false;

    fn open(&mut self, _: &[Range]) -> Result<Geometry, FlashError> {
        Err(FlashError)
    }

    fn relocate(&mut self, _: &[Range]) {}
}

#[cfg(test)]
crate::platform_flash!(NoFlash, NoFlash);

// Defined by `platform_flash!` with these signatures.
unsafe extern "Rust" {
    static CRABEFI_FLASH_EXISTS: bool;
    fn crabefi_flash_open(ranges: &[Range]) -> Result<Geometry, FlashError>;
    fn crabefi_flash_relocate(ranges: &[Range]);
    fn crabefi_flash_read(offset: u32, buffer: &mut [u8]) -> Result<(), FlashError>;
    fn crabefi_flash_program(offset: u32, data: &[u8]) -> Result<(), FlashError>;
    fn crabefi_flash_clear_bits(offset: u32, value: u8) -> Result<(), FlashError>;
    fn crabefi_flash_erase(offset: u32, len: u32) -> Result<(), FlashError>;
}

/// Whether the image was linked with flash. Known when it is linked.
pub(crate) fn exists() -> bool {
    // SAFETY: `platform_flash!` defines it, and nothing changes it.
    unsafe { CRABEFI_FLASH_EXISTS }
}

/// The flash the image was linked with. Who has it may access the flash.
pub(crate) struct Linked(());

impl Linked {
    /// # Safety
    ///
    /// No other `Linked` exists, and this one stays behind the operation lock.
    pub(crate) unsafe fn open(ranges: &[Range]) -> Result<(Self, Geometry), FlashError> {
        // SAFETY: nothing else accesses the flash, by the caller's contract.
        unsafe { crabefi_flash_open(ranges) }.map(|geometry| (Self(()), geometry))
    }

    pub(crate) fn relocate(&mut self, ranges: &[Range]) {
        // SAFETY: `self` is the only way to the flash.
        unsafe { crabefi_flash_relocate(ranges) }
    }
}

impl Media for Linked {
    type Error = FlashError;

    fn read(&mut self, offset: u32, buffer: &mut [u8]) -> Result<(), FlashError> {
        // SAFETY: as in `relocate`.
        unsafe { crabefi_flash_read(offset, buffer) }
    }

    fn program(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        // SAFETY: as in `relocate`.
        unsafe { crabefi_flash_program(offset, data) }
    }

    fn clear_bits(&mut self, offset: u32, value: u8) -> Result<(), FlashError> {
        // SAFETY: as in `relocate`.
        unsafe { crabefi_flash_clear_bits(offset, value) }
    }

    fn erase(&mut self, offset: u32, len: u32) -> Result<(), FlashError> {
        // SAFETY: as in `relocate`.
        unsafe { crabefi_flash_erase(offset, len) }
    }
}
