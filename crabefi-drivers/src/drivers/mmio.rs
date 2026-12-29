use core::ptr::NonNull;
use tock_registers::interfaces::{Readable, Writeable};
use tock_registers::registers::{ReadOnly, WriteOnly};

use crabefi_bounds::mmio::{checked_access, checked_region};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MmioError {
    NullBase,
    EmptyOrWrapping {
        base: u64,
        size: usize,
    },
    OutOfBounds {
        offset: u64,
        size: usize,
        region_size: usize,
    },
    Overflow,
}

impl core::fmt::Display for MmioError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MmioError::NullBase => write!(f, "MMIO base address cannot be null"),
            MmioError::EmptyOrWrapping { base, size } => write!(
                f,
                "MMIO region must be nonempty and non-wrapping: base={base:#x}, size={size:#x}"
            ),
            MmioError::OutOfBounds {
                offset,
                size,
                region_size,
            } => write!(
                f,
                "MMIO subregion out of bounds: offset={offset:#x}, size={size:#x}, region_size={region_size:#x}"
            ),
            MmioError::Overflow => write!(f, "MMIO subregion address overflow"),
        }
    }
}

#[derive(Clone, Copy)]
pub struct MmioRegion {
    base: NonNull<u8>,
    size: usize,
}

// SAFETY: MmioRegion only contains a pointer to hardware MMIO space.
// The MMIO region is mapped at initialization and remains valid for the
// firmware's lifetime. Register accesses are inherently single-threaded
// per-device (each device has its own MMIO space).
unsafe impl Send for MmioRegion {}
unsafe impl Sync for MmioRegion {}

impl MmioRegion {
    /// # Safety
    ///
    /// The caller must ensure:
    /// - `base` is a valid physical address mapped for MMIO access
    /// - The region `[base, base + size)` is valid for the device
    /// - The region remains valid for the lifetime of this struct
    pub unsafe fn try_new(base: u64, size: usize) -> Result<Self, MmioError> {
        #[cfg(target_pointer_width = "32")]
        if base
            .checked_add(size as u64)
            .is_none_or(|end| end > 1u64 << 32)
        {
            return Err(MmioError::EmptyOrWrapping { base, size });
        }
        let Some(ptr) = NonNull::new(base as *mut u8) else {
            return Err(MmioError::NullBase);
        };
        if checked_region(base, size).is_none() {
            return Err(MmioError::EmptyOrWrapping { base, size });
        }
        Ok(Self { base: ptr, size })
    }

    /// # Safety
    ///
    /// The caller must ensure:
    /// - `base` is a valid physical address mapped for MMIO access
    /// - The region `[base, base + size)` is valid for the device
    /// - The region remains valid for the lifetime of this struct
    pub unsafe fn new(base: u64, size: usize) -> Self {
        // SAFETY: validated by try_new; panic message preserves the old text
        // so existing serial-log triage keeps working.
        unsafe { Self::try_new(base, size).expect("MMIO region must be nonempty and non-wrapping") }
    }

    #[inline]
    pub fn base(&self) -> u64 {
        self.base.as_ptr() as u64
    }

    pub fn try_subregion(&self, offset: u64, size: usize) -> Result<Self, MmioError> {
        let Some(offset) = checked_access(self.base(), self.size, offset, size, 1) else {
            return Err(MmioError::OutOfBounds {
                offset,
                size,
                region_size: self.size,
            });
        };
        let Some(base) = self.base().checked_add(offset as u64) else {
            return Err(MmioError::Overflow);
        };
        // SAFETY: the checked subrange is contained in the caller-validated region.
        unsafe { Self::try_new(base, size) }
    }

    #[inline]
    pub fn subregion(&self, offset: u64, size: usize) -> Self {
        self.try_subregion(offset, size).unwrap_or_else(|_| {
            panic!(
                "MMIO subregion out of bounds: offset={offset:#x}, size={size:#x}, region_size={:#x}",
                self.size
            )
        })
    }

    #[inline]
    fn check_access(&self, offset: u64, width: usize, alignment: usize) -> usize {
        checked_access(self.base(), self.size, offset, width, alignment).unwrap_or_else(|| {
            panic!(
                "invalid MMIO access: offset={:#x}, width={}, alignment={}, region_size={:#x}",
                offset, width, alignment, self.size
            )
        })
    }

    #[inline]
    pub fn read8(&self, offset: u64) -> u8 {
        let offset = self.check_access(offset, 1, 1);
        let reg = unsafe { &*(self.base.as_ptr().add(offset) as *const ReadOnly<u8>) };
        reg.get()
    }

    #[inline]
    pub fn write8(&self, offset: u64, value: u8) {
        let offset = self.check_access(offset, 1, 1);
        let reg = unsafe { &*(self.base.as_ptr().add(offset) as *const WriteOnly<u8>) };
        reg.set(value);
    }

    #[inline]
    pub fn read16(&self, offset: u64) -> u16 {
        let offset = self.check_access(offset, 2, 2);
        let reg = unsafe { &*(self.base.as_ptr().add(offset) as *const ReadOnly<u16>) };
        reg.get()
    }

    #[inline]
    pub fn write16(&self, offset: u64, value: u16) {
        let offset = self.check_access(offset, 2, 2);
        let reg = unsafe { &*(self.base.as_ptr().add(offset) as *const WriteOnly<u16>) };
        reg.set(value);
    }

    #[inline]
    pub fn read32(&self, offset: u64) -> u32 {
        let offset = self.check_access(offset, 4, 4);
        let reg = unsafe { &*(self.base.as_ptr().add(offset) as *const ReadOnly<u32>) };
        reg.get()
    }

    #[inline]
    pub fn write32(&self, offset: u64, value: u32) {
        let offset = self.check_access(offset, 4, 4);
        let reg = unsafe { &*(self.base.as_ptr().add(offset) as *const WriteOnly<u32>) };
        reg.set(value);
    }

    #[inline]
    pub fn write64(&self, offset: u64, value: u64) {
        let offset = self.check_access(offset, 8, 8);
        let reg = unsafe { &*(self.base.as_ptr().add(offset) as *const WriteOnly<u64>) };
        reg.set(value);
    }

    /// Issues one 8-bit read per byte in ascending address order, so devices
    /// that expose a buffer as byte registers see the same sequence as a
    /// hand-written byte loop. This is not a FIFO read: every byte comes from
    /// a different offset.
    pub fn read_bytes(&self, offset: u64, out: &mut [u8]) {
        if out.is_empty() {
            return;
        }
        let start = self.check_access(offset, out.len(), 1);
        for (index, byte) in out.iter_mut().enumerate() {
            // SAFETY: `start..start + out.len()` was bounds-checked above.
            let reg = unsafe { &*(self.base.as_ptr().add(start + index) as *const ReadOnly<u8>) };
            *byte = reg.get();
        }
    }

    pub fn write_bytes(&self, offset: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let start = self.check_access(offset, data.len(), 1);
        for (index, byte) in data.iter().enumerate() {
            // SAFETY: `start..start + data.len()` was bounds-checked above.
            let reg = unsafe { &*(self.base.as_ptr().add(start + index) as *const WriteOnly<u8>) };
            reg.set(*byte);
        }
    }
}

impl core::fmt::Debug for MmioRegion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MmioRegion")
            .field("base", &format_args!("{:#x}", self.base()))
            .field("size", &format_args!("{:#x}", self.size))
            .finish()
    }
}
