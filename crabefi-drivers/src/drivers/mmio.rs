use core::ptr::NonNull;
use tock_registers::{Address, BusRead, BusWrite, Span};

use crabefi_bounds::mmio::{checked_access, checked_region};

/// The memory bus of this target, for `register_map!`.
#[cfg(target_pointer_width = "32")]
pub use tock_registers::Mmio32 as Mmio;
#[cfg(target_pointer_width = "64")]
pub use tock_registers::Mmio64 as Mmio;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MmioError {
    NullBase,
    Misaligned {
        base: u64,
    },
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
            MmioError::Misaligned { base } => {
                write!(f, "MMIO base {base:#x} is not 4-byte aligned")
            }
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

    /// The register block `R` at physical address `base`.
    ///
    /// # Safety
    ///
    /// As for [`Self::try_new`] and [`Self::registers`].
    pub unsafe fn map<R: Span<Address = Mmio>>(base: u64) -> Result<R, MmioError> {
        if !base.is_multiple_of(4) {
            return Err(MmioError::Misaligned { base });
        }
        // SAFETY: the caller guarantees the mapping and the layout.
        unsafe { Ok(Self::try_new(base, R::SIZE)?.registers(0)) }
    }

    /// The register block `R` at `offset`, which must lie in this region and
    /// be 4-byte aligned.
    ///
    /// # Safety
    ///
    /// - The device must have the registers `R` describes at `offset`, and
    ///   they must stay mapped while the handle or a copy of it is in use.
    /// - If `R` has 64-bit registers, they must be 8-byte aligned.
    /// - Handles are copies of one address: the caller must keep accesses
    ///   through them from racing.
    #[inline]
    pub unsafe fn registers<R: Span<Address = Mmio>>(&self, offset: u64) -> R {
        let offset = self.check_access(offset, R::SIZE, 4);
        // SAFETY: the block lies in this mapped region; the caller guarantees
        // its layout.
        unsafe { R::with_addr(self.address(offset)) }
    }

    /// `offset` must have been checked.
    #[inline]
    fn address(&self, offset: usize) -> Mmio {
        // SAFETY: the callers' checks keep `offset` inside the region.
        unsafe { Mmio::new(self.base.cast()).byte_add(offset) }
    }

    #[inline]
    fn read<T>(&self, offset: u64) -> T
    where
        Mmio: BusRead<T>,
    {
        let offset = self.check_access(offset, size_of::<T>(), size_of::<T>());
        // SAFETY: an aligned access inside the mapped region.
        unsafe { self.address(offset).read() }
    }

    #[inline]
    fn write<T>(&self, offset: u64, value: T)
    where
        Mmio: BusWrite<T>,
    {
        let offset = self.check_access(offset, size_of::<T>(), size_of::<T>());
        // SAFETY: an aligned access inside the mapped region.
        unsafe { self.address(offset).write(value) }
    }

    #[inline]
    pub fn read8(&self, offset: u64) -> u8 {
        self.read(offset)
    }

    #[inline]
    pub fn write8(&self, offset: u64, value: u8) {
        self.write(offset, value);
    }

    #[inline]
    pub fn read16(&self, offset: u64) -> u16 {
        self.read(offset)
    }

    #[inline]
    pub fn write16(&self, offset: u64, value: u16) {
        self.write(offset, value);
    }

    #[inline]
    pub fn read32(&self, offset: u64) -> u32 {
        self.read(offset)
    }

    #[inline]
    pub fn write32(&self, offset: u64, value: u32) {
        self.write(offset, value);
    }

    #[inline]
    pub fn write64(&self, offset: u64, value: u64) {
        self.write(offset, value);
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
            *byte = unsafe { self.address(start + index).read() };
        }
    }

    pub fn write_bytes(&self, offset: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let start = self.check_access(offset, data.len(), 1);
        for (index, byte) in data.iter().enumerate() {
            // SAFETY: `start..start + data.len()` was bounds-checked above.
            unsafe { self.address(start + index).write(*byte) };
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
