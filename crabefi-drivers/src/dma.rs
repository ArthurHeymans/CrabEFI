//! Mask-aware DMA buffers with explicit translation, ownership synchronization,
//! and a pluggable firmware [`PageAllocator`] backend.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Range, RangeInclusive};

use crabefi_bounds::dma::{
    align_sync_prefix, allocation_fits_mask, checked_subrange, is_cache_aligned_subrange,
    pages_for_len, translate_dma_range,
};
use spin::Mutex;
use zerocopy::{FromBytes, IntoBytes};

use crate::arch::{DmaCacheOperation, DmaSyncError};

/// Standard 4 KiB page size in bytes.
pub const PAGE_SIZE: u64 = 4096;

/// Standard 4 KiB page size as `usize`.
pub const PAGE_SIZE_USIZE: usize = 4096;

/// Firmware-provided physical page allocator backing DMA buffers and controller
/// structures.
///
/// - **CrabEFI** backs this with UEFI `BootServicesData` pages (reclaimed after
///   `ExitBootServices`).
/// - **crabios** backs this with E820-reserved memory (kept alive across
///   `INT 19h` so real-mode BIOS callers can keep using the drivers).
///
/// # Safety
///
/// Every successful allocation must return nonzero, identity-mapped, writable
/// RAM in a single allocation, meeting the requested size, alignment and
/// address bounds. The pages need not be initialized. They must be exclusive
/// to the caller and remain mapped and reserved until released or until the
/// firmware hands ownership to the OS (after all CPU accesses and DMA stop).
pub unsafe trait PageAllocator: Sync {
    /// Allocate `pages` contiguous 4 KiB-aligned pages with every byte at or
    /// below `max_address`.
    fn allocate_pages(&self, pages: u64, max_address: u64) -> Option<u64>;

    /// Allocate `pages` contiguous pages inside `range` with alignment `align`.
    fn allocate_pages_in_range(
        &self,
        pages: u64,
        range: RangeInclusive<u64>,
        align: u64,
    ) -> Option<u64>;

    /// Release `pages` pages previously returned by this allocator.
    ///
    /// # Safety
    ///
    /// The caller must own this exact live allocation and have ended all CPU
    /// accesses and DMA to it before releasing it.
    unsafe fn free_pages(&self, address: u64, pages: u64) -> bool;
}

static PAGE_ALLOCATOR: Mutex<Option<&'static dyn PageAllocator>> = Mutex::new(None);

/// Register the global [`PageAllocator`] used by [`DmaBuffer`] and drivers.
///
/// Returns `false` if an allocator is already registered. Registration is
/// permanent because controllers retain raw DMA addresses, not allocator handles.
#[must_use]
pub fn set_page_allocator(allocator: &'static dyn PageAllocator) -> bool {
    let mut slot = PAGE_ALLOCATOR.lock();
    if slot.is_some() {
        return false;
    }
    *slot = Some(allocator);
    true
}

fn with_allocator<R>(f: impl FnOnce(&'static dyn PageAllocator) -> R) -> Option<R> {
    let alloc = *PAGE_ALLOCATOR.lock();
    alloc.map(f)
}

/// Allocate `num_pages` contiguous 4 KiB pages anywhere in memory.
pub fn allocate_pages(num_pages: u64) -> Option<&'static mut [u8]> {
    allocate_pages_max(num_pages, u64::MAX)
}

/// Allocate `num_pages` contiguous 4 KiB pages below 4 GiB.
pub fn allocate_pages_below_4g(num_pages: u64) -> Option<&'static mut [u8]> {
    allocate_pages_max(num_pages, u32::MAX as u64)
}

/// Allocate `num_pages` contiguous 4 KiB pages at or below `max_address`.
pub fn allocate_pages_max(num_pages: u64, max_address: u64) -> Option<&'static mut [u8]> {
    let size = allocation_len(num_pages)?;
    let addr = with_allocator(|a| a.allocate_pages(num_pages, max_address))??;
    let ptr = addr as *mut u8;
    // SAFETY: the allocator returned exclusive, writable memory. Initialize it
    // before lending it as a byte slice.
    Some(unsafe {
        ptr.write_bytes(0, size);
        core::slice::from_raw_parts_mut(ptr, size)
    })
}

/// Free `num_pages` pages at `address` previously returned by the page allocator.
///
/// # Safety
///
/// The caller must own the exact live allocation from this allocator. No Rust
/// references to the pages may remain in use, and CPU and DMA access must stop
/// before the call. The pages must not be used afterwards.
pub unsafe fn free_pages_raw(address: u64, num_pages: u64) -> bool {
    // SAFETY: the caller guarantees ownership and that all access has ended.
    with_allocator(|a| unsafe { a.free_pages(address, num_pages) }).unwrap_or(false)
}

fn allocation_len(pages: u64) -> Option<usize> {
    let len = usize::try_from(pages.checked_mul(PAGE_SIZE)?).ok()?;
    (len != 0 && len <= isize::MAX as usize).then_some(len)
}

/// Inclusive highest address visible to a DMA-capable device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaMask(u64);

impl DmaMask {
    /// A 32-bit DMA address mask.
    pub const fn bits32() -> Self {
        Self(u32::MAX as u64)
    }

    /// A 48-bit DMA address mask.
    pub const fn bits48() -> Self {
        Self((1u64 << 48) - 1)
    }

    /// A full 64-bit DMA address mask.
    pub const fn bits64() -> Self {
        Self(u64::MAX)
    }

    /// Construct a mask from its inclusive highest visible address.
    pub const fn from_max_address(max_address: u64) -> Self {
        Self(max_address)
    }

    /// Return the inclusive highest visible address.
    pub const fn max_address(self) -> u64 {
        self.0
    }
}

/// Whether CPU caches are coherent with a DMA-capable device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaCoherency {
    /// Hardware maintains CPU/device cache coherency.
    Coherent,
    /// Software cache maintenance is required at ownership transitions.
    NonCoherent,
}

/// One contiguous CPU-to-device DMA translation window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaDomain {
    /// First CPU physical address in the window.
    pub cpu_base: u64,
    /// Device-visible address corresponding to `cpu_base`.
    pub device_base: u64,
    /// Window size in bytes.
    pub size: u64,
    /// Cache ownership model for devices in this domain.
    pub coherency: DmaCoherency,
}

impl DmaDomain {
    fn cpu_end(self) -> Option<u64> {
        self.cpu_base.checked_add(self.size)
    }

    fn device_address(self, cpu_address: u64, byte_len: u64) -> Option<u64> {
        translate_dma_range(
            cpu_address,
            byte_len,
            self.cpu_base,
            self.device_base,
            self.size,
        )
    }
}

/// Direction of data movement relative to the CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaDirection {
    /// The device reads data produced by the CPU.
    ToDevice,
    /// The device writes data consumed by the CPU.
    FromDevice,
    /// Both CPU and device may produce data.
    Bidirectional,
}

/// DMA buffer allocation or synchronization failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaError {
    /// A zero-sized, overflowing, or out-of-bounds request was supplied.
    InvalidRange,
    /// No allocation fitting the device mask was available.
    OutOfResources,
    /// Non-coherent cache maintenance is unavailable on this architecture.
    UnsupportedCoherency,
}

impl From<DmaSyncError> for DmaError {
    fn from(error: DmaSyncError) -> Self {
        match error {
            DmaSyncError::Unsupported => Self::UnsupportedCoherency,
            DmaSyncError::InvalidRange => Self::InvalidRange,
        }
    }
}

/// Exclusively owned, page-backed identity-DMA allocation.
///
/// The buffer is `Send` but not `Sync`: [`cells`](Self::cells) hands out
/// interior-mutable views from `&self`, so two threads sharing a buffer could
/// race. Byte slices need `&mut self` so they cannot overlap a live cell.
pub struct DmaBuffer {
    address: u64,
    device_address: u64,
    byte_len: usize,
    pages: u64,
    coherency: DmaCoherency,
    _not_sync: PhantomData<core::cell::Cell<()>>,
}

impl DmaBuffer {
    /// Allocate a zeroed DMA buffer whose entire page allocation fits `mask`.
    pub fn allocate(
        byte_len: usize,
        mask: DmaMask,
        coherency: DmaCoherency,
    ) -> Result<Self, DmaError> {
        let pages = pages_for_len(byte_len, PAGE_SIZE).ok_or(DmaError::InvalidRange)?;
        let allocation_len = allocation_len(pages).ok_or(DmaError::InvalidRange)?;
        let address = with_allocator(|a| a.allocate_pages(pages, mask.max_address()))
            .flatten()
            .ok_or(DmaError::OutOfResources)?;
        let buffer = Self {
            address,
            device_address: address,
            byte_len,
            pages,
            coherency,
            _not_sync: PhantomData,
        };
        if !allocation_fits_mask(address, pages, PAGE_SIZE, mask.max_address()) {
            return Err(DmaError::OutOfResources);
        }

        // SAFETY: the page allocator returned exclusive identity-mapped memory
        // covering `allocation_len` bytes, retained by `buffer` until Drop.
        unsafe { core::ptr::write_bytes(address as *mut u8, 0, allocation_len) };
        Ok(buffer)
    }

    /// Allocate inside an explicitly described DMA translation window.
    pub fn allocate_in_domain(
        byte_len: usize,
        mask: DmaMask,
        domain: DmaDomain,
    ) -> Result<Self, DmaError> {
        let pages = pages_for_len(byte_len, PAGE_SIZE).ok_or(DmaError::InvalidRange)?;
        let allocation_len = allocation_len(pages).ok_or(DmaError::InvalidRange)?;
        let cpu_end = domain.cpu_end().ok_or(DmaError::InvalidRange)?;
        let device_mask_offset = mask
            .max_address()
            .checked_sub(domain.device_base)
            .ok_or(DmaError::OutOfResources)?;
        let device_limited_cpu_last = domain.cpu_base.saturating_add(device_mask_offset);
        let max_address = cpu_end.saturating_sub(1).min(device_limited_cpu_last);
        let address = with_allocator(|a| {
            a.allocate_pages_in_range(pages, domain.cpu_base..=max_address, PAGE_SIZE)
        })
        .flatten()
        .ok_or(DmaError::OutOfResources)?;
        let mut buffer = Self {
            address,
            device_address: 0,
            byte_len,
            pages,
            coherency: domain.coherency,
            _not_sync: PhantomData,
        };
        let device_address = domain
            .device_address(address, allocation_len as u64)
            .ok_or(DmaError::OutOfResources)?;
        if !allocation_fits_mask(device_address, pages, PAGE_SIZE, mask.max_address()) {
            return Err(DmaError::OutOfResources);
        }
        buffer.device_address = device_address;
        // SAFETY: the allocator returned an exclusive CPU mapping covering the
        // complete page-rounded allocation retained by `buffer` until Drop.
        unsafe { core::ptr::write_bytes(address as *mut u8, 0, allocation_len) };
        Ok(buffer)
    }

    /// Return the CPU physical address of the owned allocation.
    pub const fn cpu_address(&self) -> u64 {
        self.address
    }

    /// Return the device-visible address after domain translation.
    pub const fn dma_address(&self) -> u64 {
        self.device_address
    }

    /// Return the requested byte length (excluding page-rounding padding).
    pub const fn len(&self) -> usize {
        self.byte_len
    }

    /// Return whether the requested length is zero (always false for a buffer).
    pub const fn is_empty(&self) -> bool {
        self.byte_len == 0
    }

    /// Borrow the requested DMA bytes.
    ///
    /// Takes `&mut self` so no [`DmaCell`] from [`cells`](Self::cells) can
    /// change the bytes while the slice lives.
    pub fn as_slice(&mut self) -> &[u8] {
        // SAFETY: DmaBuffer uniquely owns at least `byte_len` bytes at address,
        // and `&mut self` excludes live cells.
        unsafe { core::slice::from_raw_parts(self.address as *const u8, self.byte_len) }
    }

    /// Mutably borrow the requested DMA bytes.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `&mut self` guarantees exclusive CPU access to the allocation.
        unsafe { core::slice::from_raw_parts_mut(self.address as *mut u8, self.byte_len) }
    }

    /// View the requested DMA bytes as cells the device may access
    /// concurrently. A trailing partial `T` is not included.
    pub fn cells<T: FromBytes + IntoBytes>(&self) -> &[DmaCell<T>] {
        const {
            assert!(size_of::<T>() != 0);
            assert!(align_of::<T>() <= PAGE_SIZE_USIZE);
        }
        // SAFETY: the allocation is page aligned, so aligned for `T`, and
        // DmaBuffer owns at least `byte_len` bytes. `DmaCell<T>` has the
        // layout of `T`, and every bit pattern is a valid `T`.
        unsafe {
            core::slice::from_raw_parts(
                self.address as *const DmaCell<T>,
                self.byte_len / size_of::<T>(),
            )
        }
    }

    /// Mutably borrow a checked half-open subrange.
    pub fn range_mut(&mut self, range: Range<usize>) -> Result<&mut [u8], DmaError> {
        let (start, len) = checked_subrange(&range, self.byte_len).ok_or(DmaError::InvalidRange)?;
        Ok(&mut self.as_mut_slice()[start..start + len])
    }

    /// Round a prefix length `0..len` up to a valid sync boundary for this buffer.
    ///
    /// Only appropriate when the caller owns the entire buffer for one transfer
    /// (such as a bounce or staging buffer) and keeps no live CPU data in `len..`.
    pub fn align_sync_len(&self, len: usize) -> Result<usize, DmaError> {
        if self.coherency == DmaCoherency::Coherent {
            return if len <= self.byte_len {
                Ok(len)
            } else {
                Err(DmaError::InvalidRange)
            };
        }
        align_sync_prefix(
            self.address,
            len,
            self.byte_len,
            crate::arch::dma_cache_line_size(),
        )
        .ok_or(DmaError::InvalidRange)
    }

    fn sync_range(&self, range: Range<usize>) -> Result<(u64, usize), DmaError> {
        let (start, len) = checked_subrange(&range, self.byte_len).ok_or(DmaError::InvalidRange)?;
        if self.coherency == DmaCoherency::NonCoherent
            && !is_cache_aligned_subrange(
                self.address,
                start,
                len,
                self.byte_len,
                crate::arch::dma_cache_line_size(),
            )
        {
            return Err(DmaError::InvalidRange);
        }
        let address = self
            .address
            .checked_add(start as u64)
            .ok_or(DmaError::InvalidRange)?;
        Ok((address, len))
    }

    /// Synchronize a checked range before device ownership.
    pub fn sync_for_device(
        &self,
        range: Range<usize>,
        direction: DmaDirection,
    ) -> Result<(), DmaError> {
        let (address, len) = self.sync_range(range)?;
        if self.coherency == DmaCoherency::Coherent {
            crate::barrier::publish_to_device();
            return Ok(());
        }
        let operation = match direction {
            DmaDirection::ToDevice => DmaCacheOperation::Clean,
            DmaDirection::FromDevice => DmaCacheOperation::Invalidate,
            DmaDirection::Bidirectional => DmaCacheOperation::CleanInvalidate,
        };
        crate::arch::dma_cache_for_device(address, len, operation).map_err(Into::into)
    }

    /// Synchronize a checked range after CPU ownership resumes.
    pub fn sync_for_cpu(
        &self,
        range: Range<usize>,
        direction: DmaDirection,
    ) -> Result<(), DmaError> {
        let (address, len) = self.sync_range(range)?;
        if self.coherency == DmaCoherency::Coherent {
            crate::barrier::consume_from_device();
            return Ok(());
        }
        if direction == DmaDirection::ToDevice {
            crate::barrier::consume_from_device();
            return Ok(());
        }
        let operation = match direction {
            DmaDirection::FromDevice | DmaDirection::Bidirectional => DmaCacheOperation::Invalidate,
            DmaDirection::ToDevice => unreachable!(),
        };
        crate::arch::dma_cache_for_cpu(address, len, operation).map_err(Into::into)
    }
}

impl Drop for DmaBuffer {
    fn drop(&mut self) {
        // SAFETY: this buffer owns the exact allocation. Its users must stop
        // device accesses before relinquishing ownership of the buffer.
        let freed = unsafe { free_pages_raw(self.address, self.pages) };
        if !freed {
            log::warn!(
                "Failed to free DMA allocation at {:#x} ({} pages)",
                self.address,
                self.pages,
            );
        }
    }
}

/// A `T` in memory that a DMA-capable device reads or writes while the CPU
/// polls it, such as a ring descriptor or a completion entry.
///
/// [`get`](Self::get) and [`set`](Self::set) are each one volatile read or
/// write of the whole `T`, so the compiler neither elides nor merges them.
/// A primitive integer `T` is one access of its width. An array or struct
/// may be split into narrower accesses with no atomicity, so a `T` whose
/// width the device observes must be a primitive. They carry no barrier: order them against the device with
/// [`crate::barrier`] or [`DmaBuffer::sync_for_device`] at ownership
/// transfer.
#[repr(transparent)]
pub struct DmaCell<T>(UnsafeCell<T>);

impl<T: FromBytes + IntoBytes> DmaCell<T> {
    /// Load the value with one volatile read.
    #[inline]
    #[expect(
        clippy::disallowed_methods,
        reason = "the DMA accessor wraps the raw volatile call"
    )]
    pub fn get(&self) -> T {
        // SAFETY: `self` is valid and aligned for `T`, and every bit pattern
        // is a valid `T`.
        unsafe { self.0.get().read_volatile() }
    }

    /// Store `value` with one volatile write.
    #[inline]
    #[expect(
        clippy::disallowed_methods,
        reason = "the DMA accessor wraps the raw volatile call"
    )]
    pub fn set(&self, value: T) {
        // SAFETY: `self` is valid and aligned for `T`; `T` has no padding.
        unsafe { self.0.get().write_volatile(value) }
    }

    /// Load a value the device writes back, through a pointer the CPU may
    /// only read, with one volatile read.
    ///
    /// # Safety
    ///
    /// `ptr` must be non-null, aligned for `T` and valid for reads.
    #[inline]
    #[expect(
        clippy::disallowed_methods,
        reason = "the DMA accessor wraps the raw volatile call"
    )]
    pub(crate) unsafe fn load(ptr: *const T) -> T {
        // SAFETY: the caller guarantees `ptr` is valid for an aligned read,
        // and every bit pattern is a valid `T`.
        unsafe { ptr.read_volatile() }
    }

    /// View DMA memory the caller does not own through a [`DmaBuffer`].
    ///
    /// # Safety
    ///
    /// `ptr` must be non-null, aligned for `T`, and valid for reads and
    /// writes for `'a`. While the returned reference is in use, the CPU must
    /// not access that memory through any other reference except a
    /// `DmaCell`.
    #[inline]
    pub(crate) unsafe fn from_ptr<'a>(ptr: *mut T) -> &'a Self {
        // SAFETY: `DmaCell<T>` is `repr(transparent)` over `T`; the caller
        // guarantees validity for `'a`.
        unsafe { &*ptr.cast::<Self>() }
    }
}

impl<T: FromBytes + IntoBytes, const N: usize> DmaCell<[T; N]> {
    /// View an array cell as an array of element cells, so each element is
    /// its own access.
    #[inline]
    pub fn as_array_of_cells(&self) -> &[DmaCell<T>; N] {
        // SAFETY: `DmaCell<[T; N]>` has the layout of `[T; N]`, which has the
        // layout of `[DmaCell<T>; N]`.
        unsafe { &*core::ptr::from_ref(self).cast::<[DmaCell<T>; N]>() }
    }
}

const _: () = assert!(PAGE_SIZE_USIZE as u64 == PAGE_SIZE);
