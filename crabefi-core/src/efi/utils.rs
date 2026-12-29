#[cfg(any(feature = "variable-store", target_arch = "x86_64"))]
use crabefi_runtime_abi::MAX_VARIABLE_NAME_LEN;

use crate::efi::allocator::{MemoryType, allocate_pool};

#[inline]
pub fn ucs2_len(s: &[u16]) -> usize {
    s.iter().position(|&c| c == 0).unwrap_or(s.len())
}

#[cfg(any(feature = "variable-store", target_arch = "x86_64"))]
pub(crate) struct TerminatedName {
    units: [u16; MAX_VARIABLE_NAME_LEN + 1],
    len: usize,
}

#[cfg(any(feature = "variable-store", target_arch = "x86_64"))]
impl TerminatedName {
    pub(crate) fn new(name: &[u16]) -> Option<Self> {
        let len = ucs2_len(name);
        if len == 0 || len > MAX_VARIABLE_NAME_LEN {
            return None;
        }
        let mut units = [0; MAX_VARIABLE_NAME_LEN + 1];
        units[..len].copy_from_slice(&name[..len]);
        Some(Self { units, len })
    }

    pub(crate) fn with_nul(&self) -> &[u16] {
        &self.units[..=self.len]
    }

    #[cfg(feature = "variable-store")]
    pub(crate) fn as_units(&self) -> &[u16] {
        &self.units[..self.len]
    }
}

pub fn allocate_protocol_value<T>(value: T) -> *mut T {
    const {
        assert!(
            core::mem::align_of::<T>() <= crate::efi::allocator::POOL_ALIGNMENT,
            "protocol alignment exceeds EFI pool alignment"
        );
    }
    let Ok(raw) = allocate_pool(MemoryType::BootServicesData, core::mem::size_of::<T>()) else {
        return core::ptr::null_mut();
    };
    let ptr = raw.cast::<T>();
    if !ptr.is_aligned() {
        let _ = crate::efi::allocator::free_pool(raw);
        return core::ptr::null_mut();
    }

    // SAFETY: The new pool allocation is exclusive, correctly aligned, and
    // large enough for T. Write the value without referring to uninitialized T.
    unsafe { ptr.write(value) };
    ptr
}

pub fn allocate_protocol_value_with_log<T>(name: &str, value: T) -> *mut T {
    let ptr = allocate_protocol_value(value);
    if ptr.is_null() {
        log::error!("Failed to allocate {}", name);
    }
    ptr
}
