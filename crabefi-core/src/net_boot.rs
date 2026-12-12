//! UEFI Network Boot Adapter (`net-boot` feature).
//!
//! Backs `crabefi_boot::net_boot`'s firmware-agnostic DHCPv4/TFTP/HTTP client
//! with a UEFI `LoaderData` pool buffer so downloaded EFI images up to
//! [`MAX_DOWNLOAD_BYTES`] can be handed to `BS.LoadImage` with zero extra copy.

use alloc::string::String;

pub use crabefi_boot::net_boot::NetBootError;
use crabefi_boot::net_boot::{self, ClientArch, DownloadSink};

use crate::drivers::net::{self, MacAddress};

/// Hard upper bound on a single network-booted UEFI image (64 MiB).
pub const MAX_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;

const fn current_uefi_arch() -> ClientArch {
    #[cfg(target_arch = "x86_64")]
    {
        ClientArch::UefiX64
    }
    #[cfg(target_arch = "aarch64")]
    {
        ClientArch::UefiAarch64
    }
    #[cfg(target_arch = "riscv64")]
    {
        ClientArch::UefiRiscv64
    }
}

/// Fallible, page-backed image buffer for UEFI network downloads.
///
/// In firmware builds, allocates directly from UEFI `LoaderData` pool memory
/// (page-backed) so images up to [`MAX_DOWNLOAD_BYTES`] never touch the 4 MiB
/// Rust heap and can be handed to `BS.LoadImage` with zero extra copy.
#[cfg(not(test))]
pub struct DownloadBuffer {
    ptr: *mut u8,
    len: usize,
    cap: usize,
}

#[cfg(not(test))]
impl DownloadBuffer {
    pub fn new() -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Transfer ownership of the `LoaderData` pool pointer to the caller.
    pub fn into_pool_ptr(self) -> (*mut u8, usize) {
        let out = (self.ptr, self.len);
        core::mem::forget(self);
        out
    }
}

#[cfg(not(test))]
impl Default for DownloadBuffer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(test))]
impl DownloadSink for DownloadBuffer {
    fn len(&self) -> usize {
        self.len
    }

    fn truncate(&mut self, new_len: usize) {
        if new_len < self.len {
            self.len = new_len;
        }
    }

    fn reserve(&mut self, additional: usize) -> Result<(), NetBootError> {
        let required = self
            .len
            .checked_add(additional)
            .ok_or(NetBootError::ImageTooLarge)?;
        if required > MAX_DOWNLOAD_BYTES {
            return Err(NetBootError::ImageTooLarge);
        }
        if required <= self.cap {
            return Ok(());
        }
        let mut new_cap = self.cap.max(64 * 1024);
        while new_cap < required {
            new_cap = new_cap.saturating_mul(2).min(MAX_DOWNLOAD_BYTES);
            if new_cap == MAX_DOWNLOAD_BYTES {
                break;
            }
        }
        let new_ptr = crate::efi::allocator::allocate_pool(
            crate::efi::allocator::MemoryType::LoaderData,
            new_cap,
        )
        .map_err(|_| NetBootError::OutOfResources)?;
        if !self.ptr.is_null() {
            if self.len > 0 {
                // SAFETY: `self.ptr` and `new_ptr` are disjoint, valid for `self.len` bytes.
                unsafe { core::ptr::copy_nonoverlapping(self.ptr, new_ptr, self.len) };
            }
            let _ = crate::efi::allocator::free_pool(self.ptr);
        }
        self.ptr = new_ptr;
        self.cap = new_cap;
        Ok(())
    }

    fn extend_from_slice(&mut self, chunk: &[u8]) -> Result<(), NetBootError> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.reserve(chunk.len())?;
        // SAFETY: `reserve` ensured `self.len + chunk.len() <= self.cap`.
        unsafe {
            core::ptr::copy_nonoverlapping(chunk.as_ptr(), self.ptr.add(self.len), chunk.len());
        }
        self.len += chunk.len();
        Ok(())
    }
}

#[cfg(not(test))]
impl Drop for DownloadBuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            let _ = crate::efi::allocator::free_pool(self.ptr);
        }
    }
}

#[cfg(test)]
pub struct DownloadBuffer {
    inner: net_boot::BoundedVecSink,
}

#[cfg(test)]
impl Default for DownloadBuffer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl DownloadBuffer {
    pub fn new() -> Self {
        Self {
            inner: net_boot::BoundedVecSink::with_limit(MAX_DOWNLOAD_BYTES),
        }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn into_pool_ptr(self) -> (*mut u8, usize) {
        (core::ptr::null_mut(), self.inner.len())
    }
}

#[cfg(test)]
impl DownloadSink for DownloadBuffer {
    fn len(&self) -> usize {
        self.inner.len()
    }

    fn truncate(&mut self, new_len: usize) {
        self.inner.truncate(new_len);
    }

    fn reserve(&mut self, additional: usize) -> Result<(), NetBootError> {
        self.inner.reserve(additional)
    }

    fn extend_from_slice(&mut self, chunk: &[u8]) -> Result<(), NetBootError> {
        self.inner.extend_from_slice(chunk)
    }
}

/// EFI binary downloaded over the network, ready for `LoadImage` + `StartImage`.
pub struct DownloadedImage {
    pub bytes: DownloadBuffer,
    pub boot_path: String,
    pub mac: MacAddress,
}

/// Download a bootable EFI image using NIC `nic_index`.
pub fn fetch_boot_image(nic_index: usize) -> Result<DownloadedImage, NetBootError> {
    let mut bytes = DownloadBuffer::new();
    let fetched = net_boot::fetch_boot_file_on_nic(nic_index, current_uefi_arch(), &mut bytes)?;
    Ok(DownloadedImage {
        bytes,
        boot_path: fetched.boot_path,
        mac: fetched.mac,
    })
}

/// Try network boot across every registered NIC in order until one succeeds.
pub fn try_net_boot_all() -> bool {
    let count = net::device_count();
    if count == 0 {
        return false;
    }

    // Respect ExternalBoot policy: automatic network boot requires Allow.
    if !crate::boot_policy::automatic_external_allowed() {
        log::info!("net-boot: skipped by ExternalBoot policy");
        return false;
    }

    let candidates = if count > 1 {
        let linked = net_boot::probe_linked_nics(4000);
        if linked.is_empty() {
            log::info!("net-boot: no NIC reported link up");
            return false;
        }
        linked
    } else {
        alloc::vec![0]
    };

    for nic_index in candidates {
        match fetch_boot_image(nic_index) {
            Ok(img) => {
                log::info!(
                    "net-boot: downloaded {} ({} bytes), handing off to UEFI loader",
                    img.boot_path,
                    img.bytes.len()
                );
                let handle =
                    crate::efi::protocols::simple_network::handle_for_controller(nic_index)
                        .unwrap_or(core::ptr::null_mut());
                if crate::boot::boot_efi_image_buffer(img.bytes, &img.boot_path, handle) {
                    return true;
                }
                log::warn!("net-boot: execution of {} failed", img.boot_path);
            }
            Err(e) => {
                log::warn!("net-boot: NIC {} failed: {:?}", nic_index, e);
            }
        }
    }
    false
}
