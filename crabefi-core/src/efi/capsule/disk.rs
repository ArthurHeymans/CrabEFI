//! ESP Capsule-on-Disk Scanner
//!
//! Scans the EFI System Partition for capsule files placed by the OS in
//! `\EFI\UpdateCapsule\`, as defined by the UEFI specification.
//!
//! # Flow
//!
//! 1. Check `OsIndications` for `EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED`,
//!    unless the platform lets the files alone start an update
//! 2. Locate the EFI System Partition
//! 3. List the files in `\EFI\UpdateCapsule\`, within limits
//! 4. Load them one at a time for processing
//!
//! # References
//!
//! - UEFI Specification 2.10, Section 8.5.5 — Delivery of Capsules via file on Mass Storage device

use alloc::string::String;
use alloc::vec::Vec;
use core::cell::Cell;

use crabefi_efi_types::secure_boot::EFI_GLOBAL_VARIABLE_GUID;
use r_efi::efi::Guid;
use zerocopy::IntoBytes;

use crate::drivers::block::{BlockDevice, BlockDeviceInfo, BlockError};
use crate::drivers::storage::{self, StorageDevice, StorageId};
use crate::fs::fat::{DirectoryEntry, FatError, FatFilesystem};
use crate::fs::gpt::{self, GptError};

/// The directory on the ESP where capsule files are placed.
pub const CAPSULE_FILE_DIRECTORY: &str = "EFI\\UpdateCapsule";

/// Largest capsule file loaded from the ESP.
///
/// Real firmware images are far smaller. The cap keeps a corrupt FAT
/// directory entry — or a hostile ESP — from forcing an unbounded
/// allocation before any capsule validation has run.
pub const MAX_CAPSULE_FILE_SIZE: u32 = 64 * 1024 * 1024;

/// Most ESPs and files a boot looks at, bytes of files it reads, and read
/// commands it sends to the ESPs. A server can have an ESP on every disk.
pub(super) const MAX_ESPS: usize = 32;
pub(super) const MAX_CAPSULE_FILES: usize = 16;
const MAX_CAPSULE_BYTES: u64 = 2 * MAX_CAPSULE_FILE_SIZE as u64;
pub(super) const MAX_READS: u32 = 8192;

/// `OsIndications` bit for FMP capsule support.
pub const EFI_OS_INDICATIONS_FMP_CAPSULE_SUPPORTED: u64 = 0x0000_0000_0000_0008;

/// `OsIndications` bit for file-based capsule delivery support.
pub const EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED: u64 = 0x0000_0000_0000_0004;

/// Boot-services pages holding a capsule file. Firmware images are larger
/// than the global heap, so they get their own pages, freed on drop.
pub struct PageBuffer {
    address: u64,
    pages: u64,
    len: usize,
}

impl PageBuffer {
    fn new(len: usize) -> Option<Self> {
        use crate::efi::allocator::{AllocateType, MemoryType, allocate_pages};
        let pages = (len as u64).div_ceil(4096).max(1);
        let mut address = 0;
        let status = allocate_pages(
            AllocateType::AllocateAnyPages,
            MemoryType::BootServicesData,
            pages,
            &mut address,
        );
        if status != r_efi::efi::Status::SUCCESS {
            return None;
        }
        // SAFETY: `allocate_pages` returned `pages` exclusive, identity-mapped
        // pages covering at least `len` bytes. Zeroing before exposing slices
        // ensures `Deref`/`DerefMut` never observe uninitialized memory.
        unsafe { core::ptr::write_bytes(address as *mut u8, 0, len) };
        Some(Self {
            address,
            pages,
            len,
        })
    }

    fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }
}

impl core::ops::Deref for PageBuffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: `pages` pages at `address` belong to this buffer until drop.
        unsafe { core::slice::from_raw_parts(self.address as *const u8, self.len) }
    }
}

impl core::ops::DerefMut for PageBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above, and `&mut self` makes the access exclusive.
        unsafe { core::slice::from_raw_parts_mut(self.address as *mut u8, self.len) }
    }
}

impl Drop for PageBuffer {
    fn drop(&mut self) {
        let _ = crate::efi::allocator::free_pages(self.address, self.pages);
    }
}

/// Check if file-based capsule delivery was requested via `OsIndications`.
///
/// Reads the `OsIndications` EFI variable and checks whether the
/// `FILE_CAPSULE_DELIVERY_SUPPORTED` bit is set.
pub fn is_file_capsule_delivery_requested() -> bool {
    let os_ind_name: &[u16] = &[
        'O' as u16, 's' as u16, 'I' as u16, 'n' as u16, 'd' as u16, 'i' as u16, 'c' as u16,
        'a' as u16, 't' as u16, 'i' as u16, 'o' as u16, 'n' as u16, 's' as u16, 0,
    ];
    crate::efi::runtime_image::client::variables::get(
        &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
        os_ind_name,
    )
    .and_then(|(_, data)| data.get(..8).and_then(|bytes| bytes.try_into().ok()))
    .map(u64::from_le_bytes)
    .is_some_and(|value| value & EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED != 0)
}

/// The read commands a boot may still send to find and load capsule files. A
/// crafted disk could otherwise keep the boot busy.
pub struct ReadBudget(Cell<u32>);

impl Default for ReadBudget {
    /// Enough for a 64 MiB image on each of two ESPs with 512-byte clusters.
    fn default() -> Self {
        Self(Cell::new(MAX_READS))
    }
}

impl ReadBudget {
    /// For platforms that read files only on request, and to delete a file that
    /// passed every check.
    pub fn unlimited() -> Self {
        Self(Cell::new(u32::MAX))
    }

    pub fn is_spent(&self) -> bool {
        self.0.get() == 0
    }
}

struct MeteredDisk<'a> {
    disk: &'a mut dyn BlockDevice,
    budget: &'a ReadBudget,
}

impl BlockDevice for MeteredDisk<'_> {
    fn info(&self) -> BlockDeviceInfo {
        self.disk.info()
    }

    fn read_blocks(&mut self, lba: u64, count: u32, buffer: &mut [u8]) -> Result<(), BlockError> {
        let left = self.budget.0.get().checked_sub(1);
        self.budget.0.set(left.ok_or(BlockError::DeviceError)?);
        self.disk.read_blocks(lba, count, buffer)
    }

    fn write_blocks(&mut self, lba: u64, count: u32, buffer: &[u8]) -> Result<(), BlockError> {
        self.disk.write_blocks(lba, count, buffer)
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        self.disk.flush()
    }
}

#[derive(Clone, Copy)]
struct Esp {
    disk: StorageId,
    first_lba: u64,
    blocks: u64,
}

impl Esp {
    fn with_fat<R>(
        self,
        budget: &ReadBudget,
        f: impl FnOnce(&mut FatFilesystem<'_>) -> Result<R, FatError>,
    ) -> Result<R, FatError> {
        storage::with_disk(self.disk, |disk| {
            let mut disk = MeteredDisk { disk, budget };
            f(&mut FatFilesystem::new_partition(
                &mut disk,
                self.first_lba,
                self.blocks,
            )?)
        })
        .unwrap_or(Err(FatError::ReadError))
    }
}

/// A file in the capsule directory of an ESP.
pub struct CapsuleFile {
    esp: Esp,
    path: String,
    entry: DirectoryEntry,
}

impl core::fmt::Display for CapsuleFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} on {}", self.path, self.esp.disk.description())
    }
}

/// Find the files in `\EFI\UpdateCapsule\` on the ESPs of the disks that
/// `use_disk` accepts. An ESP that cannot be read is skipped. Returns `None`
/// if there is more than a boot may read.
pub fn find_capsule_files(
    budget: &ReadBudget,
    use_disk: impl Fn(&StorageDevice) -> bool,
) -> Option<Vec<CapsuleFile>> {
    let mut esps = Vec::new();
    let mut files = Vec::new();
    let (mut found, mut bytes) = (0, 0);
    for device in storage::devices().iter().filter(|device| use_disk(device)) {
        for partition in read_partitions(device) {
            // A partition table can list one ESP twice.
            let id = (device.id, partition.first_lba);
            if !partition.is_esp || esps.contains(&id) {
                continue;
            }
            esps.push(id);
            let esp = Esp {
                disk: device.id,
                first_lba: partition.first_lba,
                blocks: partition.size_sectors(),
            };
            let listed = match esp.with_fat(budget, |fat| list_files(esp, fat)) {
                Ok(listed) => listed,
                Err(FatError::NotFound) => Vec::new(),
                Err(error) => {
                    log::warn!("No capsule files from {}: {:?}", device.label, error);
                    Vec::new()
                }
            };
            for file in listed {
                found += 1;
                let size = file.entry.file_size();
                if (1..=MAX_CAPSULE_FILE_SIZE).contains(&size) {
                    bytes += u64::from(size);
                    files.push(file);
                } else {
                    log::warn!("Skipping capsule file {file}: {size} bytes");
                }
            }
            if esps.len() > MAX_ESPS || found > MAX_CAPSULE_FILES {
                break;
            }
        }
        if esps.len() > MAX_ESPS
            || found > MAX_CAPSULE_FILES
            || bytes > MAX_CAPSULE_BYTES
            || budget.is_spent()
        {
            log::error!(
                "Ignoring all capsule files: too much to read, last on {}",
                device.label
            );
            return None;
        }
    }
    Some(files)
}

/// Not counted in the [`ReadBudget`]: a partition table has its own size limit,
/// and many disks must not use up what the files need.
fn read_partitions(device: &StorageDevice) -> Vec<gpt::Partition> {
    let partitions = storage::with_disk(device.id, |disk| {
        gpt::Gpt::read(disk).map(gpt::Gpt::into_partitions)
    });
    partitions
        .unwrap_or(Err(GptError::ReadError))
        .unwrap_or_else(|error| {
            match error {
                GptError::InvalidHeader | GptError::NoPartitions => {
                    log::debug!("No GPT partitions on {}: {}", device.label, error);
                }
                _ => log::warn!("No capsule files from {}: {}", device.label, error),
            }
            Vec::new()
        })
}

/// The capsule files of `esp`, at most one more than a boot may read.
fn list_files(esp: Esp, fat: &mut FatFilesystem<'_>) -> Result<Vec<CapsuleFile>, FatError> {
    let listed = fat.list_directory_entries(CAPSULE_FILE_DIRECTORY, MAX_CAPSULE_FILES + 1)?;
    Ok(listed
        .into_iter()
        .map(|(name, entry)| CapsuleFile {
            esp,
            path: alloc::format!("{CAPSULE_FILE_DIRECTORY}\\{name}"),
            entry,
        })
        .collect())
}

impl CapsuleFile {
    /// Load the file. A failure is logged.
    pub fn read(&self, budget: &ReadBudget) -> Option<PageBuffer> {
        self.esp
            .with_fat(budget, |fat| {
                let size = self.entry.file_size() as usize;
                let mut data = PageBuffer::new(size).ok_or(FatError::OutOfMemory)?;
                let read = fat.read_file(&self.entry, 0, &mut data)?;
                data.truncate(read);
                Ok(data)
            })
            .inspect_err(|error| log::warn!("Cannot read capsule file {self}: {error:?}"))
            .ok()
    }

    /// Whether [`delete`](Self::delete) can delete this file. It goes by name,
    /// which can lead to another file on a crafted ESP or if it was too long to
    /// list.
    pub fn is_deletable(&self, budget: &ReadBudget) -> bool {
        self.esp
            .with_fat(budget, |fat| {
                let found = fat.find_file(&self.path)?;
                Ok(found.as_bytes() == self.entry.as_bytes() && fat.is_deletable(&found))
            })
            .unwrap_or(false)
    }

    /// Delete the file and check that the medium really dropped it.
    pub fn delete(&self) -> Result<(), FatError> {
        self.esp.with_fat(&ReadBudget::unlimited(), |fat| {
            fat.delete_path(&self.path)?;
            fat.flush()?;
            match fat.find_file(&self.path) {
                Err(FatError::NotFound) => Ok(()),
                _ => Err(FatError::WriteError),
            }
        })
    }
}

const fn supported_capsule_indications(capsule_delivery_usable: bool) -> u64 {
    if capsule_delivery_usable {
        EFI_OS_INDICATIONS_FMP_CAPSULE_SUPPORTED
            | EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED
    } else {
        0
    }
}

/// Install the `OsIndicationsSupported` EFI variable.
///
/// Publish only usable capsule and firmware-UI capabilities, after validating
/// persistence, the capsule backend, and the availability of an interactive UI.
pub fn install_os_indications_supported(capsule_delivery_usable: bool, firmware_ui_usable: bool) {
    let supported = supported_capsule_indications(capsule_delivery_usable)
        | if firmware_ui_usable {
            crate::os_indications::BOOT_TO_FW_UI
        } else {
            0
        };

    let name: &[u16] = &[
        'O' as u16, 's' as u16, 'I' as u16, 'n' as u16, 'd' as u16, 'i' as u16, 'c' as u16,
        'a' as u16, 't' as u16, 'i' as u16, 'o' as u16, 'n' as u16, 's' as u16, 'S' as u16,
        'u' as u16, 'p' as u16, 'p' as u16, 'o' as u16, 'r' as u16, 't' as u16, 'e' as u16,
        'd' as u16, 0,
    ];

    let data = supported.to_le_bytes();

    // BS + RT (read-only, not NV — the firmware always sets it)
    let attributes = 0x06u32; // BS | RT

    crate::efi::varstore::import_variable_into_runtime(
        &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
        name,
        attributes,
        &data,
    );

    log::info!(
        "OsIndicationsSupported set: FW_UI={}, FMP={}, FileCapsule={}",
        (supported & crate::os_indications::BOOT_TO_FW_UI) != 0,
        (supported & EFI_OS_INDICATIONS_FMP_CAPSULE_SUPPORTED) != 0,
        (supported & EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED) != 0
    );
}

/// Clear the capsule-related bits in `OsIndications` after processing.
///
/// This prevents re-processing on subsequent boots.
/// Returns whether no capsule bit is left set (also when there was none).
pub fn clear_os_indications_capsule_bits() -> bool {
    let os_ind_name: &[u16] = &[
        'O' as u16, 's' as u16, 'I' as u16, 'n' as u16, 'd' as u16, 'i' as u16, 'c' as u16,
        'a' as u16, 't' as u16, 'i' as u16, 'o' as u16, 'n' as u16, 's' as u16, 0,
    ];

    if let Some((attributes, data)) = crate::efi::runtime_image::client::variables::get(
        &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
        os_ind_name,
    ) && let Some(raw) = data.get(..8).and_then(|bytes| bytes.try_into().ok())
    {
        let value = clear_capsule_bits(u64::from_le_bytes(raw));
        let bytes = value.to_le_bytes();
        let status = crate::efi::runtime_image::client::variables::set(
            &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
            os_ind_name,
            attributes,
            &bytes,
        );
        if status != r_efi::efi::Status::SUCCESS {
            log::error!("Failed to clear OsIndications: {:?}", status);
            return false;
        }
        log::info!("Cleared capsule bits in OsIndications");
    }
    true
}

/// Request a capsule-update boot (file capsule delivery) for the next boot.
#[cfg(feature = "capsule-update")]
pub fn request_file_capsule_delivery() -> bool {
    use crate::efi::runtime_image::client::variables;

    let os_ind_name: &[u16] = &[
        'O' as u16, 's' as u16, 'I' as u16, 'n' as u16, 'd' as u16, 'i' as u16, 'c' as u16,
        'a' as u16, 't' as u16, 'i' as u16, 'o' as u16, 'n' as u16, 's' as u16, 0,
    ];
    const NV_BS_RT: u32 = 0x07;
    let guid = Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID);
    let mut stored = variables::get(&guid, os_ind_name);
    // SetVariable keeps the attributes of an existing variable: replace one
    // the OS created with others. Its requests are not valid and end here.
    if stored
        .take_if(|(attributes, _)| *attributes != NV_BS_RT)
        .is_some()
    {
        let status = variables::delete(&guid, os_ind_name);
        if status != r_efi::efi::Status::SUCCESS {
            log::error!("Cannot replace OsIndications: {:?}", status);
            return false;
        }
    }
    let value = stored
        .and_then(|(_, data)| data.get(..8).and_then(|bytes| bytes.try_into().ok()))
        .map_or(0, u64::from_le_bytes);
    let value = value | EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED;
    variables::set(&guid, os_ind_name, NV_BS_RT, &value.to_le_bytes())
        == r_efi::efi::Status::SUCCESS
}

fn clear_capsule_bits(value: u64) -> u64 {
    value
        & !(EFI_OS_INDICATIONS_FMP_CAPSULE_SUPPORTED
            | EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_buffer_zeroes_reused_pages() {
        crate::efi::allocator::with_host_pages(|| {
            let mut first = PageBuffer::new(64).unwrap();
            first.fill(0xA5);
            drop(first);

            let second = PageBuffer::new(64).unwrap();
            assert!(second.iter().all(|&byte| byte == 0));
        });
    }
}
