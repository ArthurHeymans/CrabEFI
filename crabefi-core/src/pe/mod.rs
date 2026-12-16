//! PE32+ loader
//!
//! This module provides a loader for PE32+ executables (EFI applications).
//! It supports loading, relocating, and executing UEFI applications.
//!
//! # Security
//!
//! This loader validates all bounds before accessing untrusted PE data to prevent:
//! - Out-of-bounds reads from malformed headers
//! - Arbitrary memory writes via crafted relocations
//! - Integer overflows in size calculations

use crate::efi::allocator::{self, AllocateType, MemoryType, PAGE_SIZE};
use alloc::vec::Vec;
use object::read::pe::{
    ImageNtHeaders, ImageOptionalHeader as _, PeFile, PeFile32, PeFile64, optional_header_magic,
};
use object::{LittleEndian, pe as object_pe};
use r_efi::efi::Status;
use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// DOS header magic "MZ"
pub const DOS_MAGIC: u16 = 0x5A4D;

/// PE signature "PE\0\0"
pub const PE_SIGNATURE: u32 = 0x00004550;

/// PE32+ magic
pub const PE32_PLUS_MAGIC: u16 = 0x020B;

/// PE32 magic
pub const PE32_MAGIC: u16 = 0x010B;

/// Machine type: AMD64
#[cfg(target_arch = "x86_64")]
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
/// Machine type: AArch64
#[cfg(target_arch = "aarch64")]
const IMAGE_FILE_MACHINE_AA64: u16 = 0xAA64;
/// Machine type: RISC-V 64
#[cfg(target_arch = "riscv64")]
const IMAGE_FILE_MACHINE_RISCV64: u16 = 0x5064;

/// Machine type for the current target architecture
#[cfg(target_arch = "x86_64")]
const IMAGE_FILE_MACHINE_NATIVE: u16 = IMAGE_FILE_MACHINE_AMD64;
#[cfg(target_arch = "aarch64")]
const IMAGE_FILE_MACHINE_NATIVE: u16 = IMAGE_FILE_MACHINE_AA64;
#[cfg(target_arch = "riscv64")]
const IMAGE_FILE_MACHINE_NATIVE: u16 = IMAGE_FILE_MACHINE_RISCV64;

/// Relocation types
const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
const IMAGE_REL_BASED_DIR64: u16 = 10;
/// COFF characteristic claiming the image has no base relocations. GNU
/// objcopy sets it on position-independent RISC-V images too, so it does not
/// mean an image is fixed-base, and the loader ignores it (as U-Boot does).
#[cfg(test)]
const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;

/// Data directory index for the Certificate Table (Security Directory)
#[cfg_attr(
    not(any(test, feature = "secure-boot", feature = "tpm")),
    expect(dead_code, reason = "Authenticode hashing reads it")
)]
pub const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;

/// Data directory index for base relocations
const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;

/// Size of base relocation block header
const BASE_RELOCATION_HEADER_SIZE: usize = core::mem::size_of::<BaseRelocationBlockHeader>();

/// Base Relocation Block Header (`IMAGE_BASE_RELOCATION`)
#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct BaseRelocationBlockHeader {
    virtual_address: U32,
    size_of_block: U32,
}

/// Size of a data directory entry
#[cfg_attr(
    not(any(test, feature = "secure-boot", feature = "tpm", feature = "fuzzing")),
    expect(
        dead_code,
        reason = "Authenticode and the fuzzer read data directories"
    )
)]
pub const DATA_DIRECTORY_ENTRY_SIZE: usize = 8;

/// Offset of checksum field in optional header (same for PE32 and PE32+)
#[cfg_attr(
    not(any(feature = "secure-boot", feature = "tpm")),
    expect(dead_code, reason = "Authenticode hashing reads it")
)]
pub const CHECKSUM_FIELD_OFFSET: usize = 64;

/// Maximum reasonable image size (256 MB) to prevent DoS
const MAX_IMAGE_SIZE: u32 = 256 * 1024 * 1024;

/// Maximum number of sections (reasonable limit)
const MAX_SECTIONS: u16 = 96;

/// Maximum number of data directories
const MAX_DATA_DIRECTORIES: u32 = 16;

/// DOS Header
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
pub struct DosHeader {
    pub e_magic: u16,
    pub e_cblp: u16,
    pub e_cp: u16,
    pub e_crlc: u16,
    pub e_cparhdr: u16,
    pub e_minalloc: u16,
    pub e_maxalloc: u16,
    pub e_ss: u16,
    pub e_sp: u16,
    pub e_csum: u16,
    pub e_ip: u16,
    pub e_cs: u16,
    pub e_lfarlc: u16,
    pub e_ovno: u16,
    pub e_res: [u16; 4],
    pub e_oemid: u16,
    pub e_oeminfo: u16,
    pub e_res2: [u16; 10],
    pub e_lfanew: u32,
}

/// COFF File Header
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
pub struct CoffHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    pub time_date_stamp: u32,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

/// Optional Header (PE32+)
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
pub struct OptionalHeader64 {
    pub magic: u16,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub size_of_code: u32,
    pub size_of_initialized_data: u32,
    pub size_of_uninitialized_data: u32,
    pub address_of_entry_point: u32,
    pub base_of_code: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub major_os_version: u16,
    pub minor_os_version: u16,
    pub major_image_version: u16,
    pub minor_image_version: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub win32_version_value: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub size_of_stack_reserve: u64,
    pub size_of_stack_commit: u64,
    pub size_of_heap_reserve: u64,
    pub size_of_heap_commit: u64,
    pub loader_flags: u32,
    pub number_of_rva_and_sizes: u32,
    // Data directories follow
}

/// Data Directory entry
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

/// Section Header
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
pub struct SectionHeader {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub pointer_to_relocations: u32,
    pub pointer_to_linenumbers: u32,
    pub number_of_relocations: u16,
    pub number_of_linenumbers: u16,
    pub characteristics: u32,
}

/// Parsed PE headers information (for reading PE metadata without loading)
pub struct PeHeaders<'a> {
    /// Reference to the original PE data
    data: &'a [u8],
    /// Offset of the optional header from start of file
    pub opt_header_offset: usize,
    /// Whether this is a PE32+ (64-bit) image
    #[cfg_attr(
        not(any(test, feature = "tpm", feature = "fuzzing")),
        expect(
            dead_code,
            reason = "TCG image-load events and the fuzzer read the image base"
        )
    )]
    pub is_pe32_plus: bool,
    /// COFF machine type (e.g. AMD64, AArch64, RISC-V 64)
    pub machine: u16,
    /// Number of sections
    pub num_sections: u16,
    /// Number of data directories
    #[cfg_attr(
        not(any(test, feature = "secure-boot", feature = "tpm", feature = "fuzzing")),
        expect(
            dead_code,
            reason = "Authenticode and the fuzzer read data directories"
        )
    )]
    pub num_data_dirs: u32,
    /// Size of headers
    #[cfg_attr(
        not(any(test, feature = "secure-boot", feature = "tpm")),
        expect(dead_code, reason = "Authenticode hashing reads it")
    )]
    pub size_of_headers: u32,
    /// Offset where data directories start
    #[cfg_attr(
        not(any(test, feature = "secure-boot", feature = "tpm", feature = "fuzzing")),
        expect(
            dead_code,
            reason = "Authenticode and the fuzzer read data directories"
        )
    )]
    pub data_dirs_offset: usize,
    /// Offset where section headers start
    pub sections_offset: usize,
}

/// `IMAGE_SUBSYSTEM_EFI_APPLICATION`
pub const SUBSYSTEM_EFI_APPLICATION: u16 = 10;
/// `IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER`
pub const SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER: u16 = 11;
/// `IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER`
pub const SUBSYSTEM_EFI_RUNTIME_DRIVER: u16 = 12;

pub(crate) fn image_memory_types(subsystem: u16) -> (MemoryType, MemoryType) {
    match subsystem {
        SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER => {
            (MemoryType::BootServicesCode, MemoryType::BootServicesData)
        }
        SUBSYSTEM_EFI_RUNTIME_DRIVER => (
            MemoryType::RuntimeServicesCode,
            MemoryType::RuntimeServicesData,
        ),
        _ => (MemoryType::LoaderCode, MemoryType::LoaderData),
    }
}

type CodePages = heapless::Vec<core::ops::Range<u64>, { MAX_SECTIONS as usize }>;

/// Executable sections own every page they touch; headers, data, BSS and
/// alignment padding remain data. Shared pages must remain executable.
fn image_code_pages(
    sections: &[u8],
    image_size: u32,
    load_offset: u64,
) -> Result<CodePages, Status> {
    let mut code = CodePages::new();
    for chunk in sections
        .as_chunks::<{ core::mem::size_of::<SectionHeader>() }>()
        .0
    {
        let (section, _) =
            SectionHeader::ref_from_prefix(chunk).map_err(|_| Status::INVALID_PARAMETER)?;
        let start = section.virtual_address as u64;
        let end = start + section.virtual_size.max(section.size_of_raw_data) as u64;
        if end > image_size as u64 {
            return Err(Status::INVALID_PARAMETER);
        }
        if end > start && section.characteristics & object_pe::IMAGE_SCN_MEM_EXECUTE.0 != 0 {
            code.push((load_offset + start) / PAGE_SIZE..(load_offset + end).div_ceil(PAGE_SIZE))
                .map_err(|_| Status::OUT_OF_RESOURCES)?;
        }
    }
    crate::sort::sort_by_key(&mut code, |range| range.start);
    let mut merged = CodePages::new();
    for range in code {
        if let Some(previous) = merged.last_mut()
            && previous.end >= range.start
        {
            previous.end = previous.end.max(range.end);
        } else {
            merged.push(range).map_err(|_| Status::OUT_OF_RESOURCES)?;
        }
    }
    Ok(merged)
}

impl<'a> PeHeaders<'a> {
    /// Get the offset of the checksum field from start of file
    #[cfg_attr(
        not(any(feature = "secure-boot", feature = "tpm")),
        expect(dead_code, reason = "Authenticode hashing reads it")
    )]
    pub fn checksum_offset(&self) -> usize {
        self.opt_header_offset + CHECKSUM_FIELD_OFFSET
    }

    /// Get the offset of a specific data directory entry from start of file
    #[cfg_attr(
        not(any(test, feature = "secure-boot", feature = "tpm", feature = "fuzzing")),
        expect(
            dead_code,
            reason = "Authenticode and the fuzzer read data directories"
        )
    )]
    pub fn data_directory_offset(&self, index: usize) -> Option<usize> {
        if index >= self.num_data_dirs as usize {
            return None;
        }
        Some(self.data_dirs_offset + index * DATA_DIRECTORY_ENTRY_SIZE)
    }

    /// Get a data directory entry by index
    #[cfg_attr(
        not(any(test, feature = "secure-boot", feature = "tpm", feature = "fuzzing")),
        expect(
            dead_code,
            reason = "Authenticode and the fuzzer read data directories"
        )
    )]
    pub fn data_directory(&self, index: usize) -> Option<(u32, u32)> {
        let offset = self.data_directory_offset(index)?;
        if offset + DATA_DIRECTORY_ENTRY_SIZE > self.data.len() {
            return None;
        }
        let dir = DataDirectory::ref_from_prefix(&self.data[offset..]).ok()?.0;
        Some((dir.virtual_address, dir.size))
    }

    /// Get the PE subsystem value from the optional header.
    ///
    /// Common EFI values are [`SUBSYSTEM_EFI_APPLICATION`],
    /// [`SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER`] and
    /// [`SUBSYSTEM_EFI_RUNTIME_DRIVER`].
    pub fn subsystem(&self) -> u16 {
        // The Subsystem field is at byte offset 68 in both PE32 and PE32+
        // optional headers.
        self.data
            .get(self.opt_header_offset + 68..)
            .and_then(|slice| U16::ref_from_prefix(slice).ok())
            .map_or(0, |(v, _)| v.get())
    }

    /// Get the preferred image base recorded in the optional header.
    #[cfg_attr(
        not(any(test, feature = "tpm", feature = "fuzzing")),
        expect(
            dead_code,
            reason = "TCG image-load events and the fuzzer read the image base"
        )
    )]
    pub fn preferred_image_base(&self) -> u64 {
        if self.is_pe32_plus {
            self.data
                .get(self.opt_header_offset + 24..)
                .and_then(|slice| U64::ref_from_prefix(slice).ok())
                .map_or(0, |(v, _)| v.get())
        } else {
            self.data
                .get(self.opt_header_offset + 28..)
                .and_then(|slice| U32::ref_from_prefix(slice).ok())
                .map_or(0, |(v, _)| v.get() as u64)
        }
    }

    /// Whether this PE image targets the firmware's native CPU architecture.
    pub fn is_native_machine(&self) -> bool {
        self.machine == IMAGE_FILE_MACHINE_NATIVE
    }

    /// Return the `(file_offset, byte_len)` of a named PE section (up to 8-byte
    /// null-padded COFF short name, e.g. `".osrel"` or `".uname"`).
    ///
    /// Uses `min(virtual_size, size_of_raw_data)` when `virtual_size` is nonzero
    /// so trailing file-alignment NUL padding is excluded.
    pub fn section_raw_range(&self, name: &str) -> Option<(u64, usize)> {
        let target = name.as_bytes();
        if target.is_empty() || target.len() > 8 {
            return None;
        }
        let mut padded = [0u8; 8];
        padded[..target.len()].copy_from_slice(target);
        let section = self.sections().find(|s| s.name == padded)?;
        let raw_size = section.size_of_raw_data;
        let effective = if section.virtual_size != 0 {
            section.virtual_size.min(raw_size)
        } else {
            raw_size
        };
        if effective == 0 || section.pointer_to_raw_data == 0 {
            return None;
        }
        Some((u64::from(section.pointer_to_raw_data), effective as usize))
    }

    /// Get section headers iterator
    pub fn sections(&self) -> impl Iterator<Item = &SectionHeader> {
        let section_size = core::mem::size_of::<SectionHeader>();
        (0..self.num_sections as usize).filter_map(move |i| {
            let offset = self.sections_offset + i * section_size;
            if offset + section_size > self.data.len() {
                return None;
            }
            SectionHeader::ref_from_prefix(&self.data[offset..])
                .ok()
                .map(|(s, _)| s)
        })
    }
}

/// Parse PE headers without loading the image
///
/// This is useful for reading PE metadata (like Authenticode signature info)
/// without allocating memory or loading the image.
///
/// # Arguments
/// * `data` - Raw PE file data
///
/// # Returns
/// * `Ok(PeHeaders)` - Parsed header information
/// * `Err(Status)` - Error status
pub fn parse_headers(data: &[u8]) -> Result<PeHeaders<'_>, Status> {
    match optional_header_magic(data).map_err(|_| Status::INVALID_PARAMETER)? {
        PE32_MAGIC => pe_headers(data, PeFile32::parse(data)),
        PE32_PLUS_MAGIC => pe_headers(data, PeFile64::parse(data)),
        _ => Err(Status::INVALID_PARAMETER),
    }
}

fn pe_headers<'a, Pe>(
    data: &'a [u8],
    file: object::read::Result<PeFile<'a, Pe>>,
) -> Result<PeHeaders<'a>, Status>
where
    Pe: ImageNtHeaders,
{
    let file = file.map_err(|_| Status::INVALID_PARAMETER)?;
    let nt_headers = file.nt_headers();
    let file_header = nt_headers.file_header();
    let optional_header = nt_headers.optional_header();
    let opt_header_offset = (file.dos_header().nt_headers_offset() as usize)
        .checked_add(
            core::mem::size_of::<u32>() + core::mem::size_of::<object_pe::ImageFileHeader>(),
        )
        .ok_or(Status::INVALID_PARAMETER)?;
    let opt_header_size = file_header.size_of_optional_header.get(LittleEndian) as usize;
    let data_dirs_offset = opt_header_offset
        .checked_add(core::mem::size_of::<Pe::ImageOptionalHeader>())
        .ok_or(Status::INVALID_PARAMETER)?;
    let sections_offset = opt_header_offset
        .checked_add(opt_header_size)
        .ok_or(Status::INVALID_PARAMETER)?;

    let num_sections = file_header.number_of_sections.get(LittleEndian);
    if num_sections > MAX_SECTIONS {
        return Err(Status::INVALID_PARAMETER);
    }

    Ok(PeHeaders {
        data,
        opt_header_offset,
        is_pe32_plus: nt_headers.is_type_64(),
        machine: file_header.machine.get(LittleEndian).0,
        num_sections,
        num_data_dirs: optional_header.number_of_rva_and_sizes(),
        size_of_headers: optional_header.size_of_headers(),
        data_dirs_offset,
        sections_offset,
    })
}

/// Loaded PE image information
pub struct LoadedImage {
    /// Base address where image was loaded (aligned to section_alignment)
    pub image_base: u64,
    /// Size of the loaded image in bytes
    pub image_size: u64,
    /// Entry point address
    pub entry_point: u64,
    /// Base address of the underlying page allocation (for free_pages)
    pub alloc_base: u64,
    /// Number of pages allocated (covers alignment padding + image)
    pub num_pages: u64,
}

/// Load a PE32+ image from memory
///
/// # Arguments
/// * `data` - Raw PE file data
///
/// # Returns
/// * `Ok(LoadedImage)` - Successfully loaded image info
/// * `Err(Status)` - Error status
///
/// # Security
/// All header fields are validated before use to prevent out-of-bounds access.
/// One validated section copy: `len` bytes from file offset `src` to
/// image offset `dst`.
#[derive(Debug, PartialEq, Eq)]
struct SectionCopy {
    src: usize,
    dst: usize,
    len: usize,
}

/// Validate every section header and plan the copies [`load_image`]
/// performs, without touching memory.
///
/// Strict on purpose: a section whose raw data leaves the file, whose
/// virtual span leaves the image, or whose destination overlaps an
/// earlier section rejects the whole image. Loading a partially copied
/// image instead would execute bytes in a form the Authenticode hash
/// never covered.
fn plan_section_copies(
    section_data: &[u8],
    file_len: usize,
    image_size: usize,
) -> Result<Vec<SectionCopy>, Status> {
    let mut copies: Vec<SectionCopy> = Vec::new();
    for (i, chunk) in section_data
        .as_chunks::<{ core::mem::size_of::<SectionHeader>() }>()
        .0
        .iter()
        .enumerate()
    {
        let (section, _) =
            SectionHeader::ref_from_prefix(chunk).map_err(|_| Status::INVALID_PARAMETER)?;
        let raw_ptr = section.pointer_to_raw_data as usize;
        let raw_size = section.size_of_raw_data as usize;
        // A zero VirtualSize means the raw size is the in-memory size.
        let virt_size = if section.virtual_size == 0 {
            raw_size
        } else {
            section.virtual_size as usize
        };
        let virt_addr = section.virtual_address as usize;

        // The section's whole in-memory span (copied bytes plus zero fill)
        // must lie inside the loaded image.
        let virt_end = virt_addr
            .checked_add(virt_size)
            .ok_or(Status::INVALID_PARAMETER)?;
        if virt_end > image_size {
            log::error!(
                "PE: Section {i} virtual span {virt_addr:#x}..{virt_end:#x} exceeds image size {image_size:#x}"
            );
            return Err(Status::INVALID_PARAMETER);
        }
        if raw_size == 0 {
            continue; // BSS: covered by the zero-filled image allocation.
        }
        if raw_ptr == 0 {
            log::error!("PE: Section {i} has raw data but no file offset");
            return Err(Status::INVALID_PARAMETER);
        }
        let src_end = raw_ptr
            .checked_add(raw_size)
            .ok_or(Status::INVALID_PARAMETER)?;
        if src_end > file_len {
            log::error!(
                "PE: Section {i} raw data {raw_ptr:#x}..{src_end:#x} extends beyond file ({file_len:#x} bytes)"
            );
            return Err(Status::INVALID_PARAMETER);
        }
        let len = raw_size.min(virt_size);
        if len == 0 {
            continue;
        }
        if copies
            .iter()
            .any(|planned| virt_addr < planned.dst + planned.len && planned.dst < virt_addr + len)
        {
            log::error!("PE: Section {i} overlaps an earlier section in memory");
            return Err(Status::INVALID_PARAMETER);
        }
        copies.push(SectionCopy {
            src: raw_ptr,
            dst: virt_addr,
            len,
        });
    }
    Ok(copies)
}

pub fn load_image(data: &[u8]) -> Result<LoadedImage, Status> {
    let layout = image_layout(data)?;
    let num_pages = layout.allocation_pages();
    let mut alloc_base = 0u64;

    let status = allocator::allocate_pages(
        AllocateType::AllocateAnyPages,
        MemoryType::LoaderCode,
        num_pages,
        &mut alloc_base,
    );

    if status != Status::SUCCESS {
        log::error!("PE: Failed to allocate memory: {:?}", status);
        return Err(status);
    }

    let load_addr = layout.load_address(alloc_base);
    log::debug!(
        "PE: Allocated {} pages at {:#x}, load_addr={:#x} (section_align={:#x})",
        num_pages,
        alloc_base,
        load_addr,
        layout.section_alignment
    );

    let image_size = layout.image_size();
    // SAFETY: AllocatePages returned `num_pages` exclusively owned pages at
    // `alloc_base`, and `allocation_pages` reserves room for aligning the
    // whole image upward within them. Nothing else references them yet.
    // Fresh pages hold arbitrary bytes, so initialize them before forming a
    // slice over them.
    let image = unsafe {
        core::ptr::write_bytes(load_addr as *mut u8, 0, image_size as usize);
        core::slice::from_raw_parts_mut(load_addr as *mut u8, image_size as usize)
    };
    if let Err(status) = layout.build(image, load_addr) {
        let _ = allocator::free_pages(alloc_base, num_pages);
        return Err(status);
    }

    let entry_point = load_addr + layout.entry_point_rva as u64;
    let (code_type, data_type) = image_memory_types(layout.subsystem);
    if code_type != MemoryType::LoaderCode {
        // Stage as LoaderCode until all copying and relocations succeed. Then
        // publish a matching code/data map, including EFI_MEMORY_RUNTIME for
        // runtime drivers, before a LoadedImage protocol can expose the image.
        let layout = (|| {
            let code = image_code_pages(layout.section_data, image_size, load_addr - alloc_base)?;
            let entry_page = (entry_point - alloc_base) / PAGE_SIZE;
            if !code.iter().any(|range| range.contains(&entry_page)) {
                return Err(Status::INVALID_PARAMETER);
            }
            allocator::retype_pe_image(alloc_base, num_pages, code_type, data_type, &code)
        })();
        if let Err(status) = layout {
            let freed = allocator::free_pe_image(alloc_base, num_pages);
            if freed != Status::SUCCESS {
                log::error!(
                    "PE: staging allocation at {:#x} leaked: free failed with {:?}",
                    alloc_base,
                    freed
                );
            }
            return Err(status);
        }
    }

    // All stores to the image are complete (headers, sections,
    // relocations); make them visible to instruction fetch before the
    // image can be started.
    crate::arch::sync_instruction_cache(load_addr, image_size as usize);

    log::info!(
        "PE: Loaded image at {:#x}, entry point at {:#x}",
        load_addr,
        entry_point
    );

    Ok(LoadedImage {
        image_base: load_addr,
        image_size: image_size as u64,
        entry_point,
        alloc_base,
        num_pages,
    })
}

/// A validated PE32+ file and the plan for loading it, made before any
/// memory is allocated.
pub struct ImageLayout<'a> {
    data: &'a [u8],
    image_size: u32,
    preferred_base: u64,
    entry_point_rva: u32,
    size_of_headers: u32,
    section_alignment: u64,
    subsystem: u16,
    section_data: &'a [u8],
    copies: Vec<SectionCopy>,
    /// The base relocation directory. Only an image loaded away from its
    /// preferred base needs it, so a malformed one is only an error then.
    relocations: Result<Option<(u32, u32)>, Status>,
}

/// Validate a PE32+ file and plan where each part of it goes.
pub fn image_layout(data: &[u8]) -> Result<ImageLayout<'_>, Status> {
    // Parse DOS header using zerocopy
    let dos_header = match DosHeader::ref_from_prefix(data) {
        Ok((h, _)) => h,
        Err(_) => {
            log::error!("PE: Data too small for DOS header");
            return Err(Status::INVALID_PARAMETER);
        }
    };

    // Copy fields to avoid reference to packed struct in log macro
    let dos_magic = dos_header.e_magic;
    let pe_offset_val = dos_header.e_lfanew;

    if dos_magic != DOS_MAGIC {
        log::error!("PE: Invalid DOS magic: {:#x}", dos_magic);
        return Err(Status::INVALID_PARAMETER);
    }

    let pe_offset = pe_offset_val as usize;

    // Check PE signature using zerocopy
    let Some(pe_slice) = data.get(pe_offset..) else {
        log::error!("PE: Invalid PE offset: {}", pe_offset);
        return Err(Status::INVALID_PARAMETER);
    };
    let Ok((pe_sig, after_sig)) = U32::ref_from_prefix(pe_slice) else {
        log::error!("PE: Invalid PE offset: {}", pe_offset);
        return Err(Status::INVALID_PARAMETER);
    };
    let pe_sig = pe_sig.get();
    if pe_sig != PE_SIGNATURE {
        log::error!("PE: Invalid PE signature: {:#x}", pe_sig);
        return Err(Status::INVALID_PARAMETER);
    }

    // Parse COFF header using zerocopy
    let coff_offset = pe_offset.checked_add(4).ok_or(Status::INVALID_PARAMETER)?;
    let coff_header = match CoffHeader::ref_from_prefix(after_sig) {
        Ok((h, _)) => h,
        Err(_) => {
            log::error!("PE: COFF header extends beyond data");
            return Err(Status::INVALID_PARAMETER);
        }
    };
    let coff_end = coff_offset
        .checked_add(core::mem::size_of::<CoffHeader>())
        .ok_or(Status::INVALID_PARAMETER)?;

    // Copy fields to avoid reference to packed struct in log macro
    let machine = coff_header.machine;
    let num_sections = coff_header.number_of_sections;
    let opt_header_size = coff_header.size_of_optional_header;

    if machine != IMAGE_FILE_MACHINE_NATIVE {
        log::error!(
            "PE: Unsupported machine type: {:#x} (expected {:#x})",
            machine,
            IMAGE_FILE_MACHINE_NATIVE
        );
        return Err(Status::UNSUPPORTED);
    }

    // Validate section count is reasonable
    if num_sections > MAX_SECTIONS {
        log::error!("PE: Too many sections: {}", num_sections);
        return Err(Status::INVALID_PARAMETER);
    }

    // Validate optional header is large enough for PE32+
    let opt_offset = coff_end;
    if (opt_header_size as usize) < core::mem::size_of::<OptionalHeader64>() {
        log::error!("PE: Optional header too small for PE32+");
        return Err(Status::INVALID_PARAMETER);
    }

    // Parse optional header using zerocopy
    let opt_header = match OptionalHeader64::ref_from_prefix(&data[opt_offset..]) {
        Ok((h, _)) => h,
        Err(_) => {
            log::error!("PE: Optional header extends beyond data");
            return Err(Status::INVALID_PARAMETER);
        }
    };
    let _opt_end = opt_offset
        .checked_add(opt_header_size as usize)
        .ok_or(Status::INVALID_PARAMETER)?;

    // Copy fields to avoid reference to packed struct in log macro
    let magic = opt_header.magic;
    let image_size = opt_header.size_of_image;
    let image_base_preferred = opt_header.image_base;
    let entry_point_rva = opt_header.address_of_entry_point;
    let size_of_headers = opt_header.size_of_headers;
    let num_data_dirs = opt_header.number_of_rva_and_sizes;

    if magic != PE32_PLUS_MAGIC {
        log::error!("PE: Not a PE32+ image: {:#x}", magic);
        return Err(Status::UNSUPPORTED);
    }

    // Validate image size is reasonable
    if image_size == 0 || image_size > MAX_IMAGE_SIZE {
        log::error!("PE: Invalid image size: {}", image_size);
        return Err(Status::INVALID_PARAMETER);
    }

    // Validate entry point is within image
    if entry_point_rva as u64 >= image_size as u64 {
        log::error!("PE: Entry point outside image bounds");
        return Err(Status::INVALID_PARAMETER);
    }

    // Validate headers size
    if size_of_headers > image_size || size_of_headers as usize > data.len() {
        log::error!("PE: Invalid headers size: {}", size_of_headers);
        return Err(Status::INVALID_PARAMETER);
    }

    // Validate data directories count
    if num_data_dirs > MAX_DATA_DIRECTORIES {
        log::error!("PE: Too many data directories: {}", num_data_dirs);
        return Err(Status::INVALID_PARAMETER);
    }

    log::debug!(
        "PE: image_base={:#x}, size={:#x}, entry_rva={:#x}",
        image_base_preferred,
        image_size,
        entry_point_rva
    );

    // Validate section headers fit within data
    let sections_offset = opt_offset
        .checked_add(opt_header_size as usize)
        .ok_or(Status::INVALID_PARAMETER)?;
    let section_headers_size = (num_sections as usize)
        .checked_mul(core::mem::size_of::<SectionHeader>())
        .ok_or(Status::INVALID_PARAMETER)?;
    let sections_end = sections_offset
        .checked_add(section_headers_size)
        .ok_or(Status::INVALID_PARAMETER)?;
    if sections_end > data.len() {
        log::error!(
            "PE: Section headers extend beyond data (offset={}, size={}, data_len={})",
            sections_offset,
            section_headers_size,
            data.len()
        );
        return Err(Status::INVALID_PARAMETER);
    }

    // Validate all sections and plan the copies before allocating, so a
    // malformed section table cannot produce a partially loaded image.
    let section_data = &data[sections_offset..sections_end];
    let section_copies = plan_section_copies(section_data, data.len(), image_size as usize)?;

    let section_alignment = opt_header.section_alignment as u64;
    if !section_alignment.is_power_of_two() {
        return Err(Status::INVALID_PARAMETER);
    }

    let relocations = (|| {
        // Validate data directories fit within the file.
        let data_dirs_offset = opt_offset
            .checked_add(core::mem::size_of::<OptionalHeader64>())
            .ok_or(Status::INVALID_PARAMETER)?;
        let data_dirs_size = (num_data_dirs as usize)
            .checked_mul(core::mem::size_of::<DataDirectory>())
            .ok_or(Status::INVALID_PARAMETER)?;
        let data_dirs_end = data_dirs_offset
            .checked_add(data_dirs_size)
            .ok_or(Status::INVALID_PARAMETER)?;
        let Some(data_dirs_data) = data.get(data_dirs_offset..data_dirs_end) else {
            log::error!("PE: Data directories extend beyond file");
            return Err(Status::INVALID_PARAMETER);
        };
        if num_data_dirs as usize <= IMAGE_DIRECTORY_ENTRY_BASERELOC {
            return Ok(None);
        }
        let reloc_dir_offset =
            IMAGE_DIRECTORY_ENTRY_BASERELOC * core::mem::size_of::<DataDirectory>();
        let (reloc_dir, _) = DataDirectory::ref_from_prefix(&data_dirs_data[reloc_dir_offset..])
            .map_err(|_| Status::INVALID_PARAMETER)?;
        let (rva, size) = (reloc_dir.virtual_address, reloc_dir.size);
        Ok((rva > 0 && size > 0).then_some((rva, size)))
    })();

    Ok(ImageLayout {
        data,
        image_size,
        preferred_base: image_base_preferred,
        entry_point_rva,
        size_of_headers,
        section_alignment,
        subsystem: opt_header.subsystem,
        section_data,
        copies: section_copies,
        relocations,
    })
}

impl ImageLayout<'_> {
    /// Size of the loaded image in bytes.
    pub fn image_size(&self) -> u32 {
        self.image_size
    }

    /// Pages to allocate so the image can be aligned upward within them.
    ///
    /// ARM64 PE images (e.g. Linux) typically require 64k alignment.
    pub fn allocation_pages(&self) -> u64 {
        let extra_align = if self.section_alignment > PAGE_SIZE {
            self.section_alignment
        } else {
            0
        };
        (self.image_size as u64 + extra_align).div_ceil(PAGE_SIZE)
    }

    /// The load address inside an allocation at `alloc_base`.
    pub fn load_address(&self, alloc_base: u64) -> u64 {
        if self.section_alignment > PAGE_SIZE {
            (alloc_base + self.section_alignment - 1) & !(self.section_alignment - 1)
        } else {
            alloc_base
        }
    }

    /// Write the image, relocated to run at `load_address`, into `image`,
    /// which must be exactly `image_size` bytes.
    pub fn build(&self, image: &mut [u8], load_address: u64) -> Result<(), Status> {
        if image.len() != self.image_size as usize {
            return Err(Status::INVALID_PARAMETER);
        }
        image.fill(0);
        // image_layout checked size_of_headers against the file and image.
        let headers = self.size_of_headers as usize;
        image[..headers].copy_from_slice(&self.data[..headers]);
        // plan_section_copies checked both ranges and that no copies overlap.
        for copy in &self.copies {
            image[copy.dst..copy.dst + copy.len]
                .copy_from_slice(&self.data[copy.src..copy.src + copy.len]);
        }

        let delta = load_address.wrapping_sub(self.preferred_base) as i64;
        if delta == 0 {
            return Ok(());
        }
        if let Some((reloc_rva, reloc_size)) = self.relocations?
            && let Err(e) = apply_relocations(image, reloc_rva, reloc_size, delta)
        {
            log::error!("PE: Failed to apply relocations");
            return Err(e);
        }
        Ok(())
    }
}

/// Apply base relocations to a loaded image.
///
/// The relocation table lives inside the image, and an entry may patch the
/// table itself, so every header and entry is read from the image as it is
/// reached.
///
/// # Arguments
/// * `image` - The loaded image
/// * `reloc_rva` - RVA of the relocation directory
/// * `reloc_size` - Size of the relocation directory
/// * `delta` - Difference between preferred and actual load address
fn apply_relocations(
    image: &mut [u8],
    reloc_rva: u32,
    reloc_size: u32,
    delta: i64,
) -> Result<(), Status> {
    let reloc_start = reloc_rva as usize;
    let reloc_end = reloc_start
        .checked_add(reloc_size as usize)
        .filter(|&end| end <= image.len())
        .ok_or_else(|| {
            log::error!(
                "PE: Relocation directory extends beyond image (rva={}, size={}, image_size={})",
                reloc_rva,
                reloc_size,
                image.len()
            );
            Status::INVALID_PARAMETER
        })?;
    let mut block = reloc_start;
    while block < reloc_end {
        let remaining = reloc_end - block;
        let Ok((hdr, _)) = BaseRelocationBlockHeader::ref_from_prefix(&image[block..reloc_end])
        else {
            log::warn!("PE: Truncated relocation block header");
            break;
        };
        let block_rva = hdr.virtual_address.get();
        let block_size = hdr.size_of_block.get() as usize;
        if block_size == 0 {
            break;
        }
        if block_size < BASE_RELOCATION_HEADER_SIZE {
            log::error!("PE: Relocation block size too small: {}", block_size);
            return Err(Status::INVALID_PARAMETER);
        }
        if block_size > remaining {
            log::error!(
                "PE: Relocation block extends beyond directory (size={}, remaining={})",
                block_size,
                remaining
            );
            return Err(Status::INVALID_PARAMETER);
        }

        let entries = block + BASE_RELOCATION_HEADER_SIZE..block + block_size - 1;
        for at in entries.step_by(2) {
            let entry = U16::ref_from_prefix(&image[at..])
                .expect("two bytes")
                .0
                .get();
            let reloc_type = entry >> 12;
            let reloc_offset = (entry & 0x0FFF) as u32;

            match reloc_type {
                IMAGE_REL_BASED_ABSOLUTE => {
                    // Padding entry, skip
                }
                IMAGE_REL_BASED_DIR64 | IMAGE_REL_BASED_HIGHLOW => {
                    let width = if reloc_type == IMAGE_REL_BASED_DIR64 {
                        8
                    } else {
                        4
                    };
                    let target = block_rva
                        .checked_add(reloc_offset)
                        .map(|rva| rva as usize)
                        .filter(|&rva| rva.checked_add(width).is_some_and(|end| end <= image.len()))
                        .ok_or_else(|| {
                            log::error!(
                                "PE: Relocation target outside image bounds (block_rva={}, offset={}, image_size={})",
                                block_rva,
                                reloc_offset,
                                image.len()
                            );
                            Status::INVALID_PARAMETER
                        })?;
                    let field = &mut image[target..target + width];
                    if width == 8 {
                        let slot = U64::mut_from_bytes(field).expect("eight bytes");
                        slot.set(slot.get().wrapping_add_signed(delta));
                    } else {
                        let slot = U32::mut_from_bytes(field).expect("four bytes");
                        // HIGHLOW adds the low 32 bits of the delta.
                        slot.set(slot.get().wrapping_add(delta as u32));
                    }
                }
                _ => {
                    // Skipping a fixup the image needs would publish an image
                    // with stale absolute addresses.
                    log::error!("PE: Unsupported relocation type: {}", reloc_type);
                    return Err(Status::UNSUPPORTED);
                }
            }
        }

        block += block_size;
    }

    Ok(())
}

/// Unload a PE image and free its memory
pub fn unload_image(image: &LoadedImage) -> Status {
    allocator::free_pe_image(image.alloc_base, image.num_pages)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(data: &mut [u8], offset: usize, value: u16) {
        data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn minimal_pe(is_pe32_plus: bool) -> [u8; 512] {
        let mut data = [0u8; 512];
        let pe_offset = 0x80;
        let coff_offset = pe_offset + 4;
        let opt_header_offset = coff_offset + core::mem::size_of::<CoffHeader>();
        let fixed_opt_size = if is_pe32_plus { 112 } else { 96 };
        let opt_header_size = fixed_opt_size + 5 * DATA_DIRECTORY_ENTRY_SIZE;

        put_u16(&mut data, 0, DOS_MAGIC);
        put_u32(&mut data, 0x3c, pe_offset as u32);
        put_u32(&mut data, pe_offset, PE_SIGNATURE);
        put_u16(&mut data, coff_offset + 2, 1);
        put_u16(&mut data, coff_offset + 16, opt_header_size as u16);
        put_u16(
            &mut data,
            opt_header_offset,
            if is_pe32_plus {
                PE32_PLUS_MAGIC
            } else {
                PE32_MAGIC
            },
        );
        if is_pe32_plus {
            data[opt_header_offset + 24..opt_header_offset + 32]
                .copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
            put_u32(&mut data, opt_header_offset + 108, 5);
        } else {
            put_u32(&mut data, opt_header_offset + 28, 0x5566_7788);
            put_u32(&mut data, opt_header_offset + 92, 5);
        }
        put_u32(&mut data, opt_header_offset + 60, 0x200);
        put_u16(&mut data, opt_header_offset + 68, 10);

        let security_dir = opt_header_offset + fixed_opt_size + 4 * DATA_DIRECTORY_ENTRY_SIZE;
        put_u32(&mut data, security_dir, 0x1e0);
        put_u32(&mut data, security_dir + 4, 0x20);

        let section = opt_header_offset + opt_header_size;
        put_u32(&mut data, section + 16, 0x20);
        put_u32(&mut data, section + 20, 0x180);
        data
    }

    /// Build section-header bytes from (virtual_size, virtual_address,
    /// size_of_raw_data, pointer_to_raw_data) tuples.
    fn section_bytes(sections: &[(u32, u32, u32, u32)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.resize(sections.len() * core::mem::size_of::<SectionHeader>(), 0);
        for (chunk, &(virt_size, virt_addr, raw_size, raw_ptr)) in bytes
            .as_chunks_mut::<{ core::mem::size_of::<SectionHeader>() }>()
            .0
            .iter_mut()
            .zip(sections)
        {
            put_u32(chunk, 8, virt_size);
            put_u32(chunk, 12, virt_addr);
            put_u32(chunk, 16, raw_size);
            put_u32(chunk, 20, raw_ptr);
        }
        bytes
    }

    #[test]
    fn section_plan_copies_well_formed_sections() {
        // (virt_size, virt_addr, raw_size, raw_ptr)
        let sections = section_bytes(&[
            (0x200, 0x1000, 0x180, 0x200),
            (0x100, 0x2000, 0x300, 0x400), // raw larger than virtual: copy clamps
            (0x0, 0x3000, 0x40, 0x700),    // zero VirtualSize: raw size rules
            (0x800, 0x4000, 0x0, 0x0),     // BSS: nothing to copy
        ]);
        assert_eq!(
            plan_section_copies(&sections, 0x800, 0x5000).unwrap(),
            [
                SectionCopy {
                    src: 0x200,
                    dst: 0x1000,
                    len: 0x180,
                },
                SectionCopy {
                    src: 0x400,
                    dst: 0x2000,
                    len: 0x100,
                },
                SectionCopy {
                    src: 0x700,
                    dst: 0x3000,
                    len: 0x40,
                },
            ]
        );
    }

    #[test]
    fn section_plan_rejects_malformed_sections() {
        // Raw data extends beyond the file (previously skipped silently,
        // executing a partially copied image).
        let sections = section_bytes(&[(0x200, 0x1000, 0x180, 0x700)]);
        assert!(plan_section_copies(&sections, 0x800, 0x5000).is_err());

        // Virtual span (including zero fill) extends beyond the image.
        let sections = section_bytes(&[(0x2000, 0x4000, 0x10, 0x200)]);
        assert!(plan_section_copies(&sections, 0x800, 0x5000).is_err());

        // Pure BSS beyond the image.
        let sections = section_bytes(&[(0x2000, 0x4000, 0x0, 0x0)]);
        assert!(plan_section_copies(&sections, 0x800, 0x5000).is_err());

        // Raw data claimed at file offset zero.
        let sections = section_bytes(&[(0x200, 0x1000, 0x180, 0x0)]);
        assert!(plan_section_copies(&sections, 0x800, 0x5000).is_err());

        // Two sections copied over each other.
        let sections =
            section_bytes(&[(0x200, 0x1000, 0x180, 0x200), (0x200, 0x1100, 0x80, 0x380)]);
        assert!(plan_section_copies(&sections, 0x800, 0x5000).is_err());
    }

    #[test]
    fn code_pages_merge_shared_pages_and_include_load_alignment() {
        let mut sections = [0u8; 3 * core::mem::size_of::<SectionHeader>()];
        for (chunk, (address, size, flags)) in sections.as_chunks_mut::<40>().0.iter_mut().zip([
            (0x3800, 0x1000, object_pe::IMAGE_SCN_MEM_EXECUTE),
            (0x1800, 0x2800, object_pe::IMAGE_SCN_MEM_EXECUTE),
            (0x4800, 0x1000, object_pe::IMAGE_SCN_MEM_WRITE),
        ]) {
            put_u32(chunk, 8, size);
            put_u32(chunk, 12, address);
            put_u32(chunk, 36, flags.0);
        }
        assert_eq!(
            image_code_pages(&sections, 0x6000, 0x2000)
                .unwrap()
                .as_slice(),
            core::slice::from_ref(&(3..7))
        );
        assert!(image_code_pages(&sections, 0x5000, 0).is_err());
        assert_eq!(
            image_memory_types(SUBSYSTEM_EFI_RUNTIME_DRIVER),
            (
                MemoryType::RuntimeServicesCode,
                MemoryType::RuntimeServicesData
            )
        );
        assert_eq!(
            image_memory_types(SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER),
            (MemoryType::BootServicesCode, MemoryType::BootServicesData)
        );
        assert_eq!(
            image_memory_types(SUBSYSTEM_EFI_APPLICATION),
            (MemoryType::LoaderCode, MemoryType::LoaderData)
        );
    }

    #[test]
    fn parses_pe32_and_pe32_plus_with_raw_authenticode_ranges() {
        for is_pe32_plus in [false, true] {
            let mut data = minimal_pe(is_pe32_plus);
            let Ok(headers) = parse_headers(&data) else {
                panic!("valid PE headers rejected");
            };
            let Some(section) = headers.sections().next() else {
                panic!("section table missing");
            };
            let pointer_to_raw_data = section.pointer_to_raw_data;
            let size_of_raw_data = section.size_of_raw_data;

            assert_eq!(headers.is_pe32_plus, is_pe32_plus);
            assert_eq!(headers.subsystem(), 10);
            assert_eq!(headers.size_of_headers, 0x200);
            assert_eq!(
                headers.data_directory(IMAGE_DIRECTORY_ENTRY_SECURITY),
                Some((0x1e0, 0x20))
            );
            assert_eq!(pointer_to_raw_data, 0x180);
            assert_eq!(size_of_raw_data, 0x20);
            assert_eq!(
                headers.preferred_image_base(),
                if is_pe32_plus {
                    0x1122_3344_5566_7788
                } else {
                    0x5566_7788
                }
            );

            let sections_offset = headers.sections_offset;
            let truncated_len = sections_offset + core::mem::size_of::<SectionHeader>() - 1;
            assert!(parse_headers(&data[..truncated_len]).is_err());

            let num_data_dirs_offset =
                headers.opt_header_offset + if is_pe32_plus { 108 } else { 92 };
            put_u32(&mut data, num_data_dirs_offset, 6);
            assert!(parse_headers(&data).is_err());

            let mut too_many = minimal_pe(is_pe32_plus).to_vec();
            let too_many_count = MAX_SECTIONS + 1;
            put_u16(&mut too_many, 0x80 + 4 + 2, too_many_count);
            too_many.resize(
                sections_offset + (too_many_count as usize) * core::mem::size_of::<SectionHeader>(),
                0,
            );
            assert!(parse_headers(&too_many).is_err());
        }
    }

    fn relocation_block(image: &mut [u8], at: usize, page_rva: u32, entries: &[u16]) -> usize {
        let size = BASE_RELOCATION_HEADER_SIZE + entries.len() * 2;
        let hdr = BaseRelocationBlockHeader {
            virtual_address: U32::new(page_rva),
            size_of_block: U32::new(size as u32),
        };
        image[at..at + BASE_RELOCATION_HEADER_SIZE].copy_from_slice(hdr.as_bytes());
        let entry_dest =
            <[U16]>::mut_from_bytes(&mut image[at + BASE_RELOCATION_HEADER_SIZE..at + size])
                .unwrap();
        for (dest, &entry) in entry_dest.iter_mut().zip(entries) {
            *dest = U16::new(entry);
        }
        size
    }

    #[test]
    fn relocations_patch_targets_from_an_unaligned_table() {
        let mut image = alloc::vec![0u8; 0x200];
        image[0x10..0x18].copy_from_slice(&0x1000u64.to_le_bytes());
        image[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        // An odd table offset: entries are not 2-byte aligned in memory.
        let size = relocation_block(&mut image, 0x101, 0, &[0xa010, 0x0000, 0xa028, 0x3000]);
        apply_relocations(&mut image, 0x101, size as u32, -0x800).unwrap();
        assert_eq!(&image[0x10..0x18], &0x800u64.to_le_bytes());
        // Patched values wrap like the hardware address they describe.
        assert_eq!(&image[0x28..0x30], &(u64::MAX - 0x800).to_le_bytes());
    }

    #[test]
    fn relocations_read_entries_patched_by_earlier_entries() {
        let mut image = alloc::vec![0u8; 0x200];
        image[0x20..0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        // The first entry patches the eight bytes holding entries 4 to 7.
        // After adding the delta, entry 4 reads as a DIR64 fixup of 0x20.
        let size = relocation_block(&mut image, 0x100, 0, &[0xa110, 0, 0, 0, 0xa000, 0, 0, 0]);
        apply_relocations(&mut image, 0x100, size as u32, 0x20).unwrap();
        assert_eq!(&image[0x110..0x112], &0xa020u16.to_le_bytes());
        assert_eq!(&image[0x20..0x28], &0x1020u64.to_le_bytes());
    }

    #[test]
    fn highlow_fixups_apply_and_unknown_types_fail() {
        let mut image = alloc::vec![0u8; 0x200];
        put_u32(&mut image, 0x10, 0x1000);
        let size = relocation_block(&mut image, 0x100, 0, &[0x3010]);
        apply_relocations(&mut image, 0x100, size as u32, 0x20).unwrap();
        assert_eq!(&image[0x10..0x14], &0x1020u32.to_le_bytes());
        // A fixup type the loader cannot apply must not be skipped silently.
        let size = relocation_block(&mut image, 0x100, 0, &[0x5010]);
        assert_eq!(
            apply_relocations(&mut image, 0x100, size as u32, 0x20),
            Err(Status::UNSUPPORTED)
        );
    }

    #[test]
    fn position_independent_images_marked_stripped_still_load() {
        let mut data = minimal_pe(true);
        let coff = 0x84;
        let opt = coff + core::mem::size_of::<CoffHeader>();
        put_u16(&mut data, coff, IMAGE_FILE_MACHINE_NATIVE);
        put_u16(&mut data, coff + 18, IMAGE_FILE_RELOCS_STRIPPED);
        put_u32(&mut data, opt + 32, 0x1000); // section alignment
        put_u32(&mut data, opt + 56, 0x2000); // image size
        let layout = image_layout(&data).expect("valid minimal image");
        let mut image = alloc::vec![0u8; layout.image_size() as usize];
        let preferred = 0x1122_3344_5566_7788;
        assert_eq!(layout.build(&mut image, preferred), Ok(()));
        assert_eq!(layout.build(&mut image, 0x4000_0000), Ok(()));
    }

    #[test]
    fn relocations_reject_targets_and_blocks_outside_the_image() {
        let mut image = alloc::vec![0u8; 0x100];
        // The last eight bytes are patchable, one byte later is not.
        let size = relocation_block(&mut image, 0x40, 0, &[0xa0f8]);
        assert_eq!(apply_relocations(&mut image, 0x40, size as u32, 1), Ok(()));
        let size = relocation_block(&mut image, 0x40, 0, &[0xa0f9]);
        assert_eq!(
            apply_relocations(&mut image, 0x40, size as u32, 1),
            Err(Status::INVALID_PARAMETER)
        );
        // A block that claims more bytes than the directory has.
        put_u32(&mut image, 0x44, 0x40);
        assert_eq!(
            apply_relocations(&mut image, 0x40, 0x10, 1),
            Err(Status::INVALID_PARAMETER)
        );
        assert_eq!(
            apply_relocations(&mut image, 0xf8, 0x10, 1),
            Err(Status::INVALID_PARAMETER)
        );
        assert_eq!(
            apply_relocations(&mut image, u32::MAX, 2, 1),
            Err(Status::INVALID_PARAMETER)
        );
    }
}
