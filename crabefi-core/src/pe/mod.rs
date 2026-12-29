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

/// Data directory index for the Certificate Table (Security Directory)
#[cfg_attr(
    not(any(feature = "secure-boot", feature = "tpm")),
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
    not(any(feature = "secure-boot", feature = "tpm", feature = "fuzzing")),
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
        not(any(feature = "tpm", feature = "fuzzing")),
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
        not(any(feature = "secure-boot", feature = "tpm", feature = "fuzzing")),
        expect(
            dead_code,
            reason = "Authenticode and the fuzzer read data directories"
        )
    )]
    pub num_data_dirs: u32,
    /// Size of headers
    #[cfg_attr(
        not(any(feature = "secure-boot", feature = "tpm")),
        expect(dead_code, reason = "Authenticode hashing reads it")
    )]
    pub size_of_headers: u32,
    /// Offset where data directories start
    #[cfg_attr(
        not(any(feature = "secure-boot", feature = "tpm", feature = "fuzzing")),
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
        not(any(feature = "secure-boot", feature = "tpm", feature = "fuzzing")),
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
        not(any(feature = "secure-boot", feature = "tpm", feature = "fuzzing")),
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
        not(any(feature = "tpm", feature = "fuzzing")),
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
    // The Authenticode hash covers the headers by this size, so a section
    // table beyond it would not be authenticated.
    let size_of_headers = optional_header.size_of_headers();
    let sections_size = usize::from(num_sections) * core::mem::size_of::<SectionHeader>();
    if sections_offset
        .checked_add(sections_size)
        .is_none_or(|end| end > size_of_headers as usize)
    {
        return Err(Status::INVALID_PARAMETER);
    }

    Ok(PeHeaders {
        data,
        opt_header_offset,
        is_pe32_plus: nt_headers.is_type_64(),
        machine: file_header.machine.get(LittleEndian).0,
        num_sections,
        num_data_dirs: optional_header.number_of_rva_and_sizes(),
        size_of_headers,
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
    let opt_end = opt_offset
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

    // Validate section headers fit within the headers, and so within data
    let sections_offset = opt_end;
    let section_headers_size = (num_sections as usize)
        .checked_mul(core::mem::size_of::<SectionHeader>())
        .ok_or(Status::INVALID_PARAMETER)?;
    let sections_end = sections_offset
        .checked_add(section_headers_size)
        .ok_or(Status::INVALID_PARAMETER)?;
    if sections_end > size_of_headers as usize {
        log::error!(
            "PE: Section headers extend beyond the headers (offset={}, size={}, headers={})",
            sections_offset,
            section_headers_size,
            size_of_headers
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
        // Validate data directories fit within the optional header, which ends
        // where the section headers start.
        let data_dirs_offset = opt_offset
            .checked_add(core::mem::size_of::<OptionalHeader64>())
            .ok_or(Status::INVALID_PARAMETER)?;
        let data_dirs_size = (num_data_dirs as usize)
            .checked_mul(core::mem::size_of::<DataDirectory>())
            .ok_or(Status::INVALID_PARAMETER)?;
        let data_dirs_end = data_dirs_offset
            .checked_add(data_dirs_size)
            .ok_or(Status::INVALID_PARAMETER)?;
        if data_dirs_end > opt_end {
            log::error!("PE: Data directories extend beyond the optional header");
            return Err(Status::INVALID_PARAMETER);
        }
        let data_dirs_data = &data[data_dirs_offset..data_dirs_end];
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
/// The COFF `IMAGE_FILE_RELOCS_STRIPPED` characteristic is ignored: GNU objcopy
/// sets it on position-independent RISC-V images too, so it does not mean an
/// image is fixed-base (U-Boot ignores it as well).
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
                        let [a, b, c, d, ..] = delta.to_le_bytes();
                        slot.set(slot.get().wrapping_add(u32::from_le_bytes([a, b, c, d])));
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
