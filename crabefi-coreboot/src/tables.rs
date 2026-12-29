//! Reference: coreboot/src/commonlib/include/commonlib/coreboot_tables.h

use crate::framebuffer::FramebufferInfo;
use crate::memory::{MemoryRegion, MemoryType};
use heapless::Vec;
use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned,
    little_endian::{U16, U32, U64},
};

const MAX_MEMORY_REGIONS: usize = 64;

#[expect(
    dead_code,
    reason = "retained for protocol/hardware completeness or other features"
)]
pub mod tags {
    pub const CB_TAG_UNUSED: u32 = 0x0000;
    pub const CB_TAG_MEMORY: u32 = 0x0001;
    pub const CB_TAG_HWRPB: u32 = 0x0002;
    pub const CB_TAG_MAINBOARD: u32 = 0x0003;
    pub const CB_TAG_VERSION: u32 = 0x0004;
    pub const CB_TAG_EXTRA_VERSION: u32 = 0x0005;
    pub const CB_TAG_BUILD: u32 = 0x0006;
    pub const CB_TAG_COMPILE_TIME: u32 = 0x0007;
    pub const CB_TAG_COMPILE_BY: u32 = 0x0008;
    pub const CB_TAG_COMPILE_HOST: u32 = 0x0009;
    pub const CB_TAG_COMPILE_DOMAIN: u32 = 0x000a;
    pub const CB_TAG_COMPILER: u32 = 0x000b;
    pub const CB_TAG_LINKER: u32 = 0x000c;
    pub const CB_TAG_ASSEMBLER: u32 = 0x000d;
    pub const CB_TAG_SERIAL: u32 = 0x000f;
    pub const CB_TAG_CONSOLE: u32 = 0x0010;
    pub const CB_TAG_FORWARD: u32 = 0x0011;
    pub const CB_TAG_FRAMEBUFFER: u32 = 0x0012;
    pub const CB_TAG_TIMESTAMPS: u32 = 0x0016;
    pub const CB_TAG_CBMEM_CONSOLE: u32 = 0x0017;
    pub const CB_TAG_SPI_FLASH: u32 = 0x0029;
    pub const CB_TAG_BOOT_MEDIA_PARAMS: u32 = 0x0030;
    pub const CB_TAG_TSC_INFO: u32 = 0x0032;
    pub const CB_TAG_PAYLOAD_MM_INTERFACE_INFO: u32 = 0x003b;
    pub const CB_TAG_PAYLOAD_MM_SMRAM_REGION: u32 = 0x003c;
    pub const CB_TAG_PAYLOAD_MM_SHARED_MEM: u32 = 0x003d;
    pub const CB_TAG_CBMEM_ENTRY: u32 = 0x0031;
    pub const CB_TAG_SMMSTOREV2: u32 = 0x0039;
    pub const CB_TAG_FMAP: u32 = 0x0037;
    pub const CB_TAG_ACPI_RSDP: u32 = 0x0043;
    pub const CB_TAG_EFI_FW_INFO: u32 = 0x0045;
    pub const CB_TAG_CAPSULE: u32 = 0x0046;
    pub const CB_TAG_CFR_ROOT: u32 = 0x0047;
    pub const CB_TAG_DEVICETREE: u32 = 0x004a;
}

pub(crate) mod cbmem_ids {
    pub const CBMEM_ID_SMBIOS: u32 = 0x534d4254;
    #[cfg(feature = "memory-boot")]
    pub const CBMEM_ID_EFI_IMAGE: u32 = 0x43454649;
    pub const CBMEM_ID_TPM_CB_LOG: u32 = 0x54435041;
    pub const CBMEM_ID_TCPA_TCG_LOG: u32 = 0x54445041;
    pub const CBMEM_ID_TPM2_TCG_LOG: u32 = 0x54504d32;
    pub const CBMEM_ID_ELOG_BOOT: u32 = 0x454c4742;
}

pub mod tpm_tags {
    pub const CB_TAG_TPM_CB_LOG: u32 = 0x0036;
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
struct CbHeader {
    signature: [u8; 4],
    header_bytes: u32,
    header_checksum: u32,
    table_bytes: u32,
    table_checksum: u32,
    table_entries: u32,
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbRecord {
    tag: u32,
    size: u32,
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbMemoryRange {
    start: u64,
    size: u64,
    mem_type: u32,
}

/// Matches coreboot's `struct lb_serial` from coreboot_tables.h:
/// - tag, size: record header (8 bytes)
/// - type: 1 (I/O port mapped) or LB_SERIAL_TYPE_MEMORY_MAPPED (2)
/// - baseaddr_deprecated: I/O port or MMIO address, zero if it needs 64 bits
/// - baud: baud rate (e.g., 115200)
/// - regwidth: register width in bytes
/// - input_hertz: crystal/input frequency
///
/// Newer coreboot appends the address as 64 bits, see [`wide_address`].
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbSerial {
    tag: u32,
    size: u32,
    serial_type: u32,
    baseaddr_deprecated: u32,
    baud: u32,
    regwidth: u32,
    input_hertz: u32,
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbFramebuffer {
    tag: u32,
    size: u32,
    physical_address: u64,
    x_resolution: u32,
    y_resolution: u32,
    bytes_per_line: u32,
    bits_per_pixel: u8,
    red_mask_pos: u8,
    red_mask_size: u8,
    green_mask_pos: u8,
    green_mask_size: u8,
    blue_mask_pos: u8,
    blue_mask_size: u8,
    reserved_mask_pos: u8,
    reserved_mask_size: u8,
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbForward {
    tag: u32,
    size: u32,
    forward: u64,
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbAcpiRsdp {
    tag: u32,
    size: u32,
    rsdp_pointer: u64,
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbTscInfo {
    tag: u32,
    size: u32,
    freq_khz: u32,
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbPayloadMmInterfaceInfo {
    tag: u32,
    size: u32,
    revision: u8,
    bootloader_smm_is_64bit: u8,
    apm_cmd: u8,
    pad: u8,
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbPayloadMmRange {
    tag: u32,
    size: u32,
    physical_start: u64,
    physical_size: u64,
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbDevicetree {
    tag: u32,
    size: u32,
    fdt_pointer: u64,
    fdt_size: u32,
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbCbmemRef {
    tag: u32,
    size: u32,
    cbmem_addr: u64,
}

/// Reference: coreboot/src/commonlib/include/commonlib/coreboot_tables.h
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbCbmemEntry {
    tag: u32,
    size: u32,
    address: u64,
    entry_size: u32,
    id: u32,
}

/// Reference: coreboot/src/commonlib/include/commonlib/coreboot_tables.h
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbSmmstorev2 {
    tag: u32,
    size: u32,
    num_blocks: u32,
    block_size: u32,
    /// 32-bit MMIO address, zero if it needs 64 bits. Newer coreboot appends
    /// the address as 64 bits, see [`wide_address`].
    mmap_addr_deprecated: u32,
    com_buffer: u32,
    com_buffer_size: u32,
    apm_cmd: u8,
    unused: [u8; 3],
}

fn wide_address(tail: &[u8], low: u32) -> u64 {
    U64::read_from_prefix(tail).map_or(u64::from(low), |(address, _)| address.get())
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Debug, Clone, Copy)]
pub struct FlashMmapWindow {
    pub flash_base: u32,
    pub host_base: u32,
    pub size: u32,
}

/// Reference: coreboot/src/commonlib/include/commonlib/coreboot_tables.h
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbSpiFlash {
    tag: u32,
    size: u32,
    flash_size: u32,
    sector_size: u32,
    erase_cmd: u8,
    /// Flags (bit 0: in 4-byte address mode)
    flags: u8,
    reserved: u16,
    mmap_count: u32,
    // Followed by mmap_count FlashMmapWindow entries
}

/// Reference: coreboot/src/commonlib/include/commonlib/coreboot_tables.h
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbBootMediaParams {
    tag: u32,
    size: u32,
    fmap_offset: u64,
    cbfs_offset: u64,
    cbfs_size: u64,
    boot_media_size: u64,
}

/// Matches coreboot's `struct lb_efi_fw_info`:
///   tag, size, guid[16], version, lowest_supported_version, fw_size
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbEfiFwInfo {
    tag: u32,
    size: u32,
    guid: [u8; 16],
    version: u32,
    lowest_supported_version: u32,
    fw_size: u32,
}

/// Matches coreboot's `struct lb_range` used for LB_TAG_CAPSULE:
///   tag, size, range_start, range_size
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CbCapsule {
    tag: u32,
    size: u32,
    range_start: u64,
    range_size: u32,
}

pub const LB_SERIAL_TYPE_MEMORY_MAPPED: u32 = 2;

#[derive(Debug, Clone)]
pub struct SerialInfo {
    pub serial_type: u32,
    pub baseaddr: u64,
    pub baud: u32,
    pub regwidth: u32,
    pub input_hertz: u32,
}

impl SerialInfo {
    pub fn mmio(&self) -> bool {
        self.serial_type == LB_SERIAL_TYPE_MEMORY_MAPPED
    }
}

#[expect(
    dead_code,
    reason = "retained for protocol/hardware completeness or other features"
)]
#[derive(Debug, Clone, Copy)]
pub struct Smmstorev2Info {
    pub num_blocks: u32,
    pub block_size: u32,
    pub mmap_addr: u64,
    pub com_buffer: u32,
    pub com_buffer_size: u32,
    pub apm_cmd: u8,
}

pub const MAX_FLASH_MMAP_WINDOWS: usize = 4;

#[cfg_attr(
    not(feature = "firmware"),
    expect(dead_code, reason = "only used when the firmware feature is enabled")
)]
#[derive(Debug, Clone)]
pub struct SpiFlashInfo {
    pub flash_size: u32,
    pub sector_size: u32,
    pub erase_cmd: u8,
    pub mmap_windows: heapless::Vec<FlashMmapWindow, MAX_FLASH_MMAP_WINDOWS>,
}

#[expect(
    dead_code,
    reason = "retained for protocol/hardware completeness or other features"
)]
#[derive(Debug, Clone, Copy)]
pub struct BootMediaInfo {
    pub fmap_offset: u64,
    pub cbfs_offset: u64,
    pub cbfs_size: u64,
    pub boot_media_size: u64,
}

pub const MAX_CAPSULES: usize = 32;

/// Reference: coreboot/src/commonlib/include/commonlib/coreboot_tables.h
#[cfg_attr(
    not(feature = "firmware"),
    expect(dead_code, reason = "only used when the firmware feature is enabled")
)]
#[derive(Debug, Clone, Copy)]
pub struct EfiFwInfo {
    pub guid: [u8; 16],
    pub version: u32,
    pub lowest_supported_version: u32,
    pub fw_size: u32,
}

/// Reference: coreboot/src/commonlib/include/commonlib/coreboot_tables.h
#[cfg_attr(
    not(feature = "firmware"),
    expect(dead_code, reason = "only used when the firmware feature is enabled")
)]
#[derive(Debug, Clone, Copy)]
pub struct CapsuleRegion {
    pub base: u64,
    pub size: u32,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PayloadMmInfo {
    pub apm_cmd: Option<u8>,
    pub smm_is_64bit: bool,
    pub smram: Option<(u64, u64)>,
    pub shared_mem: Option<(u64, u64)>,
}

pub struct CorebootInfo {
    pub memory_map: Vec<MemoryRegion, MAX_MEMORY_REGIONS>,
    pub serial: Option<SerialInfo>,
    pub framebuffer: Option<FramebufferInfo>,
    pub framebuffer_record: Option<FramebufferRecord>,
    pub acpi_rsdp: Option<u64>,
    pub version: Option<&'static str>,
    pub cbmem_console: Option<u64>,
    pub timestamps: Option<u64>,
    pub tsc_freq_khz: Option<u32>,
    pub payload_mm: PayloadMmInfo,
    pub smbios: Option<u64>,
    #[cfg(feature = "memory-boot")]
    pub efi_image: EfiImageRecord,
    pub smmstorev2: Option<Smmstorev2Info>,
    pub smmstorev2_offered: bool,
    pub spi_flash: Option<SpiFlashInfo>,
    pub boot_media: Option<BootMediaInfo>,
    pub cfr_raw: Option<&'static [u8]>,
    pub devicetree: Option<(u64, u32)>,
    pub efi_fw_info: Option<EfiFwInfo>,
    pub capsules: heapless::Vec<CapsuleRegion, MAX_CAPSULES>,
    pub tpm_log: Option<TpmLogInfo>,
    pub boot_events: Option<(u64, u32)>,
}

#[cfg(feature = "memory-boot")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EfiImageRecord {
    Missing,
    Found { address: u64, size: u32 },
    Duplicate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramebufferRecord {
    pub header_addr: u64,
    pub record_addr: u64,
}

#[cfg_attr(
    not(feature = "firmware"),
    expect(dead_code, reason = "only used when the firmware feature is enabled")
)]
#[derive(Debug, Clone, Copy)]
pub struct TpmLogInfo {
    pub address: u64,
    pub size: u32,
    pub cbmem_id: u32,
}

impl CorebootInfo {
    fn new() -> Self {
        CorebootInfo {
            memory_map: Vec::new(),
            serial: None,
            framebuffer: None,
            framebuffer_record: None,
            acpi_rsdp: None,
            version: None,
            cbmem_console: None,
            timestamps: None,
            tsc_freq_khz: None,
            payload_mm: PayloadMmInfo::default(),
            smbios: None,
            #[cfg(feature = "memory-boot")]
            efi_image: EfiImageRecord::Missing,
            smmstorev2: None,
            smmstorev2_offered: false,
            spi_flash: None,
            boot_media: None,
            cfr_raw: None,
            devicetree: None,
            efi_fw_info: None,
            capsules: heapless::Vec::new(),
            tpm_log: None,
            boot_events: None,
        }
    }
}

/// Largest coreboot table byte count validated. coreboot allocates at
/// most `COREBOOT_TABLE_SIZE` for the table (8 KiB on arm/riscv, 32 KiB
/// on x86); the cap keeps a garbage length from making the checksum pass
/// read far past it.
const MAX_TABLE_BYTES: u32 = 64 * 1024;

const MAX_FORWARD_DEPTH: usize = 4;

/// RFC 1071 one's-complement checksum, byte-identical to coreboot's
/// `ipchksum` on the little-endian targets supported here.
fn ip_checksum(data: &[u8]) -> u16 {
    let (words, remainder) = data.as_chunks::<2>();
    let mut sum = words
        .iter()
        .map(|word| u64::from(u16::from_le_bytes(*word)))
        .chain(remainder.iter().map(|&last| u64::from(last)))
        .sum::<u64>();
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// coreboot always writes `header_bytes == sizeof(struct lb_header)` and
/// checksums exactly that struct, so any other header size is rejected.
/// # Safety
///
/// `header` must be readable for `available` bytes. Neither a signature nor
/// a matching checksum establishes that the advertised table is readable.
unsafe fn validate_header(header: *const CbHeader, available: usize) -> bool {
    if available < size_of::<CbHeader>() {
        return false;
    }
    // SAFETY: caller guarantees the header struct itself is readable.
    let (signature, header_bytes, table_bytes, table_checksum) = unsafe {
        let header = &*header;
        (
            header.signature,
            header.header_bytes,
            header.table_bytes,
            header.table_checksum,
        )
    };
    if &signature != b"LBIO"
        || header_bytes != size_of::<CbHeader>() as u32
        || table_bytes > MAX_TABLE_BYTES
        || header_bytes as usize + table_bytes as usize > available
    {
        return false;
    }
    // SAFETY: both regions fit within the caller's readable extent.
    unsafe {
        let base = header as *const u8;
        let header_slice = core::slice::from_raw_parts(base, header_bytes as usize);
        // The header checksum covers the whole header including its own
        // field, so a valid header checksums to zero.
        if ip_checksum(header_slice) != 0 {
            return false;
        }
        let table_slice =
            core::slice::from_raw_parts(base.add(header_bytes as usize), table_bytes as usize);
        ip_checksum(table_slice) == table_checksum as u16
    }
}

fn fallback_or_empty(info: &mut CorebootInfo, reason: &str) {
    #[cfg(feature = "fallback-memory-map")]
    {
        log::warn!("{reason}; using fallback memory map");
        create_fallback_memory_map(info);
    }
    #[cfg(not(feature = "fallback-memory-map"))]
    {
        let _ = info;
        log::error!("{reason}; fallback memory map not compiled in");
    }
}

/// # Safety
///
/// The pointer must point to valid coreboot tables.
pub unsafe fn parse(ptr: *const u8) -> CorebootInfo {
    let mut info = CorebootInfo::new();

    let header = if ptr.is_null() {
        log::warn!("Coreboot table pointer is null, scanning memory...");
        unsafe { scan_for_header() }
    } else if let Some(header) = unsafe { find_header(ptr) } {
        Some(header)
    } else {
        log::warn!(
            "No coreboot table at entry pointer {:p}, scanning memory...",
            ptr
        );
        unsafe { scan_for_header() }
    };

    let header = match header {
        Some(h) => h,
        None => {
            fallback_or_empty(&mut info, "could not find a valid coreboot header");
            return info;
        }
    };

    // Safety: find_header/scan_for_header only return headers accepted by
    // validate_header (signature, sizes, and both checksums).
    unsafe {
        let table_bytes = (*header).table_bytes;
        log::debug!("Found coreboot header: {} bytes of tables", table_bytes);

        iterate_table_records(header, &mut info, 0);
    }

    if info.memory_map.is_empty() {
        fallback_or_empty(&mut info, "no memory map found in coreboot tables");
    }

    info
}

#[cfg(feature = "fallback-memory-map")]
fn create_fallback_memory_map(info: &mut CorebootInfo) {
    log::info!("Creating fallback memory map for QEMU");

    // Standard QEMU/PC memory layout:
    // 0x00000000 - 0x0009FFFF: Low memory (640 KB) - usable
    // 0x000A0000 - 0x000FFFFF: VGA + ROM (384 KB) - reserved
    // 0x00100000 - 0x07FFFFFF: Extended memory (up to ~128 MB for safety) - usable
    // We reserve the first 2MB for our code and page tables

    let _ = info.memory_map.push(MemoryRegion {
        start: 0x1000,
        size: 0x9F000,
        region_type: MemoryType::Ram,
    });

    let _ = info.memory_map.push(MemoryRegion {
        start: 0x200000,
        size: 0x1E00_0000,
        region_type: MemoryType::Ram,
    });

    info.serial = Some(SerialInfo {
        serial_type: 1,
        baseaddr: 0x3f8,
        baud: 115200,
        regwidth: 1,
        input_hertz: 1843200,
    });

    log::info!(
        "Fallback memory map: {} regions, {} MB total",
        info.memory_map.len(),
        (0x9F000 + 0x1E00_0000) / (1024 * 1024)
    );
}

/// # Safety
///
/// Unlike a scan candidate, this pointer must address a firmware-provided
/// table area: the header and its advertised body must be readable. Do not
/// infer this contract from the signature or checksum. The body may exceed
/// the 4 KiB search window used for legacy low-memory stubs.
unsafe fn find_header(ptr: *const u8) -> Option<*const CbHeader> {
    let header = ptr.cast::<CbHeader>();
    // SAFETY: the caller guarantees the firmware-provided table area.
    unsafe {
        let table_bytes = (*header).table_bytes;
        if table_bytes > MAX_TABLE_BYTES {
            return None;
        }
        let available = size_of::<CbHeader>() + table_bytes as usize;
        validate_header(header, available).then_some(header)
    }
}

unsafe fn scan_for_header() -> Option<*const CbHeader> {
    // Coreboot tables can be found at several locations:
    // 1. Low memory (0x00000 - 0x01000)
    // 2. At the top of low memory / EBDA area
    // 3. In the BIOS area (0xF0000 - 0xFFFFF)
    // 4. In high memory (where coreboot typically puts them)

    // Safety: scanning known firmware memory regions for coreboot table signatures.
    unsafe {
        // Use without_provenance instead of null to avoid UB with ptr::add on null
        if let Some(header) = scan_for_header_at(core::ptr::without_provenance::<u8>(0), 0x1000) {
            log::debug!("Found coreboot tables in low memory");
            return Some(header);
        }

        if let Some(header) = scan_for_header_at(0x9F000 as *const u8, 0x1000) {
            log::debug!("Found coreboot tables in EBDA area");
            return Some(header);
        }

        if let Some(header) = scan_for_header_at(0xF0000 as *const u8, 0x10000) {
            log::debug!("Found coreboot tables in BIOS area");
            return Some(header);
        }
    }

    None
}

unsafe fn scan_for_header_at(base: *const u8, size: usize) -> Option<*const CbHeader> {
    // coreboot aligns the header to 16 bytes; only slots whose whole
    // header lies inside the region are candidates.
    let last = size.checked_sub(size_of::<CbHeader>())?;
    (0..=last).step_by(16).find_map(|offset| {
        // Safety: caller guarantees [base, base+size) is readable, and the
        // candidate header lies inside it.
        unsafe {
            let header = base.add(offset) as *const CbHeader;
            if (*header).signature != *b"LBIO" {
                return None;
            }
            if validate_header(header, size - offset) {
                Some(header)
            } else {
                log::debug!("Ignoring LBIO at {:p}: failed validation", header);
                None
            }
        }
    })
}

fn parse_record(
    table_header: *const CbHeader,
    record_bytes: &[u8],
    info: &mut CorebootInfo,
    depth: usize,
) {
    let Ok((header, _)) = CbRecord::read_from_prefix(record_bytes) else {
        return;
    };
    let tag = header.tag;

    match tag {
        tags::CB_TAG_MEMORY => {
            parse_memory(record_bytes, info);
        }
        tags::CB_TAG_SERIAL => {
            parse_serial(record_bytes, info);
        }
        tags::CB_TAG_FRAMEBUFFER => {
            parse_framebuffer(table_header, record_bytes, info);
        }
        tags::CB_TAG_FORWARD => {
            unsafe { parse_forward(record_bytes, info, depth) };
        }
        tags::CB_TAG_ACPI_RSDP => {
            parse_acpi_rsdp(record_bytes, info);
        }
        tags::CB_TAG_TIMESTAMPS => {
            parse_timestamps(record_bytes, info);
        }
        tags::CB_TAG_TSC_INFO => {
            parse_tsc_info(record_bytes, info);
        }
        tags::CB_TAG_PAYLOAD_MM_INTERFACE_INFO => {
            if let Ok((mm, _)) = CbPayloadMmInterfaceInfo::read_from_prefix(record_bytes) {
                info.payload_mm.apm_cmd = Some(mm.apm_cmd);
                info.payload_mm.smm_is_64bit = mm.bootloader_smm_is_64bit != 0;
            }
        }
        tags::CB_TAG_PAYLOAD_MM_SMRAM_REGION | tags::CB_TAG_PAYLOAD_MM_SHARED_MEM => {
            if let Ok((range, _)) = CbPayloadMmRange::read_from_prefix(record_bytes) {
                let value = Some((range.physical_start, range.physical_size));
                if tag == tags::CB_TAG_PAYLOAD_MM_SMRAM_REGION {
                    info.payload_mm.smram = value;
                } else {
                    info.payload_mm.shared_mem = value;
                }
            }
        }
        tags::CB_TAG_CBMEM_CONSOLE => {
            parse_cbmem_console(record_bytes, info);
        }
        tags::CB_TAG_CBMEM_ENTRY => {
            parse_cbmem_entry(record_bytes, info);
        }
        tpm_tags::CB_TAG_TPM_CB_LOG => {
            parse_tpm_cb_log_ref(record_bytes, info);
        }
        tags::CB_TAG_SMMSTOREV2 => {
            info.smmstorev2_offered = true;
            parse_smmstorev2(record_bytes, info);
        }
        tags::CB_TAG_SPI_FLASH => {
            parse_spi_flash(record_bytes, info);
        }
        tags::CB_TAG_BOOT_MEDIA_PARAMS => {
            parse_boot_media_params(record_bytes, info);
        }
        tags::CB_TAG_CFR_ROOT => {
            save_cfr_raw(record_bytes, info);
        }
        tags::CB_TAG_DEVICETREE => {
            parse_devicetree(record_bytes, info);
        }
        tags::CB_TAG_EFI_FW_INFO => {
            parse_efi_fw_info(record_bytes, info);
        }
        tags::CB_TAG_CAPSULE => {
            parse_capsule(record_bytes, info);
        }
        tags::CB_TAG_VERSION => {
            if record_bytes.len() > 8 {
                let len = record_bytes.len() - 8;
                // Safety: The coreboot tables are in firmware memory that persists
                // for the entire boot, so 'static lifetime is appropriate.
                let string_bytes: &'static [u8] =
                    unsafe { core::slice::from_raw_parts(record_bytes.as_ptr().add(8), len) };
                if let Ok(s) = core::str::from_utf8(string_bytes) {
                    info.version = Some(s.trim_end_matches('\0'));
                    log::debug!("Coreboot version: {}", info.version.unwrap());
                }
            }
        }
        _ => {
            log::trace!("Ignoring coreboot tag: {:#x}", tag);
        }
    }
}

fn parse_memory(record_bytes: &[u8], info: &mut CorebootInfo) {
    if record_bytes.len() <= 8 {
        return;
    }
    let data = &record_bytes[8..];
    let num_entries = data.len() / core::mem::size_of::<CbMemoryRange>();

    log::debug!("Parsing {} memory regions", num_entries);

    let mut remaining = data;
    while !remaining.is_empty() {
        let Ok((range, rest)) = CbMemoryRange::read_from_prefix(remaining) else {
            break;
        };

        let start = range.start;
        let range_size = range.size;
        let mem_type = range.mem_type;

        let region_type = MemoryType::try_from(mem_type).unwrap_or(MemoryType::Reserved);

        let region = MemoryRegion {
            start,
            size: range_size,
            region_type,
        };

        if info.memory_map.push(region).is_err() {
            log::warn!("Memory map full, ignoring remaining regions");
            break;
        }

        remaining = rest;
    }
}

fn parse_serial(record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((serial, tail)) = CbSerial::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse serial record");
        return;
    };

    let serial_type = serial.serial_type;
    let baseaddr = wide_address(tail, serial.baseaddr_deprecated);
    let baud = serial.baud;
    let regwidth = serial.regwidth;
    let input_hertz = serial.input_hertz;

    info.serial = Some(SerialInfo {
        serial_type,
        baseaddr,
        baud,
        regwidth,
        input_hertz,
    });

    log::debug!(
        "Serial port: type={}, base={:#x}, baud={}",
        serial_type,
        baseaddr,
        baud
    );
}

fn parse_framebuffer(table_header: *const CbHeader, record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((fb, _)) = CbFramebuffer::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse framebuffer record");
        return;
    };

    let physical_address = fb.physical_address;
    let x_resolution = fb.x_resolution;
    let y_resolution = fb.y_resolution;
    let bytes_per_line = fb.bytes_per_line;
    let bits_per_pixel = fb.bits_per_pixel;
    let red_mask_pos = fb.red_mask_pos;
    let red_mask_size = fb.red_mask_size;
    let green_mask_pos = fb.green_mask_pos;
    let green_mask_size = fb.green_mask_size;
    let blue_mask_pos = fb.blue_mask_pos;
    let blue_mask_size = fb.blue_mask_size;

    info.framebuffer = Some(FramebufferInfo {
        physical_address,
        x_resolution,
        y_resolution,
        bytes_per_line,
        bits_per_pixel,
        red_mask_pos,
        red_mask_size,
        green_mask_pos,
        green_mask_size,
        blue_mask_pos,
        blue_mask_size,
    });

    // SAFETY: Coreboot tables are placed in reserved memory (LB_MEM_TABLE type) that
    // persists throughout the boot process. The addresses remain valid and stable until
    // the OS takes over, at which point we've already invalidated the record.
    info.framebuffer_record = Some(FramebufferRecord {
        header_addr: table_header as u64,
        record_addr: record_bytes.as_ptr() as u64,
    });

    log::debug!(
        "Framebuffer: {}x{} @ {:#x}, {} bpp (record at {:#x})",
        x_resolution,
        y_resolution,
        physical_address,
        bits_per_pixel,
        record_bytes.as_ptr() as u64
    );
}

/// # Safety
/// `header` must point to a `CbHeader` accepted by [`validate_header`].
unsafe fn iterate_table_records(header: *const CbHeader, info: &mut CorebootInfo, depth: usize) {
    // Safety: caller guarantees header points to a CbHeader accepted by validate_header.
    unsafe {
        let table_bytes = (*header).table_bytes;
        let header_bytes = (*header).header_bytes;
        let table_start = (header as *const u8).add(header_bytes as usize);
        let mut offset = 0u32;

        while offset < table_bytes {
            let remaining = table_bytes - offset;

            if remaining < 8 {
                log::warn!("Truncated record header at offset {}", offset);
                break;
            }

            let record_ptr = table_start.add(offset as usize);

            let record_header_bytes = core::slice::from_raw_parts(record_ptr, 8);
            let Ok((record_header, _)) = CbRecord::read_from_prefix(record_header_bytes) else {
                log::warn!("Failed to parse record header");
                break;
            };
            let record_size = record_header.size;

            if record_size < 8 {
                log::warn!("Invalid record size: {}", record_size);
                break;
            }

            if record_size > remaining {
                log::warn!(
                    "Record size {} exceeds remaining table bytes {} at offset {}",
                    record_size,
                    remaining,
                    offset
                );
                break;
            }

            let record_bytes = core::slice::from_raw_parts(record_ptr, record_size as usize);
            parse_record(header, record_bytes, info, depth);

            offset += record_size;
        }
    }
}

/// Without updating both checksums in `CbHeader`, userspace `cbmem`
/// (`lbtable_scan`) rejects the entire coreboot table as corrupt.
/// # Safety
///
/// `record` must point to a writable, identity-mapped `CbHeader` and record
/// within coreboot table memory, with exclusive access while this runs.
#[cfg(feature = "efi")]
pub(crate) unsafe fn invalidate_record_tag(record: FramebufferRecord, expected_tag: u32) -> bool {
    if record.header_addr == 0 || record.record_addr == 0 || !record.record_addr.is_multiple_of(4) {
        return false;
    }

    // SAFETY: caller guarantees `record.header_addr` points to a readable `CbHeader`.
    let header_bytes_slice = unsafe {
        core::slice::from_raw_parts(record.header_addr as *const u8, size_of::<CbHeader>())
    };
    let Ok(mut header) = CbHeader::read_from_bytes(header_bytes_slice) else {
        return false;
    };
    let header_bytes = header.header_bytes;
    let table_bytes = header.table_bytes;
    if &header.signature != b"LBIO"
        || header_bytes != size_of::<CbHeader>() as u32
        || table_bytes > MAX_TABLE_BYTES
    {
        log::warn!(
            "Coreboot table header at {:#x} invalid, not invalidating record",
            record.header_addr
        );
        return false;
    }

    let Some(body_start) = record.header_addr.checked_add(u64::from(header_bytes)) else {
        return false;
    };
    let Some(body_end) = body_start.checked_add(u64::from(table_bytes)) else {
        return false;
    };
    if record.record_addr < body_start
        || record
            .record_addr
            .checked_add(4)
            .is_none_or(|end| end > body_end)
    {
        log::warn!(
            "Coreboot record {:#x} lies outside table body {:#x}..{:#x}",
            record.record_addr,
            body_start,
            body_end
        );
        return false;
    }

    let tag_ptr = record.record_addr as *mut u32;
    // SAFETY: `record_addr` is 4-byte aligned and inside the table body.
    let old_tag = unsafe { tag_ptr.read() };
    if old_tag != expected_tag {
        log::warn!(
            "Coreboot record at {:#x} has unexpected tag {:#x}, not invalidating",
            record.record_addr,
            old_tag
        );
        return false;
    }

    // SAFETY: caller grants exclusive write access to the coreboot table.
    unsafe { tag_ptr.write(tags::CB_TAG_UNUSED) };

    // SAFETY: `body_start..body_end` is the validated table body.
    let body =
        unsafe { core::slice::from_raw_parts(body_start as *const u8, table_bytes as usize) };
    header.table_checksum = u32::from(ip_checksum(body));
    header.header_checksum = 0;
    header.header_checksum = u32::from(ip_checksum(header.as_bytes()));

    // SAFETY: `header_addr` is writable for `size_of::<CbHeader>()` bytes.
    let header_dst = unsafe {
        core::slice::from_raw_parts_mut(record.header_addr as *mut u8, size_of::<CbHeader>())
    };
    header_dst.copy_from_slice(header.as_bytes());

    log::info!(
        "Invalidated coreboot record at {:#x} (tag: {:#x} -> {:#x}, updated table checksums at {:#x})",
        record.record_addr,
        old_tag,
        tags::CB_TAG_UNUSED,
        record.header_addr
    );
    true
}

/// # Safety
/// This function must follow a memory pointer from the coreboot tables,
/// which requires trusting that the pointer is valid.
unsafe fn parse_forward(record_bytes: &[u8], info: &mut CorebootInfo, depth: usize) {
    if depth >= MAX_FORWARD_DEPTH {
        log::warn!("Refusing to follow coreboot forward pointer beyond depth {MAX_FORWARD_DEPTH}");
        return;
    }
    let Ok((forward, _)) = CbForward::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse forward record");
        return;
    };
    let forward_addr = forward.forward;
    let new_ptr = forward_addr as *const u8;

    log::debug!("Following forward pointer to {:#x}", forward_addr);

    // Safety: find_header only returns a header accepted by
    // validate_header; see it for the region contract.
    unsafe {
        let Some(header) = find_header(new_ptr) else {
            log::warn!("No valid coreboot header at forwarded location");
            return;
        };

        let table_bytes = (*header).table_bytes;
        log::debug!(
            "Found forwarded coreboot header: {} bytes of tables",
            table_bytes
        );

        iterate_table_records(header, info, depth + 1);
    }
}

fn parse_acpi_rsdp(record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((rsdp, _)) = CbAcpiRsdp::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse ACPI RSDP record");
        return;
    };
    let rsdp_pointer = rsdp.rsdp_pointer;
    info.acpi_rsdp = Some(rsdp_pointer);

    log::debug!("ACPI RSDP: {:#x}", rsdp_pointer);
}

fn parse_tsc_info(record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((tsc, _)) = CbTscInfo::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse TSC info record");
        return;
    };
    let freq_khz = tsc.freq_khz;
    if freq_khz != 0 {
        info.tsc_freq_khz = Some(freq_khz);
    }
}

fn parse_devicetree(record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((dt, _)) = CbDevicetree::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse devicetree record");
        return;
    };
    let fdt_pointer = dt.fdt_pointer;
    let fdt_size = dt.fdt_size;
    info.devicetree = Some((fdt_pointer, fdt_size));
    log::debug!("Devicetree: {:#x} ({} bytes)", fdt_pointer, fdt_size);
}

fn parse_efi_fw_info(record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((fw_info, _)) = CbEfiFwInfo::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse EFI firmware info record");
        return;
    };

    let version = fw_info.version;
    let lsv = fw_info.lowest_supported_version;
    let fw_size = fw_info.fw_size;

    info.efi_fw_info = Some(EfiFwInfo {
        guid: fw_info.guid,
        version,
        lowest_supported_version: lsv,
        fw_size,
    });

    log::info!(
        "EFI FW info: version={:#x}, LSV={:#x}, size={} KB",
        version,
        lsv,
        fw_size / 1024
    );
}

fn parse_capsule(record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((capsule, _)) = CbCapsule::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse capsule record");
        return;
    };

    let base = capsule.range_start;
    let size = capsule.range_size;

    if base == 0 || size == 0 {
        log::warn!(
            "Ignoring invalid capsule region: base={:#x}, size={}",
            base,
            size
        );
        return;
    }

    if info.capsules.push(CapsuleRegion { base, size }).is_err() {
        log::warn!("Too many capsule records (max {})", MAX_CAPSULES);
        return;
    }

    log::info!("Capsule region: base={:#x}, size={} bytes", base, size);
}

fn parse_cbmem_console(record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((cbmem_ref, _)) = CbCbmemRef::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse CBMEM console record");
        return;
    };
    let cbmem_addr = cbmem_ref.cbmem_addr;
    info.cbmem_console = Some(cbmem_addr);

    log::debug!("CBMEM console: {:#x}", cbmem_addr);
}

fn parse_timestamps(record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((cbmem_ref, _)) = CbCbmemRef::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse timestamps record");
        return;
    };
    let cbmem_addr = cbmem_ref.cbmem_addr;
    info.timestamps = Some(cbmem_addr);

    log::debug!("Timestamp table: {:#x}", cbmem_addr);
}

fn parse_tpm_cb_log_ref(record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((cbmem_ref, _)) = CbCbmemRef::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse TPM CB log reference");
        return;
    };

    let address = cbmem_ref.cbmem_addr;
    if address == 0 {
        log::warn!("TPM CB log reference has a null address");
        return;
    }

    // SAFETY: coreboot records point at CBMEM regions that remain valid for
    // the payload lifetime. We only read the fixed 4-byte table header here.
    let header = unsafe { core::slice::from_raw_parts(address as *const u8, 4) };
    let max_entries = u16::from_le_bytes([header[0], header[1]]) as u32;
    let num_entries = u16::from_le_bytes([header[2], header[3]]) as u32;
    let entry_count = num_entries.min(max_entries);
    let entry_size = 4 + 10 + 64 + 4 + 50;
    let size = 4 + entry_count * entry_size;

    log::info!(
        "TPM event log found: coreboot-specific format at {:#x} ({} used entries)",
        address,
        entry_count,
    );

    if info.tpm_log.is_none() {
        info.tpm_log = Some(TpmLogInfo {
            address,
            size,
            cbmem_id: cbmem_ids::CBMEM_ID_TPM_CB_LOG,
        });
    }
}

/// The `TCG_PCClientPCREvent` that starts both kinds of coreboot TPM log. Its
/// data is a Spec ID event.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct TpmLogHeader {
    pcr_index: U32,
    event_type: U32,
    digest: [u8; 20],
    event_data_size: U32,
}

/// The Spec ID event up to where the TPM 1.2 and 2.0 forms differ.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct SpecIdEventHeader {
    signature: [u8; 16],
    platform_class: U32,
    spec_version_minor: u8,
    spec_version_major: u8,
    spec_errata: u8,
    uintn_size: u8,
}

/// coreboot's vendor info in the Spec ID event (`struct tpm_1_vendor` and
/// `struct tpm_2_vendor`).
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct TpmLogVendorInfo {
    reserved: u8,
    version_major: u8,
    version_minor: u8,
    magic: U32,
    max_entries: U16,
    num_entries: U16,
    entry_size: U32,
}

fn compute_cbmem_tpm_log_used_size(address: u64, allocation_size: u32, id: u32) -> Option<u32> {
    if address == 0 || allocation_size == 0 {
        return None;
    }
    // SAFETY: coreboot's CBMEM entry describes a CBMEM allocation that remains
    // valid for the payload lifetime. We only read within the advertised
    // allocation and validate the embedded coreboot TPM log header before use.
    let log =
        unsafe { core::slice::from_raw_parts(address as *const u8, allocation_size as usize) };
    tpm_log_used_size(log, id)
}

fn tpm_log_used_size(log: &[u8], id: u32) -> Option<u32> {
    let (header, tail) = TpmLogHeader::ref_from_prefix(log).ok()?;
    let (spec_id, entries) = tail.split_at_checked(header.event_data_size.get() as usize)?;
    let (_, tail) = SpecIdEventHeader::ref_from_prefix(spec_id).ok()?;
    let (vendor, magic) = match id {
        cbmem_ids::CBMEM_ID_TCPA_TCG_LOG => (tail, *b"CBT1"),
        cbmem_ids::CBMEM_ID_TPM2_TCG_LOG => {
            let (count, tail) = U32::ref_from_prefix(tail).ok()?;
            let (_, tail) =
                <[[U16; 2]]>::ref_from_prefix_with_elems(tail, count.get() as usize).ok()?;
            (tail, *b"CBT2")
        }
        _ => return None,
    };
    let (vendor_size, vendor) = vendor.split_first()?;
    let (vendor, _) = TpmLogVendorInfo::ref_from_prefix(vendor).ok()?;
    if usize::from(*vendor_size) < size_of::<TpmLogVendorInfo>()
        || vendor.magic.to_bytes() != magic
        || vendor.num_entries.get() > vendor.max_entries.get()
        || vendor.entry_size.get() == 0
    {
        return None;
    }

    let used = u32::from(vendor.num_entries.get()).checked_mul(vendor.entry_size.get())?;
    entries.get(..used as usize)?;
    u32::try_from(log.len() - entries.len())
        .ok()?
        .checked_add(used)
}

fn parse_cbmem_entry(record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((entry, _)) = CbCbmemEntry::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse CBMEM entry record");
        return;
    };

    let id = entry.id;
    let address = entry.address;
    let entry_size = entry.entry_size;

    match id {
        cbmem_ids::CBMEM_ID_SMBIOS => {
            info.smbios = Some(address);
            log::info!(
                "SMBIOS tables found at {:#x} (size {} bytes)",
                address,
                entry_size
            );
        }
        #[cfg(feature = "memory-boot")]
        cbmem_ids::CBMEM_ID_EFI_IMAGE => {
            info.efi_image = match info.efi_image {
                EfiImageRecord::Missing => EfiImageRecord::Found {
                    address,
                    size: entry_size,
                },
                _ => EfiImageRecord::Duplicate,
            };
        }
        cbmem_ids::CBMEM_ID_ELOG_BOOT => {
            info.boot_events = Some((address, entry_size));
            log::info!("Boot events found at {:#x} ({} bytes)", address, entry_size);
        }
        cbmem_ids::CBMEM_ID_TPM_CB_LOG
        | cbmem_ids::CBMEM_ID_TCPA_TCG_LOG
        | cbmem_ids::CBMEM_ID_TPM2_TCG_LOG => {
            let format_name = match id {
                cbmem_ids::CBMEM_ID_TPM_CB_LOG => "coreboot-specific",
                cbmem_ids::CBMEM_ID_TCPA_TCG_LOG => "TCG 1.2 (SHA1)",
                cbmem_ids::CBMEM_ID_TPM2_TCG_LOG => "TCG 2.0 (crypto-agile)",
                _ => "unknown",
            };
            let used_size = match id {
                cbmem_ids::CBMEM_ID_TCPA_TCG_LOG | cbmem_ids::CBMEM_ID_TPM2_TCG_LOG => {
                    match compute_cbmem_tpm_log_used_size(address, entry_size, id) {
                        Some(size) => size,
                        None => {
                            log::warn!(
                                "Ignoring invalid {} TPM event log at {:#x} (allocation {} bytes)",
                                format_name,
                                address,
                                entry_size
                            );
                            return;
                        }
                    }
                }
                _ => entry_size,
            };

            log::info!(
                "TPM event log found: {} format at {:#x} ({} used of {} bytes)",
                format_name,
                address,
                used_size,
                entry_size,
            );
            let should_replace = match info.tpm_log {
                None => true,
                Some(ref existing) => matches!(
                    (existing.cbmem_id, id),
                    (cbmem_ids::CBMEM_ID_TPM_CB_LOG, _)
                        | (
                            cbmem_ids::CBMEM_ID_TCPA_TCG_LOG,
                            cbmem_ids::CBMEM_ID_TPM2_TCG_LOG,
                        )
                ),
            };
            if should_replace {
                info.tpm_log = Some(TpmLogInfo {
                    address,
                    size: used_size,
                    cbmem_id: id,
                });
            }
        }
        _ => {
            log::trace!(
                "CBMEM entry: id={:#x}, address={:#x}, size={}",
                id,
                address,
                entry_size
            );
        }
    }
}

fn parse_smmstorev2(record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((smmstore, tail)) = CbSmmstorev2::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse SMMSTORE v2 record");
        return;
    };

    let num_blocks = smmstore.num_blocks;
    let block_size = smmstore.block_size;
    let com_buffer = smmstore.com_buffer;
    let com_buffer_size = smmstore.com_buffer_size;
    let apm_cmd = smmstore.apm_cmd;
    let mmap_addr = wide_address(tail, smmstore.mmap_addr_deprecated);

    let total_size = num_blocks as u64 * block_size as u64;

    info.smmstorev2 = Some(Smmstorev2Info {
        num_blocks,
        block_size,
        mmap_addr,
        com_buffer,
        com_buffer_size,
        apm_cmd,
    });

    log::info!(
        "SMMSTORE v2: {} blocks x {} KB = {} KB at {:#x}",
        num_blocks,
        block_size / 1024,
        total_size / 1024,
        mmap_addr
    );
    log::debug!(
        "  COM buffer: {:#x} ({} bytes), APM cmd: {:#x}",
        com_buffer,
        com_buffer_size,
        apm_cmd
    );
}

fn parse_spi_flash(record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((spi_flash, _)) = CbSpiFlash::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse SPI flash record");
        return;
    };

    let flash_size = spi_flash.flash_size;
    let sector_size = spi_flash.sector_size;
    let erase_cmd = spi_flash.erase_cmd;
    let mmap_count = spi_flash.mmap_count as usize;

    log::info!(
        "SPI flash: {} MB, sector size {} KB, {} mmap windows",
        flash_size / (1024 * 1024),
        sector_size / 1024,
        mmap_count
    );

    let mut mmap_windows = heapless::Vec::new();

    if mmap_count > 0 && record_bytes.len() > core::mem::size_of::<CbSpiFlash>() {
        let windows_data = &record_bytes[core::mem::size_of::<CbSpiFlash>()..];
        let mut remaining = windows_data;

        for i in 0..mmap_count.min(MAX_FLASH_MMAP_WINDOWS) {
            let Ok((window, rest)) = FlashMmapWindow::read_from_prefix(remaining) else {
                break;
            };

            let flash_base = window.flash_base;
            let host_base = window.host_base;
            let win_size = window.size;

            log::debug!(
                "  mmap window {}: flash {:#x} -> host {:#x}, size {} MB",
                i,
                flash_base,
                host_base,
                win_size / (1024 * 1024)
            );

            let _ = mmap_windows.push(FlashMmapWindow {
                flash_base,
                host_base,
                size: win_size,
            });
            remaining = rest;
        }
    }

    info.spi_flash = Some(SpiFlashInfo {
        flash_size,
        sector_size,
        erase_cmd,
        mmap_windows,
    });
}

fn save_cfr_raw(record_bytes: &[u8], info: &mut CorebootInfo) {
    // Safety: coreboot tables persist in firmware memory for the entire boot.
    let static_bytes: &'static [u8] =
        unsafe { core::slice::from_raw_parts(record_bytes.as_ptr(), record_bytes.len()) };
    info.cfr_raw = Some(static_bytes);
}

fn parse_boot_media_params(record_bytes: &[u8], info: &mut CorebootInfo) {
    let Ok((params, _)) = CbBootMediaParams::read_from_prefix(record_bytes) else {
        log::warn!("Failed to parse boot media params record");
        return;
    };

    let fmap_offset = params.fmap_offset;
    let cbfs_offset = params.cbfs_offset;
    let cbfs_size = params.cbfs_size;
    let boot_media_size = params.boot_media_size;

    log::info!(
        "Boot media: {} MB, FMAP at {:#x}, CBFS at {:#x} ({} MB)",
        boot_media_size / (1024 * 1024),
        fmap_offset,
        cbfs_offset,
        cbfs_size / (1024 * 1024)
    );

    info.boot_media = Some(BootMediaInfo {
        fmap_offset,
        cbfs_offset,
        cbfs_size,
        boot_media_size,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_matches_rfc1071_vector_and_odd_trailer() {
        // RFC 1071's example checksums to 0x220d in network byte order.
        assert_eq!(
            ip_checksum(&[0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7]),
            0x0d22
        );
        assert_eq!(ip_checksum(&[1, 2, 3]), 0xfdfb);
        assert_eq!(ip_checksum(&[]), 0xffff);
    }
}
