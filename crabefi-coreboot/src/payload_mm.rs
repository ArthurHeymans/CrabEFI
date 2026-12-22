//! Load the payload MM build of the runtime image into the SMRAM area coreboot
//! reserves for the payload (coreboot `drivers/payload_mm_interface`,
//! `PAYLOAD_MM_CMD_LOAD_AND_CALL_CORE`). It then owns the variable store and
//! the ring-0 runtime image forwards variable services to it.
//!
//! coreboot accepts exactly one load per boot. This runs before any third-party
//! code, so nothing else can claim the payload MM area first.

use core::ptr::{addr_of, addr_of_mut};

use crabefi::drivers::mmio::MmioRegion;
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned, little_endian::U32};

use crate::fmap::{FMAP_AREA_SIZE, FMAP_HEADER_SIZE, FMAP_SIGNATURE, FmapArea, FmapHeader};
use crate::tables::{BootMediaInfo, PayloadMmInfo, SpiFlashInfo};

static MM_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/payload_mm.img"));

const PAYLOAD_MM_CMD_LOAD_AND_CALL_CORE: u32 = 1;
const PLD_MM_LOAD_CONTEXT_REVISION: u8 = 1;

/// coreboot `struct payload_mm_load_context`.
#[repr(C, packed)]
struct LoadContext {
    header_size: u16,
    header_revision: u8,
    reserved: u8,
    mm_core_source_address: u64,
    mm_core_destination_address: u32,
    mm_core_size: u32,
    mm_entrypoint_offset: u32,
    mm_entrypoint_arg1: u64,
    mm_entrypoint_arg2: u64,
    mm_entrypoint_arg3: u64,
    implementation_private_data: u64,
}

/// crabefi-mm `InitConfig` (passed as `arg1`, copied by MM at init).
#[repr(C)]
struct InitConfig {
    magic: u64,
    version: u32,
    size: u32,
    mm_area_base: u64,
    mm_area_size: u64,
    comm_base: u64,
    comm_size: u64,
    flash_base: u64,
    flash_size: u64,
    store_offset: u64,
    store_size: u64,
}

const INIT_MAGIC: u64 = 0x4749_4643_4d4d_4243; // "CBMMCFIG"

const STAGING_SIZE: usize = 1024 * 1024;

#[repr(C, align(4096))]
struct Staging([u8; STAGING_SIZE]);

// Payload .bss lies below 4 GiB, where coreboot's SMM can reach it.
static mut STAGING: Staging = Staging([0; STAGING_SIZE]);

unsafe extern "C" {
    static _mm_comm_start: u8;
    static _mm_comm_end: u8;
}

/// Request buffer shared with MM (linker region, see x86_64-coreboot.ld).
fn comm_buffer() -> (u64, u64) {
    let start = core::ptr::addr_of!(_mm_comm_start) as u64;
    let end = core::ptr::addr_of!(_mm_comm_end) as u64;
    (start, end - start)
}

/// APM command used for variable requests; coreboot enters payload MM on any
/// software SMI and 0 is its no-op command.
const REQUEST_APM_CMD: u8 = 0;

static LOADED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Host address of flash offset 0 once loaded (see `flash_mapping`).
static MAPPED_BASE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Size of the window at [`MAPPED_BASE`].
static MAPPED_SIZE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Host address of flash offset 0 and the size mapped from there: the SPI
/// mmap window that starts at flash offset 0 and holds the FMAP (AMD maps the
/// first 16 MiB of a larger flash below 4 GiB), else the whole boot media
/// ending at 4 GiB.
fn flash_mapping(
    boot_media: BootMediaInfo,
    spi_flash: Option<&SpiFlashInfo>,
) -> Option<(u64, u64)> {
    if let Some(window) = spi_flash.and_then(|spi| {
        spi.mmap_windows.iter().find(|window| {
            window.flash_base == 0 && boot_media.fmap_offset < u64::from(window.size)
        })
    }) {
        return Some((u64::from(window.host_base), u64::from(window.size)));
    }
    // No windows (e.g. AMD ROM Armor 3: no SPI flash device): the first
    // 16 MiB end at 4 GiB (AMD ROM2; the whole boot media when it is no
    // larger). Accept it only if the FMAP shows up there.
    let size = boot_media.boot_media_size;
    let window = size.min(16 * 1024 * 1024);
    let base = (1u64 << 32).checked_sub(window)?;
    (window != 0
        && boot_media.fmap_offset + 8 <= window
        && fmap_signature_at(base + boot_media.fmap_offset))
    .then_some((base, window))
}

fn fmap_signature_at(address: u64) -> bool {
    let mut signature = [0u8; 8];
    // SAFETY: inside the flash window mapped right below 4 GiB.
    let Ok(flash) = (unsafe { MmioRegion::try_new(address, signature.len()) }) else {
        return false;
    };
    flash.read_bytes(0, &mut signature);
    &signature == b"__FMAP__"
}
/// Keep the request buffer across ExitBootServices (after allocator init).
pub fn reserve_buffer() {
    if !LOADED.load(core::sync::atomic::Ordering::Acquire) {
        return;
    }
    let (base, size) = comm_buffer();
    if crabefi::efi::allocator::carve_out_region(
        base,
        size / 4096,
        crabefi::efi::allocator::MemoryType::RuntimeServicesData,
    )
    .is_err()
    {
        // MM writes its replies there: memory the OS could get would be
        // corrupted, and requests could not be kept apart from it.
        panic!("payload MM: cannot reserve the request buffer at {base:#x}");
    }
}

/// Proxy configuration for the ring-0 runtime image.
pub fn runtime_config() -> crabefi::MmProxyConfig {
    if !LOADED.load(core::sync::atomic::Ordering::Acquire) {
        return Default::default();
    }
    let (base, size) = comm_buffer();
    crabefi::MmProxyConfig {
        comm_base: base,
        comm_size: size,
        apm_cmd: REQUEST_APM_CMD,
        enabled: 1,
        reserved: [0; 6],
    }
}

static mut LOAD_CONTEXT: LoadContext = LoadContext {
    header_size: 0,
    header_revision: 0,
    reserved: 0,
    mm_core_source_address: 0,
    mm_core_destination_address: 0,
    mm_core_size: 0,
    mm_entrypoint_offset: 0,
    mm_entrypoint_arg1: 0,
    mm_entrypoint_arg2: 0,
    mm_entrypoint_arg3: 0,
    implementation_private_data: 0,
};
static mut INIT_CONFIG: InitConfig = InitConfig {
    magic: 0,
    version: 0,
    size: 0,
    mm_area_base: 0,
    mm_area_size: 0,
    comm_base: 0,
    comm_size: 0,
    flash_base: 0,
    flash_size: 0,
    store_offset: 0,
    store_size: 0,
};

/// Start of the image `build/payload_mm.rs` makes. The offsets of 64-bit words
/// to relocate follow, then the file contents.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct ImageHeader {
    magic: [u8; 8],
    file_size: U32,
    memory_size: U32,
    entry: U32,
    relocation_count: U32,
}

/// Most FMAP areas `walk_fmap` visits.
const FMAP_MAX_AREAS: usize = 64;

/// Visit every FMAP area (name, offset, size) of the FMAP at `fmap` in the
/// memory-mapped flash.
fn walk_fmap(fmap: u64, mut f: impl FnMut(&[u8], u32, u32)) -> Option<()> {
    // SAFETY: the FMAP header lies in the memory-mapped flash coreboot
    // described.
    let header_region = unsafe { MmioRegion::try_new(fmap, FMAP_HEADER_SIZE) }.ok()?;
    let mut header = [0u8; FMAP_HEADER_SIZE];
    header_region.read_bytes(0, &mut header);
    let header = FmapHeader::read_from_bytes(&header).ok()?;
    if header.signature != *FMAP_SIGNATURE {
        return None;
    }
    let areas = usize::from(header.nareas).min(FMAP_MAX_AREAS);
    // SAFETY: a valid header is followed by its `areas` entries in the same
    // flash mapping.
    let fmap =
        unsafe { MmioRegion::try_new(fmap, FMAP_HEADER_SIZE + areas * FMAP_AREA_SIZE) }.ok()?;
    for i in 0..areas {
        let mut area = [0u8; FMAP_AREA_SIZE];
        fmap.read_bytes((FMAP_HEADER_SIZE + i * FMAP_AREA_SIZE) as u64, &mut area);
        let area = FmapArea::read_from_bytes(&area).ok()?;
        let name = area.name.split(|&b| b == 0).next().unwrap_or_default();
        f(name, area.offset, area.size);
    }
    Some(())
}

/// Visit every FMAP area (name, offset, size) in the memory-mapped flash.
pub fn for_each_fmap_area(
    boot_media: BootMediaInfo,
    mut f: impl FnMut(&str, u32, u32),
) -> Option<()> {
    let base = match MAPPED_BASE.load(core::sync::atomic::Ordering::Acquire) {
        0 => flash_mapping(boot_media, None)?.0,
        base => base,
    };
    walk_fmap(base + boot_media.fmap_offset, |name, offset, size| {
        if let Ok(name) = core::str::from_utf8(name) {
            f(name, offset, size);
        }
    })
}

/// Read `buf.len()` bytes at flash `offset` from the memory-mapped flash.
pub fn read_flash(boot_media: BootMediaInfo, offset: u32, buf: &mut [u8]) -> bool {
    // The window MM was loaded through (from coreboot's SPI flash table),
    // else the default one.
    let mapped = match MAPPED_BASE.load(core::sync::atomic::Ordering::Acquire) {
        0 => flash_mapping(boot_media, None),
        base => Some((
            base,
            MAPPED_SIZE.load(core::sync::atomic::Ordering::Relaxed),
        )),
    };
    let Some((base, size)) = mapped else {
        return false;
    };
    if u64::from(offset) + buf.len() as u64 > size {
        return false;
    }
    if buf.is_empty() {
        return true;
    }
    // SAFETY: inside the flash window mapped below 4 GiB (checked above).
    let Ok(flash) = (unsafe { MmioRegion::try_new(base + u64::from(offset), buf.len()) }) else {
        return false;
    };
    flash.read_bytes(0, buf);
    true
}

/// Find an FMAP area (offset, size) in the memory-mapped flash.
fn fmap_area(flash_base: u64, fmap_offset: u64, name: &[u8]) -> Option<(u64, u64)> {
    let mut found = None;
    walk_fmap(flash_base + fmap_offset, |area, offset, size| {
        if found.is_none() && area == name {
            found = Some((u64::from(offset), u64::from(size)));
        }
    })?;
    found
}

/// Load the MM image into SMRAM; it then owns the variable store. Returns an
/// error string when payload MM is not available or the load fails; variables
/// then stay with the boot-time store (read-only if writes are locked to SMM).
pub fn load(
    mm: &PayloadMmInfo,
    boot_media: Option<BootMediaInfo>,
    spi_flash: Option<&SpiFlashInfo>,
) -> Result<(), &'static str> {
    let (Some(apm_cmd), Some((smram_base, smram_size)), Some((shared_base, _))) =
        (mm.apm_cmd, mm.smram, mm.shared_mem)
    else {
        return Err("coreboot does not offer payload MM");
    };
    if !mm.smm_is_64bit {
        return Err("32-bit coreboot SMM is not supported yet");
    }
    let boot_media = boot_media.ok_or("no boot media parameters")?;
    // MM gets the mapped part; offsets beyond it need coreboot's flash services.
    let (flash_base, flash_size) =
        flash_mapping(boot_media, spi_flash).ok_or("flash is not mapped below 4 GiB")?;
    MAPPED_SIZE.store(flash_size, core::sync::atomic::Ordering::Relaxed);
    MAPPED_BASE.store(flash_base, core::sync::atomic::Ordering::Release);
    let (store_offset, store_size) = fmap_area(flash_base, boot_media.fmap_offset, b"SMMSTORE")
        .ok_or("no SMMSTORE FMAP area")?;
    if store_size < crabefi::efi::payload_mm::MIN_STORE_SIZE || (store_size / 2) % 4096 != 0 {
        log::error!(
            "payload MM: SMMSTORE is {:#x} bytes; the MM store needs at least {:#x}, in two halves of whole 4 KiB blocks",
            store_size,
            crabefi::efi::payload_mm::MIN_STORE_SIZE
        );
        return Err("SMMSTORE is too small for the payload MM store");
    }

    let (header, tail) = ImageHeader::ref_from_prefix(MM_IMAGE)
        .ok()
        .filter(|(header, _)| header.magic == *b"CRABMMI\0")
        .ok_or("bad payload MM blob")?;
    let file_size = header.file_size.get() as usize;
    let mem_size = header.memory_size.get() as usize;
    let entry = header.entry.get();
    let (relocations, tail) =
        <[U32]>::ref_from_prefix_with_elems(tail, header.relocation_count.get() as usize)
            .map_err(|_| "bad blob")?;
    let bytes = tail.get(..file_size).ok_or("bad blob")?;
    if mem_size > STAGING_SIZE || mem_size as u64 > smram_size || smram_base + smram_size > 1 << 32
    {
        return Err("payload MM image does not fit");
    }

    // SAFETY: boot-time, single-threaded; these statics are only used here and by MM.
    unsafe {
        let staging = &mut (*addr_of_mut!(STAGING)).0;
        staging[..mem_size].fill(0);
        staging[..file_size].copy_from_slice(bytes);
        for offset in relocations {
            let slot = staging
                .get_mut(offset.get() as usize..)
                .and_then(<[u8]>::first_chunk_mut)
                .ok_or("bad relocation")?;
            *slot = (u64::from_le_bytes(*slot) + smram_base).to_le_bytes();
        }

        let (comm, comm_size) = comm_buffer();
        core::ptr::write_bytes(comm as *mut u8, 0, comm_size as usize);
        *addr_of_mut!(INIT_CONFIG) = InitConfig {
            magic: INIT_MAGIC,
            version: 2,
            size: core::mem::size_of::<InitConfig>() as u32,
            mm_area_base: shared_base,
            mm_area_size: smram_base + smram_size - shared_base,
            comm_base: comm,
            comm_size,
            flash_base,
            flash_size,
            store_offset,
            store_size,
        };
        *addr_of_mut!(LOAD_CONTEXT) = LoadContext {
            header_size: core::mem::size_of::<LoadContext>() as u16,
            header_revision: PLD_MM_LOAD_CONTEXT_REVISION,
            reserved: 0,
            mm_core_source_address: staging.as_ptr() as u64,
            mm_core_destination_address: smram_base as u32,
            mm_core_size: mem_size as u32,
            mm_entrypoint_offset: entry,
            mm_entrypoint_arg1: addr_of!(INIT_CONFIG) as u64,
            mm_entrypoint_arg2: 0,
            mm_entrypoint_arg3: 0,
            implementation_private_data: 0,
        };

        let mut eax = (PAYLOAD_MM_CMD_LOAD_AND_CALL_CORE << 8) | apm_cmd as u32;
        // coreboot reads the sub-command from AH and the load context from RBX, and
        // returns its status in RAX. RBX is reserved by LLVM, so swap it in and out.
        core::arch::asm!(
            "xchg {context}, rbx",
            "out 0xb2, al",
            "xchg {context}, rbx",
            context = inout(reg) addr_of!(LOAD_CONTEXT) as u64 => _,
            inout("eax") eax,
            options(nostack),
        );
        if eax & 0xff != 0 {
            log::error!("payload MM load failed: coreboot returned {:#x}", eax);
            return Err("coreboot rejected the payload MM image");
        }
    }
    LOADED.store(true, core::sync::atomic::Ordering::Release);
    log::info!(
        "payload MM loaded at {:#x} ({} KiB); it owns the variable store ({:#x}+{:#x})",
        smram_base,
        mem_size / 1024,
        store_offset,
        store_size
    );
    Ok(())
}

/// Require exclusive MM variable authority before booting.
pub(crate) fn load_or_halt(cb_info: &crate::tables::CorebootInfo) {
    // Before any flash access: from here on the flash may only be writable from SMM.
    // Fail closed: without the MM variable authority (or with a corrupt store)
    // Secure Boot keys are missing or unprotected, so nothing may be booted.
    // coreboot's SMMSTORE handler writes the same flash region raw, so it
    // would let the OS change variables around payload MM's verification.
    if let Err(error) = if cb_info.smmstorev2_offered {
        Err("coreboot also offers SMMSTORE, which writes the variable store around payload MM")
    } else {
        load(
            &cb_info.payload_mm,
            cb_info.boot_media,
            cb_info.spi_flash.as_ref(),
        )
    } {
        log::error!("payload MM unavailable ({error}): refusing to boot");
        loop {
            crabefi::arch::halt();
        }
    }
}
