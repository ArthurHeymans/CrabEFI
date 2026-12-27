//! EFI Block I/O for whole disks and partition-relative views of those disks.

use core::ffi::c_void;
use r_efi::efi::{Boolean, Status};
use r_efi::protocols::block_io;

use super::instance::Registry;
use crate::drivers::block::BlockError;
use crate::drivers::storage::{self, StorageId};
use crate::efi::utils::allocate_protocol_value_with_log;

/// Block I/O Protocol GUID.
pub const BLOCK_IO_PROTOCOL_GUID: r_efi::efi::Guid = block_io::PROTOCOL_GUID;
/// Block I/O Protocol revision.
pub const BLOCK_IO_REVISION: u64 = block_io::REVISION;
/// Block I/O media structure supplied by `r-efi`.
pub type BlockIoMedia = block_io::Media;
/// Block I/O protocol ABI supplied by `r-efi`.
pub type BlockIoProtocol = block_io::Protocol;

#[derive(Clone, Copy)]
struct BlockIoContext {
    media_id: u32,
    storage: StorageId,
    start_lba: u64,
    num_blocks: u64,
    block_size: u32,
    /// Provider generation is distinct from the per-handle EFI media ID.
    generation: u32,
}

static INSTANCES: Registry<BlockIoProtocol, BlockIoContext> = Registry::new();

extern "efiapi" fn block_io_reset(
    _this: *mut BlockIoProtocol,
    _extended_verification: Boolean,
) -> Status {
    Status::SUCCESS
}

fn status(result: Result<(), BlockError>) -> Status {
    match result {
        Ok(()) => Status::SUCCESS,
        Err(BlockError::NoMedia) => Status::NO_MEDIA,
        Err(BlockError::MediaChanged) => Status::MEDIA_CHANGED,
        Err(BlockError::WriteProtected) => Status::WRITE_PROTECTED,
        Err(BlockError::InvalidParameter | BlockError::OutOfRange) => Status::INVALID_PARAMETER,
        Err(_) => Status::DEVICE_ERROR,
    }
}

extern "efiapi" fn block_io_read_blocks(
    this: *mut BlockIoProtocol,
    media_id: u32,
    lba: u64,
    buffer_size: usize,
    buffer: *mut c_void,
) -> Status {
    transfer(
        this,
        media_id,
        lba,
        buffer_size,
        Buffer::Read(buffer.cast()),
    )
}

extern "efiapi" fn block_io_write_blocks(
    this: *mut BlockIoProtocol,
    media_id: u32,
    lba: u64,
    buffer_size: usize,
    buffer: *mut c_void,
) -> Status {
    transfer(
        this,
        media_id,
        lba,
        buffer_size,
        Buffer::Write(buffer.cast()),
    )
}

/// Don't turn a caller's write source into an exclusive reference.
enum Buffer {
    Read(*mut u8),
    Write(*const u8),
}

fn transfer(
    this: *mut BlockIoProtocol,
    media_id: u32,
    lba: u64,
    size: usize,
    buffer: Buffer,
) -> Status {
    let Some(ctx) = INSTANCES.get(this) else {
        log::error!("BlockIO: unknown protocol instance");
        return Status::INVALID_PARAMETER;
    };
    if media_id != ctx.media_id {
        log::debug!(
            "BlockIO: media_id mismatch ({} vs {})",
            media_id,
            ctx.media_id
        );
        return Status::MEDIA_CHANGED;
    }
    let ptr = match buffer {
        Buffer::Read(p) => p.cast_const(),
        Buffer::Write(p) => p,
    };
    if ptr.is_null() || size > isize::MAX as usize || ptr.addr().checked_add(size).is_none() {
        return Status::INVALID_PARAMETER;
    }
    let block_size = ctx.block_size as usize;
    if !size.is_multiple_of(block_size) {
        log::debug!("BlockIO: buffer size {size} not a multiple of {block_size}");
        return Status::BAD_BUFFER_SIZE;
    }
    let Ok(count) = u32::try_from(size / block_size) else {
        return Status::INVALID_PARAMETER;
    };
    let Some(absolute) = crabefi_bounds::block::checked_absolute_lba(
        ctx.start_lba,
        lba,
        u64::from(count),
        ctx.num_blocks,
    ) else {
        log::debug!(
            "BlockIO: invalid LBA {lba} + {count} blocks for device size {}",
            ctx.num_blocks
        );
        return Status::INVALID_PARAMETER;
    };
    let op = match buffer {
        Buffer::Read(_) => "ReadBlocks",
        Buffer::Write(_) => "WriteBlocks",
    };
    log::trace!("BlockIO.{op}(media={media_id}, lba={lba}, blocks={count}, size={size})");
    let result = storage::with_disk(ctx.storage, |disk| {
        let info = disk.info();
        if info.media_id != ctx.generation || info.block_size != ctx.block_size {
            return Err(BlockError::MediaChanged);
        }
        match buffer {
            Buffer::Read(_) if count == 0 => Ok(()),
            Buffer::Read(dst) => {
                // SAFETY: EFI supplies a writable buffer for the duration of ReadBlocks.
                let data = unsafe { core::slice::from_raw_parts_mut(dst, size) };
                disk.read_blocks(absolute, count, data)
            }
            Buffer::Write(src) => {
                // SAFETY: the registry established that `this` is a live instance.
                let media = unsafe { (*this).media };
                if media.is_null() || info.read_only || unsafe { (*media).read_only } {
                    return Err(BlockError::WriteProtected);
                }
                if count == 0 {
                    return Ok(());
                }
                // SAFETY: EFI supplies a readable buffer for the duration of WriteBlocks.
                let data = unsafe { core::slice::from_raw_parts(src, size) };
                disk.write_blocks(absolute, count, data)?;
                // Media.WriteCaching is false. GRUB need not call FlushBlocks.
                disk.flush()
            }
        }
    })
    .flatten();
    if matches!(buffer, Buffer::Write(_)) && result == Err(BlockError::WriteProtected) {
        refresh_write_protection(ctx);
    }
    if let Err(error) = result {
        log::error!(
            "BlockIO.{op} {:?} LBA {absolute} ({count} blocks): {error}",
            ctx.storage
        );
    }
    status(result)
}

/// USB can discover DATA PROTECT during WRITE. Reborrow the disk to see
/// the updated provider state, not the snapshot taken before the command.
/// A protected range alone does not make the entire medium read-only.
fn refresh_write_protection(ctx: BlockIoContext) {
    let Ok(info) = storage::with_disk(ctx.storage, |disk| disk.info()) else {
        return;
    };
    if info.media_id != ctx.generation || !info.read_only {
        return;
    }
    INSTANCES.for_each(|protocol, other| {
        if other.storage == ctx.storage
            && other.generation == ctx.generation
            && !protocol.media.is_null()
        {
            // SAFETY: firmware owns this live media allocation, as in mark_usb_removed.
            unsafe { (*protocol.media.cast_mut()).read_only = true };
        }
    });
}

extern "efiapi" fn block_io_flush_blocks(this: *mut BlockIoProtocol) -> Status {
    let Some(ctx) = INSTANCES.get(this) else {
        return Status::INVALID_PARAMETER;
    };
    status(
        storage::with_disk(ctx.storage, |disk| {
            if disk.info().media_id != ctx.generation {
                return Err(BlockError::MediaChanged);
            }
            disk.flush()
        })
        .flatten(),
    )
}

/// Create the whole-disk protocol, or return null if the device is unavailable.
pub fn create_disk_block_io(
    storage: StorageId,
    num_blocks: u64,
    block_size: u32,
) -> *mut BlockIoProtocol {
    create_block_io_internal(storage, DISK_MEDIA_ID, 0, num_blocks, block_size, false)
}

/// Media ID of a whole disk, for Block I/O and Storage Security alike. Security
/// software uses this value too when it finds no Block I/O to ask.
pub const DISK_MEDIA_ID: u32 = 0;

/// Create a partition view whose LBA zero maps to `start_lba` on `storage`.
pub fn create_partition_block_io(
    storage: StorageId,
    partition_num: u32,
    start_lba: u64,
    num_blocks: u64,
    block_size: u32,
) -> *mut BlockIoProtocol {
    create_block_io_internal(
        storage,
        partition_num,
        start_lba,
        num_blocks,
        block_size,
        true,
    )
}

fn create_block_io_internal(
    storage: StorageId,
    media_id: u32,
    start_lba: u64,
    num_blocks: u64,
    block_size: u32,
    is_partition: bool,
) -> *mut BlockIoProtocol {
    let Ok(info) = storage::with_disk(storage, |disk| disk.info()) else {
        return core::ptr::null_mut();
    };
    if block_size == 0
        || block_size != info.block_size
        || num_blocks == 0
        || start_lba
            .checked_add(num_blocks)
            .is_none_or(|end| end > info.num_blocks)
    {
        return core::ptr::null_mut();
    }
    let media_ptr = allocate_protocol_value_with_log(
        "BlockIoMedia",
        BlockIoMedia {
            media_id,
            removable_media: info.removable,
            media_present: true,
            logical_partition: is_partition,
            read_only: info.read_only,
            write_caching: false,
            block_size,
            io_align: 0,
            last_block: num_blocks - 1,
            lowest_aligned_lba: 0,
            logical_blocks_per_physical_block: 1,
            optimal_transfer_length_granularity: 0,
        },
    );
    if media_ptr.is_null() {
        return core::ptr::null_mut();
    }
    let protocol_ptr = INSTANCES.allocate(
        "BlockIoProtocol",
        BlockIoContext {
            media_id,
            storage,
            start_lba,
            num_blocks,
            block_size,
            generation: info.media_id,
        },
        BlockIoProtocol {
            revision: BLOCK_IO_REVISION,
            media: media_ptr,
            reset: block_io_reset,
            read_blocks: block_io_read_blocks,
            write_blocks: block_io_write_blocks,
            flush_blocks: block_io_flush_blocks,
        },
    );
    if protocol_ptr.is_null() {
        crate::efi::allocator::free_pool(media_ptr as *mut u8);
        return core::ptr::null_mut();
    }
    let kind = if is_partition { "partition" } else { "disk" };
    log::info!(
        "BlockIO: created {kind} protocol (media={media_id}, storage={storage:?}, start={start_lba}, blocks={num_blocks}, bs={block_size})"
    );
    protocol_ptr
}

/// Whether the firmware created this instance, rather than a loaded driver.
pub fn is_instance(protocol: *mut BlockIoProtocol) -> bool {
    INSTANCES.get(protocol).is_some()
}

/// Whether `protocol` is the firmware's view of `storage` from `start_lba` on.
pub fn is_view_of(
    protocol: *mut BlockIoProtocol,
    storage: StorageId,
    start_lba: u64,
    num_blocks: u64,
) -> bool {
    INSTANCES.get(protocol).is_some_and(|ctx| {
        (ctx.storage, ctx.start_lba, ctx.num_blocks) == (storage, start_lba, num_blocks)
    })
}

/// Invalidate every handle for this attachment, including partition handles.
pub fn mark_usb_removed(controller_id: usize, device_addr: u8, removed: core::num::NonZeroU64) {
    INSTANCES.for_each(|protocol, ctx| {
        if let StorageId::Usb {
            controller_id: cid,
            device_addr: addr,
            attachment_id,
        } = ctx.storage
            && cid == controller_id
            && addr == device_addr
            && attachment_id == removed
        {
            ctx.media_id = ctx.media_id.wrapping_add(1);
            if !protocol.media.is_null() {
                // SAFETY: `protocol.media` was allocated mutably via
                // `allocate_protocol_value_with_log` in `create_block_io_internal`
                // and firmware owns updates to `media_present` / `media_id`.
                let media = protocol.media.cast_mut();
                unsafe {
                    (*media).media_present = false;
                    (*media).media_id = ctx.media_id;
                }
            }
        }
    });
}
