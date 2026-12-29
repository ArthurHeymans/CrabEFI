//! AMD PSP A/B slots (Family 19h model 40h and later, e.g. Strix Point).
//!
//! The PSP L1 directory (from the EFS) points to one Image Slot Header (ISH)
//! per slot (entry types 0x48 = A, 0x4A = B). The PSP boots the slot whose ISH
//! has a valid checksum and the highest priority; 0 means unbootable. An ISH
//! sits in its own flash sector outside both slots, so switching slots is one
//! sector write, and a torn write leaves that ISH invalid: the PSP then boots
//! the other slot.

use alloc::vec::Vec;

use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned,
    little_endian::{U32, U64},
};

/// EFS location in flash of 16 MiB and more.
const EFS_OFFSET: u32 = 0x2_0000;
const EFS_SIGNATURE: u32 = 0x55AA_55AA;
const ISH_TYPE_A: u8 = 0x48;
const ISH_TYPE_B: u8 = 0x4A;
const ISH_SIZE: usize = size_of::<SlotHeader>();
const MAX_L1_ENTRIES: u32 = 32;

/// Embedded Firmware Structure up to the PSP L1 directory location.
#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct EmbeddedFirmware {
    signature: U32,
    other_firmware: [U32; 4],
    psp_directory: U32,
}

/// Header of a PSP directory; its entries follow.
#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct DirectoryHeader {
    cookie: [u8; 4],
    checksum: U32,
    entry_count: U32,
    info: U32,
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct DirectoryEntry {
    kind: u8,
    attributes: [u8; 3],
    size: U32,
    location: U64,
}

/// An Image Slot Header as it is in flash.
#[repr(C)]
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
struct SlotHeader {
    /// Fletcher-32 of the rest.
    checksum: U32,
    priority: U32,
    retries: [U32; 2],
    pl2_location: U32,
    psp_id: U32,
    slot_max_size: U32,
    reserved: U32,
}

impl SlotHeader {
    fn computed_checksum(&self) -> u32 {
        fletcher32(&self.as_bytes()[size_of_val(&self.checksum)..])
    }
}

/// One Image Slot Header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ish {
    /// Flash offset of the header.
    pub offset: u32,
    pub priority: u32,
    /// Flash offset of the slot's PSP L2 directory.
    pub pl2: u32,
    /// Checksum matches and priority is not 0 (unbootable).
    pub bootable: bool,
    raw: SlotHeader,
}

/// Fletcher-32 over 16-bit words, as amdfwtool computes the ISH checksum.
pub fn fletcher32(data: &[u8]) -> u32 {
    let (mut c0, mut c1) = (0xFFFFu32, 0xFFFFu32);
    for block in data.chunks(359 * 2) {
        for word in block.as_chunks::<2>().0 {
            c0 += u32::from(u16::from_le_bytes(*word));
            c1 += c0;
        }
        c0 = (c0 & 0xFFFF) + (c0 >> 16);
        c1 = (c1 & 0xFFFF) + (c1 >> 16);
    }
    c0 = (c0 & 0xFFFF) + (c0 >> 16);
    c1 = (c1 & 0xFFFF) + (c1 >> 16);
    (c1 << 16) | c0
}

/// Flash offset of an L1 directory location (address modes 0 and 1).
fn flash_offset(location: u64) -> Option<u32> {
    const MAPPED_FLASH_BASE: u64 = 0xFF00_0000;
    match location >> 62 {
        // Mode 1: relative to the start of the flash.
        1 => u32::try_from(location & 0x3FFF_FFFF_FFFF_FFFF).ok(),
        // Mode 0: physical address of the first 16 MiB mapped below 4 GiB.
        0 if (MAPPED_FLASH_BASE..0x1_0000_0000).contains(&location) => {
            u32::try_from(location - MAPPED_FLASH_BASE).ok()
        }
        _ => None,
    }
}

fn parse_ish(offset: u32, raw: SlotHeader) -> Ish {
    let priority = raw.priority.get();
    Ish {
        offset,
        priority,
        pl2: raw.pl2_location.get(),
        bootable: priority != 0 && raw.computed_checksum() == raw.checksum.get(),
        raw,
    }
}

fn read_struct<T: FromBytes + IntoBytes>(
    read: &mut impl FnMut(u32, &mut [u8]) -> bool,
    offset: u32,
) -> Option<T> {
    let mut value = T::new_zeroed();
    read(offset, value.as_mut_bytes()).then_some(value)
}

/// ISH of slot A and B, read with `read(flash offset, buffer)`.
pub fn read_ishes(read: &mut impl FnMut(u32, &mut [u8]) -> bool) -> Option<[Ish; 2]> {
    let efs: EmbeddedFirmware = read_struct(read, EFS_OFFSET)?;
    if efs.signature.get() != EFS_SIGNATURE {
        return None;
    }
    let l1 = efs.psp_directory.get();
    let header: DirectoryHeader = read_struct(read, l1)?;
    if header.cookie != *b"$PSP" {
        return None;
    }
    let entries = l1 + u32::try_from(size_of::<DirectoryHeader>()).ok()?;
    let entry_size = u32::try_from(size_of::<DirectoryEntry>()).ok()?;
    let (mut a, mut b) = (None, None);
    for i in 0..header.entry_count.get().min(MAX_L1_ENTRIES) {
        let entry: DirectoryEntry = read_struct(read, entries + entry_size * i)?;
        let slot = match entry.kind {
            ISH_TYPE_A => &mut a,
            ISH_TYPE_B => &mut b,
            _ => continue,
        };
        let offset = flash_offset(entry.location.get())?;
        *slot = Some(parse_ish(offset, read_struct(read, offset)?));
    }
    Some([a?, b?])
}

/// The header with a new priority and checksum.
pub fn with_priority(ish: &Ish, priority: u32) -> [u8; ISH_SIZE] {
    let mut raw = ish.raw;
    raw.priority.set(priority);
    raw.checksum.set(raw.computed_checksum());
    zerocopy::transmute!(raw)
}

/// Header writes, in order, that make `target` boot instead of `other`. Each
/// intermediate state boots one of the two slots.
pub fn activation(target: &Ish, other: &Ish) -> Vec<(u32, [u8; ISH_SIZE])> {
    let mut writes = Vec::new();
    if !other.bootable {
        if !target.bootable {
            writes.push((target.offset, with_priority(target, target.priority.max(1))));
        }
        return writes;
    }
    if target.bootable && target.priority > other.priority {
        return writes;
    }
    let mut floor = other.priority;
    if floor == u32::MAX {
        // Nothing ranks above it: lower the other slot first (it keeps
        // booting until the target is raised).
        floor = 2;
        writes.push((other.offset, with_priority(other, floor)));
    }
    writes.push((target.offset, with_priority(target, floor + 1)));
    writes
}
