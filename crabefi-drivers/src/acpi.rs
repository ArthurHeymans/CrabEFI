//! Allocation-free traversal of identity-mapped firmware tables before boot.

use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned,
    little_endian::{U32, U64},
};

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct Rsdp {
    signature: [u8; 8],
    checksum: u8,
    oem_id: [u8; 6],
    revision: u8,
    rsdt_address: U32,
}

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct ExtendedRsdp {
    v1: Rsdp,
    length: U32,
    xsdt_address: U64,
    extended_checksum: u8,
    reserved: [u8; 3],
}

#[repr(C)]
#[derive(FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
pub struct SdtHeader {
    pub signature: [u8; 4],
    pub length: U32,
    revision: u8,
    pub checksum: u8,
    oem_id: [u8; 6],
    oem_table_id: [u8; 8],
    oem_revision: U32,
    creator_id: U32,
    creator_revision: U32,
}

fn mapped_address(address: u64, length: usize) -> Option<usize> {
    let start = usize::try_from(address).ok()?;
    start.checked_add(length.checked_sub(1)?)?;
    (start != 0 && length <= isize::MAX as usize).then_some(start)
}

// SAFETY: the caller supplies readable, identity-mapped firmware memory.
unsafe fn read<T: FromBytes>(address: u64) -> Option<T> {
    let start = mapped_address(address, size_of::<T>())?;
    Some(unsafe { (start as *const T).read_unaligned() })
}

pub struct Table {
    pub address: u64,
    pub signature: [u8; 4],
    pub length: usize,
}

impl Table {
    /// # Safety
    /// The address must point to a readable, identity-mapped SDT header.
    pub unsafe fn at(address: u64) -> Option<Self> {
        let header = unsafe { read::<SdtHeader>(address) }?;
        let length = header.length.get() as usize;
        mapped_address(address, length)?;
        (length >= size_of::<SdtHeader>()).then_some(Self {
            address,
            signature: header.signature,
            length,
        })
    }
}

pub struct Root<'a> {
    pub rsdp_length: usize,
    pub table: Table,
    entries: &'a [u8],
    width: usize,
}

impl<'a> Root<'a> {
    /// # Safety
    /// The RSDP, root table and referenced headers must remain readable and
    /// identity mapped for `'a`. The root must not change during traversal.
    pub unsafe fn from_rsdp(address: u64) -> Option<Self> {
        let v1 = unsafe { read::<Rsdp>(address) }?;
        if &v1.signature != b"RSD PTR " {
            return None;
        }
        let (rsdp_length, xsdt) = if v1.revision >= 2 {
            let ext = unsafe { read::<ExtendedRsdp>(address) }?;
            let length = ext.length.get() as usize;
            if length < size_of::<ExtendedRsdp>() {
                return None;
            }
            mapped_address(address, length)?;
            (length, ext.xsdt_address.get())
        } else {
            (size_of::<Rsdp>(), 0)
        };
        let (root, width) = if mapped_address(xsdt, size_of::<SdtHeader>()).is_some() {
            (xsdt, 8)
        } else {
            (u64::from(v1.rsdt_address.get()), 4)
        };
        let table = unsafe { Table::at(root) }?;
        let bytes = unsafe { core::slice::from_raw_parts(root as *const u8, table.length) };
        Some(Self {
            rsdp_length,
            table,
            entries: &bytes[size_of::<SdtHeader>()..],
            width,
        })
    }

    pub fn tables(&self) -> impl Iterator<Item = Table> + '_ {
        self.entries.chunks_exact(self.width).filter_map(|bytes| {
            let address = match bytes.len() {
                8 => u64::from_le_bytes(bytes.try_into().ok()?),
                _ => u64::from(u32::from_le_bytes(bytes.try_into().ok()?)),
            };
            // SAFETY: from_rsdp requires each referenced header to remain mapped.
            unsafe { Table::at(address) }
        })
    }
}
