use crabefi_efi_types::crc32;
use crabefi_runtime_abi::{
    VariableTimestamp,
    capsule::{
        CAPSULE_HEADER_SIZE, RETAINED_RESERVATION_CAPSULE_GUID, RETAINED_RESERVATION_MARKER,
        RETAINED_RESERVATION_WRAPPER_GUID,
    },
};
use zerocopy::byteorder::little_endian::{I16, U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[cfg(feature = "secure-boot")]
use crate::auth::MAX_AUTHENTICATED_ENVELOPE_SIZE;
use crate::efi::{self, VariableAttributes};

pub const MAX_NAME_LEN: usize = 64;
#[cfg(feature = "secure-boot")]
pub const MAX_DATA_SIZE: usize = MAX_AUTHENTICATED_ENVELOPE_SIZE;
#[cfg(not(feature = "secure-boot"))]
pub const MAX_DATA_SIZE: usize = crabefi_runtime_abi::MAX_VARIABLE_DATA_SIZE;
pub const MAX_ENTRY_SIZE: usize =
    core::mem::size_of::<VariableRecordHeader>() + (MAX_NAME_LEN + 1) * 2 + MAX_DATA_SIZE;

const RECORD_MAGIC: u16 = 0xaa55;
const STATE_VALID: u8 = 0x7f;
const STATE_DELETED: u8 = 0x00;
const DEFERRED_MAGIC: u32 = 0x4642_5643;
const DEFERRED_VERSION: u8 = 3;
const HEADER_SIZE: usize = core::mem::size_of::<DeferredHeader>();
const ENTRY_HEADER_SIZE: usize = core::mem::size_of::<EntryHeader>();
const RESERVATION_CAPSULE_OFFSET: usize = 4096;
use crabefi_runtime_abi::JOURNAL_OFFSET;
const CAPSULE_FLAGS_PERSIST_ACROSS_RESET: u32 = 0x0001_0000;

mod entry_flags {
    pub const IS_AUTHENTICATED: u8 = 0x01;
    pub const IS_DELETION: u8 = 0x04;
    pub const ACKNOWLEDGED: u8 = 0x80;
}

#[repr(C)]
#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
pub struct CapsuleBlockDescriptor {
    pub length: U64,
    pub address: U64,
}

impl CapsuleBlockDescriptor {
    const fn new(length: u64, address: u64) -> Self {
        Self {
            length: U64::new(length),
            address: U64::new(address),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
struct CapsuleHeader {
    guid: [u8; 16],
    header_size: U32,
    flags: U32,
    image_size: U32,
}

impl CapsuleHeader {
    fn persistent(guid: [u8; 16], image_size: u32) -> Self {
        Self {
            guid,
            header_size: U32::new(CAPSULE_HEADER_SIZE as u32),
            flags: U32::new(CAPSULE_FLAGS_PERSIST_ACROSS_RESET),
            image_size: U32::new(image_size),
        }
    }
}

#[repr(C)]
#[derive(FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
struct Descriptors {
    reservation: CapsuleBlockDescriptor,
    staged: CapsuleBlockDescriptor,
}

#[repr(C)]
#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
struct EntryHeader {
    flags: u8,
    reserved: [u8; 3],
    record_len: U32,
}

impl EntryHeader {
    fn acknowledged(&self) -> bool {
        self.flags & entry_flags::ACKNOWLEDGED != 0
    }
}

#[repr(C)]
#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
struct DeferredHeader {
    magic: U32,
    version: u8,
    flags: u8,
    entry_count: U16,
    total_size: U32,
    header_crc: U32,
    data_crc: U32,
    features: [u8; 8],
    reserved: [u8; 4],
}

impl DeferredHeader {
    fn empty() -> Self {
        let mut header = Self {
            magic: U32::new(DEFERRED_MAGIC),
            version: DEFERRED_VERSION,
            flags: 0,
            entry_count: U16::new(0),
            total_size: U32::new(0),
            header_crc: U32::new(0),
            data_crc: U32::new(crc32::calculate(&[])),
            features: crate::RUNTIME_IMAGE_FEATURE_BITS.to_le_bytes(),
            reserved: [0; 4],
        };
        header.header_crc = U32::new(header.header_crc());
        header
    }

    fn header_crc(&self) -> u32 {
        const COUNTED: usize = core::mem::offset_of!(DeferredHeader, header_crc);
        let mut bytes = [0u8; COUNTED + 8];
        let (counted, features) = bytes.split_at_mut(COUNTED);
        counted.copy_from_slice(&self.as_bytes()[..COUNTED]);
        features.copy_from_slice(&self.features);
        crc32::calculate(&bytes)
    }

    fn same_format(&self) -> bool {
        self.magic.get() == DEFERRED_MAGIC && self.version == DEFERRED_VERSION
    }

    fn valid(&self) -> bool {
        self.same_format()
            && u64::from_le_bytes(self.features) == crate::RUNTIME_IMAGE_FEATURE_BITS
            && self.header_crc.get() == self.header_crc()
    }

    fn total_size(&self) -> usize {
        self.total_size.get() as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerializedGuid {
    pub bytes: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
struct VariableTimestampWire {
    year: U16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    pad1: u8,
    nanosecond: U32,
    timezone: I16,
    daylight: u8,
    pad2: u8,
}

impl From<VariableTimestamp> for VariableTimestampWire {
    fn from(timestamp: VariableTimestamp) -> Self {
        Self {
            year: U16::new(timestamp.year),
            month: timestamp.month,
            day: timestamp.day,
            hour: timestamp.hour,
            minute: timestamp.minute,
            second: timestamp.second,
            pad1: timestamp.pad1,
            nanosecond: U32::new(timestamp.nanosecond),
            timezone: I16::new(timestamp.timezone),
            daylight: timestamp.daylight,
            pad2: timestamp.pad2,
        }
    }
}

impl From<VariableTimestampWire> for VariableTimestamp {
    fn from(timestamp: VariableTimestampWire) -> Self {
        Self {
            year: timestamp.year.get(),
            month: timestamp.month,
            day: timestamp.day,
            hour: timestamp.hour,
            minute: timestamp.minute,
            second: timestamp.second,
            pad1: timestamp.pad1,
            nanosecond: timestamp.nanosecond.get(),
            timezone: timestamp.timezone.get(),
            daylight: timestamp.daylight,
            pad2: timestamp.pad2,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
struct VariableRecordHeader {
    magic: U16,
    state: u8,
    reserved1: u8,
    attributes: U32,
    guid: [u8; 16],
    name_len: U16,
    reserved2: U16,
    data_len: U32,
    result_digest: U64,
    timestamp: VariableTimestampWire,
    crc: U32,
}

#[derive(Debug)]
pub struct VariableRecord<'a> {
    pub magic: u16,
    pub state: u8,
    pub attributes: u32,
    pub guid: SerializedGuid,
    pub name: [u16; MAX_NAME_LEN + 1],
    pub data: &'a [u8],
    pub timestamp: VariableTimestamp,
    pub result_digest: u64,
    pub crc: u32,
}

impl VariableRecord<'_> {
    pub fn active(&self) -> bool {
        self.magic == RECORD_MAGIC && self.state == STATE_VALID
    }

    pub fn deleted(&self) -> bool {
        self.magic == RECORD_MAGIC && self.state == STATE_DELETED
    }
}

#[repr(C)]
pub struct DeferredTransaction {
    bytes: [u8; MAX_ENTRY_SIZE],
}

impl DeferredTransaction {
    pub const fn new() -> Self {
        Self {
            bytes: [0; MAX_ENTRY_SIZE],
        }
    }
}

pub struct DeferredWrite<'a> {
    pub guid: [u8; 16],
    pub name: &'a [u16],
    pub attributes: VariableAttributes,
    pub data: &'a [u8],
    pub timestamp: VariableTimestamp,
    pub authenticated: bool,
    pub deletion: bool,
    pub result_digest: u64,
}

pub struct DeferredRegion<'a> {
    bytes: &'a mut [u8],
}

impl<'a> DeferredRegion<'a> {
    pub fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes }
    }

    fn has_journal(&self) -> bool {
        self.bytes.len() >= JOURNAL_OFFSET + HEADER_SIZE
    }

    fn journal(&self) -> Result<&[u8], efi::Status> {
        self.bytes
            .get(JOURNAL_OFFSET..)
            .filter(|journal| journal.len() >= HEADER_SIZE)
            .ok_or(efi::Status::DEVICE_ERROR)
    }

    fn journal_mut(&mut self) -> Result<&mut [u8], efi::Status> {
        self.bytes
            .get_mut(JOURNAL_OFFSET..)
            .filter(|journal| journal.len() >= HEADER_SIZE)
            .ok_or(efi::Status::DEVICE_ERROR)
    }

    fn descriptors(&mut self) -> Result<&mut Descriptors, efi::Status> {
        Descriptors::mut_from_prefix(self.bytes)
            .map(|(descriptors, _)| descriptors)
            .map_err(|_| efi::Status::DEVICE_ERROR)
    }

    pub fn prepare_retained(&mut self) -> Result<u64, efi::Status> {
        self.open_journal()?;
        self.write_reservation_capsule()?;
        self.descriptors()?.staged = CapsuleBlockDescriptor::new(0, 0);
        Ok(self.bytes.as_ptr() as u64)
    }

    fn open_journal(&mut self) -> Result<(&mut [u8], DeferredHeader), efi::Status> {
        if !self.has_journal() || u32::try_from(self.bytes.len()).is_err() {
            return Err(efi::Status::OUT_OF_RESOURCES);
        }
        let journal = self.journal_mut()?;
        let mut header = read_header(journal)?;
        reject_profile_mismatch(&header)?;
        if !header.same_format() {
            header = initialize_journal(journal)?;
        } else if !valid_journal(journal, &header) {
            return Err(efi::Status::DEVICE_ERROR);
        }
        Ok((journal, header))
    }

    fn write_reservation_capsule(&mut self) -> Result<(), efi::Status> {
        let base = self.bytes.as_ptr() as u64;
        let capsule_size = self
            .bytes
            .len()
            .checked_sub(RESERVATION_CAPSULE_OFFSET)
            .and_then(|size| u32::try_from(size).ok())
            .ok_or(efi::Status::OUT_OF_RESOURCES)?;
        self.descriptors()?.reservation = CapsuleBlockDescriptor::new(
            capsule_size.into(),
            base + RESERVATION_CAPSULE_OFFSET as u64,
        );
        let capsule = self
            .bytes
            .get_mut(RESERVATION_CAPSULE_OFFSET..)
            .ok_or(efi::Status::OUT_OF_RESOURCES)?;
        let (wrapper, capsule) =
            CapsuleHeader::mut_from_prefix(capsule).map_err(|_| efi::Status::OUT_OF_RESOURCES)?;
        *wrapper = CapsuleHeader::persistent(RETAINED_RESERVATION_WRAPPER_GUID, capsule_size);
        let (private, capsule) =
            CapsuleHeader::mut_from_prefix(capsule).map_err(|_| efi::Status::OUT_OF_RESOURCES)?;
        *private = CapsuleHeader::persistent(
            RETAINED_RESERVATION_CAPSULE_GUID,
            capsule_size - CAPSULE_HEADER_SIZE as u32,
        );
        let (marker, _) =
            <[u8; 4]>::mut_from_prefix(capsule).map_err(|_| efi::Status::OUT_OF_RESOURCES)?;
        *marker = RETAINED_RESERVATION_MARKER;
        Ok(())
    }

    pub fn stage_capsule(&mut self, scatter_gather_list: u64) -> Result<(), efi::Status> {
        if !self.has_journal() || scatter_gather_list == 0 {
            return Err(efi::Status::INVALID_PARAMETER);
        }
        reject_profile_mismatch(&read_header(self.journal()?)?)?;
        self.descriptors()?.staged = CapsuleBlockDescriptor::new(0, scatter_gather_list);
        Ok(())
    }

    pub fn validate_profile(&self) -> Result<(), efi::Status> {
        let header = read_header(self.journal()?)?;
        reject_profile_mismatch(&header)?;
        if header.valid() {
            Ok(())
        } else {
            Err(efi::Status::DEVICE_ERROR)
        }
    }

    pub fn queue_write(
        &mut self,
        transaction: &mut DeferredTransaction,
        write: DeferredWrite<'_>,
    ) -> Result<(), efi::Status> {
        let journal = self.journal_mut()?;
        let mut header = read_header(journal)?;
        reject_profile_mismatch(&header)?;
        if !valid_journal(journal, &header) {
            return Err(efi::Status::DEVICE_ERROR);
        }
        let record = serialize_record(transaction, &write)?;
        let entry_size = ENTRY_HEADER_SIZE + record.len();
        let capacity = journal.len();
        let fits = |header: &DeferredHeader| {
            header.entry_count.get() != u16::MAX
                && (HEADER_SIZE + header.total_size())
                    .checked_add(entry_size)
                    .is_some_and(|end| end <= capacity)
        };
        if !fits(&header) && all_acknowledged(journal, &header) {
            header = initialize_journal(journal)?;
        }
        if !fits(&header) {
            return Err(efi::Status::OUT_OF_RESOURCES);
        }
        let mut flags = 0;
        if write.authenticated {
            flags |= entry_flags::IS_AUTHENTICATED;
        }
        if write.deletion {
            flags |= entry_flags::IS_DELETION;
        }
        let entry = EntryHeader {
            flags,
            reserved: [0; 3],
            record_len: U32::new(record.len() as u32),
        };
        let offset = HEADER_SIZE + header.total_size();
        let destination = journal
            .get_mut(offset..offset + entry_size)
            .ok_or(efi::Status::OUT_OF_RESOURCES)?;
        let (entry_bytes, record_bytes) = destination.split_at_mut(ENTRY_HEADER_SIZE);
        copy(entry_bytes, entry.as_bytes())?;
        copy(record_bytes, record)?;
        header.entry_count = U16::new(header.entry_count.get() + 1);
        header.total_size = U32::new(header.total_size.get() + entry_size as u32);
        header.header_crc = U32::new(header.header_crc());
        let data_crc = journal_body(journal, &header)
            .and_then(|body| body_crc(body, header.entry_count.get()))
            .ok_or(efi::Status::DEVICE_ERROR)?;
        header.data_crc = U32::new(data_crc);
        header
            .write_to_prefix(journal)
            .map_err(|_| efi::Status::DEVICE_ERROR)
    }

    pub fn replay(
        &mut self,
        mut apply: impl FnMut(&VariableRecord, bool, bool) -> Result<(), efi::Status>,
    ) -> Result<usize, efi::Status> {
        let (journal, header) = self.open_journal()?;
        let mut offset = 0;
        let mut processed = 0usize;
        for _ in 0..header.entry_count.get() {
            let body = journal_body(journal, &header).ok_or(efi::Status::DEVICE_ERROR)?;
            let entry = entry_at(body, offset).ok_or(efi::Status::DEVICE_ERROR)?;
            let next = entry.end;
            let acknowledged = entry.header.flags | entry_flags::ACKNOWLEDGED;
            if !entry.header.acknowledged() {
                let record = decode_record(entry.record)?;
                if record_crc(entry.record) != record.crc || !(record.active() || record.deleted())
                {
                    return Err(efi::Status::DEVICE_ERROR);
                }
                apply(
                    &record,
                    entry.header.flags & entry_flags::IS_AUTHENTICATED != 0,
                    entry.header.flags & entry_flags::IS_DELETION != 0,
                )?;
                *journal
                    .get_mut(HEADER_SIZE + offset)
                    .ok_or(efi::Status::DEVICE_ERROR)? = acknowledged;
                processed += 1;
            }
            offset = next;
        }
        Ok(processed)
    }
}

fn copy(destination: &mut [u8], source: &[u8]) -> Result<(), efi::Status> {
    if destination.len() != source.len() {
        return Err(efi::Status::DEVICE_ERROR);
    }
    destination.copy_from_slice(source);
    Ok(())
}

fn read_header(journal: &[u8]) -> Result<DeferredHeader, efi::Status> {
    DeferredHeader::read_from_prefix(journal)
        .map(|(header, _)| header)
        .map_err(|_| efi::Status::DEVICE_ERROR)
}

fn initialize_journal(journal: &mut [u8]) -> Result<DeferredHeader, efi::Status> {
    journal.fill(0);
    let header = DeferredHeader::empty();
    header
        .write_to_prefix(journal)
        .map_err(|_| efi::Status::DEVICE_ERROR)?;
    Ok(header)
}

fn reject_profile_mismatch(header: &DeferredHeader) -> Result<(), efi::Status> {
    if header.same_format()
        && u64::from_le_bytes(header.features) != crate::RUNTIME_IMAGE_FEATURE_BITS
    {
        Err(efi::Status::UNSUPPORTED)
    } else {
        Ok(())
    }
}

fn journal_body<'j>(journal: &'j [u8], header: &DeferredHeader) -> Option<&'j [u8]> {
    journal.get(HEADER_SIZE..HEADER_SIZE.checked_add(header.total_size())?)
}

fn valid_journal(journal: &[u8], header: &DeferredHeader) -> bool {
    header.valid()
        && journal_body(journal, header)
            .and_then(|body| body_crc(body, header.entry_count.get()))
            .is_some_and(|crc| crc == header.data_crc.get())
}

struct Entry<'a> {
    header: EntryHeader,
    record: &'a [u8],
    end: usize,
}

fn entry_at(body: &[u8], offset: usize) -> Option<Entry<'_>> {
    let (header, rest) = EntryHeader::read_from_prefix(body.get(offset..)?).ok()?;
    let length = header.record_len.get() as usize;
    if length == 0 || length > MAX_ENTRY_SIZE {
        return None;
    }
    Some(Entry {
        header,
        record: rest.get(..length)?,
        end: offset + ENTRY_HEADER_SIZE + length,
    })
}

fn entries(body: &[u8], count: u16) -> impl Iterator<Item = Option<Entry<'_>>> {
    let mut offset = Some(0);
    (0..count).map_while(move |_| {
        let entry = entry_at(body, offset?);
        offset = entry.as_ref().map(|entry| entry.end);
        Some(entry)
    })
}

fn layout_valid(body: &[u8], count: u16) -> bool {
    entries(body, count)
        .try_fold(0, |_, entry| entry.map(|entry| entry.end))
        .is_some_and(|end| end == body.len())
}

fn body_crc(body: &[u8], count: u16) -> Option<u32> {
    if !layout_valid(body, count) {
        return None;
    }
    let mut next_entry = 0;
    Some(crc32::calculate_with(body.len(), |index| {
        let byte = body.get(index).copied().unwrap_or(0);
        if index != next_entry {
            return byte;
        }
        next_entry = entry_at(body, index).map_or(body.len(), |entry| entry.end);
        byte & !entry_flags::ACKNOWLEDGED
    }))
}

fn all_acknowledged(journal: &[u8], header: &DeferredHeader) -> bool {
    journal_body(journal, header).is_some_and(|body| {
        let count = header.entry_count.get();
        layout_valid(body, count)
            && entries(body, count)
                .all(|entry| entry.is_some_and(|entry| entry.header.acknowledged()))
    })
}

fn serialize_record<'t>(
    transaction: &'t mut DeferredTransaction,
    write: &DeferredWrite<'_>,
) -> Result<&'t [u8], efi::Status> {
    if write.name.is_empty() || write.name.len() > MAX_NAME_LEN {
        return Err(efi::Status::INVALID_PARAMETER);
    }
    if write.data.len() > MAX_DATA_SIZE {
        return Err(efi::Status::OUT_OF_RESOURCES);
    }
    let name_len = write.name.len() + 1;
    let name_bytes_len = name_len * core::mem::size_of::<u16>();
    let record_len =
        core::mem::size_of::<VariableRecordHeader>() + name_bytes_len + write.data.len();
    let record = transaction
        .bytes
        .get_mut(..record_len)
        .ok_or(efi::Status::OUT_OF_RESOURCES)?;
    let (header, payload) = VariableRecordHeader::mut_from_prefix(&mut *record)
        .map_err(|_| efi::Status::OUT_OF_RESOURCES)?;
    *header = VariableRecordHeader {
        magic: U16::new(RECORD_MAGIC),
        state: if write.deletion && !write.authenticated {
            STATE_DELETED
        } else {
            STATE_VALID
        },
        reserved1: 0,
        attributes: U32::new(write.attributes.bits()),
        guid: write.guid,
        name_len: U16::new(name_len as u16),
        reserved2: U16::new(0),
        data_len: U32::new(write.data.len() as u32),
        result_digest: U64::new(write.result_digest),
        timestamp: write.timestamp.into(),
        crc: U32::new(0),
    };
    let (name_bytes, data) = payload
        .split_at_mut_checked(name_bytes_len)
        .ok_or(efi::Status::OUT_OF_RESOURCES)?;
    let (name_units, _) = name_bytes.as_chunks_mut::<2>();
    for (destination, unit) in name_units
        .iter_mut()
        .zip(write.name.iter().copied().chain(core::iter::once(0)))
    {
        *destination = unit.to_le_bytes();
    }
    copy(data, write.data)?;
    let crc = record_crc(record);
    let (header, _) = VariableRecordHeader::mut_from_prefix(&mut *record)
        .map_err(|_| efi::Status::OUT_OF_RESOURCES)?;
    header.crc = U32::new(crc);
    Ok(record)
}

fn decode_record(bytes: &[u8]) -> Result<VariableRecord<'_>, efi::Status> {
    let (header, payload) =
        VariableRecordHeader::read_from_prefix(bytes).map_err(|_| efi::Status::DEVICE_ERROR)?;
    if header.reserved1 != 0 || header.reserved2.get() != 0 {
        return Err(efi::Status::DEVICE_ERROR);
    }
    let name_len = header.name_len.get() as usize;
    if name_len == 0 || name_len > MAX_NAME_LEN + 1 {
        return Err(efi::Status::DEVICE_ERROR);
    }
    let name_bytes_len = name_len * core::mem::size_of::<u16>();
    let data_len = header.data_len.get() as usize;
    if name_bytes_len
        .checked_add(data_len)
        .is_none_or(|length| length != payload.len())
    {
        return Err(efi::Status::DEVICE_ERROR);
    }
    let (name_bytes, data) = payload
        .split_at_checked(name_bytes_len)
        .ok_or(efi::Status::DEVICE_ERROR)?;
    let mut name = [0u16; MAX_NAME_LEN + 1];
    for (unit, bytes) in name.iter_mut().zip(name_bytes.as_chunks::<2>().0) {
        *unit = u16::from_le_bytes(*bytes);
    }
    let (terminator, units) = name
        .get(..name_len)
        .and_then(<[u16]>::split_last)
        .ok_or(efi::Status::DEVICE_ERROR)?;
    if *terminator != 0 || units.contains(&0) {
        return Err(efi::Status::DEVICE_ERROR);
    }
    Ok(VariableRecord {
        magic: header.magic.get(),
        state: header.state,
        attributes: header.attributes.get(),
        guid: SerializedGuid { bytes: header.guid },
        name,
        data,
        timestamp: header.timestamp.into(),
        result_digest: header.result_digest.get(),
        crc: header.crc.get(),
    })
}

fn record_crc(bytes: &[u8]) -> u32 {
    const CRC_OFFSET: usize = core::mem::offset_of!(VariableRecordHeader, crc);
    const CRC_END: usize = CRC_OFFSET + core::mem::size_of::<U32>();
    crc32::calculate_with(bytes.len(), |index| {
        if (CRC_OFFSET..CRC_END).contains(&index) {
            0
        } else {
            bytes.get(index).copied().unwrap_or(0)
        }
    })
}

const _: () = assert!(HEADER_SIZE == 32);
const _: () = assert!(ENTRY_HEADER_SIZE == 8);
const _: () = assert!(core::mem::size_of::<CapsuleHeader>() == CAPSULE_HEADER_SIZE);
const _: () = assert!(core::mem::size_of::<VariableTimestampWire>() == 16);
const _: () = assert!(core::mem::size_of::<VariableRecordHeader>() == 60);

#[cfg(test)]
mod tests {
    use super::*;

    fn test_write(name: &[u16]) -> DeferredWrite<'_> {
        DeferredWrite {
            guid: [0x42; 16],
            name,
            attributes: VariableAttributes::from_bits_retain(7),
            data: &[9],
            timestamp: VariableTimestamp::default(),
            authenticated: false,
            deletion: false,
            result_digest: 0,
        }
    }

    fn journal_header(buffer: &[u8]) -> DeferredHeader {
        read_header(&buffer[JOURNAL_OFFSET..]).unwrap()
    }

    #[test]
    fn platform_reserved_journal_replays_without_capsule_staging() {
        let mut buffer = vec![0; 64 * 1024];
        let mut transaction = DeferredTransaction::new();
        let mut first = DeferredRegion::new(&mut buffer);
        assert_eq!(first.replay(|_, _, _| unreachable!()), Ok(0));
        first
            .queue_write(&mut transaction, test_write(&[b'N' as u16]))
            .unwrap();
        let mut next = DeferredRegion::new(&mut buffer);
        assert_eq!(next.replay(|_, _, _| Ok(())), Ok(1));
        assert_eq!(next.replay(|_, _, _| unreachable!()), Ok(0));
        assert!(buffer[..JOURNAL_OFFSET].iter().all(|&b| b == 0));
    }

    #[test]
    fn full_journal_recycles_only_when_every_entry_is_acknowledged() {
        const ENTRY_SIZE: usize =
            ENTRY_HEADER_SIZE + core::mem::size_of::<VariableRecordHeader>() + 2 * 2 + 1;
        let mut buffer = vec![0u8; JOURNAL_OFFSET + HEADER_SIZE + 2 * ENTRY_SIZE];
        let mut transaction = DeferredTransaction::new();
        let mut region = DeferredRegion::new(&mut buffer);
        region.prepare_retained().unwrap();
        let name = [b'N' as u16];
        region
            .queue_write(&mut transaction, test_write(&name))
            .unwrap();
        region
            .queue_write(&mut transaction, test_write(&name))
            .unwrap();
        assert_eq!(
            region.queue_write(&mut transaction, test_write(&name)),
            Err(efi::Status::OUT_OF_RESOURCES)
        );
        assert_eq!(region.replay(|_, _, _| Ok(())), Ok(2));
        region
            .queue_write(&mut transaction, test_write(&name))
            .unwrap();
        assert_eq!(journal_header(&buffer).entry_count.get(), 1);
    }
}
