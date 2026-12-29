//! Normalized runtime image file format and checked parser.

use core::fmt;

use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned,
    little_endian::{U16, U32, U64},
};

use crate::exports::{EXPORT_COUNT, ExportOffsets};

pub const MAGIC: [u8; 8] = *b"CRABRTI\0";
pub const HEADER_SIZE: usize = size_of::<HeaderRecord>();
/// Version of the boot<->runtime wire ABI: the normalized image format in
/// this module and [`crate::handoff::RuntimeHandoff`].
///
/// Bump on any incompatible layout change. Both sides stamp and check it
/// so a stale bundled runtime image (or a newer boot image) is rejected
/// with a clear error instead of silently misinterpreting the other
/// side's bytes. Pre-versioning images read as version 0 and are rejected.
pub const ABI_VERSION: u32 = 2;
pub const SECTION_SIZE: usize = size_of::<SectionRecord>();
pub const RELOCATION_SIZE: usize = size_of::<RelocationRecord>();
/// Byte size of the export table: one image-relative `u32` per export.
pub const EXPORTS_SIZE: usize = size_of::<[U32; EXPORT_COUNT]>();
pub const MAX_SECTIONS: usize = 8;
/// Bound on the relocation manifest; the image keeps every record resident.
pub const MAX_RELOCATIONS: usize = 128;
pub const EFI_PAGE_SIZE: u32 = 4096;

pub mod architecture {
    pub const X86_64: u16 = 1;
    pub const AARCH64: u16 = 2;
    pub const RISCV64: u16 = 3;
}

pub mod section_flags {
    pub const READ: u32 = 1 << 0;
    pub const WRITE: u32 = 1 << 1;
    pub const EXECUTE: u32 = 1 << 2;
    pub const ZERO_FILL: u32 = 1 << 3;
    pub const RELOCATION_SLOTS: u32 = 1 << 4;
    pub const KNOWN: u32 = READ | WRITE | EXECUTE | ZERO_FILL | RELOCATION_SLOTS;
}

pub mod feature_bits {
    pub const VARIABLES: u64 = 1 << 0;
    pub const VIRTUAL_MAP: u64 = 1 << 1;
    pub const RESET: u64 = 1 << 2;
    pub const TIME: u64 = 1 << 3;
    pub const REQUIRED: u64 = VARIABLES | VIRTUAL_MAP | RESET | TIME;
    /// Authenticated variables and UEFI Secure Boot policy are implemented.
    pub const SECURE_BOOT: u64 = 1 << 4;
    pub const KNOWN: u64 = REQUIRED | SECURE_BOOT;
}

/// Stable wire values for normalized-image relocation records.
pub mod relocation_kind {
    pub const ABSOLUTE64: u16 = 1;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiError {
    Truncated,
    BadMagic,
    UnsupportedVersion,
    BadArchitecture,
    BadAlignment,
    UnknownFeatures,
    TooManySections,
    TooManyRelocations,
    RangeOverflow,
    FileRange,
    ImageRange,
    SectionOverlap,
    UnknownSectionFlags,
    WritableExecutableSection,
    BadRelocation,
    BadExports,
}

impl fmt::Display for AbiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// [`RuntimeImageHeader`] as it is in the file.
///
/// Readers ignore the reserved fields of all records, which are zero on write.
/// The relocation addend is not reserved: it must be zero.
#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct HeaderRecord {
    magic: [u8; 8],
    architecture: U16,
    section_count: U16,
    image_size: U32,
    section_offset: U32,
    relocation_offset: U32,
    relocation_count: U32,
    exports_offset: U32,
    feature_bits: U64,
    abi_version: U32,
    reserved: U32,
}

/// [`RuntimeSection`] as it is in the file.
#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct SectionRecord {
    file_offset: U32,
    image_offset: U32,
    file_size: U32,
    memory_size: U32,
    alignment: U32,
    flags: U32,
    reserved: U64,
}

/// [`RuntimeRelocation`] as it is in the file.
#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct RelocationRecord {
    patch_offset: U32,
    target_offset: U32,
    addend: U64,
    patch_section: u8,
    target_section: u8,
    kind: U16,
    reserved: U32,
}

// The layout is ABI: it may only change together with ABI_VERSION.
const _: () = assert!(HEADER_SIZE == 48 && SECTION_SIZE == 32 && RELOCATION_SIZE == 24);

/// Normalized image header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeImageHeader {
    pub architecture: u16,
    pub section_count: u16,
    pub image_size: u32,
    pub section_offset: u32,
    pub relocation_offset: u32,
    pub relocation_count: u32,
    pub exports_offset: u32,
    pub feature_bits: u64,
    pub abi_version: u32,
}

impl RuntimeImageHeader {
    /// Serialize the header in its normalized little-endian layout.
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        zerocopy::transmute!(HeaderRecord {
            magic: MAGIC,
            architecture: self.architecture.into(),
            section_count: self.section_count.into(),
            image_size: self.image_size.into(),
            section_offset: self.section_offset.into(),
            relocation_offset: self.relocation_offset.into(),
            relocation_count: self.relocation_count.into(),
            exports_offset: self.exports_offset.into(),
            feature_bits: self.feature_bits.into(),
            abi_version: self.abi_version.into(),
            reserved: U32::ZERO,
        })
    }
}

impl From<&HeaderRecord> for RuntimeImageHeader {
    fn from(record: &HeaderRecord) -> Self {
        Self {
            architecture: record.architecture.get(),
            section_count: record.section_count.get(),
            image_size: record.image_size.get(),
            section_offset: record.section_offset.get(),
            relocation_offset: record.relocation_offset.get(),
            relocation_count: record.relocation_count.get(),
            exports_offset: record.exports_offset.get(),
            feature_bits: record.feature_bits.get(),
            abi_version: record.abi_version.get(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeSection {
    pub file_offset: u32,
    pub image_offset: u32,
    pub file_size: u32,
    pub memory_size: u32,
    pub alignment: u32,
    pub flags: u32,
}

impl RuntimeSection {
    /// Serialize a normalized little-endian section table entry.
    pub fn to_bytes(self) -> [u8; SECTION_SIZE] {
        zerocopy::transmute!(SectionRecord {
            file_offset: self.file_offset.into(),
            image_offset: self.image_offset.into(),
            file_size: self.file_size.into(),
            memory_size: self.memory_size.into(),
            alignment: self.alignment.into(),
            flags: self.flags.into(),
            reserved: U64::ZERO,
        })
    }

    pub const fn image_end(self) -> Option<u32> {
        self.image_offset.checked_add(self.memory_size)
    }

    pub const fn file_end(self) -> Option<u32> {
        self.file_offset.checked_add(self.file_size)
    }

    pub const fn executable(self) -> bool {
        self.flags & section_flags::EXECUTE != 0
    }

    pub const fn writable(self) -> bool {
        self.flags & section_flags::WRITE != 0
    }
}

impl From<&SectionRecord> for RuntimeSection {
    fn from(record: &SectionRecord) -> Self {
        Self {
            file_offset: record.file_offset.get(),
            image_offset: record.image_offset.get(),
            file_size: record.file_size.get(),
            memory_size: record.memory_size.get(),
            alignment: record.alignment.get(),
            flags: record.flags.get(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeRelocation {
    pub patch_offset: u32,
    pub target_offset: u32,
    pub patch_section: u8,
    pub target_section: u8,
    pub kind: RelocationKind,
}

impl RuntimeRelocation {
    /// Serialize a normalized little-endian relocation table entry.
    pub fn to_bytes(self) -> [u8; RELOCATION_SIZE] {
        let kind = match self.kind {
            RelocationKind::Absolute64 => relocation_kind::ABSOLUTE64,
        };
        zerocopy::transmute!(RelocationRecord {
            patch_offset: self.patch_offset.into(),
            target_offset: self.target_offset.into(),
            // Absolute64 has a zero addend.
            addend: U64::ZERO,
            patch_section: self.patch_section,
            target_section: self.target_section,
            kind: kind.into(),
            reserved: U32::ZERO,
        })
    }
}

impl TryFrom<&RelocationRecord> for RuntimeRelocation {
    type Error = AbiError;

    fn try_from(record: &RelocationRecord) -> Result<Self, Self::Error> {
        if record.addend != U64::ZERO {
            return Err(AbiError::BadRelocation);
        }
        Ok(Self {
            patch_offset: record.patch_offset.get(),
            target_offset: record.target_offset.get(),
            patch_section: record.patch_section,
            target_section: record.target_section,
            kind: record.kind.get().try_into()?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocationKind {
    Absolute64,
}

impl TryFrom<u16> for RelocationKind {
    type Error = AbiError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            relocation_kind::ABSOLUTE64 => Ok(Self::Absolute64),
            _ => Err(AbiError::BadRelocation),
        }
    }
}

#[derive(Clone, Copy)]
pub struct ValidatedImage<'a> {
    bytes: &'a [u8],
    header: RuntimeImageHeader,
    sections: &'a [SectionRecord],
    relocations: &'a [RelocationRecord],
    exports: &'a [U32; EXPORT_COUNT],
}

impl<'a> ValidatedImage<'a> {
    pub fn parse(bytes: &'a [u8], architecture: u16) -> Result<Self, AbiError> {
        let (record, _) = HeaderRecord::ref_from_prefix(bytes).map_err(|_| AbiError::Truncated)?;
        if record.magic != MAGIC {
            return Err(AbiError::BadMagic);
        }
        let header = RuntimeImageHeader::from(record);
        if header.architecture != architecture {
            return Err(AbiError::BadArchitecture);
        }
        if header.abi_version != ABI_VERSION {
            return Err(AbiError::UnsupportedVersion);
        }
        if header.image_size == 0 {
            return Err(AbiError::ImageRange);
        }
        if header.feature_bits & feature_bits::REQUIRED != feature_bits::REQUIRED
            || header.feature_bits & !feature_bits::KNOWN != 0
        {
            return Err(AbiError::UnknownFeatures);
        }
        if usize::from(header.section_count) > MAX_SECTIONS || header.section_count == 0 {
            return Err(AbiError::TooManySections);
        }
        if usize::try_from(header.relocation_count)
            .ok()
            .is_none_or(|count| count > MAX_RELOCATIONS)
        {
            return Err(AbiError::TooManyRelocations);
        }
        let image = Self {
            bytes,
            header,
            sections: table(bytes, header.section_offset, header.section_count.into())?,
            relocations: table(bytes, header.relocation_offset, header.relocation_count)?,
            exports: <[U32; EXPORT_COUNT]>::ref_from_bytes(checked_range(
                bytes,
                header.exports_offset,
                u32::try_from(EXPORTS_SIZE).map_err(|_| AbiError::RangeOverflow)?,
            )?)
            .map_err(|_| AbiError::BadExports)?,
        };
        image.validate_sections()?;
        image.validate_relocations()?;
        image.exports()?;
        Ok(image)
    }

    pub const fn header(&self) -> RuntimeImageHeader {
        self.header
    }

    pub fn section(&self, index: usize) -> Result<RuntimeSection, AbiError> {
        self.sections
            .get(index)
            .map(RuntimeSection::from)
            .ok_or(AbiError::ImageRange)
    }

    pub fn relocation(&self, index: usize) -> Result<RuntimeRelocation, AbiError> {
        self.relocations
            .get(index)
            .ok_or(AbiError::BadRelocation)?
            .try_into()
    }

    pub fn exports(&self) -> Result<ExportOffsets, AbiError> {
        let offsets = self.exports.map(U32::get);
        if offsets
            .iter()
            .any(|offset| *offset >= self.header.image_size)
        {
            return Err(AbiError::BadExports);
        }
        Ok(ExportOffsets::from_array(offsets))
    }

    pub fn section_bytes(&self, section: RuntimeSection) -> Result<&'a [u8], AbiError> {
        checked_range(self.bytes, section.file_offset, section.file_size)
    }

    fn validate_sections(&self) -> Result<(), AbiError> {
        self.sections.iter().try_fold(0u32, |watermark, section| {
            let section = RuntimeSection::from(section);
            if section.memory_size == 0
                || section.file_size > section.memory_size
                || (section.file_size < section.memory_size
                    && section.flags & section_flags::ZERO_FILL == 0)
                || (section.file_size == section.memory_size
                    && section.flags & section_flags::ZERO_FILL != 0)
                || section.alignment < EFI_PAGE_SIZE
                || !section.alignment.is_power_of_two()
                || !section.image_offset.is_multiple_of(section.alignment)
            {
                return Err(AbiError::BadAlignment);
            }
            if section.flags & !section_flags::KNOWN != 0 {
                return Err(AbiError::UnknownSectionFlags);
            }
            if section.executable() && section.writable() {
                return Err(AbiError::WritableExecutableSection);
            }
            if section.flags & section_flags::RELOCATION_SLOTS != 0 && !section.writable() {
                return Err(AbiError::BadRelocation);
            }
            if section.file_size != 0 {
                checked_range(self.bytes, section.file_offset, section.file_size)?;
            }
            let end = section.image_end().ok_or(AbiError::RangeOverflow)?;
            if end > self.header.image_size {
                return Err(AbiError::ImageRange);
            }
            if section.image_offset < watermark {
                return Err(AbiError::SectionOverlap);
            }
            Ok(end)
        })?;
        Ok(())
    }

    fn validate_relocations(&self) -> Result<(), AbiError> {
        (0..self.relocations.len()).try_for_each(|index| {
            let relocation = self.relocation(index)?;
            // Patch offsets are image-relative. Disjoint sections and
            // aligned 8-byte slots make offset equality the only overlap.
            for earlier in 0..index {
                if self.relocation(earlier)?.patch_offset == relocation.patch_offset {
                    return Err(AbiError::BadRelocation);
                }
            }
            let patch_index = usize::from(relocation.patch_section);
            let target_index = usize::from(relocation.target_section);
            let patch = self
                .section(patch_index)
                .map_err(|_| AbiError::BadRelocation)?;
            let target = self
                .section(target_index)
                .map_err(|_| AbiError::BadRelocation)?;
            if patch.flags & section_flags::RELOCATION_SLOTS == 0
                || relocation.patch_offset < patch.image_offset
                || relocation
                    .patch_offset
                    .checked_add(8)
                    .is_none_or(|end| patch.image_end().is_none_or(|patch_end| end > patch_end))
                || !relocation.patch_offset.is_multiple_of(8)
                || relocation.target_offset < target.image_offset
                || relocation.target_offset >= target.image_end().unwrap_or(0)
            {
                return Err(AbiError::BadRelocation);
            }
            Ok(())
        })
    }
}

fn checked_range(bytes: &[u8], offset: u32, size: u32) -> Result<&[u8], AbiError> {
    let start = usize::try_from(offset).map_err(|_| AbiError::RangeOverflow)?;
    let len = usize::try_from(size).map_err(|_| AbiError::RangeOverflow)?;
    let end = start.checked_add(len).ok_or(AbiError::RangeOverflow)?;
    bytes.get(start..end).ok_or(AbiError::FileRange)
}

/// The `count` records at `offset` in the file.
fn table<T: FromBytes + Immutable + KnownLayout + Unaligned>(
    bytes: &[u8],
    offset: u32,
    count: u32,
) -> Result<&[T], AbiError> {
    let size = usize::try_from(count)
        .ok()
        .and_then(|n| n.checked_mul(size_of::<T>()))
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(AbiError::RangeOverflow)?;
    <[T]>::ref_from_bytes(checked_range(bytes, offset, size)?).map_err(|_| AbiError::Truncated)
}
