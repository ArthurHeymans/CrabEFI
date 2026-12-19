//! Normalized runtime image file format and checked parser.

use core::fmt;

use crate::exports::{EXPORT_COUNT, ExportOffsets};

pub const MAGIC: [u8; 8] = *b"CRABRTI\0";
pub const HEADER_SIZE: usize = 48;
/// Version of the boot<->runtime wire ABI: the normalized image format in
/// this module and [`crate::handoff::RuntimeHandoff`].
///
/// Bump on any incompatible layout change. Both sides stamp and check it
/// so a stale bundled runtime image (or a newer boot image) is rejected
/// with a clear error instead of silently misinterpreting the other
/// side's bytes. Pre-versioning images read as version 0 and are rejected.
pub const ABI_VERSION: u32 = 2;
pub const SECTION_SIZE: usize = 32;
pub const RELOCATION_SIZE: usize = 24;
/// Byte size of the export table: one image-relative `u32` per export.
pub const EXPORTS_SIZE: usize = EXPORT_COUNT * 4;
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

/// Normalized image header.
///
/// | offset | field               |
/// |--------|---------------------|
/// | 0      | magic `[u8; 8]`     |
/// | 8      | architecture `u16`  |
/// | 10     | section_count `u16` |
/// | 12     | image_size `u32`    |
/// | 16     | section_offset `u32`|
/// | 20     | relocation_offset `u32` |
/// | 24     | relocation_count `u32`  |
/// | 28     | exports_offset `u32`    |
/// | 32     | feature_bits `u64`      |
/// | 40     | abi_version `u32`       |
/// | 44     | reserved `u32` (zero on write) |
///
/// ABI v1 readers ignore reserved padding in the header, section, and
/// relocation records. The relocation addend is not padding and must be zero.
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
        let mut bytes = [0u8; HEADER_SIZE];
        bytes[..8].copy_from_slice(&MAGIC);
        bytes[8..10].copy_from_slice(&self.architecture.to_le_bytes());
        bytes[10..12].copy_from_slice(&self.section_count.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.image_size.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.section_offset.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.relocation_offset.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.relocation_count.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.exports_offset.to_le_bytes());
        bytes[32..40].copy_from_slice(&self.feature_bits.to_le_bytes());
        bytes[40..44].copy_from_slice(&self.abi_version.to_le_bytes());
        bytes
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
        let mut bytes = [0; SECTION_SIZE];
        for (chunk, value) in bytes.as_chunks_mut::<4>().0.iter_mut().zip([
            self.file_offset,
            self.image_offset,
            self.file_size,
            self.memory_size,
            self.alignment,
            self.flags,
        ]) {
            *chunk = value.to_le_bytes();
        }
        bytes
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
        let mut bytes = [0; RELOCATION_SIZE];
        bytes[..4].copy_from_slice(&self.patch_offset.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.target_offset.to_le_bytes());
        // Absolute64 has a zero addend. The trailing reserved field is zero too.
        bytes[16] = self.patch_section;
        bytes[17] = self.target_section;
        let wire_kind = match self.kind {
            RelocationKind::Absolute64 => relocation_kind::ABSOLUTE64,
        };
        bytes[18..20].copy_from_slice(&wire_kind.to_le_bytes());
        bytes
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
}

impl<'a> ValidatedImage<'a> {
    pub fn parse(bytes: &'a [u8], architecture: u16) -> Result<Self, AbiError> {
        if bytes.len() < HEADER_SIZE {
            return Err(AbiError::Truncated);
        }
        if bytes.get(..8) != Some(MAGIC.as_slice()) {
            return Err(AbiError::BadMagic);
        }
        let header = RuntimeImageHeader {
            architecture: read_u16(bytes, 8)?,
            section_count: read_u16(bytes, 10)?,
            image_size: read_u32(bytes, 12)?,
            section_offset: read_u32(bytes, 16)?,
            relocation_offset: read_u32(bytes, 20)?,
            relocation_count: read_u32(bytes, 24)?,
            exports_offset: read_u32(bytes, 28)?,
            feature_bits: read_u64(bytes, 32)?,
            abi_version: read_u32(bytes, 40)?,
        };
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
        table_range(
            bytes,
            header.section_offset,
            u32::from(header.section_count),
            SECTION_SIZE,
        )?;
        table_range(
            bytes,
            header.relocation_offset,
            header.relocation_count,
            RELOCATION_SIZE,
        )?;
        checked_range(bytes, header.exports_offset, EXPORTS_SIZE as u32)?;

        let image = Self { bytes, header };
        image.validate_sections()?;
        image.validate_relocations()?;
        image.exports()?;
        Ok(image)
    }

    pub const fn header(&self) -> RuntimeImageHeader {
        self.header
    }

    pub fn section(&self, index: usize) -> Result<RuntimeSection, AbiError> {
        if index >= usize::from(self.header.section_count) {
            return Err(AbiError::ImageRange);
        }
        let offset = usize::try_from(self.header.section_offset)
            .ok()
            .and_then(|start| {
                index
                    .checked_mul(SECTION_SIZE)
                    .and_then(|n| start.checked_add(n))
            })
            .ok_or(AbiError::RangeOverflow)?;
        Ok(RuntimeSection {
            file_offset: read_u32(self.bytes, offset)?,
            image_offset: read_u32(self.bytes, offset + 4)?,
            file_size: read_u32(self.bytes, offset + 8)?,
            memory_size: read_u32(self.bytes, offset + 12)?,
            alignment: read_u32(self.bytes, offset + 16)?,
            flags: read_u32(self.bytes, offset + 20)?,
        })
    }

    pub fn relocation(&self, index: usize) -> Result<RuntimeRelocation, AbiError> {
        if index >= usize::try_from(self.header.relocation_count).unwrap_or(usize::MAX) {
            return Err(AbiError::BadRelocation);
        }
        let offset = usize::try_from(self.header.relocation_offset)
            .ok()
            .and_then(|start| {
                index
                    .checked_mul(RELOCATION_SIZE)
                    .and_then(|n| start.checked_add(n))
            })
            .ok_or(AbiError::RangeOverflow)?;
        if read_u64(self.bytes, offset + 8)? != 0 {
            return Err(AbiError::BadRelocation);
        }
        Ok(RuntimeRelocation {
            patch_offset: read_u32(self.bytes, offset)?,
            target_offset: read_u32(self.bytes, offset + 4)?,
            patch_section: *self.bytes.get(offset + 16).ok_or(AbiError::Truncated)?,
            target_section: *self.bytes.get(offset + 17).ok_or(AbiError::Truncated)?,
            kind: RelocationKind::try_from(read_u16(self.bytes, offset + 18)?)?,
        })
    }

    pub fn exports(&self) -> Result<ExportOffsets, AbiError> {
        let start =
            usize::try_from(self.header.exports_offset).map_err(|_| AbiError::BadExports)?;
        let mut offsets = [0u32; EXPORT_COUNT];
        for (index, offset) in offsets.iter_mut().enumerate() {
            *offset = read_u32(self.bytes, start + index * 4)?;
        }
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
        (0..usize::from(self.header.section_count)).try_fold(0u32, |watermark, index| {
            let section = self.section(index)?;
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
        (0..usize::try_from(self.header.relocation_count).map_err(|_| AbiError::BadRelocation)?)
            .try_for_each(|index| {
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

fn table_range(bytes: &[u8], offset: u32, count: u32, width: usize) -> Result<(), AbiError> {
    let size = usize::try_from(count)
        .ok()
        .and_then(|n| n.checked_mul(width))
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(AbiError::RangeOverflow)?;
    checked_range(bytes, offset, size).map(drop)
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, AbiError> {
    let raw: [u8; 2] = bytes
        .get(offset..offset.checked_add(2).ok_or(AbiError::RangeOverflow)?)
        .ok_or(AbiError::Truncated)?
        .try_into()
        .map_err(|_| AbiError::Truncated)?;
    Ok(u16::from_le_bytes(raw))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, AbiError> {
    let raw: [u8; 4] = bytes
        .get(offset..offset.checked_add(4).ok_or(AbiError::RangeOverflow)?)
        .ok_or(AbiError::Truncated)?
        .try_into()
        .map_err(|_| AbiError::Truncated)?;
    Ok(u32::from_le_bytes(raw))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, AbiError> {
    let raw: [u8; 8] = bytes
        .get(offset..offset.checked_add(8).ok_or(AbiError::RangeOverflow)?)
        .ok_or(AbiError::Truncated)?
        .try_into()
        .map_err(|_| AbiError::Truncated)?;
    Ok(u64::from_le_bytes(raw))
}
