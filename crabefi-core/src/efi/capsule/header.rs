use crabefi_efi_types::capsule::RawCapsuleHeader;
use r_efi::efi::Guid;
use zerocopy::FromBytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapsuleHeader {
    pub capsule_guid: Guid,
    pub header_size: u32,
    pub flags: u32,
    pub capsule_image_size: u32,
}

pub const CAPSULE_FLAGS_PERSIST_ACROSS_RESET: u32 = 0x0001_0000;

pub const CAPSULE_FLAGS_POPULATE_SYSTEM_TABLE: u32 = 0x0002_0000;

pub const CAPSULE_FLAGS_INITIATE_RESET: u32 = 0x0004_0000;

pub const EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID: Guid = Guid::from_fields(
    0x6DCBD5ED,
    0xE82D,
    0x4C44,
    0xBD,
    0xA1,
    &[0x71, 0x94, 0x19, 0x9A, 0xD9, 0x2A],
);

pub const WINDOWS_UX_CAPSULE_GUID: Guid = Guid::from_fields(
    0x3B8C8162,
    0x188C,
    0x46A4,
    0xAE,
    0xC9,
    &[0xBE, 0x43, 0xF1, 0xD6, 0x56, 0x97],
);

pub const EDK2_CAPSULE_ON_DISK_GUID: Guid = Guid::from_fields(
    0x98C80A4F,
    0xE16B,
    0x4D11,
    0x93,
    0x9A,
    &[0xAB, 0xE5, 0x61, 0x26, 0x03, 0x30],
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsuleType {
    Fmp,
    WindowsUx,
    CapsuleOnDisk,
    Unknown,
}

const MIN_CAPSULE_HEADER_SIZE: usize = core::mem::size_of::<RawCapsuleHeader>();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapsuleError {
    BufferTooSmall,
    InvalidHeaderSize,
    InvalidImageSize,
    ImageSizeExceedsBuffer,
    MissingPersistFlag,
    UnrecognizedGuid,
    InvalidFmpHeader,
    InvalidFmpImageHeader,
    InvalidFmpPayloadHeader,
    AuthenticationFailed,
    VersionTooLow,
    GuidMismatch,
    InvalidRmap,
    FlashWriteFailed,
}

pub fn parse_capsule_header(data: &[u8]) -> Result<CapsuleHeader, CapsuleError> {
    let (raw, _) =
        RawCapsuleHeader::ref_from_prefix(data).map_err(|_| CapsuleError::BufferTooSmall)?;

    let capsule_guid = Guid::from_bytes(&raw.capsule_guid);
    let header_size = raw.header_size.get();
    let flags = raw.flags.get();
    let capsule_image_size = raw.capsule_image_size.get();

    if header_size < MIN_CAPSULE_HEADER_SIZE as u32 {
        return Err(CapsuleError::InvalidHeaderSize);
    }

    if capsule_image_size < header_size {
        return Err(CapsuleError::InvalidImageSize);
    }

    Ok(CapsuleHeader {
        capsule_guid,
        header_size,
        flags,
        capsule_image_size,
    })
}

pub fn identify_capsule_type(guid: &Guid) -> CapsuleType {
    if guids_equal(guid, &EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID) {
        CapsuleType::Fmp
    } else if guids_equal(guid, &WINDOWS_UX_CAPSULE_GUID) {
        CapsuleType::WindowsUx
    } else if guids_equal(guid, &EDK2_CAPSULE_ON_DISK_GUID) {
        CapsuleType::CapsuleOnDisk
    } else {
        CapsuleType::Unknown
    }
}

pub fn validate_capsule(header: &CapsuleHeader, data_len: usize) -> Result<(), CapsuleError> {
    if header.capsule_image_size as usize > data_len {
        return Err(CapsuleError::ImageSizeExceedsBuffer);
    }

    Ok(())
}

fn guids_equal(a: &Guid, b: &Guid) -> bool {
    a.as_bytes() == b.as_bytes()
}
