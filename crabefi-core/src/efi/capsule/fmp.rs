//! Firmware Management Protocol (FMP) Capsule Parsing
//!
//! This module parses the internal structure of FMP capsules, which contain
//! one or more firmware update images.
//!
//! # FMP Capsule Structure
//!
//! ```text
//! +------------------------------------------+
//! | EFI_CAPSULE_HEADER                       |  (28 bytes, parsed by header.rs)
//! +------------------------------------------+
//! | EFI_FIRMWARE_MANAGEMENT_CAPSULE_HEADER   |  (8 bytes + offset array)
//! |   version: u32                           |
//! |   embedded_driver_count: u16             |
//! |   payload_item_count: u16                |
//! |   item_offset_list[]: u64[]              |  (one per driver + payload)
//! +------------------------------------------+
//! | Embedded Driver #0 (optional)            |
//! +------------------------------------------+
//! | ...                                      |
//! +------------------------------------------+
//! | EFI_FIRMWARE_MANAGEMENT_CAPSULE_IMAGE_HEADER #0  |
//! |   version: u32                           |
//! |   update_image_type_id: GUID             |
//! |   update_image_index: u8                 |
//! |   reserved[3]: u8                        |
//! |   update_image_size: u32                 |
//! |   update_vendor_code_size: u32           |
//! |   (v2) update_hardware_instance: u64     |
//! |   (v3) image_capsule_support: u64        |
//! +------------------------------------------+
//! | EFI_FIRMWARE_IMAGE_AUTHENTICATION        |  (PKCS#7 signature)
//! |   monotonic_count: u64                   |
//! |   auth_info: WIN_CERTIFICATE_UEFI_GUID   |
//! +------------------------------------------+
//! | Firmware Image Payload                   |
//! +------------------------------------------+
//! | Vendor Code (optional)                   |
//! +------------------------------------------+
//! ```
//!
//! # References
//!
//! - UEFI Specification 2.10, Section 23.1 — Firmware Management Protocol
//! - EDK2 `MdePkg/Include/Guid/FmpCapsule.h`

use r_efi::efi::Guid;
use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::header::CapsuleError;

// ============================================================================
// Wire Layouts
// ============================================================================

/// On-wire `EFI_FIRMWARE_MANAGEMENT_CAPSULE_HEADER` fixed prefix (8 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawFmpCapsuleHeader {
    pub version: U32,
    pub embedded_driver_count: U16,
    pub payload_item_count: U16,
}

/// On-wire `EFI_FIRMWARE_MANAGEMENT_CAPSULE_IMAGE_HEADER` v1 layout (32 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawFmpImageHeaderV1 {
    pub version: U32,
    pub update_image_type_id: [u8; 16],
    pub update_image_index: u8,
    pub reserved: [u8; 3],
    pub update_image_size: U32,
    pub update_vendor_code_size: U32,
}

/// On-wire `EFI_FIRMWARE_MANAGEMENT_CAPSULE_IMAGE_HEADER` v2 layout (40 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawFmpImageHeaderV2 {
    pub v1: RawFmpImageHeaderV1,
    pub update_hardware_instance: U64,
}

/// On-wire `EFI_FIRMWARE_MANAGEMENT_CAPSULE_IMAGE_HEADER` v3 layout (48 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawFmpImageHeaderV3 {
    pub v2: RawFmpImageHeaderV2,
    pub image_capsule_support: U64,
}

/// On-wire EDK2 `FMP_PAYLOAD_HEADER` (`MSS1`) fixed prefix (16 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawFmpPayloadHeader {
    pub signature: [u8; 4],
    pub header_size: U32,
    pub firmware_version: U32,
    pub lowest_supported_version: U32,
}

/// On-wire `EFI_FIRMWARE_IMAGE_AUTHENTICATION` fixed prefix (32 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawFirmwareImageAuth {
    pub monotonic_count: U64,
    pub dw_length: U32,
    pub w_revision: U16,
    pub w_certificate_type: U16,
    pub cert_type: [u8; 16],
}

// ============================================================================
// FMP Capsule Header
// ============================================================================

/// Parsed FMP capsule header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FmpCapsuleHeader {
    /// Header version (must be 1).
    pub version: u32,
    /// Number of embedded EFI drivers in the capsule.
    pub embedded_driver_count: u16,
    /// Number of firmware update payload items.
    pub payload_item_count: u16,
    /// Offsets to each item (drivers first, then payloads).
    /// Offsets are relative to the start of the FMP capsule header.
    pub item_offsets: alloc::vec::Vec<u64>,
}

/// Minimum FMP capsule header size (version + counts, no offsets).
const FMP_CAPSULE_HEADER_MIN_SIZE: usize = core::mem::size_of::<RawFmpCapsuleHeader>();

// ============================================================================
// FMP Capsule Image Header
// ============================================================================

/// Parsed FMP capsule image header (per-payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FmpImageHeader {
    /// Header version (1, 2, or 3).
    pub version: u32,
    /// GUID identifying the target firmware component.
    pub update_image_type_id: Guid,
    /// Index of the firmware image within its device (usually 1).
    pub update_image_index: u8,
    /// Size of the update image (including auth header if present).
    pub update_image_size: u32,
    /// Size of vendor-specific update data after the image.
    pub update_vendor_code_size: u32,
    /// Hardware instance (v2+), 0 = all instances.
    pub update_hardware_instance: u64,
    /// Capsule support flags (v3+).
    pub image_capsule_support: u64,
}

/// Minimum FMP image header size (v1: 32 bytes).
const FMP_IMAGE_HEADER_V1_SIZE: usize = core::mem::size_of::<RawFmpImageHeaderV1>();
/// FMP image header v2 size (40 bytes).
const FMP_IMAGE_HEADER_V2_SIZE: usize = core::mem::size_of::<RawFmpImageHeaderV2>();
/// FMP image header v3 size (48 bytes).
const FMP_IMAGE_HEADER_V3_SIZE: usize = core::mem::size_of::<RawFmpImageHeaderV3>();

// ============================================================================
// EDK2 FMP payload metadata
// ============================================================================

/// Signed EDK2 FMP payload header (`MSS1`) preceding the raw firmware image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FmpPayloadHeader {
    /// Header size, including any future extension fields.
    pub header_size: u32,
    /// Version of the firmware being installed.
    pub firmware_version: u32,
    /// Rollback floor advertised by the incoming firmware.
    pub lowest_supported_version: u32,
}

const FMP_PAYLOAD_HEADER_SIGNATURE: [u8; 4] = *b"MSS1";
const FMP_PAYLOAD_HEADER_MIN_SIZE: usize = core::mem::size_of::<RawFmpPayloadHeader>();

// ============================================================================
// EFI_FIRMWARE_IMAGE_AUTHENTICATION
// ============================================================================

/// Parsed authentication header wrapping an FMP update image.
///
/// Follows the UEFI 2.10 `EFI_FIRMWARE_IMAGE_AUTHENTICATION` envelope layout
/// (`MonotonicCount` + `WIN_CERTIFICATE_UEFI_GUID`). Standard UEFI FMP
/// capsules use [`EFI_CERT_TYPE_PKCS7_GUID`]; CrabEFI also allows backends to
/// authenticate vendor-defined `CertType` GUIDs inside the same envelope via
/// [`crate::platform::CapsuleBackend::verify_vendor_capsule_auth`].
#[derive(Debug, Clone, Copy)]
pub struct FirmwareImageAuth<'a> {
    /// Monotonic count value (for anti-replay).
    pub monotonic_count: u64,
    /// Size of the entire WIN_CERTIFICATE (including header).
    pub auth_info_size: u32,
    /// `WIN_CERTIFICATE_UEFI_GUID.CertType` GUID.
    pub cert_type: Guid,
    /// Borrowed payload bytes following the `WIN_CERTIFICATE_UEFI_GUID` header
    /// (PKCS#7 DER for [`EFI_CERT_TYPE_PKCS7_GUID`], or backend-defined bytes).
    pub cert_data: &'a [u8],
}

/// WIN_CERTIFICATE header size: dwLength(4) + wRevision(2) + wCertificateType(2) = 8 bytes.
const WIN_CERT_HEADER_SIZE: usize = 8;

/// WIN_CERTIFICATE_UEFI_GUID header: WIN_CERT(8) + CertType GUID(16) = 24 bytes.
const WIN_CERT_UEFI_GUID_HEADER_SIZE: usize = WIN_CERT_HEADER_SIZE + 16;

/// EFI_FIRMWARE_IMAGE_AUTHENTICATION: monotonic_count(8) + WIN_CERT_UEFI_GUID.
const AUTH_HEADER_MIN_SIZE: usize = core::mem::size_of::<RawFirmwareImageAuth>(); // 32 bytes

/// Expected `WIN_CERTIFICATE.wRevision` (`WIN_CERT_REVISION_2_0`).
const WIN_CERT_REVISION_2_0: u16 = 0x0200;

/// Expected certificate type for GUID-identified signatures.
const WIN_CERT_TYPE_EFI_GUID: u16 = 0x0EF1;

/// GUID identifying a PKCS#7 certificate in WIN_CERTIFICATE_UEFI_GUID.
pub const EFI_CERT_TYPE_PKCS7_GUID: Guid = Guid::from_fields(
    0x4AAFD29D,
    0x68DF,
    0x49EE,
    0x8A,
    0xA9,
    &[0x34, 0x7D, 0x37, 0x56, 0x65, 0xA7],
);

// ============================================================================
// Parsing Functions
// ============================================================================

/// Parse the FMP capsule header from the capsule payload (after EFI_CAPSULE_HEADER).
///
/// `data` should start at the first byte after the `EFI_CAPSULE_HEADER`.
pub fn parse_fmp_capsule_header(data: &[u8]) -> Result<FmpCapsuleHeader, CapsuleError> {
    let (raw, rest) =
        RawFmpCapsuleHeader::ref_from_prefix(data).map_err(|_| CapsuleError::InvalidFmpHeader)?;

    let version = raw.version.get();
    if version != 1 {
        log::warn!("FMP capsule header version {} (expected 1)", version);
        return Err(CapsuleError::InvalidFmpHeader);
    }

    let embedded_driver_count = raw.embedded_driver_count.get();
    let payload_item_count = raw.payload_item_count.get();
    let total_items = embedded_driver_count as usize + payload_item_count as usize;

    let (raw_offsets, _) =
        <[U64]>::ref_from_prefix_with_elems(rest, total_items).map_err(|_| {
            let required_size = FMP_CAPSULE_HEADER_MIN_SIZE.saturating_add(total_items * 8);
            log::warn!(
                "FMP header too small for {} items: need {} bytes, have {}",
                total_items,
                required_size,
                data.len()
            );
            CapsuleError::InvalidFmpHeader
        })?;

    let item_offsets = raw_offsets.iter().copied().map(U64::get).collect();

    log::info!(
        "FMP capsule: {} embedded drivers, {} payload items",
        embedded_driver_count,
        payload_item_count
    );

    Ok(FmpCapsuleHeader {
        version,
        embedded_driver_count,
        payload_item_count,
        item_offsets,
    })
}

/// Parse an FMP capsule image header at the given offset within the FMP payload.
///
/// `data` should start at the beginning of the `EFI_FIRMWARE_MANAGEMENT_CAPSULE_IMAGE_HEADER`.
pub fn parse_fmp_image_header(data: &[u8]) -> Result<FmpImageHeader, CapsuleError> {
    let (v1, rest) = RawFmpImageHeaderV1::ref_from_prefix(data)
        .map_err(|_| CapsuleError::InvalidFmpImageHeader)?;

    let version = v1.version.get();
    if version == 0 || version > 3 {
        log::warn!("FMP image header version {} (expected 1-3)", version);
        return Err(CapsuleError::InvalidFmpImageHeader);
    }

    let update_image_type_id = Guid::from_bytes(&v1.update_image_type_id);
    let update_image_index = v1.update_image_index;
    let update_image_size = v1.update_image_size.get();
    let update_vendor_code_size = v1.update_vendor_code_size.get();

    let (update_hardware_instance, rest) = if version >= 2 {
        U64::ref_from_prefix(rest)
            .map(|(val, rest)| (val.get(), rest))
            .unwrap_or((0, rest))
    } else {
        (0, rest)
    };

    let image_capsule_support = if version >= 3 {
        U64::ref_from_prefix(rest)
            .map(|(val, _)| val.get())
            .unwrap_or(0)
    } else {
        0
    };

    log::info!(
        "FMP image: index={}, image_size={}, vendor_code_size={}",
        update_image_index,
        update_image_size,
        update_vendor_code_size
    );

    Ok(FmpImageHeader {
        version,
        update_image_type_id,
        update_image_index,
        update_image_size,
        update_vendor_code_size,
        update_hardware_instance,
        image_capsule_support,
    })
}

/// Get the size of the FMP image header based on its version.
pub fn fmp_image_header_size(version: u32) -> usize {
    match version {
        3.. => FMP_IMAGE_HEADER_V3_SIZE,
        2 => FMP_IMAGE_HEADER_V2_SIZE,
        _ => FMP_IMAGE_HEADER_V1_SIZE,
    }
}

/// Parse signed EDK2 `MSS1` metadata and return the raw firmware payload.
pub fn parse_fmp_payload_header(data: &[u8]) -> Result<(FmpPayloadHeader, &[u8]), CapsuleError> {
    let (raw, _) = RawFmpPayloadHeader::ref_from_prefix(data)
        .map_err(|_| CapsuleError::InvalidFmpPayloadHeader)?;
    if raw.signature != FMP_PAYLOAD_HEADER_SIGNATURE {
        return Err(CapsuleError::InvalidFmpPayloadHeader);
    }

    let header_size = raw.header_size.get();
    let header_size_usize =
        usize::try_from(header_size).map_err(|_| CapsuleError::InvalidFmpPayloadHeader)?;
    if header_size_usize < FMP_PAYLOAD_HEADER_MIN_SIZE || header_size_usize > data.len() {
        return Err(CapsuleError::InvalidFmpPayloadHeader);
    }

    Ok((
        FmpPayloadHeader {
            header_size,
            firmware_version: raw.firmware_version.get(),
            lowest_supported_version: raw.lowest_supported_version.get(),
        },
        &data[header_size_usize..],
    ))
}

/// Parse the authentication header from the start of an FMP update image.
///
/// `data` should start at the first byte of the update image payload
/// (i.e., immediately after the FMP image header).
///
/// Returns the parsed auth header and the offset of the actual firmware
/// image data within `data` (after the auth header).
pub fn parse_firmware_image_auth(
    data: &[u8],
) -> Result<(FirmwareImageAuth<'_>, usize), CapsuleError> {
    let (raw, _) = RawFirmwareImageAuth::ref_from_prefix(data).map_err(|_| {
        log::warn!(
            "Auth header too small: {} bytes (need {})",
            data.len(),
            AUTH_HEADER_MIN_SIZE
        );
        CapsuleError::AuthenticationFailed
    })?;

    let monotonic_count = raw.monotonic_count.get();
    let dw_length_u32 = raw.dw_length.get();

    let revision = raw.w_revision.get();
    if revision != WIN_CERT_REVISION_2_0 {
        log::warn!("Unexpected WIN_CERTIFICATE revision: {:#06x}", revision);
        return Err(CapsuleError::AuthenticationFailed);
    }

    let cert_type = raw.w_certificate_type.get();
    if cert_type != WIN_CERT_TYPE_EFI_GUID {
        log::warn!("Unexpected certificate type: {:#06x}", cert_type);
        return Err(CapsuleError::AuthenticationFailed);
    }

    let cert_type_guid = Guid::from_bytes(&raw.cert_type);

    let dw_length = dw_length_u32 as usize;
    if dw_length <= WIN_CERT_UEFI_GUID_HEADER_SIZE {
        log::warn!(
            "WIN_CERTIFICATE length too small for non-empty signature data: {} bytes (need > {})",
            dw_length,
            WIN_CERT_UEFI_GUID_HEADER_SIZE
        );
        return Err(CapsuleError::AuthenticationFailed);
    }

    // Total auth header size = monotonic_count(8) + WIN_CERTIFICATE(dwLength)
    let auth_total_size = 8usize
        .checked_add(dw_length)
        .ok_or(CapsuleError::AuthenticationFailed)?;
    if auth_total_size > data.len() {
        log::warn!(
            "Auth header extends beyond buffer: size={}, buf_len={}",
            auth_total_size,
            data.len()
        );
        return Err(CapsuleError::AuthenticationFailed);
    }

    // Signature/certificate payload follows the WIN_CERTIFICATE_UEFI_GUID header.
    let cert_data = &data[AUTH_HEADER_MIN_SIZE..auth_total_size];

    Ok((
        FirmwareImageAuth {
            monotonic_count,
            auth_info_size: dw_length_u32,
            cert_type: cert_type_guid,
            cert_data,
        },
        auth_total_size,
    ))
}
