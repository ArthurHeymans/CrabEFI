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

use super::header::CapsuleError;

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
const FMP_CAPSULE_HEADER_MIN_SIZE: usize = 4 + 2 + 2; // 8 bytes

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

/// Minimum FMP image header size (v1: 4+16+1+3+4+4 = 32 bytes).
const FMP_IMAGE_HEADER_V1_SIZE: usize = 4 + 16 + 1 + 3 + 4 + 4; // 32 bytes
/// FMP image header v2 size (v1 + u64 hardware instance).
const FMP_IMAGE_HEADER_V2_SIZE: usize = FMP_IMAGE_HEADER_V1_SIZE + 8; // 40 bytes
/// FMP image header v3 size (v2 + u64 capsule support).
const FMP_IMAGE_HEADER_V3_SIZE: usize = FMP_IMAGE_HEADER_V2_SIZE + 8; // 48 bytes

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
const FMP_PAYLOAD_HEADER_MIN_SIZE: usize = 16;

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
const AUTH_HEADER_MIN_SIZE: usize = 8 + WIN_CERT_UEFI_GUID_HEADER_SIZE; // 32 bytes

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
    if data.len() < FMP_CAPSULE_HEADER_MIN_SIZE {
        return Err(CapsuleError::InvalidFmpHeader);
    }

    let version = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if version != 1 {
        log::warn!("FMP capsule header version {} (expected 1)", version);
        return Err(CapsuleError::InvalidFmpHeader);
    }

    let embedded_driver_count = u16::from_le_bytes([data[4], data[5]]);
    let payload_item_count = u16::from_le_bytes([data[6], data[7]]);

    let total_items = embedded_driver_count as usize + payload_item_count as usize;
    let offsets_size = total_items * 8; // u64 per item
    let required_size = FMP_CAPSULE_HEADER_MIN_SIZE + offsets_size;

    if data.len() < required_size {
        log::warn!(
            "FMP header too small for {} items: need {} bytes, have {}",
            total_items,
            required_size,
            data.len()
        );
        return Err(CapsuleError::InvalidFmpHeader);
    }

    let mut item_offsets = alloc::vec::Vec::with_capacity(total_items);
    for i in 0..total_items {
        let off = FMP_CAPSULE_HEADER_MIN_SIZE + i * 8;
        let offset = u64::from_le_bytes([
            data[off],
            data[off + 1],
            data[off + 2],
            data[off + 3],
            data[off + 4],
            data[off + 5],
            data[off + 6],
            data[off + 7],
        ]);
        item_offsets.push(offset);
    }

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
    if data.len() < FMP_IMAGE_HEADER_V1_SIZE {
        return Err(CapsuleError::InvalidFmpImageHeader);
    }

    let version = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if version == 0 || version > 3 {
        log::warn!("FMP image header version {} (expected 1-3)", version);
        return Err(CapsuleError::InvalidFmpImageHeader);
    }

    let update_image_type_id = Guid::from_fields(
        u32::from_le_bytes([data[4], data[5], data[6], data[7]]),
        u16::from_le_bytes([data[8], data[9]]),
        u16::from_le_bytes([data[10], data[11]]),
        data[12],
        data[13],
        &[data[14], data[15], data[16], data[17], data[18], data[19]],
    );

    let update_image_index = data[20];
    // data[21..24] are reserved

    let update_image_size = u32::from_le_bytes([data[24], data[25], data[26], data[27]]);
    let update_vendor_code_size = u32::from_le_bytes([data[28], data[29], data[30], data[31]]);

    let update_hardware_instance = if version >= 2 && data.len() >= FMP_IMAGE_HEADER_V2_SIZE {
        u64::from_le_bytes([
            data[32], data[33], data[34], data[35], data[36], data[37], data[38], data[39],
        ])
    } else {
        0
    };

    let image_capsule_support = if version >= 3 && data.len() >= FMP_IMAGE_HEADER_V3_SIZE {
        u64::from_le_bytes([
            data[40], data[41], data[42], data[43], data[44], data[45], data[46], data[47],
        ])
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
    if data.len() < FMP_PAYLOAD_HEADER_MIN_SIZE || data[..4] != FMP_PAYLOAD_HEADER_SIGNATURE {
        return Err(CapsuleError::InvalidFmpPayloadHeader);
    }

    let header_size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let header_size_usize =
        usize::try_from(header_size).map_err(|_| CapsuleError::InvalidFmpPayloadHeader)?;
    if header_size_usize < FMP_PAYLOAD_HEADER_MIN_SIZE || header_size_usize > data.len() {
        return Err(CapsuleError::InvalidFmpPayloadHeader);
    }

    let firmware_version = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let lowest_supported_version = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
    Ok((
        FmpPayloadHeader {
            header_size,
            firmware_version,
            lowest_supported_version,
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
    if data.len() < AUTH_HEADER_MIN_SIZE {
        log::warn!(
            "Auth header too small: {} bytes (need {})",
            data.len(),
            AUTH_HEADER_MIN_SIZE
        );
        return Err(CapsuleError::AuthenticationFailed);
    }

    // EFI_FIRMWARE_IMAGE_AUTHENTICATION.MonotonicCount
    let monotonic_count = u64::from_le_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ]);

    // WIN_CERTIFICATE.dwLength (total size of WIN_CERTIFICATE including header)
    let dw_length_u32 = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);

    // WIN_CERTIFICATE.wRevision
    let revision = u16::from_le_bytes([data[12], data[13]]);
    if revision != WIN_CERT_REVISION_2_0 {
        log::warn!("Unexpected WIN_CERTIFICATE revision: {:#06x}", revision);
        return Err(CapsuleError::AuthenticationFailed);
    }

    // WIN_CERTIFICATE.wCertificateType
    let cert_type = u16::from_le_bytes([data[14], data[15]]);
    if cert_type != WIN_CERT_TYPE_EFI_GUID {
        log::warn!("Unexpected certificate type: {:#06x}", cert_type);
        return Err(CapsuleError::AuthenticationFailed);
    }

    // WIN_CERTIFICATE_UEFI_GUID.CertType (GUID)
    let cert_type_guid = Guid::from_fields(
        u32::from_le_bytes([data[16], data[17], data[18], data[19]]),
        u16::from_le_bytes([data[20], data[21]]),
        u16::from_le_bytes([data[22], data[23]]),
        data[24],
        data[25],
        &[data[26], data[27], data[28], data[29], data[30], data[31]],
    );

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
    let cert_data_offset = 8 + WIN_CERT_UEFI_GUID_HEADER_SIZE; // monotonic_count + cert header
    let cert_data_size = dw_length - WIN_CERT_UEFI_GUID_HEADER_SIZE;
    let cert_data_end = cert_data_offset
        .checked_add(cert_data_size)
        .ok_or(CapsuleError::AuthenticationFailed)?;

    if cert_data_end > auth_total_size {
        log::warn!(
            "Auth payload extends beyond auth header: offset={}, size={}, auth_size={}",
            cert_data_offset,
            cert_data_size,
            auth_total_size
        );
        return Err(CapsuleError::AuthenticationFailed);
    }

    let cert_data = &data[cert_data_offset..cert_data_end];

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

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal FMP capsule header (version 1, 0 drivers, 1 payload).
    fn make_fmp_header(payload_offset: u64) -> alloc::vec::Vec<u8> {
        let mut buf = alloc::vec![0u8; 16]; // 8 header + 8 offset
        // version = 1
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        // embedded_driver_count = 0
        buf[4..6].copy_from_slice(&0u16.to_le_bytes());
        // payload_item_count = 1
        buf[6..8].copy_from_slice(&1u16.to_le_bytes());
        // item_offsets[0]
        buf[8..16].copy_from_slice(&payload_offset.to_le_bytes());
        buf
    }

    #[test]
    fn parse_fmp_capsule_header_valid() {
        let data = make_fmp_header(64);
        let hdr = parse_fmp_capsule_header(&data).unwrap();
        assert_eq!(hdr.version, 1);
        assert_eq!(hdr.embedded_driver_count, 0);
        assert_eq!(hdr.payload_item_count, 1);
        assert_eq!(hdr.item_offsets.len(), 1);
        assert_eq!(hdr.item_offsets[0], 64);
    }

    #[test]
    fn reject_wrong_fmp_version() {
        let mut data = make_fmp_header(64);
        // Set version to 2
        data[0..4].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            parse_fmp_capsule_header(&data),
            Err(CapsuleError::InvalidFmpHeader)
        );
    }

    #[test]
    fn reject_truncated_fmp_header() {
        let data = [0u8; 4]; // too short
        assert_eq!(
            parse_fmp_capsule_header(&data),
            Err(CapsuleError::InvalidFmpHeader)
        );
    }

    /// Build a minimal FMP image header (v1).
    fn make_fmp_image_header_v1(guid: &Guid, index: u8, image_size: u32) -> [u8; 32] {
        let mut buf = [0u8; 32];
        // version = 1
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        // update_image_type_id
        buf[4..20].copy_from_slice(guid.as_bytes());
        // update_image_index
        buf[20] = index;
        // reserved[3] = 0
        // update_image_size
        buf[24..28].copy_from_slice(&image_size.to_le_bytes());
        // update_vendor_code_size = 0
        buf
    }

    #[test]
    fn parse_fmp_image_header_v1() {
        let guid = Guid::from_fields(0xAABBCCDD, 0x1122, 0x3344, 0x55, 0x66, &[1, 2, 3, 4, 5, 6]);
        let data = make_fmp_image_header_v1(&guid, 1, 4096);
        let hdr = parse_fmp_image_header(&data).unwrap();
        assert_eq!(hdr.version, 1);
        assert_eq!(hdr.update_image_index, 1);
        assert_eq!(hdr.update_image_size, 4096);
        assert_eq!(hdr.update_vendor_code_size, 0);
        assert_eq!(hdr.update_hardware_instance, 0);
        assert_eq!(hdr.update_image_type_id.as_bytes(), guid.as_bytes());
    }

    #[test]
    fn reject_fmp_image_header_version_zero() {
        let data = [0u8; 32];
        // version = 0 (invalid)
        assert_eq!(
            parse_fmp_image_header(&data),
            Err(CapsuleError::InvalidFmpImageHeader)
        );
    }

    #[test]
    fn fmp_payload_header_extracts_attempted_version_and_strips_extensions() {
        let mut data = alloc::vec![0u8; 20];
        data[..4].copy_from_slice(b"MSS1");
        data[4..8].copy_from_slice(&18u32.to_le_bytes());
        data[8..12].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        data[12..16].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        data[16..18].copy_from_slice(&[0xaa, 0xbb]);
        data[18..].copy_from_slice(&[0xcc, 0xdd]);

        let (header, payload) = parse_fmp_payload_header(&data).unwrap();
        assert_eq!(header.header_size, 18);
        assert_eq!(header.firmware_version, 0x1234_5678);
        assert_eq!(header.lowest_supported_version, 0x1000_0000);
        assert_eq!(payload, &[0xcc, 0xdd]);
    }

    #[test]
    fn fmp_payload_header_rejects_missing_or_out_of_bounds_metadata() {
        assert_eq!(
            parse_fmp_payload_header(&[0; 16]),
            Err(CapsuleError::InvalidFmpPayloadHeader)
        );
        let mut data = [0u8; 16];
        data[..4].copy_from_slice(b"MSS1");
        data[4..8].copy_from_slice(&15u32.to_le_bytes());
        assert_eq!(
            parse_fmp_payload_header(&data),
            Err(CapsuleError::InvalidFmpPayloadHeader)
        );
        data[4..8].copy_from_slice(&17u32.to_le_bytes());
        assert_eq!(
            parse_fmp_payload_header(&data),
            Err(CapsuleError::InvalidFmpPayloadHeader)
        );
    }

    #[test]
    fn fmp_header_size_by_version() {
        assert_eq!(fmp_image_header_size(1), 32);
        assert_eq!(fmp_image_header_size(2), 40);
        assert_eq!(fmp_image_header_size(3), 48);
        assert_eq!(fmp_image_header_size(99), 48); // 3+ uses v3 size
    }

    #[derive(
        zerocopy::IntoBytes, zerocopy::Immutable, zerocopy::KnownLayout, zerocopy::Unaligned,
    )]
    #[repr(C)]
    struct AuthHeaderWire {
        monotonic_count: zerocopy::byteorder::U64<zerocopy::byteorder::LE>,
        dw_length: zerocopy::byteorder::U32<zerocopy::byteorder::LE>,
        w_revision: zerocopy::byteorder::U16<zerocopy::byteorder::LE>,
        w_certificate_type: zerocopy::byteorder::U16<zerocopy::byteorder::LE>,
        cert_type: [u8; 16],
    }

    fn make_auth_header(
        monotonic_count: u64,
        dw_length: u32,
        revision: u16,
        cert_type_u16: u16,
        cert_type_guid: &[u8; 16],
        cert_data: &[u8],
    ) -> alloc::vec::Vec<u8> {
        use zerocopy::IntoBytes as _;
        use zerocopy::byteorder::{U16, U32, U64};

        let hdr = AuthHeaderWire {
            monotonic_count: U64::new(monotonic_count),
            dw_length: U32::new(dw_length),
            w_revision: U16::new(revision),
            w_certificate_type: U16::new(cert_type_u16),
            cert_type: *cert_type_guid,
        };
        let mut buf =
            alloc::vec::Vec::with_capacity(core::mem::size_of_val(&hdr) + cert_data.len());
        buf.extend_from_slice(hdr.as_bytes());
        buf.extend_from_slice(cert_data);
        buf
    }

    #[test]
    fn parse_firmware_image_auth_preserves_vendor_guid_and_validates_fields() {
        let vendor_guid: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
            0xdc, 0xfe,
        ];
        let sig = [0x55u8; 64];
        let mut buf = make_auth_header(
            42,
            (WIN_CERT_UEFI_GUID_HEADER_SIZE + sig.len()) as u32,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_EFI_GUID,
            &vendor_guid,
            &sig,
        );
        buf.extend_from_slice(b"payload");

        let (auth, offset) = parse_firmware_image_auth(&buf).unwrap();
        assert_eq!(auth.monotonic_count, 42);
        assert_eq!(auth.cert_type.as_bytes(), &vendor_guid);
        assert_eq!(auth.cert_data, sig);
        assert_eq!(&buf[offset..], b"payload");

        // Bad revision rejected.
        let bad_rev = make_auth_header(
            0,
            (WIN_CERT_UEFI_GUID_HEADER_SIZE + 4) as u32,
            0x0100,
            WIN_CERT_TYPE_EFI_GUID,
            &vendor_guid,
            &[1, 2, 3, 4],
        );
        assert!(parse_firmware_image_auth(&bad_rev).is_err());

        // Bad wCertificateType rejected.
        let bad_type = make_auth_header(
            0,
            (WIN_CERT_UEFI_GUID_HEADER_SIZE + 4) as u32,
            WIN_CERT_REVISION_2_0,
            0x0002,
            &vendor_guid,
            &[1, 2, 3, 4],
        );
        assert!(parse_firmware_image_auth(&bad_type).is_err());

        // dwLength <= 24 (truncated or empty cert_data) rejected.
        for bad_len in [23u32, 24u32] {
            let empty = make_auth_header(
                0,
                bad_len,
                WIN_CERT_REVISION_2_0,
                WIN_CERT_TYPE_EFI_GUID,
                &vendor_guid,
                &[],
            );
            assert!(parse_firmware_image_auth(&empty).is_err());
        }

        // dwLength extending past buffer rejected.
        let overflow = make_auth_header(
            0,
            (WIN_CERT_UEFI_GUID_HEADER_SIZE + 16) as u32,
            WIN_CERT_REVISION_2_0,
            WIN_CERT_TYPE_EFI_GUID,
            &vendor_guid,
            &[1, 2, 3, 4],
        );
        assert!(parse_firmware_image_auth(&overflow).is_err());
    }
}
