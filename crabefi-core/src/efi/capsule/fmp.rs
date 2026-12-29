use crabefi_efi_types::capsule::{
    RawFirmwareImageAuth, RawFmpCapsuleHeader, RawFmpImageHeaderV1, RawFmpImageHeaderV2,
    RawFmpImageHeaderV3, RawFmpPayloadHeader,
};
use r_efi::efi::Guid;
use zerocopy::FromBytes;
use zerocopy::little_endian::U64;

use super::header::CapsuleError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FmpCapsuleHeader<'a> {
    pub version: u32,
    pub embedded_driver_count: u16,
    pub payload_item_count: u16,
    pub item_offsets: &'a [U64],
}

const FMP_CAPSULE_HEADER_MIN_SIZE: usize = core::mem::size_of::<RawFmpCapsuleHeader>();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FmpImageHeader {
    pub version: u32,
    pub update_image_type_id: Guid,
    pub update_image_index: u8,
    pub update_image_size: u32,
    pub update_vendor_code_size: u32,
    pub update_hardware_instance: u64,
    pub image_capsule_support: u64,
}

const FMP_IMAGE_HEADER_V1_SIZE: usize = core::mem::size_of::<RawFmpImageHeaderV1>();
const FMP_IMAGE_HEADER_V2_SIZE: usize = core::mem::size_of::<RawFmpImageHeaderV2>();
const FMP_IMAGE_HEADER_V3_SIZE: usize = core::mem::size_of::<RawFmpImageHeaderV3>();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FmpPayloadHeader {
    pub header_size: u32,
    pub firmware_version: u32,
    pub lowest_supported_version: u32,
}

const FMP_PAYLOAD_HEADER_SIGNATURE: [u8; 4] = *b"MSS1";
const FMP_PAYLOAD_HEADER_MIN_SIZE: usize = core::mem::size_of::<RawFmpPayloadHeader>();

#[derive(Debug, Clone, Copy)]
pub struct FirmwareImageAuth<'a> {
    pub monotonic_count: u64,
    pub auth_info_size: u32,
    pub cert_type: Guid,
    pub cert_data: &'a [u8],
}

const WIN_CERT_HEADER_SIZE: usize = 8;

const WIN_CERT_UEFI_GUID_HEADER_SIZE: usize = WIN_CERT_HEADER_SIZE + 16;

const AUTH_HEADER_MIN_SIZE: usize = core::mem::size_of::<RawFirmwareImageAuth>();

const WIN_CERT_REVISION_2_0: u16 = 0x0200;

const WIN_CERT_TYPE_EFI_GUID: u16 = 0x0EF1;

pub const EFI_CERT_TYPE_PKCS7_GUID: Guid = Guid::from_fields(
    0x4AAFD29D,
    0x68DF,
    0x49EE,
    0x8A,
    0xA9,
    &[0x34, 0x7D, 0x37, 0x56, 0x65, 0xA7],
);

pub fn parse_fmp_capsule_header(data: &[u8]) -> Result<FmpCapsuleHeader<'_>, CapsuleError> {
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

    let (item_offsets, _) =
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

pub fn fmp_image_header_size(version: u32) -> usize {
    match version {
        3.. => FMP_IMAGE_HEADER_V3_SIZE,
        2 => FMP_IMAGE_HEADER_V2_SIZE,
        _ => FMP_IMAGE_HEADER_V1_SIZE,
    }
}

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
