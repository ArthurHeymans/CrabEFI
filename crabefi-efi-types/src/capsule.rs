use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub struct RawCapsuleHeader {
    pub capsule_guid: [u8; 16],
    pub header_size: U32,
    pub flags: U32,
    pub capsule_image_size: U32,
}

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub struct RawFmpCapsuleHeader {
    pub version: U32,
    pub embedded_driver_count: U16,
    pub payload_item_count: U16,
}

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub struct RawFmpImageHeaderV1 {
    pub version: U32,
    pub update_image_type_id: [u8; 16],
    pub update_image_index: u8,
    pub reserved: [u8; 3],
    pub update_image_size: U32,
    pub update_vendor_code_size: U32,
}

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub struct RawFmpImageHeaderV2 {
    pub v1: RawFmpImageHeaderV1,
    pub update_hardware_instance: U64,
}

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub struct RawFmpImageHeaderV3 {
    pub v2: RawFmpImageHeaderV2,
    pub image_capsule_support: U64,
}

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub struct RawFmpPayloadHeader {
    pub signature: [u8; 4],
    pub header_size: U32,
    pub firmware_version: U32,
    pub lowest_supported_version: U32,
}

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub struct RawFirmwareImageAuth {
    pub monotonic_count: U64,
    pub dw_length: U32,
    pub w_revision: U16,
    pub w_certificate_type: U16,
    pub cert_type: [u8; 16],
}
