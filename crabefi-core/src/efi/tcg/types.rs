use r_efi::efi::Guid;

pub const TCG_PROTOCOL_GUID: Guid = Guid::from_fields(
    0xf541796d,
    0xa62e,
    0x4954,
    0xa7,
    0x75,
    &[0x95, 0x84, 0xf6, 0x1b, 0x9c, 0xdd],
);

pub const TCG2_PROTOCOL_GUID: Guid = Guid::from_fields(
    0x607f766c,
    0x7455,
    0x42be,
    0x93,
    0x0b,
    &[0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f],
);

pub use crate::efi::digest::*;

pub const EFI_TCG2_BOOT_HASH_ALG_SHA1: u32 = 0x0000_0001;
pub const EFI_TCG2_BOOT_HASH_ALG_SHA256: u32 = 0x0000_0002;
pub const EFI_TCG2_BOOT_HASH_ALG_SHA384: u32 = 0x0000_0004;
pub const EFI_TCG2_BOOT_HASH_ALG_SHA512: u32 = 0x0000_0008;
pub const EFI_TCG2_BOOT_HASH_ALG_SM3_256: u32 = 0x0000_0010;

pub const EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2: u32 = 0x0000_0001;
pub const EFI_TCG2_EVENT_LOG_FORMAT_TCG_2: u32 = 0x0000_0002;

pub const PCR_COUNT: usize = 24;

pub const EV_POST_CODE: u32 = 0x0000_0001;
pub const EV_NO_ACTION: u32 = 0x0000_0003;
pub const EV_SEPARATOR: u32 = 0x0000_0004;
pub const EV_ACTION: u32 = 0x0000_0005;
pub const EV_EVENT_TAG: u32 = 0x0000_0006;
pub const EV_COMPACT_HASH: u32 = 0x0000_000C;
pub const EV_IPL: u32 = 0x0000_000D;

pub const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
pub const EV_EFI_VARIABLE_BOOT: u32 = 0x8000_0002;
pub const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;
pub const EV_EFI_BOOT_SERVICES_DRIVER: u32 = 0x8000_0004;
pub const EV_EFI_RUNTIME_SERVICES_DRIVER: u32 = 0x8000_0005;
pub const EV_EFI_GPT_EVENT: u32 = 0x8000_0006;
pub const EV_EFI_ACTION: u32 = 0x8000_0007;
pub const EV_EFI_PLATFORM_FIRMWARE_BLOB: u32 = 0x8000_0008;
pub const EV_EFI_HANDOFF_TABLES: u32 = 0x8000_0009;
pub const EV_EFI_PLATFORM_FIRMWARE_BLOB2: u32 = 0x8000_000A;
pub const EV_EFI_HANDOFF_TABLES2: u32 = 0x8000_000B;
pub const EV_EFI_VARIABLE_BOOT2: u32 = 0x8000_0010;
pub const EV_EFI_VARIABLE_AUTHORITY: u32 = 0x8000_00E0;
pub const EV_EFI_SPDM_FIRMWARE_BLOB: u32 = 0x8000_00E1;

/// Specification. Each event has a fixed-size header followed by variable
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct TcgPcrEventHdr {
    pub pcr_index: u32,
    pub event_type: u32,
    pub digest: [u8; SHA1_DIGEST_SIZE],
    pub event_data_size: u32,
}

pub struct CryptoAgileEvent<'a> {
    pub pcr_index: u32,
    pub event_type: u32,
    pub digests: &'a [TaggedDigest],
    pub event_data: &'a [u8],
}

impl CryptoAgileEvent<'_> {
    pub fn serialized_size(&self) -> usize {
        let mut size = 4 + 4 + 4;
        for d in self.digests {
            let ds = digest_size_for_algorithm(d.algorithm).unwrap_or(0);
            size += 2 + ds;
        }
        size += 4 + self.event_data.len();
        size
    }

    pub fn serialize(&self, buf: &mut [u8]) -> Option<usize> {
        let needed = self.serialized_size();
        if buf.len() < needed {
            return None;
        }

        let mut off = 0;

        buf[off..off + 4].copy_from_slice(&self.pcr_index.to_le_bytes());
        off += 4;
        buf[off..off + 4].copy_from_slice(&self.event_type.to_le_bytes());
        off += 4;
        buf[off..off + 4].copy_from_slice(&(self.digests.len() as u32).to_le_bytes());
        off += 4;

        for d in self.digests {
            buf[off..off + 2].copy_from_slice(&d.algorithm.to_le_bytes());
            off += 2;
            let ds = digest_size_for_algorithm(d.algorithm).unwrap_or(0);
            buf[off..off + ds].copy_from_slice(&d.digest[..ds]);
            off += ds;
        }

        buf[off..off + 4].copy_from_slice(&(self.event_data.len() as u32).to_le_bytes());
        off += 4;
        buf[off..off + self.event_data.len()].copy_from_slice(self.event_data);
        off += self.event_data.len();

        Some(off)
    }
}

pub struct SpecIdEvent {
    /// Number of hash algorithms in the log.
    pub num_algorithms: u32,
    /// Algorithm ID and digest size pairs.
    pub digest_sizes: [(u16, u16); 5], // Up to 5 algorithms
}

impl SpecIdEvent {
    /// Signature bytes: "Spec ID Event03" (null-terminated).
    pub const SIGNATURE: &[u8; 16] = b"Spec ID Event03\0";

    pub fn sha256_only() -> Self {
        let mut digest_sizes = [(0u16, 0u16); 5];
        digest_sizes[0] = (TPM_ALG_SHA256, SHA256_DIGEST_SIZE as u16);
        Self {
            num_algorithms: 1,
            digest_sizes,
        }
    }

    pub fn serialize(&self, buf: &mut [u8]) -> Option<usize> {
        if self.num_algorithms as usize > self.digest_sizes.len() {
            return None;
        }

        let needed = 16 + 4 + 1 + 1 + 1 + 1 + 4 + (self.num_algorithms as usize * 4) + 1;

        if buf.len() < needed {
            return None;
        }

        let mut off = 0;

        buf[off..off + 16].copy_from_slice(Self::SIGNATURE);
        off += 16;

        buf[off..off + 4].copy_from_slice(&0u32.to_le_bytes());
        off += 4;

        buf[off] = 0;
        off += 1;
        buf[off] = 2;
        off += 1;
        buf[off] = 0;
        off += 1;
        buf[off] = 2;
        off += 1;

        buf[off..off + 4].copy_from_slice(&self.num_algorithms.to_le_bytes());
        off += 4;

        for &(alg, size) in self.digest_sizes.iter().take(self.num_algorithms as usize) {
            buf[off..off + 2].copy_from_slice(&alg.to_le_bytes());
            off += 2;
            buf[off..off + 2].copy_from_slice(&size.to_le_bytes());
            off += 2;
        }

        buf[off] = 0;
        off += 1;

        Some(off)
    }
}

#[repr(C)]
#[derive(Clone)]
pub struct Tcg2BootServiceCapability {
    pub size: u8,
    pub structure_version: Tcg2Version,
    pub protocol_version: Tcg2Version,
    pub hash_algorithm_bitmap: u32,
    pub supported_event_logs: u32,
    pub tpm_present_flag: u8,
    pub max_command_size: u16,
    pub max_response_size: u16,
    pub manufacturer_id: u32,
    pub number_of_pcr_banks: u32,
    pub active_pcr_banks: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Tcg2Version {
    pub major: u8,
    pub minor: u8,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct Tcg2EventHeader {
    pub header_size: u32,
    pub header_version: u16,
    pub pcr_index: u32,
    pub event_type: u32,
}

#[repr(C, packed)]
pub struct Tcg2Event {
    pub size: u32,
    pub header: Tcg2EventHeader,
}

/// TCG version for TPM 1.2 protocol (4-byte version).
///
/// Note: this differs from `Tcg2Version` which is only 2 bytes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TcgVersion {
    pub major: u8,
    pub minor: u8,
    pub rev_major: u8,
    pub rev_minor: u8,
}

#[repr(C)]
pub struct TcgBootServiceCapability {
    pub size: u8,
    pub struct_version: TcgVersion,
    pub protocol_spec_version: TcgVersion,
    pub hash_algorithm_bitmap: u8,
    pub tpm_present_flag: u8,
    pub tpm_deactivated_flag: u8,
}

pub const TCG2_EXTEND_ONLY: u64 = 0x0000_0000_0000_0001;
pub const TCG2_PE_COFF_IMAGE: u64 = 0x0000_0000_0000_0010;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TcgError {
    LogFull,
    InvalidPcrIndex,
    UnsupportedAlgorithm,
    InternalError,
    EventTooLarge,
}
