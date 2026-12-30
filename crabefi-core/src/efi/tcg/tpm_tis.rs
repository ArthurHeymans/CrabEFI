//! TPM TIS (TPM Interface Specification) MMIO driver.
//!
//! This module implements the TCG PC Client Platform TPM Profile (TIS)
//! register interface for communicating with hardware TPM 1.2 and TPM 2.0
//! devices
//! via memory-mapped I/O. This is the standard interface used by:
//!
//! - Discrete TPM chips (dTPM) on x86 platforms
//! - QEMU's `tpm-tis` device (backed by `swtpm`)
//! - coreboot's TPM driver on x86
//!
//! The TIS interface uses locality 0 at the standard MMIO base address
//! `0xFED4_0000`, with each locality occupying a 4 KiB page.
//!
//! # References
//!
//! - TCG PC Client Platform TPM Profile (PTP) Specification
//! - TCG PC Client Specific TIS, Family 1.3

use super::types::{
    SHA1_DIGEST_SIZE, TPM_ALG_SHA1, TPM_ALG_SHA256, TPM_ALG_SHA384, TPM_ALG_SHA512, TaggedDigest,
    TcgError, digest_size_for_algorithm,
};
use crate::drivers::mmio::{Mmio, MmioRegion};
use crate::platform::{Tpm2Device, TpmDigest, TpmError, TpmPcrBanks};
use tis::Interface as _;
use tock_registers::{Read, Span, Write, register_bitfields, register_map};
use zerocopy::{
    FromBytes, Immutable, KnownLayout, Unaligned,
    big_endian::{U16, U32},
};

pub const TIS_BASE_ADDRESS: u64 = 0xFED4_0000;

register_map! {
    #![bus(Mmio)]
    /// One locality page.
    tis {
        0x000 => access: ACCESS::Register { Read, Write },
        0x001 => _,
        /// Byte 0 of the 32-bit TPM_STS.
        0x018 => sts: STS::Register { Read, Write },
        0x019 => burst_count_low: u8 { Read },
        0x01a => burst_count_high: u8 { Read },
        /// Byte 3 of TPM_STS.
        0x01b => sts_ext: STS_EXT::Register { Write },
        0x01c => _,
        0x024 => data_fifo: u8 { Read, Write },
        0x025 => _,
        0xf00 => did_vid: DID_VID::Register { Read },
        0xf04 => _: 0xfc,
    }
}

register_bitfields![u8,
    ACCESS [
        REQUEST_USE OFFSET(1) NUMBITS(1) [],
        ACTIVE_LOCALITY OFFSET(5) NUMBITS(1) [],
        VALID OFFSET(7) NUMBITS(1) []
    ],
    STS [
        EXPECT OFFSET(3) NUMBITS(1) [],
        DATA_AVAIL OFFSET(4) NUMBITS(1) [],
        GO OFFSET(5) NUMBITS(1) [],
        COMMAND_READY OFFSET(6) NUMBITS(1) [],
        VALID OFFSET(7) NUMBITS(1) []
    ],
    STS_EXT [CANCEL OFFSET(0) NUMBITS(1) []]
];

register_bitfields![u32,
    DID_VID [
        VID OFFSET(0) NUMBITS(16) [],
        DID OFFSET(16) NUMBITS(16) []
    ]
];

const TPM_RC_SUCCESS: u32 = 0x000;
const TPM2_RC_TESTING: u32 = 0x90A;
const TPM_RC_RETRY: u32 = 0x922;
// Bounded exponential backoff for transient TPM_RC_RETRY / TPM2_RC_TESTING
const TPM_RETRY_MAX_ATTEMPTS: usize = 8;
const TPM_RETRY_INITIAL_DELAY_MS: u64 = 20;
const TPM_RETRY_MAX_DELAY_MS: u64 = 2_000;

const TPM12_TAG_RQU_COMMAND: u16 = 0x00C1;
const TPM12_TAG_RSP_COMMAND: u16 = 0x00C4;
const TPM12_TAG_RSP_AUTH1_COMMAND: u16 = 0x00C5;
const TPM12_TAG_RSP_AUTH2_COMMAND: u16 = 0x00C6;
const TPM12_ORD_STARTUP: u32 = 0x0000_0099;
const TPM12_ORD_EXTEND: u32 = 0x0000_0014;
const TPM12_ST_CLEAR: u16 = 0x0001;
const TPM12_INVALID_POSTINIT: u32 = 0x0000_0026;

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM2_CC_STARTUP: u32 = 0x0000_0144;
const TPM2_CC_PCR_EXTEND: u32 = 0x0000_0182;
const TPM2_CC_GET_CAPABILITY: u32 = 0x0000_017A;
const TPM2_CC_SELF_TEST: u32 = 0x0000_0143;

const TPM2_CAP_PCRS: u32 = 0x0000_0005;
const TPM2_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
const TPM2_PT_MANUFACTURER: u32 = 0x0000_0105;
const TPM2_PT_MAX_COMMAND_SIZE: u32 = 0x0000_011E;
const TPM2_PT_MAX_RESPONSE_SIZE: u32 = 0x0000_011F;

const TPM2_SU_CLEAR: u16 = 0x0000;

const TPM_TIMEOUT_A_US: u64 = 750_000;
const TPM_TIMEOUT_B_US: u64 = 2_000_000;
const TPM_TIMEOUT_C_US: u64 = 750_000;
const TPM_TIMEOUT_D_US: u64 = 750_000;
const TPM_TIMEOUT_MAX_US: u64 = 90_000_000;

/// Start of every TPM command and response.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
pub(super) struct MessageHeader {
    tag: U16,
    pub(super) size: U32,
    code: U32,
}

/// Start of a TPM2_GetCapability response, up to its list.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CapabilityHeader {
    message: MessageHeader,
    more_data: u8,
    capability: U32,
    count: U32,
}

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct PcrSelectionHeader {
    algorithm: U16,
    bitmap_size: u8,
}

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct TaggedProperty {
    property: U32,
    value: U32,
}

fn tpm_wait_expired(start_us: u64, timeout_us: u64) -> bool {
    crate::logger::get_us_since_boot().saturating_sub(start_us) >= timeout_us
}

pub trait TpmTransport {
    fn send_command(&mut self, cmd: &[u8], response: &mut [u8]) -> Result<usize, TcgError>;
}

pub struct TisMmio {
    regs: MmioRegion,
}

pub struct Tpm2<T> {
    transport: T,
    active_algorithms: [u16; 5],
    num_algorithms: usize,
    manufacturer_id: u32,
    max_command_size: u16,
    max_response_size: u16,
}

pub type TpmTis = Tpm2<TisMmio>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmFamily {
    Tpm12,
    Tpm20,
}

pub struct Tpm12Tis {
    transport: TisMmio,
}

impl TisMmio {
    /// # Safety
    ///
    /// `base` must point to a valid TIS MMIO region.
    unsafe fn open(base: u64) -> Result<Self, TcgError> {
        if !base.is_multiple_of(4) {
            log::error!("TPM TIS base {:#x} is not 4-byte aligned", base);
            return Err(TcgError::InternalError);
        }
        // SAFETY: the caller guarantees `base` is a TIS locality page.
        let regs = unsafe { MmioRegion::try_new(base, tis::Real::<Mmio>::SIZE) }.map_err(|e| {
            log::error!("TPM TIS base {:#x} unusable: {}", base, e);
            TcgError::InternalError
        })?;
        let tpm = Self { regs };
        let did_vid = tpm.regs().did_vid().extract();
        if did_vid.get() == 0xFFFF_FFFF || did_vid.get() == 0 {
            log::info!(
                "No TPM device detected at {:#x} (DID_VID={:#x})",
                base,
                did_vid.get()
            );
            return Err(TcgError::InternalError);
        }

        log::info!(
            "TPM TIS detected at {:#x}: VID={:#06x}, DID={:#06x}",
            base,
            did_vid.read(DID_VID::VID),
            did_vid.read(DID_VID::DID),
        );

        tpm.request_locality()?;
        Ok(tpm)
    }

    fn regs(&self) -> tis::Real {
        // SAFETY: `open` got a TIS locality page.
        unsafe { self.regs.registers(0) }
    }

    fn burst_count(&self) -> usize {
        let low = self.regs().burst_count_low().get();
        let high = self.regs().burst_count_high().get();
        u16::from_le_bytes([low, high]).into()
    }

    fn request_locality(&self) -> Result<(), TcgError> {
        let access = self.regs().access();
        let granted = ACCESS::VALID::SET + ACCESS::ACTIVE_LOCALITY::SET;
        if access.matches_all(granted) {
            return Ok(());
        }

        access.write(ACCESS::REQUEST_USE::SET);

        let start_us = crate::logger::get_us_since_boot();
        while !tpm_wait_expired(start_us, TPM_TIMEOUT_A_US) {
            if access.matches_all(granted) {
                return Ok(());
            }
            core::hint::spin_loop();
        }

        log::error!("TPM TIS: timeout requesting locality 0");
        Err(TcgError::InternalError)
    }

    fn wait_command_ready(&self) -> Result<(), TcgError> {
        self.regs().sts().write(STS::COMMAND_READY::SET);

        let start_us = crate::logger::get_us_since_boot();
        while !tpm_wait_expired(start_us, TPM_TIMEOUT_B_US) {
            if self.regs().sts().is_set(STS::COMMAND_READY) {
                return Ok(());
            }
            core::hint::spin_loop();
        }

        log::error!("TPM TIS: timeout waiting for commandReady");
        Err(TcgError::InternalError)
    }

    fn wait_burst_count(&self) -> Result<usize, TcgError> {
        let start_us = crate::logger::get_us_since_boot();
        while !tpm_wait_expired(start_us, TPM_TIMEOUT_D_US) {
            let burst = self.burst_count();
            if burst > 0 {
                return Ok(burst);
            }
            core::hint::spin_loop();
        }

        let sts = self.regs().sts().get();
        let burst = self.burst_count();
        let access = self.regs().access().get();
        log::error!(
            "TPM TIS: timeout waiting for burst count (access={:#x}, sts={:#x}, burst={})",
            access,
            sts,
            burst
        );
        Err(TcgError::InternalError)
    }

    fn wait_command_accepted(&self) -> Result<(), TcgError> {
        let start_us = crate::logger::get_us_since_boot();
        while !tpm_wait_expired(start_us, TPM_TIMEOUT_C_US) {
            let accepted = STS::VALID::SET + STS::EXPECT::CLEAR;
            if self.regs().sts().matches_all(accepted) {
                return Ok(());
            }
            core::hint::spin_loop();
        }

        let sts = self.regs().sts().get();
        log::error!(
            "TPM TIS: timeout waiting for command acceptance (sts={:#x})",
            sts
        );
        Err(TcgError::InternalError)
    }

    fn finish_command(&self) {
        self.regs().sts().write(STS::COMMAND_READY::SET);
    }

    pub fn send_command(&mut self, cmd: &[u8], response: &mut [u8]) -> Result<usize, TcgError> {
        if cmd.len() < 10 {
            return Err(TcgError::InternalError);
        }
        if response.len() < 10 {
            return Err(TcgError::EventTooLarge);
        }

        self.wait_command_ready()?;

        let write_command = || -> Result<(), TcgError> {
            let mut written = 0;
            while written < cmd.len() {
                let burst = self.wait_burst_count()?.min(cmd.len() - written);
                for &byte in &cmd[written..written + burst] {
                    self.regs().data_fifo().set(byte);
                }
                written += burst;
            }

            self.wait_command_accepted()
        };

        if let Err(e) = write_command() {
            self.finish_command();
            return Err(e);
        }

        self.regs().sts().write(STS::GO::SET);

        let mut data_available = false;
        let start_us = crate::logger::get_us_since_boot();
        while !tpm_wait_expired(start_us, TPM_TIMEOUT_MAX_US) {
            let sts = self.regs().sts().extract();
            if sts.matches_all(STS::VALID::SET + STS::DATA_AVAIL::SET) {
                data_available = true;
                break;
            }
            if sts.is_set(STS::COMMAND_READY) {
                log::error!("TPM TIS: command completed with no data");
                self.finish_command();
                return Err(TcgError::InternalError);
            }
            core::hint::spin_loop();
        }
        if !data_available {
            log::warn!("TPM TIS: command timed out; requesting cancellation");
            self.regs().sts_ext().write(STS_EXT::CANCEL::SET);

            let cancel_start_us = crate::logger::get_us_since_boot();
            while !tpm_wait_expired(cancel_start_us, TPM_TIMEOUT_B_US) {
                let sts = self.regs().sts();
                if sts.matches_all(STS::VALID::SET + STS::DATA_AVAIL::SET) {
                    data_available = true;
                    break;
                }
                core::hint::spin_loop();
            }

            if !data_available {
                log::error!("TPM TIS: cancellation produced no response");
                self.finish_command();
                return Err(TcgError::InternalError);
            }
        }

        let mut offset = 0;
        while offset < 10 {
            let burst = match self.wait_burst_count() {
                Ok(burst) => burst.min(10 - offset),
                Err(e) => {
                    self.finish_command();
                    return Err(e);
                }
            };
            for _ in 0..burst {
                response[offset] = self.regs().data_fifo().get();
                offset += 1;
            }
        }

        let resp_size = message_header(response)?.size.get() as usize;
        if resp_size < 10 {
            self.finish_command();
            log::error!("TPM TIS: malformed response size {}", resp_size);
            return Err(TcgError::InternalError);
        }
        if resp_size > response.len() {
            self.finish_command();
            return Err(TcgError::EventTooLarge);
        }

        while offset < resp_size {
            let burst = match self.wait_burst_count() {
                Ok(burst) => burst.min(resp_size - offset),
                Err(e) => {
                    self.finish_command();
                    return Err(e);
                }
            };
            for _ in 0..burst {
                response[offset] = self.regs().data_fifo().get();
                offset += 1;
            }
        }

        self.finish_command();

        Ok(offset)
    }
}

impl TpmTransport for TisMmio {
    fn send_command(&mut self, cmd: &[u8], response: &mut [u8]) -> Result<usize, TcgError> {
        TisMmio::send_command(self, cmd, response)
    }
}

impl TpmTis {
    /// # Safety
    /// `base` must point to a valid TIS MMIO region.
    pub unsafe fn detect_family(base: u64) -> Result<TpmFamily, TcgError> {
        let family = detect_family(&mut unsafe { TisMmio::open(base)? })?;
        log::info!("TPM TIS command family: {:?}", family);
        Ok(family)
    }

    /// # Safety
    ///
    /// `base` must point to a valid TIS MMIO region (e.g., `0xFED40000`).
    pub unsafe fn probe(base: u64) -> Result<Self, TcgError> {
        Self::new(unsafe { TisMmio::open(base)? })
    }
}

impl<T: TpmTransport> Tpm2<T> {
    pub fn new(mut transport: T) -> Result<Self, TcgError> {
        if detect_family(&mut transport)? != TpmFamily::Tpm20 {
            log::error!("TPM is not a TPM 2.0 device");
            return Err(TcgError::InternalError);
        }
        let mut tpm = Self {
            transport,
            active_algorithms: [0; 5],
            num_algorithms: 0,
            manufacturer_id: 0,
            max_command_size: 0,
            max_response_size: 0,
        };

        tpm.startup()?;

        if let Err(e) = tpm.self_test() {
            log::warn!("TPM2_SelfTest transport error: {:?} (continuing)", e);
        }

        tpm.query_capabilities()?;

        Ok(tpm)
    }

    pub fn send_command(&mut self, cmd: &[u8], response: &mut [u8]) -> Result<usize, TcgError> {
        send_command_with_retry(&mut self.transport, cmd, response)
    }

    fn startup(&mut self) -> Result<(), TcgError> {
        let mut cmd = [0u8; 12];
        cmd[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        cmd[2..6].copy_from_slice(&12u32.to_be_bytes());
        cmd[6..10].copy_from_slice(&TPM2_CC_STARTUP.to_be_bytes());
        cmd[10..12].copy_from_slice(&TPM2_SU_CLEAR.to_be_bytes());

        let mut resp = [0u8; 64];
        let n = self.send_command(&cmd, &mut resp)?;
        let rc = response_code(&resp[..n])?;
        if rc != TPM_RC_SUCCESS && rc != 0x100 {
            log::warn!(
                "TPM2_Startup(CLEAR) returned rc={:#x}, resp={:02x?} (continuing)",
                rc,
                &resp[..n.min(16)]
            );
        } else {
            log::debug!("TPM2_Startup(CLEAR) -> rc={:#x}", rc);
        }
        Ok(())
    }

    fn self_test(&mut self) -> Result<(), TcgError> {
        let mut cmd = [0u8; 11];
        cmd[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        cmd[2..6].copy_from_slice(&11u32.to_be_bytes());
        cmd[6..10].copy_from_slice(&TPM2_CC_SELF_TEST.to_be_bytes());
        cmd[10] = 0;

        let mut resp = [0u8; 64];
        let n = self.send_command(&cmd, &mut resp)?;
        let rc = response_code(&resp[..n])?;
        if rc != TPM_RC_SUCCESS && rc != TPM2_RC_TESTING {
            log::warn!(
                "TPM2_SelfTest: rc={:#x}, resp={:02x?} (continuing)",
                rc,
                &resp[..n.min(16)]
            );
        } else {
            log::debug!("TPM2_SelfTest(incremental) -> rc={:#x}", rc);
        }
        Ok(())
    }

    fn query_capabilities(&mut self) -> Result<(), TcgError> {
        self.query_pcr_banks()?;

        self.query_tpm_properties()?;

        Ok(())
    }

    fn query_pcr_banks(&mut self) -> Result<(), TcgError> {
        let mut cmd = [0u8; 22];
        cmd[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        cmd[2..6].copy_from_slice(&22u32.to_be_bytes());
        cmd[6..10].copy_from_slice(&TPM2_CC_GET_CAPABILITY.to_be_bytes());
        cmd[10..14].copy_from_slice(&TPM2_CAP_PCRS.to_be_bytes());
        cmd[14..18].copy_from_slice(&0u32.to_be_bytes()); // property = 0
        cmd[18..22].copy_from_slice(&16u32.to_be_bytes());

        let mut resp = [0u8; 256];
        let n = self.send_command(&cmd, &mut resp)?;

        let rc = response_code(&resp[..n])?;
        if rc != TPM_RC_SUCCESS {
            log::error!(
                "TPM2_GetCapability(PCRS) failed: rc={:#x}, resp={:02x?}",
                rc,
                &resp[..n.min(16)]
            );
            return Err(TcgError::InternalError);
        }

        let (header, mut selections) =
            CapabilityHeader::ref_from_prefix(&resp[..n]).map_err(|_| TcgError::InternalError)?;
        let mut num_algs = 0usize;

        for _ in 0..header.count.get() {
            let (selection, tail) = PcrSelectionHeader::ref_from_prefix(selections)
                .map_err(|_| TcgError::InternalError)?;
            let (bitmap, tail) = tail
                .split_at_checked(usize::from(selection.bitmap_size))
                .ok_or(TcgError::InternalError)?;
            selections = tail;

            if bitmap.iter().any(|byte| *byte != 0) {
                let alg_id = selection.algorithm.get();
                if !matches!(
                    alg_id,
                    TPM_ALG_SHA1 | TPM_ALG_SHA256 | TPM_ALG_SHA384 | TPM_ALG_SHA512
                ) {
                    log::error!("TPM active PCR bank {:#06x} is unsupported", alg_id);
                    return Err(TcgError::UnsupportedAlgorithm);
                }
                if !self.active_algorithms[..num_algs].contains(&alg_id) {
                    if num_algs >= self.active_algorithms.len() {
                        return Err(TcgError::UnsupportedAlgorithm);
                    }
                    self.active_algorithms[num_algs] = alg_id;
                    num_algs += 1;
                }
            }
        }

        self.num_algorithms = num_algs;

        let alg_names: alloc::vec::Vec<&str> = self.active_algorithms[..num_algs]
            .iter()
            .map(|a| match *a {
                TPM_ALG_SHA1 => "SHA-1",
                TPM_ALG_SHA256 => "SHA-256",
                0x000C => "SHA-384",
                0x000D => "SHA-512",
                _ => "unknown",
            })
            .collect();
        log::info!("TPM active PCR banks: {:?}", alg_names);

        Ok(())
    }

    fn query_tpm_properties(&mut self) -> Result<(), TcgError> {
        let mut cmd = [0u8; 22];
        cmd[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        cmd[2..6].copy_from_slice(&22u32.to_be_bytes());
        cmd[6..10].copy_from_slice(&TPM2_CC_GET_CAPABILITY.to_be_bytes());
        cmd[10..14].copy_from_slice(&TPM2_CAP_TPM_PROPERTIES.to_be_bytes());
        cmd[14..18].copy_from_slice(&TPM2_PT_MANUFACTURER.to_be_bytes());
        cmd[18..22].copy_from_slice(&32u32.to_be_bytes());

        let mut resp = [0u8; 512];
        let n = self.send_command(&cmd, &mut resp)?;

        let rc = response_code(&resp[..n])?;
        if rc != TPM_RC_SUCCESS {
            log::warn!("TPM2_GetCapability(PROPERTIES) failed: rc={:#x}", rc);
            return Ok(());
        }

        let Ok((header, mut properties)) = CapabilityHeader::ref_from_prefix(&resp[..n]) else {
            return Ok(());
        };
        for _ in 0..header.count.get() {
            let Ok((property, tail)) = TaggedProperty::ref_from_prefix(properties) else {
                break;
            };
            properties = tail;

            let val = property.value.get();
            match property.property.get() {
                TPM2_PT_MANUFACTURER => {
                    self.manufacturer_id = val;
                    log::info!(
                        "TPM manufacturer: {:#x} (\"{}\")",
                        val,
                        manufacturer_id_to_str(val)
                    );
                }
                TPM2_PT_MAX_COMMAND_SIZE => {
                    self.max_command_size = val as u16;
                }
                TPM2_PT_MAX_RESPONSE_SIZE => {
                    self.max_response_size = val as u16;
                }
                _ => {}
            }
        }

        Ok(())
    }

    pub fn pcr_extend(&mut self, pcr_index: u32, digests: &[TaggedDigest]) -> Result<(), TcgError> {
        let mut cmd = [0u8; 512];

        cmd[0..2].copy_from_slice(&0x8002u16.to_be_bytes());
        let mut offset = 6;

        // Command code
        cmd[offset..offset + 4].copy_from_slice(&TPM2_CC_PCR_EXTEND.to_be_bytes());
        offset += 4;

        cmd[offset..offset + 4].copy_from_slice(&pcr_index.to_be_bytes());
        offset += 4;

        let auth_size_offset = offset;
        offset += 4;

        let auth_start = offset;
        cmd[offset..offset + 4].copy_from_slice(&0x40000009u32.to_be_bytes());
        offset += 4;
        cmd[offset..offset + 2].copy_from_slice(&0u16.to_be_bytes());
        offset += 2;
        cmd[offset] = 0;
        offset += 1;
        cmd[offset..offset + 2].copy_from_slice(&0u16.to_be_bytes());
        offset += 2;

        let auth_size = (offset - auth_start) as u32;
        cmd[auth_size_offset..auth_size_offset + 4].copy_from_slice(&auth_size.to_be_bytes());

        let digest_count = digests
            .iter()
            .take(5)
            .filter(|digest| digest_size_for_algorithm(digest.algorithm).is_some())
            .count() as u32;
        cmd[offset..offset + 4].copy_from_slice(&digest_count.to_be_bytes());
        offset += 4;

        for digest in digests.iter().take(5) {
            let d_size = match digest_size_for_algorithm(digest.algorithm) {
                Some(s) => s,
                None => continue,
            };
            cmd[offset..offset + 2].copy_from_slice(&digest.algorithm.to_be_bytes());
            offset += 2;
            cmd[offset..offset + d_size].copy_from_slice(&digest.digest[..d_size]);
            offset += d_size;
        }

        cmd[2..6].copy_from_slice(&(offset as u32).to_be_bytes());

        let mut resp = [0u8; 64];
        let n = self.send_command(&cmd[..offset], &mut resp)?;

        let rc = response_code(&resp[..n])?;
        if rc != TPM_RC_SUCCESS {
            log::error!("TPM2_PCR_Extend(pcr={}) failed: rc={:#x}", pcr_index, rc);
            return Err(TcgError::InternalError);
        }

        Ok(())
    }

    pub fn active_algorithms(&self) -> &[u16] {
        &self.active_algorithms[..self.num_algorithms]
    }

    pub fn has_sha256(&self) -> bool {
        self.active_algorithms[..self.num_algorithms].contains(&TPM_ALG_SHA256)
    }

    pub fn manufacturer_id(&self) -> u32 {
        self.manufacturer_id
    }

    pub fn max_command_size(&self) -> u16 {
        self.max_command_size
    }

    pub fn max_response_size(&self) -> u16 {
        self.max_response_size
    }
}

impl Tpm12Tis {
    /// # Safety
    /// `base` must point to a valid TIS MMIO region.
    pub unsafe fn probe(base: u64) -> Result<Self, TcgError> {
        let mut transport = unsafe { TisMmio::open(base)? };

        // second TPM_Startup legitimately returns TPM_INVALID_POSTINIT.
        let mut cmd = [0u8; 12];
        cmd[0..2].copy_from_slice(&TPM12_TAG_RQU_COMMAND.to_be_bytes());
        cmd[2..6].copy_from_slice(&12u32.to_be_bytes());
        cmd[6..10].copy_from_slice(&TPM12_ORD_STARTUP.to_be_bytes());
        cmd[10..12].copy_from_slice(&TPM12_ST_CLEAR.to_be_bytes());
        let mut resp = [0u8; 64];
        let n = transport.send_command(&cmd, &mut resp)?;
        if response_family(&resp[..n])? != TpmFamily::Tpm12 {
            log::error!("TIS device at {:#x} is not a TPM 1.2 device", base);
            return Err(TcgError::InternalError);
        }
        let rc = response_code(&resp[..n])?;
        if rc != TPM_RC_SUCCESS && rc != TPM12_INVALID_POSTINIT {
            log::error!("TPM_Startup(ST_CLEAR) failed: rc={:#x}", rc);
            return Err(TcgError::InternalError);
        }

        log::info!("TPM 1.2 TIS backend initialized");
        Ok(Self { transport })
    }

    pub fn pcr_extend(
        &mut self,
        pcr_index: u32,
        digest: &[u8; SHA1_DIGEST_SIZE],
    ) -> Result<(), TcgError> {
        let mut cmd = [0u8; 34];
        cmd[0..2].copy_from_slice(&TPM12_TAG_RQU_COMMAND.to_be_bytes());
        cmd[2..6].copy_from_slice(&34u32.to_be_bytes());
        cmd[6..10].copy_from_slice(&TPM12_ORD_EXTEND.to_be_bytes());
        cmd[10..14].copy_from_slice(&pcr_index.to_be_bytes());
        cmd[14..34].copy_from_slice(digest);

        let mut resp = [0u8; 64];
        let n = self.transport.send_command(&cmd, &mut resp)?;
        let rc = response_code(&resp[..n])?;
        if rc != TPM_RC_SUCCESS {
            log::error!("TPM_Extend(pcr={}) failed: rc={:#x}", pcr_index, rc);
            return Err(TcgError::InternalError);
        }
        Ok(())
    }

    pub fn submit_command(
        &mut self,
        command: &[u8],
        response: &mut [u8],
    ) -> Result<usize, TcgError> {
        self.transport.send_command(command, response)
    }
}

fn detect_family(transport: &mut impl TpmTransport) -> Result<TpmFamily, TcgError> {
    let mut cmd = [0u8; 22];
    cmd[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd[2..6].copy_from_slice(&22u32.to_be_bytes());
    cmd[6..10].copy_from_slice(&TPM2_CC_GET_CAPABILITY.to_be_bytes());
    cmd[10..14].copy_from_slice(&TPM2_CAP_TPM_PROPERTIES.to_be_bytes());
    cmd[14..18].copy_from_slice(&TPM2_PT_MANUFACTURER.to_be_bytes());
    cmd[18..22].copy_from_slice(&1u32.to_be_bytes());

    let mut resp = [0u8; 64];
    let n = send_command_with_retry(transport, &cmd, &mut resp)?;
    response_family(&resp[..n])
}

pub(super) fn message_header(message: &[u8]) -> Result<&MessageHeader, TcgError> {
    MessageHeader::ref_from_prefix(message)
        .map(|(header, _)| header)
        .map_err(|_| TcgError::InternalError)
}

fn command_code(cmd: &[u8]) -> Option<u32> {
    message_header(cmd).ok().map(|header| header.code.get())
}

fn is_retryable_rc(cmd_code: Option<u32>, rc: u32) -> bool {
    match rc {
        TPM_RC_RETRY => true,
        TPM2_RC_TESTING => cmd_code != Some(TPM2_CC_SELF_TEST),
        _ => false,
    }
}

fn send_command_with_retry(
    transport: &mut impl TpmTransport,
    cmd: &[u8],
    response: &mut [u8],
) -> Result<usize, TcgError> {
    let cmd_code = command_code(cmd);
    let mut delay_ms = TPM_RETRY_INITIAL_DELAY_MS;
    for attempt in 0..TPM_RETRY_MAX_ATTEMPTS {
        let n = transport.send_command(cmd, response)?;
        let Ok(rc) = response_code(&response[..n]) else {
            return Ok(n);
        };
        if !is_retryable_rc(cmd_code, rc) || attempt + 1 == TPM_RETRY_MAX_ATTEMPTS {
            return Ok(n);
        }
        log::debug!(
            "TPM returned retryable rc={:#x} (attempt {}/{}), retrying after {} ms",
            rc,
            attempt + 1,
            TPM_RETRY_MAX_ATTEMPTS,
            delay_ms
        );
        #[cfg(not(test))]
        crate::time::delay_ms(delay_ms);
        delay_ms = delay_ms.saturating_mul(2).min(TPM_RETRY_MAX_DELAY_MS);
    }
    unreachable!()
}

fn response_code(response: &[u8]) -> Result<u32, TcgError> {
    message_header(response).map(|header| header.code.get())
}

fn response_family(response: &[u8]) -> Result<TpmFamily, TcgError> {
    classify_response_tag(message_header(response)?.tag.get())
}

fn classify_response_tag(tag: u16) -> Result<TpmFamily, TcgError> {
    match tag {
        TPM12_TAG_RSP_COMMAND | TPM12_TAG_RSP_AUTH1_COMMAND | TPM12_TAG_RSP_AUTH2_COMMAND => {
            Ok(TpmFamily::Tpm12)
        }
        TPM_ST_NO_SESSIONS | 0x8002 => Ok(TpmFamily::Tpm20),
        _ => Err(TcgError::InternalError),
    }
}

impl<T: TpmTransport + Send> Tpm2Device for Tpm2<T> {
    fn active_pcr_banks(&self) -> TpmPcrBanks {
        TpmPcrBanks::new(self.active_algorithms())
    }

    fn manufacturer_id(&self) -> u32 {
        self.manufacturer_id()
    }

    fn max_command_size(&self) -> u16 {
        self.max_command_size()
    }

    fn max_response_size(&self) -> u16 {
        self.max_response_size()
    }

    fn pcr_extend(&mut self, pcr_index: u32, digests: &[TpmDigest<'_>]) -> Result<(), TpmError> {
        let mut tagged = [TaggedDigest::zeroed(0); 5];
        let count = digests.len().min(tagged.len());
        for (out, digest) in tagged.iter_mut().zip(digests.iter()).take(count) {
            let Some(size) = digest_size_for_algorithm(digest.algorithm) else {
                return Err(TpmError::Unsupported);
            };
            if digest.digest.len() < size {
                return Err(TpmError::InvalidParameter);
            }
            out.algorithm = digest.algorithm;
            out.digest[..size].copy_from_slice(&digest.digest[..size]);
        }
        Tpm2::pcr_extend(self, pcr_index, &tagged[..count]).map_err(tcg_to_platform_error)
    }

    fn submit_command(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TpmError> {
        self.send_command(command, response)
            .map_err(tcg_to_platform_error)
    }
}

fn tcg_to_platform_error(err: TcgError) -> TpmError {
    match err {
        TcgError::EventTooLarge | TcgError::LogFull => TpmError::BufferTooSmall,
        TcgError::InvalidPcrIndex => TpmError::InvalidParameter,
        TcgError::UnsupportedAlgorithm => TpmError::Unsupported,
        _ => TpmError::DeviceError,
    }
}

fn manufacturer_id_to_str(id: u32) -> alloc::string::String {
    let bytes = id.to_be_bytes();
    let mut s = alloc::string::String::with_capacity(4);
    for &b in &bytes {
        if b.is_ascii_graphic() || b == b' ' {
            s.push(b as char);
        } else {
            s.push('?');
        }
    }
    s
}
