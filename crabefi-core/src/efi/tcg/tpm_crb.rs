//! TPM 2.0 Command Response Buffer (CRB) interface driver.
//! the locality 0 registers in one MMIO page. Its control area, at offset
//! 0x40 and the address the ACPI `TPM2` table names, points at the command
//! and response buffers: QEMU's `tpm-crb` has them in the register page, a
//! firmware TPM such as AMD's in DRAM that platform firmware assigned.
//!
//! Firmware TPMs started through the ACPI start method implement only part
//! of the control area: the start doorbell, the error bit and the buffer
//! registers. Following Linux, such a TPM gets no locality or idle requests.

use super::tpm_tis::TpmTransport;
use super::types::TcgError;
use crate::drivers::mmio::{Mmio, MmioRegion};
use crate::platform::CrbStart;
use crb::Interface as _;
use tock_registers::fields::FieldValue;
use tock_registers::{DataType, Read, Span, Write, register_bitfields, register_map};

register_map! {
    #![bus(Mmio)]
    /// The locality 0 registers, whose control area starts at 0x40.
    crb {
        0x00 => loc_state: LOC_STATE::Register { Read },
        0x04 => _,
        0x08 => loc_ctrl: LOC_CTRL::Register { Write },
        0x0c => _,
        0x40 => ctrl_req: CTRL_REQ::Register { Read, Write },
        0x44 => ctrl_sts: CTRL_STS::Register { Read },
        0x48 => ctrl_cancel: CTRL_CANCEL::Register { Write },
        0x4c => ctrl_start: CTRL_START::Register { Read, Write },
        0x50 => _,
        0x58 => ctrl_cmd_size: u32 { Read },
        0x5c => ctrl_cmd_laddr: u32 { Read },
        0x60 => ctrl_cmd_haddr: u32 { Read },
        0x64 => ctrl_rsp_size: u32 { Read, Write },
        0x68 => ctrl_rsp_laddr: u32 { Read },
        0x6c => ctrl_rsp_haddr: u32 { Read },
    }
}

const CONTROL_AREA: u64 = 0x40;

register_bitfields![u32,
    LOC_STATE [
        ASSIGNED OFFSET(1) NUMBITS(1) [],
        ACTIVE_LOCALITY OFFSET(2) NUMBITS(3) [],
        REG_VALID OFFSET(7) NUMBITS(1) []
    ],
    LOC_CTRL [REQUEST_ACCESS OFFSET(0) NUMBITS(1) []],
    CTRL_REQ [
        CMD_READY OFFSET(0) NUMBITS(1) [],
        GO_IDLE OFFSET(1) NUMBITS(1) []
    ],
    CTRL_STS [ERROR OFFSET(0) NUMBITS(1) []],
    CTRL_CANCEL [INVOKE OFFSET(0) NUMBITS(1) []],
    CTRL_START [INVOKE OFFSET(0) NUMBITS(1) []]
];

const HEADER_SIZE: usize = 10;

const TIMEOUT_A_US: u64 = 750_000;
const TIMEOUT_B_US: u64 = 2_000_000;
const TIMEOUT_C_US: u64 = 750_000;
const TIMEOUT_MAX_US: u64 = 90_000_000;

/// Poll until `register` has the fields of `expected`, or return its last value.
fn wait<R>(
    register: impl Read<DataType = R>,
    timeout_us: u64,
    expected: FieldValue<u32, R::LongName>,
) -> Result<(), u32>
where
    R: DataType<Value = u32, LongName: Copy>,
{
    let start_us = crate::logger::get_us_since_boot();
    loop {
        let value = register.extract();
        if value.matches_all(expected) {
            return Ok(());
        }
        if crate::logger::get_us_since_boot().saturating_sub(start_us) >= timeout_us {
            return Err(value.get());
        }
        core::hint::spin_loop();
    }
}

fn request_locality(regs: crb::Real) -> Result<(), TcgError> {
    let granted =
        LOC_STATE::REG_VALID::SET + LOC_STATE::ASSIGNED::SET + LOC_STATE::ACTIVE_LOCALITY.val(0);
    if regs.loc_state().matches_all(granted) {
        return Ok(());
    }
    regs.loc_ctrl().write(LOC_CTRL::REQUEST_ACCESS::SET);
    wait(regs.loc_state(), TIMEOUT_A_US, granted).map_err(|state| {
        log::error!("TPM CRB: locality 0 not granted (LOC_STATE={:#x})", state);
        TcgError::InternalError
    })
}

fn command_ready(regs: crb::Real) -> Result<(), TcgError> {
    regs.ctrl_req().write(CTRL_REQ::CMD_READY::SET);
    wait(regs.ctrl_req(), TIMEOUT_C_US, CTRL_REQ::CMD_READY::CLEAR).map_err(|req| {
        log::error!("TPM CRB: not ready for a command (CTRL_REQ={:#x})", req);
        TcgError::InternalError
    })
}

pub struct CrbMmio {
    regs: MmioRegion,
    start: CrbStart,
    command: MmioRegion,
    command_size: u32,
    response: MmioRegion,
    response_size: u32,
    answered: bool,
}

impl CrbMmio {
    /// # Safety
    ///
    /// `control_area` must be the control area of a CRB TPM, its register
    /// page and the buffers it names must be mapped, and nothing else may
    /// use the TPM while this transport exists.
    pub unsafe fn open(control_area: u64, start: CrbStart) -> Result<Self, TcgError> {
        let base = control_area
            .checked_sub(CONTROL_AREA)
            .ok_or(TcgError::InternalError)?;
        if !base.is_multiple_of(4) {
            log::info!(
                "No usable TPM CRB: control area {:#x} is misaligned",
                control_area
            );
            return Err(TcgError::InternalError);
        }
        // SAFETY: the caller guarantees the register page is mapped.
        let region =
            unsafe { MmioRegion::try_new(base, crb::Real::<Mmio>::SIZE) }.map_err(|e| {
                log::info!("No usable TPM CRB at {:#x}: {}", control_area, e);
                TcgError::InternalError
            })?;
        // SAFETY: the caller guarantees a CRB control area.
        let regs: crb::Real = unsafe { region.registers(0) };
        if start == CrbStart::Crb {
            request_locality(regs)?;
            command_ready(regs)?;
        }

        let command_addr =
            u64::from(regs.ctrl_cmd_laddr().get()) | (u64::from(regs.ctrl_cmd_haddr().get()) << 32);
        let command_size = regs.ctrl_cmd_size().get();
        let response_addr =
            u64::from(regs.ctrl_rsp_laddr().get()) | (u64::from(regs.ctrl_rsp_haddr().get()) << 32);
        let mut response_size = regs.ctrl_rsp_size().get();

        let buffer = |address: u64, size: u32| {
            if (size as usize) < HEADER_SIZE {
                return None;
            }
            // SAFETY: the caller guarantees the buffers the control area
            // names are mapped.
            unsafe { MmioRegion::try_new(address, size as usize) }.ok()
        };
        let (Some(command), Some(mut response)) = (
            buffer(command_addr, command_size),
            buffer(response_addr, response_size),
        ) else {
            log::info!(
                "No usable TPM CRB at {:#x}: command {:#x}+{:#x}, response {:#x}+{:#x}",
                control_area,
                command_addr,
                command_size,
                response_addr,
                response_size
            );
            return Err(TcgError::InternalError);
        };
        if start == CrbStart::Acpi
            && response_size < command_size
            && holds_response_of(&response, response_size)
        {
            log::info!(
                "TPM CRB: response size {:#x} is the last response's length, using {:#x}",
                response_size,
                command_size
            );
            response_size = command_size;
            response = buffer(response_addr, response_size).ok_or(TcgError::InternalError)?;
        }
        log::info!(
            "TPM CRB at {:#x} ({:?} start): command {:#x}+{:#x}, response {:#x}+{:#x}",
            control_area,
            start,
            command_addr,
            command_size,
            response_addr,
            response_size
        );
        Ok(Self {
            regs: region,
            start,
            command,
            command_size,
            response,
            response_size,
            answered: false,
        })
    }

    fn regs(&self) -> crb::Real {
        // SAFETY: as in `open`.
        unsafe { self.regs.registers(0) }
    }

    fn execute(&mut self, cmd: &[u8]) -> Result<(), TcgError> {
        let regs = self.regs();
        if self.start == CrbStart::Crb {
            command_ready(regs)?;
        }
        if regs.ctrl_start().is_set(CTRL_START::INVOKE) {
            log::error!("TPM CRB: previous command still running");
            return Err(TcgError::InternalError);
        }
        self.command.write_bytes(0, cmd);
        if self.start == CrbStart::Acpi {
            regs.ctrl_rsp_size().set(self.response_size);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        regs.ctrl_start().write(CTRL_START::INVOKE::SET);

        // TIMEOUT_MAX, before the log-only fallback.
        let timeout_us = if self.start == CrbStart::Acpi && !self.answered {
            TIMEOUT_B_US
        } else {
            TIMEOUT_MAX_US
        };
        let done = CTRL_START::INVOKE::CLEAR;
        if wait(regs.ctrl_start(), timeout_us, done).is_err() {
            log::error!("TPM CRB: command {:02x?} timed out", &cmd[6..10]);
            if self.start == CrbStart::Crb {
                regs.ctrl_cancel().write(CTRL_CANCEL::INVOKE::SET);
                let _ = wait(regs.ctrl_start(), TIMEOUT_B_US, done);
                regs.ctrl_cancel().set(0);
            }
            return Err(TcgError::InternalError);
        }
        let status = regs.ctrl_sts().extract();
        if status.is_set(CTRL_STS::ERROR) {
            log::error!("TPM CRB: TPM in error state (CTRL_STS={:#x})", status.get());
            return Err(TcgError::InternalError);
        }
        self.answered = true;
        Ok(())
    }

    fn read_response(&self, response: &mut [u8]) -> Result<usize, TcgError> {
        let mut size = [0u8; 4];
        self.response.read_bytes(2, &mut size);
        let size = u32::from_be_bytes(size) as usize;
        if size < HEADER_SIZE || size > self.response_size as usize {
            log::error!("TPM CRB: malformed response size {}", size);
            return Err(TcgError::InternalError);
        }
        if size > response.len() {
            return Err(TcgError::EventTooLarge);
        }
        self.response.read_bytes(0, &mut response[..size]);
        Ok(size)
    }
}

fn holds_response_of(response: &MmioRegion, size: u32) -> bool {
    let mut header = [0u8; 6];
    response.read_bytes(0, &mut header);
    let tag = u16::from_be_bytes([header[0], header[1]]);
    (tag == 0x8001 || tag == 0x8002)
        && u32::from_be_bytes([header[2], header[3], header[4], header[5]]) == size
}

impl TpmTransport for CrbMmio {
    fn send_command(&mut self, cmd: &[u8], response: &mut [u8]) -> Result<usize, TcgError> {
        if cmd.len() < HEADER_SIZE || cmd.len() > self.command_size as usize {
            return Err(TcgError::InternalError);
        }
        if response.len() < HEADER_SIZE {
            return Err(TcgError::EventTooLarge);
        }
        let start_us = crate::logger::get_us_since_boot();
        let result = self
            .execute(cmd)
            .and_then(|()| self.read_response(response));
        match self.start {
            CrbStart::Crb => self.regs().ctrl_req().write(CTRL_REQ::GO_IDLE::SET),
            CrbStart::Acpi => self.regs().ctrl_rsp_size().set(self.response_size),
        }
        log::debug!(
            "TPM CRB: command {:02x?} took {} us",
            &cmd[6..10],
            crate::logger::get_us_since_boot().saturating_sub(start_us)
        );
        result
    }
}

pub type TpmCrb = super::Tpm2<CrbMmio>;

impl TpmCrb {
    /// # Safety
    ///
    /// See [`CrbMmio::open`].
    pub unsafe fn probe(control_area: u64, start: CrbStart) -> Result<Self, TcgError> {
        Self::new(unsafe { CrbMmio::open(control_area, start)? })
    }
}
