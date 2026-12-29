//! TPM 2.0 Command Response Buffer (CRB) interface driver.
//!
//! The CRB interface of the TCG PC Client Platform TPM Profile (PTP) keeps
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
use crate::drivers::mmio::MmioRegion;
use crate::platform::CrbStart;

// Locality registers.
const LOC_STATE: u64 = 0x00;
const LOC_CTRL: u64 = 0x08;
const LOC_STATE_ASSIGNED: u32 = 1 << 1;
const LOC_STATE_ACTIVE_MASK: u32 = 0x7 << 2;
const LOC_STATE_REG_VALID: u32 = 1 << 7;
const LOC_CTRL_REQUEST_ACCESS: u32 = 1;

// Control area registers.
const CONTROL_AREA: u64 = 0x40;
const CTRL_REQ: u64 = 0x40;
const CTRL_STS: u64 = 0x44;
const CTRL_CANCEL: u64 = 0x48;
const CTRL_START: u64 = 0x4c;
const CTRL_CMD_SIZE: u64 = 0x58;
const CTRL_CMD_LADDR: u64 = 0x5c;
const CTRL_CMD_HADDR: u64 = 0x60;
const CTRL_RSP_SIZE: u64 = 0x64;
const CTRL_RSP_ADDR: u64 = 0x68;
/// Bytes of the register page the driver touches, up to `CTRL_RSP_ADDR`.
const REGISTERS_SIZE: u64 = CTRL_RSP_ADDR + 8;
const CTRL_REQ_CMD_READY: u32 = 1 << 0;
const CTRL_REQ_GO_IDLE: u32 = 1 << 1;
const CTRL_STS_ERROR: u32 = 1 << 0;
const CTRL_START_INVOKE: u32 = 1;
const CTRL_CANCEL_INVOKE: u32 = 1;

const HEADER_SIZE: usize = 10;

// PTP timeouts; commands get the 90 s EDK2 and the TIS driver allow.
const TIMEOUT_A_US: u64 = 750_000;
const TIMEOUT_B_US: u64 = 2_000_000;
const TIMEOUT_C_US: u64 = 750_000;
const TIMEOUT_MAX_US: u64 = 90_000_000;

/// The CRB registers of locality 0.
struct CrbRegisters(MmioRegion);

impl CrbRegisters {
    fn read(&self, offset: u64) -> u32 {
        self.0.read32(offset)
    }

    fn write(&self, offset: u64, value: u32) {
        self.0.write32(offset, value);
    }

    /// Wait until `done` holds for the register at `offset`.
    fn wait(&self, offset: u64, timeout_us: u64, done: impl Fn(u32) -> bool) -> Result<(), u32> {
        let start_us = crate::logger::get_us_since_boot();
        loop {
            let value = self.read(offset);
            if done(value) {
                return Ok(());
            }
            if crate::logger::get_us_since_boot().saturating_sub(start_us) >= timeout_us {
                return Err(value);
            }
            core::hint::spin_loop();
        }
    }

    fn request_locality(&self) -> Result<(), TcgError> {
        const GRANTED: u32 = LOC_STATE_REG_VALID | LOC_STATE_ASSIGNED;
        let granted = |state: u32| state & (GRANTED | LOC_STATE_ACTIVE_MASK) == GRANTED;
        if granted(self.read(LOC_STATE)) {
            return Ok(());
        }
        self.write(LOC_CTRL, LOC_CTRL_REQUEST_ACCESS);
        self.wait(LOC_STATE, TIMEOUT_A_US, granted)
            .map_err(|state| {
                log::error!("TPM CRB: locality 0 not granted (LOC_STATE={:#x})", state);
                TcgError::InternalError
            })
    }

    fn command_ready(&self) -> Result<(), TcgError> {
        self.write(CTRL_REQ, CTRL_REQ_CMD_READY);
        self.wait(CTRL_REQ, TIMEOUT_C_US, |req| req & CTRL_REQ_CMD_READY == 0)
            .map_err(|req| {
                log::error!("TPM CRB: not ready for a command (CTRL_REQ={:#x})", req);
                TcgError::InternalError
            })
    }
}

/// The CRB registers of locality 0 and the buffers they describe.
pub struct CrbMmio {
    regs: CrbRegisters,
    start: CrbStart,
    command: MmioRegion,
    command_size: u32,
    response: MmioRegion,
    response_size: u32,
    /// Whether the TPM has completed a command through this transport.
    answered: bool,
}

impl CrbMmio {
    /// Open the CRB interface whose control area is at `control_area`.
    ///
    /// # Safety
    ///
    /// `control_area` must be the control area of a CRB TPM, its register
    /// page and the buffers it names must be mapped, and nothing else may
    /// use the TPM while this transport exists.
    pub unsafe fn open(control_area: u64, start: CrbStart) -> Result<Self, TcgError> {
        let base = control_area
            .checked_sub(CONTROL_AREA)
            .ok_or(TcgError::InternalError)?;
        // Every CRB register is a 32-bit access.
        if !base.is_multiple_of(4) {
            log::info!(
                "No usable TPM CRB: control area {:#x} is misaligned",
                control_area
            );
            return Err(TcgError::InternalError);
        }
        // SAFETY: the caller guarantees the register page is mapped.
        let size = usize::try_from(REGISTERS_SIZE).expect("CRB registers fit in one page");
        let regs = unsafe { MmioRegion::try_new(base, size) }.map_err(|e| {
            log::info!("No usable TPM CRB at {:#x}: {}", control_area, e);
            TcgError::InternalError
        })?;
        let regs = CrbRegisters(regs);
        if start == CrbStart::Crb {
            regs.request_locality()?;
            // An idle TPM (Intel PTT) may not retain the buffer registers.
            regs.command_ready()?;
        }

        let command_addr =
            u64::from(regs.read(CTRL_CMD_LADDR)) | (u64::from(regs.read(CTRL_CMD_HADDR)) << 32);
        let command_size = regs.read(CTRL_CMD_SIZE);
        let response_addr =
            u64::from(regs.read(CTRL_RSP_ADDR)) | (u64::from(regs.read(CTRL_RSP_ADDR + 4)) << 32);
        let mut response_size = regs.read(CTRL_RSP_SIZE);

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
            // AMD's fTPM reports each response length in CTRL_RSP_SIZE; a
            // driver that ran before (coreboot's) can leave its last one
            // there. The command buffer, the same size, keeps its size.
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
            regs,
            start,
            command,
            command_size,
            response,
            response_size,
            answered: false,
        })
    }

    /// Run one command; its response is left in the response buffer.
    fn execute(&mut self, cmd: &[u8]) -> Result<(), TcgError> {
        if self.start == CrbStart::Crb {
            self.regs.command_ready()?;
        }
        if self.regs.read(CTRL_START) & CTRL_START_INVOKE != 0 {
            log::error!("TPM CRB: previous command still running");
            return Err(TcgError::InternalError);
        }
        // `send_command` checked that `cmd` fits the command buffer.
        self.command.write_bytes(0, cmd);
        if self.start == CrbStart::Acpi {
            // AMD's fTPM reports the response length here; its own driver
            // restores the buffer size around every command.
            self.regs.write(CTRL_RSP_SIZE, self.response_size);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.regs.write(CTRL_START, CTRL_START_INVOKE);

        // ACPI start may need the TPM's ACPI _DSM besides the doorbell (it is
        // enough for AMD's fTPM): one that never answers costs TIMEOUT_B, not
        // TIMEOUT_MAX, before the log-only fallback.
        let timeout_us = if self.start == CrbStart::Acpi && !self.answered {
            TIMEOUT_B_US
        } else {
            TIMEOUT_MAX_US
        };
        let done = |start: u32| start & CTRL_START_INVOKE == 0;
        if self.regs.wait(CTRL_START, timeout_us, done).is_err() {
            log::error!("TPM CRB: command {:02x?} timed out", &cmd[6..10]);
            if self.start == CrbStart::Crb {
                self.regs.write(CTRL_CANCEL, CTRL_CANCEL_INVOKE);
                let _ = self.regs.wait(CTRL_START, TIMEOUT_B_US, done);
                self.regs.write(CTRL_CANCEL, 0);
            }
            return Err(TcgError::InternalError);
        }
        let status = self.regs.read(CTRL_STS);
        if status & CTRL_STS_ERROR != 0 {
            log::error!("TPM CRB: TPM in error state (CTRL_STS={:#x})", status);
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

/// Whether `response` starts with a TPM response of `size` bytes.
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
            CrbStart::Crb => self.regs.write(CTRL_REQ, CTRL_REQ_GO_IDLE),
            // The OS reads the response buffer size from here.
            CrbStart::Acpi => self.regs.write(CTRL_RSP_SIZE, self.response_size),
        }
        log::debug!(
            "TPM CRB: command {:02x?} took {} us",
            &cmd[6..10],
            crate::logger::get_us_since_boot().saturating_sub(start_us)
        );
        result
    }
}

/// TPM 2.0 behind the CRB interface.
pub type TpmCrb = super::Tpm2<CrbMmio>;

impl TpmCrb {
    /// Open the CRB at `control_area`, start the TPM and read its
    /// capabilities.
    ///
    /// # Safety
    ///
    /// See [`CrbMmio::open`].
    pub unsafe fn probe(control_area: u64, start: CrbStart) -> Result<Self, TcgError> {
        Self::new(unsafe { CrbMmio::open(control_area, start)? })
    }
}
