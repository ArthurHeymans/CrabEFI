//! SDHCI (SD Host Controller Interface) Driver
//!
//! This module provides a driver for SD/MMC cards connected via standard SDHCI
//! controllers. It supports PCI-based SDHCI controllers and implements the
//! SD card protocol for sector I/O.

mod logic;
pub mod regs;

use crate::barrier;
use crate::dma::{DmaBuffer, DmaCoherency, DmaDirection, DmaMask};
use crate::drivers::block::Transfer;
use crate::drivers::pci::{self, PciAddress, PciDevice};
use crate::exec;
use crate::time::{Timeout, wait_for};
use tock_registers::LocalRegisterCopy;
use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};

use regs::*;

/// Block size for SD cards (always 512 bytes)
const SD_BLOCK_SIZE: u32 = 512;

/// Default timeout for commands (milliseconds)
const CMD_TIMEOUT_MS: u64 = 1000;

/// Default timeout for data transfers (milliseconds)
const DATA_TIMEOUT_MS: u64 = 5000;

/// Initialization clock frequency (400 kHz for card identification)
const INIT_CLOCK_HZ: u32 = 400_000;

/// Default speed clock frequency (25 MHz)
const DEFAULT_CLOCK_HZ: u32 = 25_000_000;

/// High speed clock frequency (50 MHz)
const HIGH_SPEED_CLOCK_HZ: u32 = 50_000_000;

/// SDHCI controller origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdhciIdentity {
    /// PCI SDHCI controller.
    Pci(PciAddress),
    /// Platform-described MMIO SDHCI controller.
    Mmio {
        /// MMIO base address.
        base: u64,
    },
}

/// Card protocol attached to an SDHCI controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdhciMedia {
    /// Removable SD card.
    Sd,
    /// Non-removable eMMC device.
    Emmc,
}

/// Handoff quiesce state of an SDHCI controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShutdownState {
    /// Controller is active and has not been quiesced for OS handoff.
    Active,
    /// Interrupts, clock, and bus power were disabled and `RESET_ALL` completed.
    Quiesced,
    /// Interrupts, clock, bus power, and DMA enable were disabled, but `RESET_ALL` timed out.
    ResetFailed,
}

/// SDHCI error type
#[derive(Debug, Clone, Copy)]
pub enum SdhciError {
    /// Controller not found or not initialized
    NotInitialized,
    /// Reset failed
    ResetFailed,
    /// Recovery failed after a timing-mode transition error.
    RecoveryFailed,
    /// No card present
    NoCard,
    /// A card or the slot prohibits writes.
    WriteProtected,
    /// Card initialization failed
    CardInitFailed,
    /// Command timeout
    CommandTimeout,
    /// Command CRC error
    CommandCrcError,
    /// Command index error
    CommandIndexError,
    /// Command end bit error
    CommandEndBitError,
    /// Data timeout
    DataTimeout,
    /// Data CRC error
    DataCrcError,
    /// Data end bit error
    DataEndBitError,
    /// DMA error
    DmaError,
    /// Invalid parameter
    InvalidParameter,
    /// Memory allocation failed
    AllocationFailed,
    /// Clock configuration failed
    ClockFailed,
    /// Feature not supported by the card
    NotSupported,
    /// Generic error
    GenericError,
}

/// Without CMD23 a card may flag the next address as out of range when
/// Auto CMD12 stops a multi-block write at the last sector.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteResponse {
    Normal,
    StopAtCapacity,
}

/// SDHCI Controller
pub struct SdhciController {
    /// Controller origin.
    identity: SdhciIdentity,
    /// Card protocol.
    media: SdhciMedia,
    /// Whether media should be reported as removable.
    removable: bool,
    /// Whether to trust SDHCI card-detect status.
    use_card_detect: bool,
    /// Pointer to MMIO registers
    regs: *const SdhciRegisters,
    /// SDHCI specification version
    version: u8,
    /// Maximum base clock frequency (Hz)
    max_clock: u32,
    /// Capabilities register value (cached)
    capabilities: u32,
    /// Capabilities 1 register value (cached)
    capabilities_1: u32,
    /// OCR voltage mask matching the selected bus voltage.
    ocr_voltage: u32,
    /// Card is present
    card_present: bool,
    /// Card is initialized
    card_initialized: bool,
    /// Card-level protection independent of the mechanical SD slot switch.
    read_only: bool,
    /// Handoff quiesce state
    shutdown_state: ShutdownState,
    /// Set when CMD/DAT reset fails after a DMA error or timeout; prevents
    /// reusing `dma_buffer` while the controller may still be accessing it.
    dma_quarantined: bool,
    /// Relative Card Address (after initialization)
    rca: u16,
    /// Card is high capacity (SDHC/SDXC)
    high_capacity: bool,
    /// Total number of blocks on card
    num_blocks: u64,
    /// Block size (always 512 for SD)
    block_size: u32,
    /// Exclusively owned SDMA bounce buffer.
    dma_buffer: DmaBuffer,
}

// SAFETY: SdhciController contains raw pointers to MMIO registers and DMA buffer.
// These are:
// 1. MMIO base from PCI BAR that remains valid for the device's lifetime
// 2. DMA buffer allocated via EFI page allocator (persists until shutdown)
// All access is protected by the SDHCI_CONTROLLERS mutex, and the firmware
// is single-threaded with no concurrent SD card operations.
unsafe impl Send for SdhciController {}

impl SdhciController {
    /// Get reference to registers
    #[inline]
    fn regs(&self) -> &SdhciRegisters {
        unsafe { &*self.regs }
    }

    /// Create a new SDHCI controller from a PCI device
    pub async fn new(pci_dev: &PciDevice) -> Result<Self, SdhciError> {
        let mmio_base = pci_dev.mmio_base().ok_or(SdhciError::NotInitialized)?;
        let domain = pci::dma_domain(pci_dev.address).ok_or(SdhciError::NotInitialized)?;

        // Enable the device (bus master + memory space)
        pci::enable_device(pci_dev);

        Self::new_mmio_with_domain(
            mmio_base,
            SdhciIdentity::Pci(pci_dev.address),
            SdhciMedia::Sd,
            true,
            true,
            Some(domain),
        )
        .await
    }

    /// Create a new SDHCI controller from an MMIO base address.
    pub async fn new_mmio(
        mmio_base: u64,
        identity: SdhciIdentity,
        media: SdhciMedia,
        removable: bool,
        use_card_detect: bool,
    ) -> Result<Self, SdhciError> {
        Self::new_mmio_with_domain(mmio_base, identity, media, removable, use_card_detect, None)
            .await
    }

    async fn new_mmio_with_domain(
        mmio_base: u64,
        identity: SdhciIdentity,
        media: SdhciMedia,
        removable: bool,
        use_card_detect: bool,
        domain: Option<crate::dma::DmaDomain>,
    ) -> Result<Self, SdhciError> {
        if mmio_base == 0 {
            return Err(SdhciError::NotInitialized);
        }

        let regs = mmio_base as *const SdhciRegisters;

        // SDMA is 32-bit, so the bounce buffer must be below 4 GiB.
        let dma_buffer = match domain {
            Some(domain) => DmaBuffer::allocate_in_domain(4096, DmaMask::bits32(), domain),
            None => DmaBuffer::allocate(4096, DmaMask::bits32(), DmaCoherency::NonCoherent),
        }
        .map_err(|_| SdhciError::AllocationFailed)?;

        let mut controller = Self {
            identity,
            media,
            removable,
            use_card_detect,
            regs,
            version: 0,
            max_clock: 0,
            capabilities: 0,
            capabilities_1: 0,
            ocr_voltage: 0,
            card_present: false,
            card_initialized: false,
            read_only: true,
            shutdown_state: ShutdownState::Active,
            dma_quarantined: false,
            rca: 0,
            high_capacity: false,
            num_blocks: 0,
            block_size: SD_BLOCK_SIZE,
            dma_buffer,
        };

        if let Err(err) = controller.init().await {
            controller.discard_unregistered();
            return Err(err);
        }
        Ok(controller)
    }

    fn discard_unregistered(mut self) {
        if let Err(error) = self.shutdown() {
            log::error!("SDHCI: reset failed; retaining DMA buffer: {:?}", error);
            core::mem::forget(self);
        }
    }

    /// Initialize the SDHCI controller
    async fn init(&mut self) -> Result<(), SdhciError> {
        // Read version and capabilities - extract values before assigning to self
        let (version, vendor_version, capabilities, capabilities_1, base_clk) = {
            let regs = self.regs();
            let version = regs.host_version.read(HOST_VERSION::SPEC_VERSION) as u8;
            let vendor_version = regs.host_version.read(HOST_VERSION::VENDOR_VERSION);
            let capabilities = regs.capabilities.get();
            let capabilities_1 = regs.capabilities_1.get();
            let base_clk = {
                let raw = regs.capabilities.read(CAPABILITIES::BASE_CLK_FREQ);
                if version >= SDHCI_SPEC_300 {
                    raw
                } else {
                    // SDHCI v1.0/v2.0 §2.2.24: base clock frequency is 6 bits
                    // (bits [13:8]); bits [15:14] are reserved.
                    raw & 0x3F
                }
            };
            (
                version,
                vendor_version,
                capabilities,
                capabilities_1,
                base_clk,
            )
        };

        // Now assign to self
        self.version = version;
        self.capabilities = capabilities;
        self.capabilities_1 = capabilities_1;
        self.max_clock = base_clk * 1_000_000;

        log::info!(
            "SDHCI controller version: {}.0 (vendor: {:#x})",
            self.version + 1,
            vendor_version
        );

        log::debug!("SDHCI capabilities: {:#010x}", self.capabilities);
        log::debug!("SDHCI capabilities_1: {:#010x}", self.capabilities_1);

        log::info!("SDHCI max clock: {} MHz", self.max_clock / 1_000_000);

        // Log capabilities using typed reads
        {
            let regs = self.regs();
            if regs.capabilities.is_set(CAPABILITIES::SUPPORT_SDMA) {
                log::info!("SDHCI: SDMA supported");
            }
            if regs.capabilities.is_set(CAPABILITIES::SUPPORT_ADMA2) {
                log::info!("SDHCI: ADMA2 supported");
            }
            if regs.capabilities.is_set(CAPABILITIES::SUPPORT_HIGHSPEED) {
                log::info!("SDHCI: High-speed supported");
            }
            if regs.capabilities.is_set(CAPABILITIES::SUPPORT_3V3) {
                log::info!("SDHCI: 3.3V supported");
            }
        }

        // Reset the controller
        self.reset_all()?;

        // Configure maximum data timeout counter (2^27 TMCLK cycles) so slower
        // cards do not trigger spurious data timeouts.
        self.regs().timeout_control.set(0x0E);

        // Select a bus voltage supported by the controller.
        self.set_power().await?;

        // Enable interrupts
        {
            let regs = self.regs();
            let int_mask = INT_STATUS::CMD_COMPLETE::SET
                + INT_STATUS::TRANSFER_COMPLETE::SET
                + INT_STATUS::DMA_INT::SET
                + INT_STATUS::BUFFER_WRITE_READY::SET
                + INT_STATUS::BUFFER_READ_READY::SET
                + INT_STATUS::ERROR::SET
                + INT_STATUS::CMD_TIMEOUT::SET
                + INT_STATUS::CMD_CRC::SET
                + INT_STATUS::CMD_END_BIT::SET
                + INT_STATUS::CMD_INDEX::SET
                + INT_STATUS::DATA_TIMEOUT::SET
                + INT_STATUS::DATA_CRC::SET
                + INT_STATUS::DATA_END_BIT::SET
                + INT_STATUS::ADMA::SET;

            regs.int_enable.write(int_mask);
            regs.signal_enable.set(0); // Polling mode, no signal interrupts
        }

        // Check for card presence. Non-removable eMMC often does not wire
        // SDHCI card-detect, so ACPI-described eMMC skips it.
        self.card_present = !self.use_card_detect || self.detect_card();

        if self.card_present {
            log::info!("SDHCI: Card detected ({:?})", self.media);
            // Initialize the card
            if let Err(e) = self.init_card().await {
                log::error!("SDHCI: Failed to initialize card: {:?}", e);
                return Err(e);
            }
        } else {
            log::info!("SDHCI: No card detected");
        }

        Ok(())
    }

    /// Reset the controller (all)
    fn reset_all(&mut self) -> Result<(), SdhciError> {
        let regs = self.regs();
        regs.software_reset.write(SOFTWARE_RESET::RESET_ALL::SET);

        // Wait for reset to complete (up to 100ms)
        if !wait_for(100, || {
            !regs.software_reset.is_set(SOFTWARE_RESET::RESET_ALL)
        }) {
            log::error!("SDHCI: Reset timeout");
            return Err(SdhciError::ResetFailed);
        }
        Ok(())
    }

    /// Reset command line
    fn reset_cmd(&mut self) -> Result<(), SdhciError> {
        let regs = self.regs();
        regs.software_reset.write(SOFTWARE_RESET::RESET_CMD::SET);

        if !wait_for(100, || {
            !regs.software_reset.is_set(SOFTWARE_RESET::RESET_CMD)
        }) {
            return Err(SdhciError::ResetFailed);
        }
        Ok(())
    }

    /// Reset data line
    fn reset_data(&mut self) -> Result<(), SdhciError> {
        let regs = self.regs();
        regs.software_reset.write(SOFTWARE_RESET::RESET_DATA::SET);

        if !wait_for(100, || {
            !regs.software_reset.is_set(SOFTWARE_RESET::RESET_DATA)
        }) {
            return Err(SdhciError::ResetFailed);
        }
        Ok(())
    }

    /// Set bus power to a voltage supported by the controller.
    async fn set_power(&mut self) -> Result<(), SdhciError> {
        let (voltage, ocr_voltage) = {
            let regs = self.regs();
            if regs.capabilities.is_set(CAPABILITIES::SUPPORT_3V3) {
                (POWER_CONTROL::BUS_VOLTAGE::V3_3, OCR_VDD_3V3)
            } else if regs.capabilities.is_set(CAPABILITIES::SUPPORT_3V0) {
                (POWER_CONTROL::BUS_VOLTAGE::V3_0, OCR_VDD_3V0)
            } else if regs.capabilities.is_set(CAPABILITIES::SUPPORT_1V8) {
                (POWER_CONTROL::BUS_VOLTAGE::V1_8, OCR_VDD_1V8)
            } else {
                log::error!("SDHCI: controller advertises no supported bus voltage");
                return Err(SdhciError::NotSupported);
            }
        };
        self.ocr_voltage = ocr_voltage;

        let regs = self.regs();
        regs.power_control.set(0);
        for _ in 0..1000 {
            core::hint::spin_loop();
        }
        regs.power_control
            .write(POWER_CONTROL::BUS_POWER::SET + voltage);

        exec::sleep_ms(50).await;

        Ok(())
    }

    /// Set the SD clock frequency
    fn set_clock(&mut self, clock: u32) -> Result<(), SdhciError> {
        let regs = self.regs();

        // Disable clock
        regs.clock_control.set(0);

        if clock == 0 {
            return Ok(());
        }

        // Calculate and encode divider for SDHCI 2.0 or 3.0+
        let Some((div_lo, div_hi, actual_clock)) =
            logic::clock_divider_fields(self.version, self.max_clock, clock)
        else {
            log::error!(
                "SDHCI: cannot derive {} Hz from {} Hz base clock (spec {}.0)",
                clock,
                self.max_clock,
                self.version + 1
            );
            return Err(SdhciError::ClockFailed);
        };

        log::debug!(
            "SDHCI: Setting clock to {} Hz (div_hi={}, div_lo={}, actual={})",
            clock,
            div_hi,
            div_lo,
            actual_clock
        );

        regs.clock_control.write(
            CLOCK_CONTROL::FREQ_SELECT.val(div_lo)
                + CLOCK_CONTROL::FREQ_SELECT_HI.val(div_hi)
                + CLOCK_CONTROL::INTERNAL_CLK_EN::SET,
        );

        // Wait for internal clock stable
        if !wait_for(20, || {
            regs.clock_control
                .is_set(CLOCK_CONTROL::INTERNAL_CLK_STABLE)
        }) {
            log::error!("SDHCI: Internal clock not stable");
            return Err(SdhciError::ClockFailed);
        }

        // Enable card clock
        regs.clock_control.modify(CLOCK_CONTROL::SD_CLK_EN::SET);

        Ok(())
    }

    /// Set bus width
    fn set_bus_width(&mut self, width: u8) {
        let regs = self.regs();

        match width {
            4 => {
                regs.host_control.modify(
                    HOST_CONTROL::DATA_WIDTH_4BIT::SET + HOST_CONTROL::DATA_WIDTH_8BIT::CLEAR,
                );
            }
            8 => {
                regs.host_control.modify(
                    HOST_CONTROL::DATA_WIDTH_4BIT::CLEAR + HOST_CONTROL::DATA_WIDTH_8BIT::SET,
                );
            }
            _ => {
                // 1-bit mode
                regs.host_control.modify(
                    HOST_CONTROL::DATA_WIDTH_4BIT::CLEAR + HOST_CONTROL::DATA_WIDTH_8BIT::CLEAR,
                );
            }
        }
    }

    /// Detect if a card is present
    fn detect_card(&self) -> bool {
        let regs = self.regs();
        regs.present_state.is_set(PRESENT_STATE::CARD_INSERTED)
            && regs.present_state.is_set(PRESENT_STATE::CARD_STABLE)
    }

    /// Wait for command/data inhibit to clear
    fn wait_inhibit(&self, data: bool) -> Result<(), SdhciError> {
        let regs = self.regs();

        if !wait_for(CMD_TIMEOUT_MS, || {
            let cmd_inhibit = regs.present_state.is_set(PRESENT_STATE::CMD_INHIBIT);
            let dat_inhibit = data && regs.present_state.is_set(PRESENT_STATE::DAT_INHIBIT);
            !cmd_inhibit && !dat_inhibit
        }) {
            return Err(SdhciError::CommandTimeout);
        }
        Ok(())
    }

    /// Send a command (without data)
    fn send_command(&mut self, cmd: u8, arg: u32, resp_type: u8) -> Result<[u32; 4], SdhciError> {
        self.send_command_internal(cmd, arg, resp_type, false)
    }

    /// Send a command (internal implementation)
    fn send_command_internal(
        &mut self,
        cmd: u8,
        arg: u32,
        resp_type: u8,
        has_data: bool,
    ) -> Result<[u32; 4], SdhciError> {
        let regs = self.regs();

        // Wait for command inhibit to clear
        self.wait_inhibit(has_data)?;

        // Clear all pending interrupts
        regs.int_status.set(0xFFFFFFFF);

        // Set argument
        regs.argument.set(arg);

        // Build command register value
        let mut cmd_val = COMMAND::CMD_INDEX.val(cmd as u16);
        if cmd == MMC_CMD_STOP_TRANSMISSION {
            cmd_val += COMMAND::CMD_TYPE::Abort;
        }

        match resp_type {
            MMC_RSP_NONE => {
                cmd_val += COMMAND::RESPONSE_TYPE::None;
            }
            MMC_RSP_R1 | MMC_RSP_R6 | MMC_RSP_R7 => {
                cmd_val = cmd_val
                    + COMMAND::RESPONSE_TYPE::Short48
                    + COMMAND::CRC_CHECK::SET
                    + COMMAND::INDEX_CHECK::SET;
            }
            MMC_RSP_R1B => {
                cmd_val = cmd_val
                    + COMMAND::RESPONSE_TYPE::Short48Busy
                    + COMMAND::CRC_CHECK::SET
                    + COMMAND::INDEX_CHECK::SET;
            }
            MMC_RSP_R2 => {
                cmd_val = cmd_val + COMMAND::RESPONSE_TYPE::Long136 + COMMAND::CRC_CHECK::SET;
            }
            MMC_RSP_R3 => {
                cmd_val += COMMAND::RESPONSE_TYPE::Short48;
            }
            _ => {
                cmd_val += COMMAND::RESPONSE_TYPE::Short48;
            }
        }

        if has_data {
            cmd_val += COMMAND::DATA_PRESENT::SET;
        }

        // Send command
        regs.command.write(cmd_val);

        // Wait for command complete
        let timeout = Timeout::from_ms(CMD_TIMEOUT_MS);

        loop {
            let status = regs.int_status.get();

            // Check for errors -- must check saved status BEFORE clearing,
            // because the interrupt status register is write-1-to-clear
            if status & INT_STATUS::ERROR::SET.value != 0 {
                // Clear status after saving it
                regs.int_status.set(status);

                if status & INT_STATUS::CMD_TIMEOUT::SET.value != 0 {
                    log::debug!("SDHCI: CMD{} timeout", cmd);
                    let _ = self.reset_cmd();
                    return Err(SdhciError::CommandTimeout);
                }
                if status & INT_STATUS::CMD_CRC::SET.value != 0 {
                    log::debug!("SDHCI: CMD{} CRC error", cmd);
                    let _ = self.reset_cmd();
                    return Err(SdhciError::CommandCrcError);
                }
                if status & INT_STATUS::CMD_INDEX::SET.value != 0 {
                    log::debug!("SDHCI: CMD{} index error", cmd);
                    let _ = self.reset_cmd();
                    return Err(SdhciError::CommandIndexError);
                }
                if status & INT_STATUS::CMD_END_BIT::SET.value != 0 {
                    log::debug!("SDHCI: CMD{} end bit error", cmd);
                    let _ = self.reset_cmd();
                    return Err(SdhciError::CommandEndBitError);
                }

                log::debug!("SDHCI: CMD{} unknown error: {:#x}", cmd, status);
                let _ = self.reset_cmd();
                return Err(SdhciError::GenericError);
            }

            // Check for command complete
            if regs.int_status.is_set(INT_STATUS::CMD_COMPLETE) {
                break;
            }

            if timeout.is_expired() {
                let _ = self.reset_cmd();
                return Err(SdhciError::CommandTimeout);
            }

            core::hint::spin_loop();
        }

        // Clear command complete status
        regs.int_status.write(INT_STATUS::CMD_COMPLETE::SET);

        // SDHCI strips the CRC/end bit from 136-bit responses and shifts the
        // payload across its response registers. Normalize R2 once so every
        // CSD/CID consumer uses canonical bits 127:0 in MSW-first order.
        let raw_response = [
            regs.response0.get(),
            regs.response1.get(),
            regs.response2.get(),
            regs.response3.get(),
        ];
        Ok(if resp_type == MMC_RSP_R2 {
            logic::normalize_r2(raw_response)
        } else {
            raw_response
        })
    }

    /// Initialize the SD card
    async fn init_card(&mut self) -> Result<(), SdhciError> {
        match self.media {
            SdhciMedia::Sd => self.init_sd_card().await,
            SdhciMedia::Emmc => self.init_emmc().await,
        }
    }

    /// Initialize an SD card
    async fn init_sd_card(&mut self) -> Result<(), SdhciError> {
        // Set identification clock (400 kHz)
        self.set_clock(INIT_CLOCK_HZ)?;

        // Start in 1-bit mode
        self.set_bus_width(1);

        // Small delay for card power-up
        exec::sleep_ms(10).await;

        // CMD0: GO_IDLE_STATE
        log::debug!("SDHCI: Sending CMD0 (GO_IDLE_STATE)");
        let _ = self.send_command(MMC_CMD_GO_IDLE_STATE, 0, MMC_RSP_NONE);

        // Small delay
        exec::sleep_ms(5).await;

        // CMD8: SEND_IF_COND (check for SD 2.0+)
        // Argument: 0x1AA = VHS (2.7-3.6V) + check pattern
        log::debug!("SDHCI: Sending CMD8 (SEND_IF_COND)");
        let sd_v2 = match self.send_command(SD_CMD_SEND_IF_COND, 0x1AA, MMC_RSP_R7) {
            Ok(resp) => {
                // Check that card echoed back the pattern
                if (resp[0] & 0x1FF) == 0x1AA {
                    log::debug!("SDHCI: SD 2.0+ card detected");
                    true
                } else {
                    log::debug!("SDHCI: CMD8 response mismatch: {:#x}", resp[0]);
                    false
                }
            }
            Err(_) => {
                log::debug!("SDHCI: CMD8 failed, assuming SD 1.x");
                false
            }
        };

        // ACMD41: SD_SEND_OP_COND (wait for card ready)
        // Try up to 1 second for card to become ready
        log::debug!("SDHCI: Starting ACMD41 loop");
        let ocr_arg = if sd_v2 {
            OCR_HCS | self.ocr_voltage
        } else {
            self.ocr_voltage
        };

        let timeout = Timeout::from_ms(1000);
        let mut ocr: u32 = 0;

        // Poll once more after the deadline: other controllers may delay
        // this task past it.
        loop {
            // CMD55: APP_CMD (prefix for ACMD), then ACMD41: SD_SEND_OP_COND
            if self.send_command(MMC_CMD_APP_CMD, 0, MMC_RSP_R1).is_ok()
                && let Ok(resp) = self.send_command(SD_CMD_APP_SEND_OP_COND, ocr_arg, MMC_RSP_R3)
            {
                ocr = resp[0];
                if ocr & OCR_BUSY != 0 {
                    log::debug!("SDHCI: Card ready, OCR={:#010x}", ocr);
                    break;
                }
            }
            if timeout.is_expired() {
                break;
            }
            // Card still powering up; let other controllers progress.
            exec::sleep_ms(1).await;
        }

        if ocr & OCR_BUSY == 0 {
            log::error!("SDHCI: Card initialization timeout");
            return Err(SdhciError::CardInitFailed);
        }

        // Check if high capacity card
        self.high_capacity = (ocr & OCR_HCS) != 0;
        log::info!(
            "SDHCI: Card type: {}",
            if self.high_capacity {
                "SDHC/SDXC"
            } else {
                "SDSC"
            }
        );

        // CMD2: ALL_SEND_CID (get card identification)
        log::debug!("SDHCI: Sending CMD2 (ALL_SEND_CID)");
        let cid = self.send_command(MMC_CMD_ALL_SEND_CID, 0, MMC_RSP_R2)?;
        log::debug!(
            "SDHCI: CID: {:08x} {:08x} {:08x} {:08x}",
            cid[0],
            cid[1],
            cid[2],
            cid[3]
        );

        // CMD3: SEND_RELATIVE_ADDR (get RCA)
        log::debug!("SDHCI: Sending CMD3 (SEND_RELATIVE_ADDR)");
        let resp = self.send_command(SD_CMD_SEND_RELATIVE_ADDR, 0, MMC_RSP_R6)?;
        self.rca = (resp[0] >> 16) as u16;
        log::debug!("SDHCI: RCA={:#06x}", self.rca);

        // CMD9: SEND_CSD (get card specific data)
        log::debug!("SDHCI: Sending CMD9 (SEND_CSD)");
        let csd = self.send_command(MMC_CMD_SEND_CSD, (self.rca as u32) << 16, MMC_RSP_R2)?;
        self.parse_csd(&csd)?;

        // CMD7: SELECT_CARD (select the card)
        log::debug!("SDHCI: Sending CMD7 (SELECT_CARD)");
        self.send_command(MMC_CMD_SELECT_CARD, (self.rca as u32) << 16, MMC_RSP_R1B)?;

        // CMD16: SET_BLOCKLEN (set block length to 512 for non-HC cards)
        if !self.high_capacity {
            log::debug!("SDHCI: Sending CMD16 (SET_BLOCKLEN)");
            self.send_command(MMC_CMD_SET_BLOCKLEN, 512, MMC_RSP_R1)?;
        }

        // Switch to 4-bit mode
        log::debug!("SDHCI: Switching to 4-bit mode");
        self.send_command(MMC_CMD_APP_CMD, (self.rca as u32) << 16, MMC_RSP_R1)?;
        self.send_command(SD_CMD_APP_SET_BUS_WIDTH, 2, MMC_RSP_R1)?; // 2 = 4-bit mode
        self.set_bus_width(4);

        // Switch to default speed (25 MHz)
        self.set_clock(DEFAULT_CLOCK_HZ)?;

        // Try to enable high-speed mode if supported. Unsupported cards can
        // continue at default speed, but a failed timing rollback is fatal.
        if self
            .regs()
            .capabilities
            .is_set(CAPABILITIES::SUPPORT_HIGHSPEED)
        {
            match self.try_high_speed() {
                Ok(()) => log::info!("SDHCI: High-speed mode enabled (50 MHz)"),
                Err(SdhciError::NotSupported) => {}
                Err(error) => return Err(error),
            }
        }

        self.card_initialized = true;
        log::info!(
            "SDHCI: Card initialized: {} blocks x {} bytes = {} MB",
            self.num_blocks,
            self.block_size,
            (self.num_blocks * self.block_size as u64) / (1024 * 1024)
        );

        Ok(())
    }

    /// Initialize a non-removable eMMC device.
    async fn init_emmc(&mut self) -> Result<(), SdhciError> {
        const EMMC_RCA: u16 = 1;
        const EXT_CSD_SEC_COUNT: usize = 212;

        self.set_clock(INIT_CLOCK_HZ)?;
        self.set_bus_width(1);

        exec::sleep_ms(10).await;

        log::debug!("SDHCI: eMMC CMD0 (GO_IDLE_STATE)");
        let _ = self.send_command(MMC_CMD_GO_IDLE_STATE, 0, MMC_RSP_NONE);

        log::debug!("SDHCI: eMMC CMD1 (SEND_OP_COND)");
        let timeout = Timeout::from_ms(1000);
        let mut ocr = 0u32;
        let ocr_arg = OCR_HCS | self.ocr_voltage;
        // Poll once more after the deadline: other controllers may delay
        // this task past it.
        loop {
            if let Ok(resp) = self.send_command(MMC_CMD_SEND_OP_COND, ocr_arg, MMC_RSP_R3) {
                ocr = resp[0];
                if ocr & OCR_BUSY != 0 {
                    break;
                }
            }
            if timeout.is_expired() {
                break;
            }
            exec::sleep_ms(1).await;
        }

        if ocr & OCR_BUSY == 0 {
            log::error!("SDHCI: eMMC initialization timeout");
            return Err(SdhciError::CardInitFailed);
        }

        self.high_capacity = (ocr & OCR_HCS) != 0;
        log::debug!("SDHCI: eMMC OCR={:#010x}", ocr);

        log::debug!("SDHCI: eMMC CMD2 (ALL_SEND_CID)");
        let cid = self.send_command(MMC_CMD_ALL_SEND_CID, 0, MMC_RSP_R2)?;
        log::debug!(
            "SDHCI: eMMC CID: {:08x} {:08x} {:08x} {:08x}",
            cid[0],
            cid[1],
            cid[2],
            cid[3]
        );

        self.rca = EMMC_RCA;
        log::debug!("SDHCI: eMMC CMD3 (SET_RELATIVE_ADDR)");
        self.send_command(
            MMC_CMD_SET_RELATIVE_ADDR,
            (self.rca as u32) << 16,
            MMC_RSP_R1,
        )?;

        log::debug!("SDHCI: eMMC CMD9 (SEND_CSD)");
        let csd = self.send_command(MMC_CMD_SEND_CSD, (self.rca as u32) << 16, MMC_RSP_R2)?;
        self.parse_csd(&csd)?;

        log::debug!("SDHCI: eMMC CMD7 (SELECT_CARD)");
        self.send_command(MMC_CMD_SELECT_CARD, (self.rca as u32) << 16, MMC_RSP_R1B)?;

        log::debug!("SDHCI: eMMC CMD16 (SET_BLOCKLEN)");
        self.send_command(MMC_CMD_SET_BLOCKLEN, SD_BLOCK_SIZE, MMC_RSP_R1)?;

        match self.read_data_command(MMC_CMD_SEND_EXT_CSD, 0, 512) {
            Ok(()) => {
                barrier::dma_read();
                let ext_csd = &self.dma_buffer.as_slice()[..512];
                // We never enable the eMMC write cache. If a previous stage
                // left CACHE_CTRL enabled we cannot promise write-through.
                const EXT_CSD_CACHE_CTRL: usize = 33;
                self.read_only |= ext_csd[EXT_CSD_CACHE_CTRL] != 0;
                let sec_count = u32::from_le_bytes([
                    ext_csd[EXT_CSD_SEC_COUNT],
                    ext_csd[EXT_CSD_SEC_COUNT + 1],
                    ext_csd[EXT_CSD_SEC_COUNT + 2],
                    ext_csd[EXT_CSD_SEC_COUNT + 3],
                ]);
                if sec_count != 0 {
                    self.num_blocks = sec_count as u64;
                    self.high_capacity = true;
                } else if self.high_capacity {
                    log::error!("SDHCI: high-capacity eMMC reported zero EXT_CSD sector count");
                    return Err(SdhciError::CardInitFailed);
                }
            }
            Err(e) if self.high_capacity => {
                log::error!("SDHCI: failed to read high-capacity eMMC EXT_CSD: {:?}", e);
                return Err(e);
            }
            Err(e) => {
                self.read_only = true;
                log::warn!("SDHCI: failed to read legacy eMMC EXT_CSD: {:?}", e);
            }
        }

        if self.num_blocks == 0 {
            log::error!("SDHCI: eMMC capacity is zero");
            return Err(SdhciError::CardInitFailed);
        }

        self.set_clock(DEFAULT_CLOCK_HZ)?;

        self.card_initialized = true;
        log::info!(
            "SDHCI: eMMC initialized: {} blocks x {} bytes = {} MB",
            self.num_blocks,
            self.block_size,
            (self.num_blocks * self.block_size as u64) / (1024 * 1024)
        );

        Ok(())
    }

    /// Parse CSD register to get card capacity
    fn parse_csd(&mut self, csd: &[u32; 4]) -> Result<(), SdhciError> {
        log::debug!(
            "SDHCI: Canonical CSD: [{:08x}, {:08x}, {:08x}, {:08x}]",
            csd[0],
            csd[1],
            csd[2],
            csd[3]
        );

        // TMP_WRITE_PROTECT and PERM_WRITE_PROTECT are CSD bits 12 and 13.
        self.read_only = logic::extract_bits(csd, 12, 2) != Some(0);
        let blocks = match self.media {
            SdhciMedia::Sd => logic::parse_sd_csd(csd),
            SdhciMedia::Emmc => logic::parse_mmc_csd(csd),
        }
        .filter(|blocks| *blocks != 0)
        .ok_or(SdhciError::CardInitFailed)?;
        self.num_blocks = blocks;

        log::debug!(
            "SDHCI: CSD capacity={} blocks ({} MB)",
            self.num_blocks,
            self.num_blocks.saturating_mul(512) / (1024 * 1024)
        );
        Ok(())
    }

    /// Try to enable high-speed mode by negotiating with the card via CMD6
    ///
    /// Per SD specification, the host must:
    /// 1. Send CMD6 in check mode to verify the card supports high-speed
    /// 2. Send CMD6 in switch mode to actually switch
    /// 3. Only then enable high-speed on the host controller
    fn try_high_speed(&mut self) -> Result<(), SdhciError> {
        // CMD6 argument: [31] Mode (0=check, 1=switch), [3:0] Access Mode (1=high-speed)
        const CMD6_CHECK_HIGH_SPEED: u32 = 0x00FF_FFF1; // Check mode, function group 1 = HS
        const CMD6_SWITCH_DEFAULT_SPEED: u32 = 0x80FF_FFF0;
        const CMD6_SWITCH_HIGH_SPEED: u32 = 0x80FF_FFF1; // Switch mode, function group 1 = HS

        // CMD6 returns 64 bytes (512 bits) of status data. We use the DMA
        // buffer to receive it. Check mode first to see if the card supports
        // high-speed.
        let status = self.cmd6_transfer(CMD6_CHECK_HIGH_SPEED)?;

        // In check mode byte 13 is the function-group-1 support bitmap.
        if !logic::cmd6_supports_high_speed(&status) {
            log::debug!("SDHCI: Card does not advertise high-speed support");
            return Err(SdhciError::NotSupported);
        }

        // Now send CMD6 in switch mode to actually enable high-speed on the card
        let status = self.cmd6_transfer(CMD6_SWITCH_HIGH_SPEED)?;

        // In switch mode byte 16 reports the selected group-1 function.
        let selected_function = logic::cmd6_selected_function(&status);
        if selected_function != 1 {
            log::warn!(
                "SDHCI: High-speed switch failed (function={})",
                selected_function
            );
            return Err(SdhciError::GenericError);
        }

        // Card is now in high-speed mode — enable it on the host controller
        let regs = self.regs();
        regs.host_control.modify(HOST_CONTROL::HIGH_SPEED::SET);

        // Set 50 MHz clock. If the host cannot establish it, restore both the
        // card and host to default-speed timing before reporting the optional
        // high-speed negotiation as unsupported.
        if let Err(error) = self.set_clock(HIGH_SPEED_CLOCK_HZ) {
            let clock_restored = self.set_clock(DEFAULT_CLOCK_HZ).is_ok();
            let card_restored = clock_restored
                && self
                    .cmd6_transfer(CMD6_SWITCH_DEFAULT_SPEED)
                    .is_ok_and(|status| logic::cmd6_selected_function(&status) == 0);
            if clock_restored && card_restored {
                self.regs()
                    .host_control
                    .modify(HOST_CONTROL::HIGH_SPEED::CLEAR);
                log::warn!("SDHCI: High-speed clock failed; restored default-speed mode");
                return Err(SdhciError::NotSupported);
            }
            log::error!(
                "SDHCI: Failed to restore default-speed mode after: {:?}",
                error
            );
            // The card timing mode is now unknown. Stop its clock and reset the
            // host before propagating a fatal initialization failure.
            let clock_stopped = self.set_clock(0).is_ok();
            let host_reset = self.reset_all().is_ok();
            self.card_initialized = false;
            self.regs()
                .host_control
                .modify(HOST_CONTROL::HIGH_SPEED::CLEAR);
            return if clock_stopped && host_reset {
                Err(error)
            } else {
                Err(SdhciError::RecoveryFailed)
            };
        }

        Ok(())
    }

    /// Send CMD6 (SWITCH_FUNC) and receive 64 bytes of status data via SDMA
    fn cmd6_transfer(&mut self, arg: u32) -> Result<[u8; 64], SdhciError> {
        self.read_data_command(SD_CMD_SWITCH_FUNC, arg, 64)?;
        self.dma_buffer.as_slice()[..64]
            .try_into()
            .map_err(|_| SdhciError::DmaError)
    }

    fn recover_failed_dma(&mut self, reset_cmd: bool) {
        let cmd_ok = !reset_cmd || self.reset_cmd().is_ok();
        let data_ok = self.reset_data().is_ok();
        if !cmd_ok || !data_ok {
            log::error!(
                "SDHCI: post-DMA reset failed (cmd_ok={}, data_ok={}); quarantining controller",
                cmd_ok,
                data_ok
            );
            self.dma_quarantined = true;
        }
    }

    /// Send a single-block read-data command into the DMA buffer.
    fn read_data_command(&mut self, cmd: u8, arg: u32, block_size: u16) -> Result<(), SdhciError> {
        self.wait_inhibit(true)?;

        if self.dma_quarantined {
            return Err(SdhciError::DmaError);
        }
        {
            let regs = self.regs();

            regs.int_status.set(0xFFFFFFFF);

            // SDMA address — use existing page-aligned DMA buffer
            let dma_addr = self.dma_buffer.dma_address();
            self.dma_buffer
                .sync_for_device(0..self.dma_buffer.len(), DmaDirection::FromDevice)
                .map_err(|_| SdhciError::DmaError)?;
            regs.sdma_addr.set(dma_addr as u32);

            regs.block_size
                .write(BLOCK_SIZE::BLOCK_SIZE.val(block_size) + BLOCK_SIZE::SDMA_BOUNDARY.val(0));
            regs.block_count.set(1);

            // Transfer mode: DMA, read, single block
            regs.transfer_mode.write(
                TRANSFER_MODE::DMA_ENABLE::SET
                    + TRANSFER_MODE::DATA_DIRECTION::SET
                    + TRANSFER_MODE::BLOCK_COUNT_ENABLE::SET,
            );

            regs.argument.set(arg);

            let cmd_val = COMMAND::CMD_INDEX.val(cmd as u16)
                + COMMAND::RESPONSE_TYPE::Short48
                + COMMAND::CRC_CHECK::SET
                + COMMAND::INDEX_CHECK::SET
                + COMMAND::DATA_PRESENT::SET;

            barrier::mmio_write();
            regs.command.write(cmd_val);
        }

        // Wait for transfer complete
        let timeout = Timeout::from_ms(CMD_TIMEOUT_MS);
        loop {
            let regs = self.regs();
            let status = regs.int_status.get();

            if status & INT_STATUS::ERROR::SET.value != 0 {
                regs.int_status.set(status);
                self.recover_failed_dma(true);
                return Err(SdhciError::GenericError);
            }

            if status & INT_STATUS::TRANSFER_COMPLETE::SET.value != 0 {
                regs.int_status
                    .write(INT_STATUS::TRANSFER_COMPLETE::SET + INT_STATUS::CMD_COMPLETE::SET);
                break;
            }

            if timeout.is_expired() {
                self.recover_failed_dma(true);
                return Err(SdhciError::CommandTimeout);
            }

            core::hint::spin_loop();
        }

        self.dma_buffer
            .sync_for_cpu(0..self.dma_buffer.len(), DmaDirection::FromDevice)
            .map_err(|_| SdhciError::DmaError)?;
        barrier::dma_read();

        Ok(())
    }

    /// Read sectors from the card using SDMA
    pub fn read_sectors(
        &mut self,
        start_lba: u64,
        count: u32,
        buffer: &mut [u8],
    ) -> Result<(), SdhciError> {
        self.transfer(start_lba, count, Transfer::Read(buffer))
    }

    pub(super) fn read_only(&self) -> bool {
        self.read_only
            || (self.media == SdhciMedia::Sd
                && !self
                    .regs()
                    .present_state
                    .is_set(PRESENT_STATE::WRITE_PROTECT))
    }

    pub(super) fn transfer(
        &mut self,
        start_lba: u64,
        count: u32,
        buffer: Transfer<'_>,
    ) -> Result<(), SdhciError> {
        if self.shutdown_state != ShutdownState::Active
            || !self.card_initialized
            || self.dma_quarantined
        {
            return Err(if self.dma_quarantined {
                SdhciError::DmaError
            } else {
                SdhciError::NotInitialized
            });
        }

        if self.use_card_detect && !self.detect_card() {
            return Err(SdhciError::NoCard);
        }
        if buffer.is_write() && self.read_only() {
            return Err(SdhciError::WriteProtected);
        }
        if count == 0
            || start_lba
                .checked_add(u64::from(count))
                .is_none_or(|end| end > self.num_blocks)
        {
            return Err(SdhciError::InvalidParameter);
        }

        let transfer_size = (count as usize)
            .checked_mul(SD_BLOCK_SIZE as usize)
            .ok_or(SdhciError::InvalidParameter)?;
        if buffer.len() != transfer_size {
            return Err(SdhciError::InvalidParameter);
        }

        let limit = self.dma_buffer.len() as u32 / SD_BLOCK_SIZE;
        buffer.chunks(
            start_lba,
            SD_BLOCK_SIZE as usize,
            limit,
            |lba, blocks, chunk| self.transfer_chunk(lba, blocks, chunk),
        )
    }

    fn recover_transfer(&mut self, reset_cmd: bool) {
        self.recover_failed_dma(reset_cmd);
        if !self.dma_quarantined {
            // A rejected command never started a transfer. Auto CMD12 may
            // also have stopped one already. Only stop an active data phase.
            self.card_initialized = self.restore_transfer_state().is_ok();
        }
    }

    fn card_status(&mut self) -> Result<LocalRegisterCopy<u32, R1::Register>, SdhciError> {
        let response =
            self.send_command(MMC_CMD_SEND_STATUS, u32::from(self.rca) << 16, MMC_RSP_R1)?;
        Ok(LocalRegisterCopy::new(response[0]))
    }

    fn restore_transfer_state(&mut self) -> Result<(), SdhciError> {
        let status = self.card_status()?;
        if status.matches_all(R1::CURRENT_STATE::Sending)
            || status.matches_all(R1::CURRENT_STATE::Receiving)
        {
            self.send_command(MMC_CMD_STOP_TRANSMISSION, 0, MMC_RSP_R1B)?;
        }
        // The original operation has already failed. Only readiness matters.
        self.wait_for_transfer_state(|_| {})
    }

    fn wait_for_transfer_state(&mut self, mut observe: impl FnMut(u32)) -> Result<(), SdhciError> {
        let timeout = Timeout::from_ms(DATA_TIMEOUT_MS);
        loop {
            let status = self.card_status()?;
            observe(status.get());
            if status.matches_all(R1::CURRENT_STATE::Transfer) && status.is_set(R1::READY_FOR_DATA)
            {
                return Ok(());
            }
            if timeout.is_expired() {
                return Err(SdhciError::DataTimeout);
            }
            core::hint::spin_loop();
        }
    }

    fn transfer_chunk(
        &mut self,
        start_lba: u64,
        count: u32,
        buffer: Transfer<'_>,
    ) -> Result<(), SdhciError> {
        let address_unit = if self.high_capacity { 1 } else { SD_BLOCK_SIZE };
        let arg = u32::try_from(start_lba)
            .ok()
            .and_then(|lba| lba.checked_mul(address_unit))
            .ok_or(SdhciError::InvalidParameter)?;
        let write = buffer.is_write();

        // Wait for data inhibit to clear
        self.wait_inhibit(true)?;

        buffer
            .prepare(&mut self.dma_buffer)
            .map_err(|_| SdhciError::DmaError)?;
        {
            let regs = self.regs();

            // Clear all pending interrupts
            regs.int_status.set(0xFFFFFFFF);

            regs.sdma_addr.set(self.dma_buffer.dma_address() as u32);

            // Set block size with SDMA boundary (512KB)
            regs.block_size.write(
                BLOCK_SIZE::BLOCK_SIZE.val(SD_BLOCK_SIZE as u16)
                    + BLOCK_SIZE::SDMA_BOUNDARY.val(SDHCI_DEFAULT_BOUNDARY_ARG),
            );

            // Set block count
            regs.block_count.set(count as u16);

            let mut mode = TRANSFER_MODE::DMA_ENABLE::SET
                + if write {
                    TRANSFER_MODE::DATA_DIRECTION::Write
                } else {
                    TRANSFER_MODE::DATA_DIRECTION::Read
                }
                + TRANSFER_MODE::BLOCK_COUNT_ENABLE::SET;

            if count > 1 {
                mode = mode + TRANSFER_MODE::MULTI_BLOCK::SET + TRANSFER_MODE::AUTO_CMD12::SET;
            }
            regs.transfer_mode.write(mode);

            regs.argument.set(arg);
            let cmd = match (write, count) {
                (false, 1) => MMC_CMD_READ_SINGLE_BLOCK,
                (false, _) => MMC_CMD_READ_MULTIPLE_BLOCK,
                (true, 1) => MMC_CMD_WRITE_BLOCK,
                (true, _) => MMC_CMD_WRITE_MULTIPLE_BLOCK,
            };

            let cmd_val = COMMAND::CMD_INDEX.val(cmd as u16)
                + COMMAND::RESPONSE_TYPE::Short48
                + COMMAND::CRC_CHECK::SET
                + COMMAND::INDEX_CHECK::SET
                + COMMAND::DATA_PRESENT::SET;

            barrier::mmio_write();
            regs.command.write(cmd_val);
        }

        // Wait for command complete
        let timeout = Timeout::from_ms(CMD_TIMEOUT_MS);
        loop {
            // Read status once to avoid TOCTOU races with hardware
            let (has_error, error_status, is_complete, is_timeout) = {
                let regs = self.regs();
                let status = regs.int_status.get();
                let has_error = status & INT_STATUS::ERROR::SET.value != 0;
                let is_complete = status & INT_STATUS::CMD_COMPLETE::SET.value != 0;

                if has_error {
                    regs.int_status.set(status);
                }
                if is_complete {
                    regs.int_status.write(INT_STATUS::CMD_COMPLETE::SET);
                }

                (has_error, status, is_complete, timeout.is_expired())
            };

            if has_error {
                log::error!("SDHCI: Transfer command error: {:#x}", error_status);
                self.recover_transfer(true);
                return Err(SdhciError::GenericError);
            }

            if is_complete {
                if write
                    && let Err(error) =
                        Self::check_write_status(self.regs().response0.get(), WriteResponse::Normal)
                {
                    self.recover_transfer(true);
                    return Err(error);
                }
                break;
            }

            if is_timeout {
                self.recover_transfer(true);
                return Err(SdhciError::CommandTimeout);
            }

            core::hint::spin_loop();
        }

        // Wait for data transfer complete
        let timeout = Timeout::from_ms(DATA_TIMEOUT_MS);
        loop {
            // Check status in a scoped borrow
            enum DataResult {
                Continue,
                Complete,
                Error {
                    status: u32,
                    is_timeout: bool,
                    is_crc: bool,
                    is_end_bit: bool,
                    is_adma: bool,
                },
                Timeout,
            }

            let result = {
                let regs = self.regs();
                let status = regs.int_status.get();

                if status & INT_STATUS::ERROR::SET.value != 0 {
                    // Clear status after saving -- check saved value, not register
                    regs.int_status.set(status);
                    DataResult::Error {
                        status,
                        is_timeout: status & INT_STATUS::DATA_TIMEOUT::SET.value != 0,
                        is_crc: status & INT_STATUS::DATA_CRC::SET.value != 0,
                        is_end_bit: status & INT_STATUS::DATA_END_BIT::SET.value != 0,
                        is_adma: status & INT_STATUS::ADMA::SET.value != 0,
                    }
                } else if status & INT_STATUS::TRANSFER_COMPLETE::SET.value != 0 {
                    // Per SDHCI v2.0/v3.0 §3.7.2.2 steps 10-14, Transfer Complete
                    // takes precedence over DMA Interrupt when both are set:
                    // clear both bits and finish without restarting SDMA.
                    regs.int_status
                        .write(INT_STATUS::TRANSFER_COMPLETE::SET + INT_STATUS::DMA_INT::SET);
                    DataResult::Complete
                } else if status & INT_STATUS::DMA_INT::SET.value != 0 {
                    // For SDMA, clear DMA_INT before rewriting SDMA_ADDR to resume
                    // at the next buffer boundary without racing a subsequent IRQ.
                    regs.int_status.write(INT_STATUS::DMA_INT::SET);
                    let current_addr = regs.sdma_addr.get();
                    regs.sdma_addr.set(current_addr);
                    DataResult::Continue
                } else if timeout.is_expired() {
                    DataResult::Timeout
                } else {
                    DataResult::Continue
                }
            };

            match result {
                DataResult::Continue => {
                    core::hint::spin_loop();
                }
                DataResult::Complete => break,
                DataResult::Error {
                    status,
                    is_timeout,
                    is_crc,
                    is_end_bit,
                    is_adma,
                } => {
                    log::error!("SDHCI: Data transfer error: {:#x}", status);
                    self.recover_transfer(false);

                    if is_timeout {
                        return Err(SdhciError::DataTimeout);
                    }
                    if is_crc {
                        return Err(SdhciError::DataCrcError);
                    }
                    if is_end_bit {
                        return Err(SdhciError::DataEndBitError);
                    }
                    if is_adma {
                        return Err(SdhciError::DmaError);
                    }
                    return Err(SdhciError::GenericError);
                }
                DataResult::Timeout => {
                    self.recover_transfer(false);
                    return Err(SdhciError::DataTimeout);
                }
            }
        }

        buffer
            .complete(&self.dma_buffer)
            .map_err(|_| SdhciError::DmaError)?;
        if write {
            // Auto CMD12 returns R1 in RESP3. An error reported there can
            // clear before the next SEND_STATUS, so check both responses.
            let response =
                if count > 1 && start_lba.checked_add(u64::from(count)) == Some(self.num_blocks) {
                    WriteResponse::StopAtCapacity
                } else {
                    WriteResponse::Normal
                };
            let mut result = if count > 1 {
                Self::check_write_status(self.regs().response3.get(), response)
            } else {
                Ok(())
            };
            // Keep the first error but finish programming before another I/O.
            let ready = self.wait_for_transfer_state(|raw| {
                result = result.and(Self::check_write_status(raw, response));
            });
            return result.and(ready);
        }
        Ok(())
    }

    fn check_write_status(raw: u32, response: WriteResponse) -> Result<(), SdhciError> {
        let status = LocalRegisterCopy::new(raw);
        if status.is_set(R1::WP_VIOLATION) || status.is_set(R1::CARD_IS_LOCKED) {
            return Err(SdhciError::WriteProtected);
        }
        // R1 reports some errors one command late. Fail the write rather
        // than acknowledging data after a rejected command or CRC error.
        if response == WriteResponse::Normal && status.is_set(R1::OUT_OF_RANGE) {
            return Err(SdhciError::GenericError);
        }
        if [
            R1::ADDRESS_ERROR,
            R1::BLOCK_LEN_ERROR,
            R1::ERASE_SEQ_ERROR,
            R1::ERASE_PARAM,
            R1::LOCK_UNLOCK_FAILED,
            R1::COM_CRC_ERROR,
            R1::ILLEGAL_COMMAND,
            R1::CARD_ECC_FAILED,
            R1::CC_ERROR,
            R1::ERROR,
            R1::CSD_OVERWRITE,
            R1::WP_ERASE_SKIP,
            R1::ERASE_RESET,
        ]
        .into_iter()
        .any(|field| status.is_set(field))
        {
            return Err(SdhciError::GenericError);
        }
        Ok(())
    }

    /// Get the number of blocks on the card
    pub fn num_blocks(&self) -> u64 {
        self.num_blocks
    }

    /// Get the block size
    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    /// Check if card is present and initialized
    pub fn is_ready(&self) -> bool {
        self.shutdown_state == ShutdownState::Active
            && self.card_present
            && self.card_initialized
            && !self.dma_quarantined
    }

    /// Get the PCI address of this controller, if it has one.
    pub fn pci_address(&self) -> Option<PciAddress> {
        match self.identity {
            SdhciIdentity::Pci(address) => Some(address),
            SdhciIdentity::Mmio { .. } => None,
        }
    }

    /// Get this controller's origin.
    pub fn identity(&self) -> SdhciIdentity {
        self.identity
    }

    /// Return whether this controller's media is removable.
    pub fn removable(&self) -> bool {
        self.removable
    }

    /// Explicitly disable controller interrupts, DMA enable bits, clocks, and bus power.
    fn disable_controller_io(&self) {
        let regs = self.regs();
        regs.signal_enable.set(0);
        regs.int_enable.set(0);
        regs.int_status.set(0xFFFF_FFFF);
        regs.transfer_mode.modify(TRANSFER_MODE::DMA_ENABLE::CLEAR);
        regs.host_control.modify(HOST_CONTROL::DMA_SELECT::SDMA);
        regs.clock_control.set(0);
        regs.power_control.set(0);
    }

    /// Quiesce the controller for OS handoff (idempotent).
    ///
    /// Disables interrupt signals and status enables, clears host DMA enable
    /// bits, stops the SD/internal clocks and bus power, and resets the
    /// controller so no command or DMA can remain active after
    /// `ExitBootServices`. If `RESET_ALL` times out, the containment writes
    /// are re-applied and `ShutdownState::ResetFailed` is recorded so no
    /// further I/O is attempted and callers can report incomplete quiesce.
    fn shutdown(&mut self) -> Result<(), SdhciError> {
        match self.shutdown_state {
            ShutdownState::Quiesced => return Ok(()),
            ShutdownState::ResetFailed => return Err(SdhciError::ResetFailed),
            ShutdownState::Active => {}
        }

        self.disable_controller_io();

        self.card_initialized = false;
        match self.reset_all() {
            Ok(()) => {
                self.shutdown_state = ShutdownState::Quiesced;
                Ok(())
            }
            Err(error) => {
                // Re-apply explicit containment writes after a failed reset so
                // interrupts, clocks, bus power, and DMA enable remain disabled.
                self.disable_controller_io();
                self.shutdown_state = ShutdownState::ResetFailed;
                let regs = self.regs();
                log::error!(
                    "SDHCI {:?}: handoff quiesce failed during RESET_ALL ({:?}; interrupts/clocks/power/DMA disabled; SW_RST={:#x} PRESENT={:#x} XFER={:#x} CLK={:#x} PWR={:#x})",
                    self.identity,
                    error,
                    regs.software_reset.get(),
                    regs.present_state.get(),
                    regs.transfer_mode.get(),
                    regs.clock_control.get(),
                    regs.power_control.get(),
                );
                Err(error)
            }
        }
    }
}

// ============================================================================
// Global Controller Management
// ============================================================================

/// Registry of initialized SDHCI controllers
static SDHCI_CONTROLLERS: super::ControllerRegistry<SdhciController> =
    super::ControllerRegistry::new("SDHCI");

/// Initialize a single SDHCI controller from a PCI device
///
/// Called by the PCI driver model when an SDHCI device is discovered.
///
/// # Arguments
/// * `dev` - The PCI device to initialize as an SDHCI controller
// Failures are logged at the error site; callers only branch on success.
#[allow(clippy::result_unit_err)]
pub fn init_device(dev: &pci::PciDevice) -> Result<(), ()> {
    exec::block_on(init_controller(dev)).and_then(|c| register_controller(dev.address, c))
}

/// Bring up an SDHCI controller and its card without publishing it.
// Failures are logged at the error site; callers only branch on success.
#[allow(clippy::result_unit_err)]
pub async fn init_controller(dev: &pci::PciDevice) -> Result<SdhciController, ()> {
    log::info!(
        "Initializing SDHCI controller at {}: {:04x}:{:04x}",
        dev.address,
        dev.vendor_id,
        dev.device_id
    );

    SdhciController::new(dev).await.map_err(|e| {
        log::error!(
            "Failed to initialize SDHCI controller at {}: {:?}",
            dev.address,
            e
        );
    })
}

/// Publish a controller from [`init_controller`] for block I/O.
// Failures are logged at the error site; callers only branch on success.
#[allow(clippy::result_unit_err)]
pub fn register_controller(address: PciAddress, controller: SdhciController) -> Result<(), ()> {
    SDHCI_CONTROLLERS
        .register(controller, SdhciController::discard_unregistered)
        .map_err(|e| log::error!("SDHCI: not registering controller at {}: {}", address, e))?;
    log::info!("SDHCI controller at {} initialized", address);
    Ok(())
}

/// ACPI identifiers of AMD eMMC controllers.
pub const EMMC_IDS: &[&str] = &["AMDI0040", "AMDI0041"];

/// Initialize a platform-described MMIO eMMC controller.
pub fn bind_emmc(device: crate::platform::MmioPeripheral) {
    if device.base == 0 || device.size < core::mem::size_of::<SdhciRegisters>() as u64 {
        log::warn!("SDHCI {:?}: invalid MMIO window", device.ids);
        return;
    }
    log::info!(
        "Initializing MMIO SDHCI controller {:?} at {:#x}+{:#x}",
        device.ids,
        device.base,
        device.size,
    );
    let controller = match exec::block_on(SdhciController::new_mmio(
        device.base,
        SdhciIdentity::Mmio { base: device.base },
        SdhciMedia::Emmc,
        false,
        false,
    )) {
        Ok(controller) => controller,
        Err(e) => {
            log::error!("Failed to initialize MMIO SDHCI controller: {:?}", e);
            return;
        }
    };
    match SDHCI_CONTROLLERS.register(controller, SdhciController::discard_unregistered) {
        Ok(()) => log::info!("MMIO SDHCI controller initialized"),
        Err(e) => log::error!("SDHCI: not registering MMIO controller: {}", e),
    }
}

/// Quiesce SDHCI controllers matching `predicate` for OS handoff.
fn shutdown_matching(
    mut predicate: impl FnMut(&SdhciController) -> bool,
) -> Result<(), SdhciError> {
    let mut total = 0usize;
    let mut quiesced = 0usize;
    let mut first_error = None;

    SDHCI_CONTROLLERS.for_each_mut(|controller| {
        if !predicate(controller) {
            return;
        }
        total += 1;
        match controller.shutdown() {
            Ok(()) => quiesced += 1,
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    });

    if let Some(error) = first_error {
        log::error!(
            "SDHCI: {}/{} controllers quiesced for OS handoff ({} failed)",
            quiesced,
            total,
            total - quiesced,
        );
        return Err(error);
    }

    if total > 0 {
        log::info!("SDHCI: {} controllers quiesced for OS handoff", quiesced);
    }

    Ok(())
}

/// Quiesce PCI-bound SDHCI controllers for OS handoff.
pub(crate) fn shutdown_pci() -> Result<(), SdhciError> {
    shutdown_matching(|c| matches!(c.identity, SdhciIdentity::Pci(_)))
}

/// Quiesce platform MMIO-bound SDHCI/eMMC controllers for OS handoff.
pub(crate) fn shutdown_mmio() -> Result<(), SdhciError> {
    shutdown_matching(|c| matches!(c.identity, SdhciIdentity::Mmio { .. }))
}

/// Shutdown all SDHCI controllers.
///
/// Called during ExitBootServices to quiesce clocks, bus power, interrupts,
/// and DMA before OS handoff.
pub fn shutdown() {
    let _ = shutdown_matching(|_| true);
}

/// Initialize SDHCI controllers (legacy entry point)
///
/// Scans PCI bus for SDHCI controllers and initializes each one.
/// Prefer using `init_device()` via the PCI driver model instead.
pub fn init() {
    log::info!("Initializing SDHCI controllers...");

    let sdhci_devices = pci::find_sdhci_controllers();

    if sdhci_devices.is_empty() {
        log::info!("No SDHCI controllers found");
        return;
    }

    for dev in sdhci_devices.iter() {
        let _ = init_device(dev);
    }

    log::info!(
        "SDHCI initialization complete: {} controllers",
        SDHCI_CONTROLLERS.count()
    );
}

/// Access one SDHCI controller while retaining exclusive registry ownership.
pub fn with_controller<R>(index: usize, f: impl FnOnce(&mut SdhciController) -> R) -> Option<R> {
    SDHCI_CONTROLLERS.with_mut(index, f)
}

/// Get the number of initialized SDHCI controllers
pub fn controller_count() -> usize {
    SDHCI_CONTROLLERS.count()
}
