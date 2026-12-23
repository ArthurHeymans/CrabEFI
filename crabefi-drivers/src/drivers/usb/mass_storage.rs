//! USB Mass Storage Class driver (Bulk-Only Transport)
//!
//! This module implements the USB Mass Storage Class Bulk-Only Transport (BBB)
//! protocol with SCSI command set for reading and writing USB drives.
//!
//! This driver works with any USB host controller that implements the
//! `UsbController` trait (xHCI, EHCI, OHCI, UHCI).

use super::controller::{UsbController, UsbError};
use super::port::{self, Pipe};
use crate::cell::Local;
use crate::time;
use core::num::NonZeroU64;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// SCSI Commands
mod scsi_cmd {
    pub const TEST_UNIT_READY: u8 = 0x00;
    pub const INQUIRY: u8 = 0x12;
    pub const REQUEST_SENSE: u8 = 0x03;
    pub const MODE_SENSE_6: u8 = 0x1a;
    pub const MODE_SENSE_10: u8 = 0x5a;
    pub const READ_CAPACITY_10: u8 = 0x25;
    pub const READ_10: u8 = 0x28;
    pub const WRITE_10: u8 = 0x2A;
    pub const SYNCHRONIZE_CACHE_10: u8 = 0x35;
    pub const READ_16: u8 = 0x88;
    pub const WRITE_16: u8 = 0x8A;
    pub const READ_CAPACITY_16: u8 = 0x9E;
}

/// Command Block Wrapper (CBW) - 31 bytes
#[repr(C, packed)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Default)]
pub struct CommandBlockWrapper {
    /// Signature (0x43425355 = "USBC")
    pub signature: u32,
    /// Tag (echoed in CSW)
    pub tag: u32,
    /// Data Transfer Length
    pub data_transfer_length: u32,
    /// Flags (bit 7: direction - 0=OUT, 1=IN)
    pub flags: u8,
    /// LUN (bits 0-3)
    pub lun: u8,
    /// Command Block Length (1-16)
    pub cb_length: u8,
    /// Command Block (SCSI CDB)
    pub cb: [u8; 16],
}

/// Command Status Wrapper (CSW) - 13 bytes
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Default)]
pub struct CommandStatusWrapper {
    /// Signature (0x53425355 = "USBS")
    pub signature: u32,
    /// Tag (same as CBW)
    pub tag: u32,
    /// Data Residue
    pub data_residue: u32,
    /// Status (0=passed, 1=failed, 2=phase error)
    pub status: u8,
}

/// CBW Signature
const CBW_SIGNATURE: u32 = 0x43425355;
/// CSW Signature
const CSW_SIGNATURE: u32 = 0x53425355;

/// CSW Status values
mod csw_status {
    pub const PASSED: u8 = 0;
    pub const FAILED: u8 = 1;
    pub const PHASE_ERROR: u8 = 2;
}

/// SCSI Inquiry Response
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Default)]
pub struct InquiryResponse {
    /// Peripheral device type (bits 0-4), qualifier (bits 5-7)
    pub peripheral: u8,
    /// RMB (bit 7)
    pub rmb: u8,
    /// Version
    pub version: u8,
    /// Response data format (bits 0-3), HiSup (bit 4), NormACA (bit 5)
    pub format: u8,
    /// Additional length
    pub additional_length: u8,
    /// SCCS, ACC, TPGS, 3PC, Reserved, Protect
    pub flags1: u8,
    /// Reserved, EncServ, VS, MultiP, MChngr, Reserved, Addr16
    pub flags2: u8,
    /// Reserved, WBus16, Sync, Linked, Reserved, CmdQue, VS
    pub flags3: u8,
    /// Vendor ID (8 bytes)
    pub vendor: [u8; 8],
    /// Product ID (16 bytes)
    pub product: [u8; 16],
    /// Product Revision (4 bytes)
    pub revision: [u8; 4],
}

/// Read Capacity 10 Response
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Default)]
pub struct ReadCapacity10Response {
    /// Last Logical Block Address (big-endian)
    pub last_lba: u32,
    /// Block Length (big-endian)
    pub block_length: u32,
}

/// Start of a Read Capacity 16 Response
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct ReadCapacity16Response {
    /// Last Logical Block Address (big-endian)
    last_lba: u64,
    /// Block Length (big-endian)
    block_length: u32,
}

/// USB Mass Storage Device
pub struct UsbMassStorage {
    /// Device address (slot ID for xHCI, device address for EHCI/OHCI/UHCI)
    device_addr: u8,
    /// Bulk IN endpoint number
    bulk_in: u8,
    /// Bulk OUT endpoint number
    bulk_out: u8,
    /// Maximum packet size (USB endpoint hardware property)
    #[expect(
        dead_code,
        reason = "endpoint descriptor shadow kept for re-enumeration"
    )]
    max_packet: u16,
    /// USB interface number for BOT reset recovery
    interface_number: u8,
    /// LUN
    lun: u8,
    /// Command tag counter
    tag: u32,
    /// Number of blocks
    pub num_blocks: u64,
    /// Block size
    pub block_size: u32,
    /// Write protection reported by MODE SENSE (unknown means read-only).
    pub read_only: bool,
    /// Writes may have reached the device, including failed/torn transfers.
    /// Retained across per-operation Disk wrappers and protection changes.
    writes_pending: bool,
    /// Reused bounded OUT buffer: controller APIs require mutable DMA memory.
    write_buffer: alloc::vec::Vec<u8>,
    /// Vendor string
    pub vendor: [u8; 8],
    /// Product string
    pub product: [u8; 16],
}

/// Length of a SECURITY PROTOCOL IN or OUT command.
#[derive(Debug, PartialEq, Eq)]
struct SecurityLength {
    /// CDB byte 4: whether `field` counts 512-byte blocks.
    inc_512: u8,
    field: u32,
    /// Bytes that go over the bus.
    bytes: usize,
}

impl SecurityLength {
    /// Drives refuse the TCG protocols 1 and 2 unless the length is in blocks
    /// (TCG SIIS 1.07, tables 7 and 8). The others take bytes.
    fn new(protocol_id: u8, len: usize) -> Result<Self, MassStorageError> {
        let in_blocks = matches!(protocol_id, 1 | 2);
        let (inc_512, unit) = if in_blocks { (0x80, 512) } else { (0, 1) };
        let units = len.div_ceil(unit);
        let field = u32::try_from(units).map_err(|_| MassStorageError::InvalidParameter)?;
        if in_blocks && field == 0 {
            return Err(MassStorageError::InvalidParameter);
        }
        Ok(Self {
            inc_512,
            field,
            bytes: units * unit,
        })
    }
}

/// Mass Storage Error
#[derive(Debug)]
pub enum MassStorageError {
    /// USB transfer error
    Usb(UsbError),
    /// Invalid CSW
    InvalidCsw,
    /// A fixed-length command transferred fewer bytes than requested.
    ShortTransfer,
    /// Command failed
    CommandFailed,
    /// Phase error
    PhaseError,
    /// Device not ready
    NotReady,
    /// Invalid parameter
    InvalidParameter,
    WriteProtected,
    OutOfResources,
}

impl From<UsbError> for MassStorageError {
    fn from(e: UsbError) -> Self {
        MassStorageError::Usb(e)
    }
}

#[derive(Clone, Copy)]
struct ScsiTransfer {
    transferred: usize,
    residue: u32,
}

/// Build a READ(10)/WRITE(10) CDB.
fn rw_10_cdb(opcode: u8, lba: u32, count: u16) -> [u8; 10] {
    let [l0, l1, l2, l3] = lba.to_be_bytes();
    let [c0, c1] = count.to_be_bytes();
    [opcode, 0, l0, l1, l2, l3, 0, c0, c1, 0]
}

/// Build a READ(16)/WRITE(16) CDB.
fn rw_16_cdb(opcode: u8, lba: u64, count: u32) -> [u8; 16] {
    let [l0, l1, l2, l3, l4, l5, l6, l7] = lba.to_be_bytes();
    let [c0, c1, c2, c3] = count.to_be_bytes();
    [
        opcode, 0, l0, l1, l2, l3, l4, l5, l6, l7, c0, c1, c2, c3, 0, 0,
    ]
}

const SYNCHRONIZE_CACHE: [u8; 10] = [scsi_cmd::SYNCHRONIZE_CACHE_10, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Both callers use the same BOT sequence. A published disk has a synchronous
/// EFI interface; discovery instead takes a fresh controller borrow for each
/// transfer, and consumes at most one USB transfer budget per idle poll.
enum Transport<'a> {
    Foreground(&'a mut dyn UsbController),
    Discovery { controller: usize, startup: bool },
}

impl Transport<'_> {
    async fn operation<T>(
        &mut self,
        f: impl FnOnce(&mut dyn UsbController) -> Result<T, UsbError>,
    ) -> Result<T, UsbError> {
        match self {
            Self::Foreground(controller) => f(*controller),
            Self::Discovery {
                controller,
                startup,
            } => {
                port::transfer().await;
                let result =
                    super::with_controller(*controller, f).ok_or(UsbError::Disconnected)?;
                if *startup && result.is_ok() {
                    port::note_startup_progress();
                }
                result
            }
        }
    }

    async fn pause(&self, ms: u64) {
        match self {
            Self::Foreground(_) => time::delay_ms(ms),
            Self::Discovery { .. } => crate::exec::sleep_ms(ms).await,
        }
    }
}

// Foreground transports never return Pending, including during BOT recovery.
// Do not start a nested busy-poll executor from a protocol callback.
fn synchronous<T>(future: impl core::future::Future<Output = T>) -> T {
    let mut future = core::pin::pin!(future);
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    match future.as_mut().poll(&mut cx) {
        core::task::Poll::Ready(value) => value,
        core::task::Poll::Pending => unreachable!("foreground BOT operations are synchronous"),
    }
}

impl UsbMassStorage {
    /// Create a new USB mass storage device from any USB controller
    ///
    /// # Arguments
    /// * `controller` - Any USB controller implementing the UsbController trait
    /// * `device_addr` - Device address (slot ID for xHCI, device address for others)
    pub fn new(
        controller: &mut dyn UsbController,
        device_addr: u8,
    ) -> Result<Self, MassStorageError> {
        let mut device = Self::from_controller(controller, device_addr)?;
        synchronous(device.init(&mut Transport::Foreground(controller)))?;
        Ok(device)
    }

    fn from_controller(
        controller: &mut dyn UsbController,
        device_addr: u8,
    ) -> Result<Self, MassStorageError> {
        // Get device info to verify it's a mass storage device
        let device_info = controller
            .get_device_info(device_addr)
            .ok_or(UsbError::DeviceNotFound)?;

        if !device_info.is_mass_storage {
            return Err(MassStorageError::InvalidParameter);
        }

        // Get bulk endpoint info
        let (bulk_in_ep, bulk_out_ep) = controller
            .get_bulk_endpoints(device_addr)
            .ok_or(UsbError::InvalidParameter)?;

        Ok(Self {
            device_addr,
            bulk_in: bulk_in_ep.number,
            bulk_out: bulk_out_ep.number,
            max_packet: bulk_in_ep.max_packet_size,
            interface_number: device_info.mass_storage_interface,
            lun: 0,
            tag: 1,
            num_blocks: 0,
            block_size: 512,
            read_only: true,
            writes_pending: false,
            write_buffer: alloc::vec::Vec::new(),
            vendor: [0; 8],
            product: [0; 16],
        })
    }

    fn is_retryable_bot_error(error: &MassStorageError) -> bool {
        matches!(
            error,
            MassStorageError::PhaseError
                | MassStorageError::InvalidCsw
                | MassStorageError::Usb(
                    UsbError::Stall | UsbError::Babble | UsbError::TransactionError
                )
        )
    }

    async fn init(&mut self, transport: &mut Transport<'_>) -> Result<(), MassStorageError> {
        log::debug!(
            "USB Mass Storage: init device={} bulk_in={} bulk_out={}",
            self.device_addr,
            self.bulk_in,
            self.bulk_out
        );

        // A drive without media answers TUR with CHECK CONDITION. Retry while
        // the device reports UNIT ATTENTION or 04h/01h ("in process of becoming
        // ready"), or on transient BOT transport errors. Do not retry Timeout
        // here so an unresponsive stick fails fast. Immediate UNIT ATTENTION
        // retries have their own bound and do not spend the NOT READY budget.
        let mut attempt = 0;
        let mut unit_attentions = 0;
        while attempt < 5 {
            match self.test_unit_ready(transport).await {
                Ok(()) => break,
                Err(MassStorageError::CommandFailed) => {
                    match self.request_sense_with(transport).await {
                        Ok(Some((0x02, 0x04, 0x01))) if attempt < 4 => {
                            // SPC-4 04h/01h: logical unit is in process of becoming ready.
                            transport.pause(100).await;
                        }
                        Ok(Some((0x02, _, _)))
                            if matches!(transport, Transport::Discovery { .. }) =>
                        {
                            return Err(MassStorageError::NotReady);
                        }
                        // REQUEST SENSE cleared the UNIT ATTENTION, so the next TUR
                        // reports the real state. Devices raise one after power-on or reset.
                        Ok(Some((0x06, _, _))) if unit_attentions < 4 => {
                            unit_attentions += 1;
                            continue;
                        }
                        Ok(Some((0x02 | 0x06, _, _))) if attempt < 4 => transport.pause(100).await,
                        Ok(Some((0x02, _, _))) => return Err(MassStorageError::NotReady),
                        Ok(_) => return Err(MassStorageError::CommandFailed),
                        Err(error) if Self::is_retryable_bot_error(&error) && attempt < 4 => {
                            transport.pause(10).await;
                        }
                        Err(error) => return Err(error),
                    }
                }
                Err(error) if Self::is_retryable_bot_error(&error) && attempt < 4 => {
                    transport.pause(10).await;
                }
                Err(error) => return Err(error),
            }
            attempt += 1;
        }

        // Inquiry (retry transient BOT transport errors after reset recovery)
        log::debug!("USB Mass Storage: sending INQUIRY");
        for attempt in 0..3 {
            match self.inquiry(transport).await {
                Ok(()) => break,
                Err(error) if Self::is_retryable_bot_error(&error) && attempt < 2 => {
                    transport.pause(10).await;
                }
                Err(error) => return Err(error),
            }
        }
        log::debug!(
            "USB Mass Storage: INQUIRY succeeded, vendor={:?}",
            core::str::from_utf8(&self.vendor).unwrap_or("?").trim()
        );

        log::debug!("USB Mass Storage: sending READ_CAPACITY");
        for attempt in 0..3 {
            match self.read_capacity(transport).await {
                Ok(()) => break,
                Err(error) if Self::is_retryable_bot_error(&error) && attempt < 2 => {
                    transport.pause(10).await;
                }
                Err(error) => return Err(error),
            }
        }
        log::debug!(
            "USB Mass Storage: READ_CAPACITY succeeded, blocks={} size={}",
            self.num_blocks,
            self.block_size
        );

        self.read_only = self
            .query_write_protection(transport)
            .await?
            .unwrap_or(true);
        // If cache durability cannot be established, keep this device read-only.
        if !self.read_only {
            match self
                .scsi_command_with(transport, &SYNCHRONIZE_CACHE, None, false)
                .await
            {
                Ok(_) => {}
                Err(MassStorageError::CommandFailed) => {
                    self.request_sense_with(transport).await?;
                    self.read_only = true;
                }
                Err(error) => return Err(error),
            }
        }

        log::info!(
            "USB Mass Storage: {} {} - {} blocks x {} bytes = {} MB",
            core::str::from_utf8(&self.vendor).unwrap_or("?").trim(),
            core::str::from_utf8(&self.product).unwrap_or("?").trim(),
            self.num_blocks,
            self.block_size,
            (self.num_blocks * self.block_size as u64) / (1024 * 1024)
        );

        Ok(())
    }

    /// Get next tag
    fn next_tag(&mut self) -> u32 {
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(1);
        tag
    }

    /// Perform a Bulk-Only Transport (BOT) Reset Recovery.
    ///
    /// Per USB Mass Storage Class Bulk-Only Transport spec section 5.3.4:
    /// 1. Send class-specific Bulk-Only Mass Storage Reset (bRequest=0xFF)
    /// 2. Clear HALT on Bulk-In endpoint
    /// 3. Clear HALT on Bulk-Out endpoint
    ///
    /// This is the same sequence used by EDK2 (UsbBotResetDevice) and
    /// Linux (usb_stor_Bulk_reset + usb_stor_reset_common).
    async fn bot_reset_recovery_with(
        &mut self,
        transport: &mut Transport<'_>,
    ) -> Result<(), MassStorageError> {
        log::debug!("USB BOT: Performing reset recovery");

        let map_reset_err = |e: UsbError| match e {
            UsbError::DeviceNotFound | UsbError::Disconnected | UsbError::Timeout => {
                MassStorageError::Usb(e)
            }
            _ => MassStorageError::NotReady,
        };
        // Step 1: Send class-specific Bulk-Only Mass Storage Reset
        // bmRequestType=0x21 (class, interface), bRequest=0xFF, wValue=0, wIndex=interface
        transport
            .operation(|controller| {
                controller.control_transfer(
                    self.device_addr,
                    0x21,                         // Class request, Host-to-Device, Interface
                    0xFF,                         // Bulk-Only Mass Storage Reset
                    0,                            // wValue
                    self.interface_number as u16, // wIndex = interface number
                    None,                         // No data
                )
            })
            .await
            .map_err(map_reset_err)?;

        // Step 2: Wait for device recovery (EDK2 uses 100ms, Linux uses 6 seconds)
        transport.pause(100).await;

        // Steps 3-4: clear both bulk endpoint halts. The host-controller
        // implementation also restores any software/HCD endpoint state.
        self.clear_endpoint_halt(transport, self.bulk_in, true)
            .await
            .map_err(|e| match e {
                MassStorageError::Usb(u) => map_reset_err(u),
                other => other,
            })?;
        self.clear_endpoint_halt(transport, self.bulk_out, false)
            .await
            .map_err(|e| match e {
                MassStorageError::Usb(u) => map_reset_err(u),
                other => other,
            })?;

        log::debug!("USB BOT: Reset recovery complete");
        Ok(())
    }

    /// Clear a stalled endpoint before continuing BOT recovery.
    async fn clear_endpoint_halt(
        &self,
        transport: &mut Transport<'_>,
        endpoint: u8,
        is_in: bool,
    ) -> Result<(), MassStorageError> {
        let endpoint_address = endpoint | if is_in { 0x80 } else { 0 };
        log::debug!("USB BOT: Clearing halt on endpoint {:#x}", endpoint_address);
        transport
            .operation(|controller| {
                controller.clear_endpoint_halt(self.device_addr, endpoint, is_in)
            })
            .await
            .map_err(MassStorageError::from)
    }

    /// Send a SCSI command using the Bulk-Only Transport protocol.
    ///
    /// Implements the three-phase BOT protocol (CBW → Data → CSW) with
    /// proper error recovery modeled after EDK2's UsbBotExecCommand:
    /// - Data phase errors do NOT prevent the CSW read (the spec requires
    ///   the host to always attempt to receive the CSW)
    /// - Stalled data endpoints are cleared before reading CSW
    /// - Phase errors and invalid CSW trigger BOT Reset Recovery
    // Sequential CBW field setup reads clearer than one large struct literal.
    #[expect(
        clippy::field_reassign_with_default,
        reason = "existing descriptor/controller setup"
    )]
    async fn scsi_command_with(
        &mut self,
        transport: &mut Transport<'_>,
        cdb: &[u8],
        data: Option<&mut [u8]>,
        is_read: bool,
    ) -> Result<ScsiTransfer, MassStorageError> {
        let data_len = data.as_ref().map(|h| h.len()).unwrap_or(0);

        // Build CBW
        let mut cbw = CommandBlockWrapper::default();
        cbw.signature = CBW_SIGNATURE;
        cbw.tag = self.next_tag();
        cbw.data_transfer_length = data_len as u32;
        cbw.flags = if is_read { 0x80 } else { 0x00 };
        cbw.lun = self.lun;
        cbw.cb_length = cdb.len().min(16) as u8;
        cbw.cb[..cdb.len().min(16)].copy_from_slice(&cdb[..cdb.len().min(16)]);

        // Save tag before logging (packed struct)
        let cbw_tag = cbw.tag;

        log::trace!(
            "USB SCSI: cmd={:#04x} tag={} len={} dir={}",
            cdb.first().copied().unwrap_or(0),
            cbw_tag,
            data_len,
            if is_read { "IN" } else { "OUT" }
        );

        // Phase 1: Send CBW (OUT)
        let mut cbw_buf = [0u8; 31];
        cbw_buf.copy_from_slice(IntoBytes::as_bytes(&cbw));

        match transport
            .operation(|controller| {
                controller.bulk_transfer(self.device_addr, self.bulk_out, false, &mut cbw_buf)
            })
            .await
        {
            Ok(n) if n == cbw_buf.len() => {}
            Ok(_) => {
                self.bot_reset_recovery_with(transport).await?;
                return Err(MassStorageError::ShortTransfer);
            }
            Err(e) => {
                log::debug!("USB SCSI: CBW transfer failed: {:?}", e);
                if matches!(e, UsbError::Stall) {
                    // Per BOT spec 5.3.1: Bulk-Out stall requires Reset Recovery.
                    self.bot_reset_recovery_with(transport).await?;
                }
                return Err(MassStorageError::Usb(e));
            }
        }

        // Phase 2: Data transfer (if any)
        // Per EDK2 and the BOT spec: even if the data phase fails, we MUST
        // attempt to read the CSW. The device may have a CSW ready regardless.
        let mut data_phase_error: Option<UsbError> = None;
        let transferred = if let Some(buf) = data {
            match transport
                .operation(|controller| {
                    controller.bulk_transfer(
                        self.device_addr,
                        if is_read { self.bulk_in } else { self.bulk_out },
                        is_read,
                        buf,
                    )
                })
                .await
            {
                Ok(n) => n,
                Err(e) => {
                    log::debug!("USB SCSI: Data phase failed: {:?}", e);
                    if matches!(e, UsbError::Stall) {
                        // Per EDK2's UsbBotDataTransfer: clear the stalled endpoint
                        let ep = if is_read { self.bulk_in } else { self.bulk_out };
                        self.clear_endpoint_halt(transport, ep, is_read).await?;
                    } else if matches!(e, UsbError::Timeout) {
                        // Per EDK2: timeout during data phase triggers full reset
                        self.bot_reset_recovery_with(transport).await?;
                        return Err(MassStorageError::Usb(e));
                    }
                    // For babble and transaction errors: continue to CSW phase
                    // (the xHCI layer has already recovered the halted endpoint)
                    data_phase_error = Some(e);
                    0
                }
            }
        } else {
            0
        };

        // Phase 3: Receive CSW (IN) — always attempted per BOT spec
        let mut csw_buf = [0u8; 13];
        let csw_result = transport
            .operation(|controller| {
                controller.bulk_transfer(self.device_addr, self.bulk_in, true, &mut csw_buf)
            })
            .await;

        // Handle CSW transfer errors with retry (like EDK2's 3-retry loop)
        let csw_result = match csw_result {
            Ok(n) => Ok(n),
            Err(UsbError::Stall) => {
                // Per EDK2: clear the stall and retry CSW once
                self.clear_endpoint_halt(transport, self.bulk_in, true)
                    .await?;
                transport
                    .operation(|controller| {
                        controller.bulk_transfer(self.device_addr, self.bulk_in, true, &mut csw_buf)
                    })
                    .await
            }
            Err(e) => Err(e),
        };

        let csw_len = match csw_result {
            Ok(n) => n,
            Err(e) => {
                log::debug!("USB SCSI: CSW transfer failed: {:?}", e);
                // CSW transfer failed even after retry — perform full reset recovery
                self.bot_reset_recovery_with(transport).await?;
                // Preserve a CSW Timeout so init() does not mask it behind an earlier data STALL.
                let reported = if matches!(e, UsbError::Timeout) {
                    e
                } else {
                    data_phase_error.unwrap_or(e)
                };
                return Err(MassStorageError::Usb(reported));
            }
        };
        if csw_len != csw_buf.len() {
            log::debug!(
                "USB SCSI: Short CSW transfer: got {} bytes, expected {}",
                csw_len,
                csw_buf.len()
            );
            self.bot_reset_recovery_with(transport).await?;
            return Err(MassStorageError::InvalidCsw);
        }

        // Parse CSW using zerocopy
        let csw = CommandStatusWrapper::read_from_prefix(&csw_buf)
            .map_err(|_| MassStorageError::InvalidCsw)?
            .0;

        // Copy fields from packed struct to avoid alignment issues
        let csw_sig = csw.signature;
        let csw_tag = csw.tag;
        let csw_residue = csw.data_residue;
        let csw_stat = csw.status;

        log::trace!(
            "USB SCSI: CSW sig={:#x} tag={} residue={} status={}",
            csw_sig,
            csw_tag,
            csw_residue,
            csw_stat
        );

        // Verify CSW signature
        if csw_sig != CSW_SIGNATURE {
            log::debug!(
                "USB SCSI: Invalid CSW signature {:#x} (expected {:#x})",
                csw_sig,
                CSW_SIGNATURE
            );
            // Invalid CSW requires Reset Recovery per BOT spec
            self.bot_reset_recovery_with(transport).await?;
            return Err(MassStorageError::InvalidCsw);
        }

        if csw_tag != cbw_tag {
            log::debug!(
                "USB SCSI: CSW tag mismatch: got {} expected {}",
                csw_tag,
                cbw_tag
            );
            self.bot_reset_recovery_with(transport).await?;
            return Err(MassStorageError::InvalidCsw);
        }

        // Per USB BOT §6.7.2 / Linux usb_stor_Bulk_transport:
        // - PHASE_ERROR always requires BOT Reset Recovery, even after a data-phase STALL.
        // - Validate CSW residue before classifying a data-phase STALL + CSW FAILED.
        // - A data-phase STALL followed by a valid CSW with status=FAILED is normal
        //   BOT termination for an unsupported or failed SCSI command (e.g. MODE SENSE).
        // - Non-STALL data-phase errors (Babble, TransactionError) override a PASSED CSW.
        if csw_stat == csw_status::PHASE_ERROR {
            log::debug!(
                "USB SCSI: Phase error for command {:#04x}",
                cdb.first().copied().unwrap_or(0)
            );
            self.bot_reset_recovery_with(transport).await?;
            return Err(MassStorageError::PhaseError);
        }

        if csw_residue as usize > data_len {
            // Warn: an impossible residue means a broken device or a
            // transport bug, and the retry loop is about to fire.
            log::warn!(
                "USB SCSI: Invalid CSW residue {} exceeds transfer length {}",
                csw_residue,
                data_len
            );
            self.bot_reset_recovery_with(transport).await?;
            return Err(MassStorageError::InvalidCsw);
        }

        if let Some(e) = data_phase_error {
            if matches!(e, UsbError::Stall) && csw_stat == csw_status::FAILED {
                log::debug!(
                    "USB SCSI: Command {:#04x} failed after data-phase STALL (CSW status=1)",
                    cdb.first().copied().unwrap_or(0)
                );
                return Err(MassStorageError::CommandFailed);
            }
            log::debug!(
                "USB SCSI: Data phase error {:?}, CSW status={}",
                e,
                csw_stat
            );
            return Err(MassStorageError::Usb(e));
        }

        match csw_stat {
            csw_status::PASSED => Ok(ScsiTransfer {
                transferred,
                residue: csw_residue,
            }),
            csw_status::FAILED => {
                log::debug!(
                    "USB SCSI: Command {:#04x} failed (CSW status=1)",
                    cdb.first().copied().unwrap_or(0)
                );
                Err(MassStorageError::CommandFailed)
            }
            _ => {
                log::debug!("USB SCSI: Unknown CSW status {}", csw_stat);
                self.bot_reset_recovery_with(transport).await?;
                Err(MassStorageError::InvalidCsw)
            }
        }
    }

    /// Test Unit Ready command
    async fn test_unit_ready(
        &mut self,
        transport: &mut Transport<'_>,
    ) -> Result<(), MassStorageError> {
        let cdb = [scsi_cmd::TEST_UNIT_READY, 0, 0, 0, 0, 0];
        self.scsi_command_with(transport, &cdb, None, false).await?;
        Ok(())
    }

    /// Inquiry command
    async fn inquiry(&mut self, transport: &mut Transport<'_>) -> Result<(), MassStorageError> {
        let cdb = [scsi_cmd::INQUIRY, 0, 0, 0, 36, 0]; // Request 36 bytes
        let mut response = [0u8; 36];

        self.scsi_command_with(transport, &cdb, Some(&mut response), true)
            .await?;

        // Parse inquiry response using zerocopy
        if let Ok((inquiry, _)) = InquiryResponse::read_from_prefix(&response) {
            self.vendor = inquiry.vendor;
            self.product = inquiry.product;
        }

        Ok(())
    }

    async fn request_sense_with(
        &mut self,
        transport: &mut Transport<'_>,
    ) -> Result<Option<(u8, u8, u8)>, MassStorageError> {
        let mut response = [0u8; 18];
        let result = match self
            .scsi_command_with(
                transport,
                &[scsi_cmd::REQUEST_SENSE, 0, 0, 0, 18, 0],
                Some(&mut response),
                true,
            )
            .await
        {
            Ok(result) => result,
            Err(MassStorageError::CommandFailed) => return Ok(None),
            Err(error) => return Err(error),
        };
        if result.transferred < 3 {
            return Ok(None);
        }
        Ok(match response[0] & 0x7f {
            0x70 | 0x71 => {
                let valid_len = if result.transferred >= 8 {
                    result.transferred.min(usize::from(response[7]) + 8)
                } else {
                    result.transferred
                };
                let asc = if valid_len >= 13 { response[12] } else { 0 };
                let ascq = if valid_len >= 14 { response[13] } else { 0 };
                Some((response[2] & 0xf, asc, ascq))
            }
            0x72 | 0x73 => {
                let ascq = if result.transferred >= 4 {
                    response[3]
                } else {
                    0
                };
                Some((response[1] & 0xf, response[2], ascq))
            }
            _ => None,
        })
    }

    async fn query_write_protection(
        &mut self,
        transport: &mut Transport<'_>,
    ) -> Result<Option<bool>, MassStorageError> {
        let mut header6 = [0; 4];
        match self
            .scsi_command_with(
                transport,
                &[scsi_cmd::MODE_SENSE_6, 8, 0x3f, 0, 4, 0],
                Some(&mut header6),
                true,
            )
            .await
        {
            Ok(result)
                if result.transferred == header6.len()
                    && result.residue == 0
                    && header6[0] >= 3 =>
            {
                return Ok(Some(header6[2] & 0x80 != 0));
            }
            Ok(_) => {}
            Err(MassStorageError::CommandFailed) => {
                self.request_sense_with(transport).await?;
            }
            Err(error) => return Err(error),
        }
        let mut header10 = [0; 8];
        match self
            .scsi_command_with(
                transport,
                &[scsi_cmd::MODE_SENSE_10, 8, 0x3f, 0, 0, 0, 0, 0, 8, 0],
                Some(&mut header10),
                true,
            )
            .await
        {
            Ok(result) => Ok((result.transferred == header10.len()
                && result.residue == 0
                && u16::from_be_bytes([header10[0], header10[1]]) >= 6)
                .then_some(header10[3] & 0x80 != 0)),
            Err(MassStorageError::CommandFailed) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Read Capacity command
    async fn read_capacity(
        &mut self,
        transport: &mut Transport<'_>,
    ) -> Result<(), MassStorageError> {
        let cdb = [scsi_cmd::READ_CAPACITY_10, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut response = [0u8; 8];

        self.scsi_command_with(transport, &cdb, Some(&mut response), true)
            .await?;

        // Parse capacity response using zerocopy
        let cap = ReadCapacity10Response::read_from_prefix(&response)
            .map_err(|_| MassStorageError::InvalidParameter)?
            .0;

        // Values are big-endian
        let last_lba = u32::from_be(cap.last_lba);
        let block_len = u32::from_be(cap.block_length);

        self.num_blocks = last_lba as u64 + 1;
        self.block_size = block_len;

        // If last_lba is 0xFFFFFFFF, we need READ CAPACITY 16
        if last_lba == 0xFFFFFFFF {
            self.read_capacity_16(transport).await?;
        }

        Ok(())
    }

    /// Read Capacity 16 command (for large drives)
    async fn read_capacity_16(
        &mut self,
        transport: &mut Transport<'_>,
    ) -> Result<(), MassStorageError> {
        let mut cdb = [0u8; 16];
        cdb[0] = scsi_cmd::READ_CAPACITY_16;
        cdb[1] = 0x10; // Service Action = Read Capacity
        cdb[13] = 32; // Allocation length

        let mut response = [0u8; 32];
        self.scsi_command_with(transport, &cdb, Some(&mut response), true)
            .await?;

        let (capacity, _) = ReadCapacity16Response::ref_from_prefix(&response)
            .map_err(|_| MassStorageError::InvalidParameter)?;
        self.num_blocks = u64::from_be(capacity.last_lba) + 1;
        self.block_size = u32::from_be(capacity.block_length);

        Ok(())
    }

    fn scsi_command(
        &mut self,
        controller: &mut dyn UsbController,
        cdb: &[u8],
        data: Option<&mut [u8]>,
        is_read: bool,
    ) -> Result<ScsiTransfer, MassStorageError> {
        synchronous(self.scsi_command_with(
            &mut Transport::Foreground(controller),
            cdb,
            data,
            is_read,
        ))
    }

    fn bot_reset_recovery(
        &mut self,
        controller: &mut dyn UsbController,
    ) -> Result<(), MassStorageError> {
        synchronous(self.bot_reset_recovery_with(&mut Transport::Foreground(controller)))
    }

    fn request_sense(&mut self, controller: &mut dyn UsbController) -> Option<u8> {
        synchronous(self.request_sense_with(&mut Transport::Foreground(controller)))
            .ok()
            .flatten()
            .map(|(key, _, _)| key)
    }

    /// Maximum number of retries for failed SCSI read commands.
    ///
    /// EDK2 uses 5 retries (USB_BOOT_COMMAND_RETRY) with a 60-second overall
    /// timeout. We use 3 retries since we're a firmware bootloader and don't
    /// want to stall too long.
    const MAX_READ_RETRIES: u32 = 3;

    /// Read sectors from the device with chunking and retry logic.
    ///
    /// Large reads are split at the host controller's bulk-transfer limit.
    /// Each chunk is retried up to MAX_READ_RETRIES times on failure.
    ///
    /// Inspired by EDK2's UsbBootExecCmdWithRetry which retries up to 5 times
    /// with a 60-second overall timeout. Our BOT-level error recovery (endpoint
    /// halt clearing, CSW draining, BOT reset) happens inside `scsi_command`,
    /// so by the time we retry here the device should be in a clean state.
    pub fn read_sectors_generic(
        &mut self,
        controller: &mut dyn UsbController,
        start_lba: u64,
        num_sectors: u32,
        buffer: &mut [u8],
    ) -> Result<(), MassStorageError> {
        let block_size = self.block_size as usize;
        let Some(required_len) = (num_sectors as usize).checked_mul(block_size) else {
            return Err(MassStorageError::InvalidParameter);
        };
        if block_size == 0 || buffer.len() < required_len {
            return Err(MassStorageError::InvalidParameter);
        }
        let mut sectors_per_cmd =
            (controller.max_bulk_transfer_size() / block_size).clamp(1, u16::MAX as usize) as u32;
        let mut lba = start_lba;
        let mut remaining = num_sectors;
        let mut offset = 0usize;

        while remaining > 0 {
            let chunk = remaining.min(sectors_per_cmd);
            let chunk_buffer = (chunk as usize)
                .checked_mul(block_size)
                .and_then(|len| offset.checked_add(len))
                .and_then(|end| buffer.get_mut(offset..end))
                .ok_or(MassStorageError::InvalidParameter)?;
            match self.read_sectors_with_retry(controller, lba, chunk, chunk_buffer) {
                Ok(()) => {}
                // Some bridges cap the data phase below what we asked for. Halve
                // the request and retry instead of failing the whole read; a
                // single sector that still comes up short is a real error.
                Err(MassStorageError::ShortTransfer) if chunk > 1 => {
                    sectors_per_cmd = (chunk / 2).max(1);
                    log::debug!(
                        "USB mass storage: short {} sector read at LBA {}, retrying with {}",
                        chunk,
                        lba,
                        sectors_per_cmd
                    );
                    continue;
                }
                Err(e) => return Err(e),
            }

            lba += chunk as u64;
            remaining -= chunk;
            offset += chunk as usize * block_size;
        }

        Ok(())
    }

    /// Read a chunk of sectors with retry logic
    fn read_sectors_with_retry(
        &mut self,
        controller: &mut dyn UsbController,
        lba: u64,
        count: u32,
        buffer: &mut [u8],
    ) -> Result<(), MassStorageError> {
        let mut last_error = MassStorageError::NotReady;

        for attempt in 0..=Self::MAX_READ_RETRIES {
            // Use READ(10) for small LBAs, READ(16) for large
            let result = if lba + count as u64 <= 0xFFFFFFFF {
                self.read_10(controller, lba as u32, count as u16, buffer)
            } else {
                self.read_16(controller, lba, count, buffer)
            };

            match result {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if attempt < Self::MAX_READ_RETRIES {
                        log::debug!(
                            "USB mass storage: read LBA {} ({} sectors) failed (attempt {}/{}): {:?}, retrying",
                            lba,
                            count,
                            attempt + 1,
                            Self::MAX_READ_RETRIES + 1,
                            e
                        );
                        // Brief delay before retry to let the device recover
                        time::delay_ms(10);
                    } else {
                        log::error!(
                            "USB mass storage: read LBA {} ({} sectors) failed after {} attempts: {:?}",
                            lba,
                            count,
                            Self::MAX_READ_RETRIES + 1,
                            e
                        );
                    }
                    last_error = e;
                }
            }
        }

        Err(last_error)
    }

    /// READ(10) command
    fn read_10(
        &mut self,
        controller: &mut dyn UsbController,
        lba: u32,
        count: u16,
        buffer: &mut [u8],
    ) -> Result<(), MassStorageError> {
        let cdb = rw_10_cdb(scsi_cmd::READ_10, lba, count);
        self.transfer_blocks(controller, &cdb, count.into(), buffer, true)
    }

    /// READ(16) command (for large LBAs)
    fn read_16(
        &mut self,
        controller: &mut dyn UsbController,
        lba: u64,
        count: u32,
        buffer: &mut [u8],
    ) -> Result<(), MassStorageError> {
        let cdb = rw_16_cdb(scsi_cmd::READ_16, lba, count);
        self.transfer_blocks(controller, &cdb, count, buffer, true)
    }

    /// Run a READ/WRITE command that must transfer exactly `count` blocks.
    fn transfer_blocks(
        &mut self,
        controller: &mut dyn UsbController,
        cdb: &[u8],
        count: u32,
        buffer: &mut [u8],
        is_read: bool,
    ) -> Result<(), MassStorageError> {
        let transfer_len = (count as usize)
            .checked_mul(self.block_size as usize)
            .ok_or(MassStorageError::InvalidParameter)?;
        let data = buffer
            .get_mut(..transfer_len)
            .ok_or(MassStorageError::InvalidParameter)?;
        let result = self.scsi_command(controller, cdb, Some(data), is_read)?;
        if result.transferred != transfer_len || result.residue != 0 {
            // Warn, not debug: a short fixed-length transfer means the retry
            // loop is about to fire, and field reports need to identify
            // whether the device or the transport is at fault.
            log::warn!(
                "USB SCSI {:#04x}: short transfer: got {} bytes with {} residue, expected {}",
                cdb.first().copied().unwrap_or(0),
                result.transferred,
                result.residue,
                transfer_len
            );
            return Err(MassStorageError::ShortTransfer);
        }

        Ok(())
    }

    /// Largest amount of data sent by one WRITE command.
    ///
    /// Caps the reused bounce buffer; each command is additionally bounded
    /// by the live controller's bulk-transfer limit.
    const MAX_WRITE_BYTES: usize = 64 * 1024;

    /// Write sectors to the device in bounded chunks.
    ///
    /// Each chunk is retried up to MAX_READ_RETRIES times; rewriting the same
    /// blocks is idempotent, so a retry after a failed or short transfer is
    /// safe.
    pub fn write_sectors_generic(
        &mut self,
        controller: &mut dyn UsbController,
        start_lba: u64,
        num_sectors: u32,
        buffer: &[u8],
    ) -> Result<(), MassStorageError> {
        if self.read_only {
            return Err(MassStorageError::WriteProtected);
        }
        if start_lba
            .checked_add(num_sectors as u64)
            .is_none_or(|end| end > self.num_blocks)
        {
            return Err(MassStorageError::InvalidParameter);
        }
        let block_size = self.block_size as usize;
        if block_size == 0
            || block_size > Self::MAX_WRITE_BYTES
            || controller.max_bulk_transfer_size() < block_size
        {
            return Err(MassStorageError::InvalidParameter);
        }
        let data = (num_sectors as usize)
            .checked_mul(block_size)
            .and_then(|len| buffer.get(..len))
            .ok_or(MassStorageError::InvalidParameter)?;
        let sectors_per_cmd =
            Self::MAX_WRITE_BYTES.min(controller.max_bulk_transfer_size()) / block_size;
        let sectors_per_cmd = sectors_per_cmd.clamp(1, u16::MAX as usize);
        let chunk_len = sectors_per_cmd
            .checked_mul(block_size)
            .filter(|&len| len != 0)
            .ok_or(MassStorageError::InvalidParameter)?;

        data.chunks(chunk_len)
            .enumerate()
            .try_for_each(|(index, chunk)| {
                let lba = start_lba + (index * sectors_per_cmd) as u64;
                self.write_chunk_with_retry(controller, lba, chunk)
            })
    }

    /// Write one chunk of whole sectors, retrying on failure.
    fn write_chunk_with_retry(
        &mut self,
        controller: &mut dyn UsbController,
        lba: u64,
        chunk: &[u8],
    ) -> Result<(), MassStorageError> {
        let count = chunk
            .len()
            .checked_div(self.block_size as usize)
            .ok_or(MassStorageError::InvalidParameter)? as u32;
        let mut bounce = core::mem::take(&mut self.write_buffer);
        if bounce.capacity() < chunk.len()
            && bounce
                .try_reserve(chunk.len().saturating_sub(bounce.len()))
                .is_err()
        {
            self.write_buffer = bounce;
            return Err(MassStorageError::OutOfResources);
        }
        bounce.resize(chunk.len(), 0);
        // Set before issuing WRITE: an error does not prove that no data was
        // accepted, nor that earlier writes became durable.
        self.writes_pending = true;
        let result = (|| {
            let mut last_error = MassStorageError::NotReady;
            for attempt in 0..=Self::MAX_READ_RETRIES {
                bounce.copy_from_slice(chunk);
                let result = if lba + count as u64 <= 0xFFFFFFFF {
                    let cdb = rw_10_cdb(scsi_cmd::WRITE_10, lba as u32, count as u16);
                    self.transfer_blocks(controller, &cdb, count, &mut bounce, false)
                } else {
                    let cdb = rw_16_cdb(scsi_cmd::WRITE_16, lba, count);
                    self.transfer_blocks(controller, &cdb, count, &mut bounce, false)
                };
                match result {
                    Ok(()) => return Ok(()),
                    Err(MassStorageError::CommandFailed)
                        if self.request_sense(controller) == Some(7) =>
                    {
                        self.read_only = true;
                        return Err(MassStorageError::WriteProtected);
                    }
                    Err(e) => {
                        log::debug!(
                            "USB mass storage: write LBA {} ({} sectors) failed (attempt {}/{}): {:?}",
                            lba,
                            count,
                            attempt + 1,
                            Self::MAX_READ_RETRIES + 1,
                            e
                        );
                        last_error = e;
                        if attempt < Self::MAX_READ_RETRIES {
                            time::delay_ms(10);
                        }
                    }
                }
            }

            Err(last_error)
        })();
        self.write_buffer = bounce;
        result
    }

    /// SYNCHRONIZE CACHE(10): commit the device's write cache to media.
    pub fn synchronize_cache(
        &mut self,
        controller: &mut dyn UsbController,
    ) -> Result<(), MassStorageError> {
        // Devices excluded from writing (including those without cache-command
        // support) have nothing to flush. Never skip accepted/uncertain writes
        // merely because a subsequent DATA PROTECT made the device read-only.
        if self.read_only && !self.writes_pending {
            return Ok(());
        }
        // LBA 0 with a zero block count covers the whole medium.
        // Cache synchronization is idempotent. A transient timeout can occur
        // while the medium drains earlier writes; retry only after BOT reset
        // recovery succeeds, without treating an exhausted retry as durable.
        let mut attempt = 0;
        loop {
            match self.scsi_command(controller, &SYNCHRONIZE_CACHE, None, false) {
                Ok(_) => {
                    self.writes_pending = false;
                    return Ok(());
                }
                Err(MassStorageError::Usb(UsbError::Timeout))
                    if attempt < Self::MAX_READ_RETRIES =>
                {
                    // A timeout can also have occurred in the CBW or recovery
                    // itself. Explicitly establish BOT idle before retrying.
                    self.bot_reset_recovery(controller)?;
                    log::debug!("USB mass storage: cache flush timed out, retrying");
                    time::delay_ms(10);
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Get the device address (slot ID for xHCI, device address for others)
    pub fn device_addr(&self) -> u8 {
        self.device_addr
    }

    /// Get the slot ID (alias for device_addr, for backwards compatibility)
    pub fn slot_id(&self) -> u8 {
        self.device_addr
    }

    // ============================================================================
    // TCG Security Protocol Commands (for Opal SED support)
    // ============================================================================

    /// SCSI SECURITY PROTOCOL IN command (opcode 0xA2)
    ///
    /// Receives security protocol data from the device. Used for TCG Opal discovery
    /// and receiving data from the security subsystem.
    ///
    /// # Arguments
    /// * `controller` - USB controller for transfers
    /// * `protocol_id` - Security protocol ID (0x00 = enumerate, 0x01 = TCG)
    /// * `sp_specific` - Protocol-specific parameter (ComID for TCG)
    /// * `buffer` - Buffer to receive data
    ///
    /// # Returns
    /// Number of bytes received, or error
    pub fn security_protocol_in(
        &mut self,
        controller: &mut dyn UsbController,
        protocol_id: u8,
        sp_specific: u16,
        buffer: &mut [u8],
    ) -> Result<usize, MassStorageError> {
        let length = SecurityLength::new(protocol_id, buffer.len())?;
        let alloc_bytes = length.field.to_be_bytes();
        let sp_bytes = sp_specific.to_be_bytes();

        // Build SECURITY PROTOCOL IN CDB (12 bytes)
        let cdb = [
            0xA2,        // Opcode: SECURITY PROTOCOL IN
            protocol_id, // Security Protocol
            sp_bytes[0], // Security Protocol Specific (MSB)
            sp_bytes[1], // Security Protocol Specific (LSB)
            length.inc_512,
            0,              // Reserved
            alloc_bytes[0], // Allocation Length (MSB)
            alloc_bytes[1],
            alloc_bytes[2],
            alloc_bytes[3], // Allocation Length (LSB)
            0,              // Reserved
            0,              // Control
        ];

        log::debug!(
            "USB SECURITY PROTOCOL IN: protocol={:#x}, sp_specific={:#x}, len={}",
            protocol_id,
            sp_specific,
            buffer.len()
        );

        if length.bytes == buffer.len() {
            return self
                .scsi_command(controller, &cdb, Some(buffer), true)
                .map(|result| result.transferred);
        }
        let mut blocks = alloc::vec![0; length.bytes];
        let received = self
            .scsi_command(controller, &cdb, Some(&mut blocks), true)?
            .transferred
            .min(buffer.len());
        buffer[..received].copy_from_slice(&blocks[..received]);
        Ok(received)
    }

    /// SCSI SECURITY PROTOCOL OUT command (opcode 0xB5)
    ///
    /// Sends security protocol data to the device. Used for TCG Opal commands
    /// and configuring the security subsystem.
    ///
    /// # Arguments
    /// * `controller` - USB controller for transfers
    /// * `protocol_id` - Security protocol ID (0x01 = TCG)
    /// * `sp_specific` - Protocol-specific parameter (ComID for TCG)
    /// * `data` - Data to send
    ///
    /// # Returns
    /// Ok on success, or error
    pub fn security_protocol_out(
        &mut self,
        controller: &mut dyn UsbController,
        protocol_id: u8,
        sp_specific: u16,
        data: &[u8],
    ) -> Result<(), MassStorageError> {
        // Send a copy, padded with zeros to whole blocks. scsi_command() takes a
        // mutable buffer.
        let length = SecurityLength::new(protocol_id, data.len())?;
        let mut buf = [0u8; 4096];
        let buf = buf
            .get_mut(..length.bytes)
            .ok_or(MassStorageError::InvalidParameter)?;
        buf[..data.len()].copy_from_slice(data);

        let len_bytes = length.field.to_be_bytes();
        let sp_bytes = sp_specific.to_be_bytes();

        // Build SECURITY PROTOCOL OUT CDB (12 bytes)
        let cdb = [
            0xB5,        // Opcode: SECURITY PROTOCOL OUT
            protocol_id, // Security Protocol
            sp_bytes[0], // Security Protocol Specific (MSB)
            sp_bytes[1], // Security Protocol Specific (LSB)
            length.inc_512,
            0,            // Reserved
            len_bytes[0], // Transfer Length (MSB)
            len_bytes[1],
            len_bytes[2],
            len_bytes[3], // Transfer Length (LSB)
            0,            // Reserved
            0,            // Control
        ];

        log::debug!(
            "USB SECURITY PROTOCOL OUT: protocol={:#x}, sp_specific={:#x}, len={}",
            protocol_id,
            sp_specific,
            data.len()
        );

        self.scsi_command(controller, &cdb, Some(buf), false)?;
        Ok(())
    }

    /// Execute a raw SCSI command
    ///
    /// This is a public wrapper around the internal scsi_command method
    /// for use by the SCSI Pass Through protocol.
    ///
    /// # Arguments
    /// * `controller` - USB controller for transfers
    /// * `cdb` - Command Descriptor Block
    /// * `data` - Optional data buffer (for read or write)
    /// * `is_read` - True if reading data from device, false if writing
    ///
    /// # Returns
    /// Number of bytes the device sent or used, or error
    pub fn execute_scsi_command(
        &mut self,
        controller: &mut dyn UsbController,
        cdb: &[u8],
        data: Option<&mut [u8]>,
        is_read: bool,
    ) -> Result<usize, MassStorageError> {
        let requested = data.as_ref().map_or(0, |data| data.len());
        self.scsi_command(controller, cdb, data, is_read)
            .map(|result| {
                // The residue is at most the requested length.
                let used = requested - result.residue as usize;
                result.transferred.min(used)
            })
    }
}

// ============================================================================
// Registered Mass Storage Devices
// ============================================================================

/// An initialized mass storage device and the controller it is attached to.
struct RegisteredDevice {
    controller_id: usize,
    attachment_id: NonZeroU64,
    ports: alloc::vec::Vec<u8>,
    device: UsbMassStorage,
}

/// Where a disk is attached below its controller, as UEFI device paths say it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbLocation {
    /// The port at the root and then at each hub, counted from zero.
    pub ports: alloc::vec::Vec<u8>,
    /// USB interface number of the disk.
    pub interface: u8,
}

/// Initialized mass storage devices.
static DEVICES: Local<alloc::vec::Vec<RegisteredDevice>> = Local::new(alloc::vec::Vec::new());

/// A fresh ID for every published disk, even if a controller reuses an address.
static NEXT_ATTACHMENT_ID: crate::cell::LocalCell<NonZeroU64> =
    crate::cell::LocalCell::new(NonZeroU64::MIN);

fn allocate_attachment_id() -> NonZeroU64 {
    let id = NEXT_ATTACHMENT_ID.get();
    NEXT_ATTACHMENT_ID.set(id.checked_add(1).expect("USB attachment ID exhausted"));
    id
}

fn is_registered(controller_id: usize, device_addr: u8) -> bool {
    DEVICES.borrow().iter().any(|registered| {
        registered.controller_id == controller_id && registered.device.device_addr == device_addr
    })
}

/// Snapshot the identities of available USB disks, without probing the bus.
pub fn attachments() -> alloc::vec::Vec<(usize, u8, NonZeroU64)> {
    if super::STOPPED.get() {
        return alloc::vec::Vec::new();
    }
    DEVICES
        .borrow()
        .iter()
        .map(|entry| {
            (
                entry.controller_id,
                entry.device.device_addr,
                entry.attachment_id,
            )
        })
        .collect()
}

/// Where the disk is attached, or `None` once it is gone.
pub fn location(
    controller_id: usize,
    device_addr: u8,
    attachment_id: NonZeroU64,
) -> Option<UsbLocation> {
    DEVICES
        .borrow()
        .iter()
        .find(|entry| {
            entry.controller_id == controller_id
                && entry.device.device_addr == device_addr
                && entry.attachment_id == attachment_id
        })
        .map(|entry| UsbLocation {
            ports: entry.ports.clone(),
            interface: entry.device.interface_number,
        })
}

/// Remove a disconnected disk and return its attachment ID.
pub(super) fn remove(controller_id: usize, device_addr: u8) -> Option<NonZeroU64> {
    let mut devices = DEVICES.borrow_mut();
    let index = devices.iter().position(|entry| {
        entry.controller_id == controller_id && entry.device.device_addr == device_addr
    })?;
    Some(devices.remove(index).attachment_id)
}

/// Initialize and register the mass storage device at `device_addr` on
/// controller `controller_id`, unless it is already registered.
///
/// Returns whether a new disk was published, or why the probe failed.
pub(super) async fn probe(
    pipe: Pipe,
    ports: &[u8],
    startup: bool,
) -> Result<bool, MassStorageError> {
    let Pipe {
        controller: controller_id,
        address: device_addr,
    } = pipe;
    if is_registered(controller_id, device_addr) {
        return Ok(false);
    }
    let mut device = super::with_controller(controller_id, |controller| {
        UsbMassStorage::from_controller(controller, device_addr)
    })
    .ok_or(UsbError::Disconnected)??;
    if let Err(error) = device
        .init(&mut Transport::Discovery {
            controller: controller_id,
            startup,
        })
        .await
    {
        log::debug!("Failed to initialize USB mass storage: {error:?}");
        return Err(error);
    }
    if device.num_blocks == 0 {
        return Err(MassStorageError::NotReady);
    }
    DEVICES.borrow_mut().push(RegisteredDevice {
        controller_id,
        attachment_id: allocate_attachment_id(),
        ports: ports.to_vec(),
        device,
    });
    Ok(true)
}

/// Access a registered disk only when its full identity still matches.
/// Reusing a USB address cannot grant access through a stale EFI handle.
pub fn with_device<R>(
    controller_id: usize,
    device_addr: u8,
    attachment_id: NonZeroU64,
    f: impl FnOnce(&mut UsbMassStorage, &mut dyn UsbController) -> R,
) -> Option<R> {
    if super::STOPPED.get() {
        return None;
    }
    super::with_controller(controller_id, |controller| {
        let mut devices = DEVICES.borrow_mut();
        let registered = devices.iter_mut().find(|registered| {
            registered.controller_id == controller_id
                && registered.device.device_addr == device_addr
                && registered.attachment_id == attachment_id
        })?;
        Some(f(&mut registered.device, controller))
    })
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcg_lengths_count_blocks_and_others_bytes() {
        let length = |protocol, len| {
            SecurityLength::new(protocol, len)
                .ok()
                .map(|length| (length.inc_512, length.field, length.bytes))
        };
        assert_eq!(length(1, 512), Some((0x80, 1, 512)));
        assert_eq!(length(2, 513), Some((0x80, 2, 1024)));
        assert_eq!(length(1, 0), None);
        assert_eq!(length(0, 100), Some((0, 100, 100)));
    }
}
