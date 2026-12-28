//! OHCI (USB 1.1) Host Controller Interface driver
//!
//! This module provides support for USB 1.1 full/low-speed devices via the
//! Open Host Controller Interface.
//!
//! # References
//! - OHCI Specification 1.0a
//! - libpayload ohci.c

use crate::arch::{flush_cache_range, invalidate_cache_range};
use crate::barrier;
use crate::dma::{self, DmaCell};
use crate::drivers::pci::{self, PciAddress, PciDevice};
use crate::exec;
use crate::time::{Timeout, wait_for};
use core::ptr;
use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};

use super::controller::{Direction, SetupPacket, UsbController, UsbDevice, UsbError, UsbSpeed};
use super::ohci_regs::{
    self, HCCOMMANDSTATUS, HCCONTROL, HCREVISION, HCRHDESCRIPTORA, HCRHPORTSTATUS, HCRHSTATUS,
};
use super::port::{Control, PortController, RootCommand, RootKind, RootStatus};

// ============================================================================
// OHCI Data Structures
// ============================================================================

/// Host Controller Communication Area (256 bytes, 256-byte aligned)
#[repr(C, align(256))]
#[derive(Clone, Copy)]
pub struct Hcca {
    /// Interrupt table (32 entries)
    pub interrupt_table: [u32; 32],
    /// Frame number
    pub frame_number: u16,
    /// Pad
    pub pad1: u16,
    /// Done head
    pub done_head: u32,
    /// Reserved
    pub reserved: [u8; 116],
}

impl Default for Hcca {
    fn default() -> Self {
        Self {
            interrupt_table: [0; 32],
            frame_number: 0,
            pad1: 0,
            done_head: 0,
            reserved: [0; 116],
        }
    }
}

/// Endpoint Descriptor (16 bytes, 16-byte aligned)
#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
pub struct EndpointDescriptor {
    /// Control
    pub control: u32,
    /// Tail TD pointer
    pub tail_td: u32,
    /// Head TD pointer
    pub head_td: u32,
    /// Next ED pointer
    pub next_ed: u32,
}

impl EndpointDescriptor {
    /// Control field bits
    pub const CTRL_FA_MASK: u32 = 0x7F; // Function address
    pub const CTRL_EN_SHIFT: u32 = 7; // Endpoint number
    pub const CTRL_EN_MASK: u32 = 0xF << 7;
    pub const CTRL_D_SHIFT: u32 = 11; // Direction
    pub const CTRL_D_OUT: u32 = 1 << 11;
    pub const CTRL_D_IN: u32 = 2 << 11;
    pub const CTRL_S: u32 = 1 << 13; // Speed (1 = low speed)
    pub const CTRL_K: u32 = 1 << 14; // Skip
    pub const CTRL_F: u32 = 1 << 15; // Format (1 = isochronous)
    pub const CTRL_MPS_SHIFT: u32 = 16; // Max packet size
    pub const CTRL_MPS_MASK: u32 = 0x7FF << 16;

    /// Head TD bits
    pub const HEAD_HALTED: u32 = 1 << 0;
    pub const HEAD_TOGGLE: u32 = 1 << 1;

    /// Create a new ED
    pub fn new(
        device_addr: u8,
        endpoint: u8,
        max_packet: u16,
        is_low_speed: bool,
        direction: Option<Direction>,
    ) -> Self {
        let mut control = (device_addr as u32) & Self::CTRL_FA_MASK;
        control |= ((endpoint as u32) << Self::CTRL_EN_SHIFT) & Self::CTRL_EN_MASK;
        control |= ((max_packet as u32) << Self::CTRL_MPS_SHIFT) & Self::CTRL_MPS_MASK;

        if is_low_speed {
            control |= Self::CTRL_S;
        }

        if let Some(dir) = direction {
            match dir {
                Direction::Out => control |= Self::CTRL_D_OUT,
                Direction::In => control |= Self::CTRL_D_IN,
                Direction::Setup => {} // From TD
            }
        }

        Self {
            control,
            tail_td: 0,
            head_td: 0,
            next_ed: 0,
        }
    }

    /// Check if ED is halted
    pub fn is_halted(&self) -> bool {
        (self.head_td & Self::HEAD_HALTED) != 0
    }

    /// Check if head == tail (empty)
    pub fn is_empty(&self) -> bool {
        (self.head_td & !0xF) == (self.tail_td & !0xF)
    }
}

/// Transfer Descriptor (16 bytes, 16-byte aligned)
#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
pub struct TransferDescriptor {
    /// Control
    pub control: u32,
    /// Current Buffer Pointer
    pub cbp: u32,
    /// Next TD
    pub next_td: u32,
    /// Buffer End
    pub be: u32,
}

impl TransferDescriptor {
    /// Control field bits
    pub const CTRL_R: u32 = 1 << 18; // Buffer Rounding
    pub const CTRL_DP_SHIFT: u32 = 19; // Direction/PID
    pub const CTRL_DP_SETUP: u32 = 0 << 19;
    pub const CTRL_DP_OUT: u32 = 1 << 19;
    pub const CTRL_DP_IN: u32 = 2 << 19;
    pub const CTRL_DI_SHIFT: u32 = 21; // Delay Interrupt
    pub const CTRL_DI_NONE: u32 = 7 << 21;
    pub const CTRL_T_SHIFT: u32 = 24; // Data Toggle
    pub const CTRL_T_DATA0: u32 = 2 << 24;
    pub const CTRL_T_DATA1: u32 = 3 << 24;
    pub const CTRL_EC_SHIFT: u32 = 26; // Error Count
    pub const CTRL_CC_SHIFT: u32 = 28; // Condition Code
    pub const CTRL_CC_MASK: u32 = 0xF << 28;
    pub const CTRL_CC_NOT_ACCESSED: u32 = 0xF << 28;

    /// Condition codes
    pub const CC_NO_ERROR: u32 = 0;
    pub const CC_CRC: u32 = 1;
    pub const CC_BIT_STUFFING: u32 = 2;
    pub const CC_DATA_TOGGLE: u32 = 3;
    pub const CC_STALL: u32 = 4;
    pub const CC_DEVICE_NOT_RESPONDING: u32 = 5;
    pub const CC_PID_CHECK_FAILURE: u32 = 6;
    pub const CC_UNEXPECTED_PID: u32 = 7;
    pub const CC_DATA_OVERRUN: u32 = 8;
    pub const CC_DATA_UNDERRUN: u32 = 9;
    pub const CC_BUFFER_OVERRUN: u32 = 12;
    pub const CC_BUFFER_UNDERRUN: u32 = 13;
    pub const CC_NOT_ACCESSED: u32 = 14;

    /// Bytes the controller moved for a completed TD of `len` bytes at
    /// `buffer`, which is contiguous. `None` if the controller reports a
    /// position outside it.
    fn transferred(&self, buffer: u32, len: usize) -> Option<usize> {
        // SAFETY: `self.cbp` is valid and aligned for reads.
        let cbp = unsafe { DmaCell::load(&raw const self.cbp) };
        // The controller clears CBP once the buffer is used up. At the start
        // of the buffer it means that an empty packet came.
        if cbp == 0 {
            return Some(len);
        }
        let done = cbp.checked_sub(buffer)? as usize;
        (done < len).then_some(done)
    }

    /// Create a SETUP TD
    pub fn setup(buffer: u32, next: u32) -> Self {
        Self {
            control: Self::CTRL_DP_SETUP | Self::CTRL_T_DATA0 | Self::CTRL_CC_NOT_ACCESSED,
            cbp: buffer,
            next_td: next,
            be: buffer + 7, // 8 bytes
        }
    }

    /// Create a DATA TD
    pub fn data(buffer: u32, length: usize, is_in: bool, toggle: bool, next: u32) -> Self {
        let mut control = if is_in {
            Self::CTRL_DP_IN
        } else {
            Self::CTRL_DP_OUT
        };
        control |= Self::CTRL_R; // Buffer rounding
        control |= if toggle {
            Self::CTRL_T_DATA1
        } else {
            Self::CTRL_T_DATA0
        };
        control |= Self::CTRL_CC_NOT_ACCESSED;

        Self {
            control,
            cbp: if length > 0 { buffer } else { 0 },
            next_td: next,
            be: if length > 0 {
                buffer + (length as u32) - 1
            } else {
                0
            },
        }
    }

    /// Create a STATUS TD
    pub fn status(is_in: bool, next: u32) -> Self {
        let mut control = if is_in {
            Self::CTRL_DP_IN
        } else {
            Self::CTRL_DP_OUT
        };
        control |= Self::CTRL_T_DATA1;
        control |= Self::CTRL_CC_NOT_ACCESSED;
        control |= 0 << Self::CTRL_DI_SHIFT; // Immediate interrupt

        Self {
            control,
            cbp: 0,
            next_td: next,
            be: 0,
        }
    }

    /// Get the DMA-updated condition code.
    pub fn condition_code(&self) -> u32 {
        // SAFETY: `self.control` is valid and aligned for reads.
        let control = unsafe { DmaCell::load(&raw const self.control) };
        (control >> Self::CTRL_CC_SHIFT) & 0xF
    }

    /// OHCI reserves both 0xe and 0xf for unprocessed TDs.
    pub fn is_complete(&self) -> bool {
        self.condition_code() < Self::CC_NOT_ACCESSED
    }

    /// Check if TD completed with a transfer error.
    pub fn has_error(&self) -> bool {
        let cc = self.condition_code();
        cc < Self::CC_NOT_ACCESSED && cc != Self::CC_NO_ERROR && cc != Self::CC_DATA_UNDERRUN
    }
}

// ============================================================================
// OHCI Controller
// ============================================================================

/// Maximum number of devices
const MAX_DEVICES: usize = 8;

/// Maximum number of ports
const MAX_PORTS: usize = 8;

/// OHCI Host Controller
pub struct OhciController {
    /// PCI address
    pci_address: PciAddress,
    /// Pointer to OHCI operational registers (hardware MMIO region)
    regs: *const ohci_regs::OhciRegs,
    /// Base address for port registers (first port at offset 0x54 from MMIO base)
    port_regs_base: u64,
    /// Number of ports
    num_ports: u8,
    /// Devices
    devices: [Option<UsbDevice>; MAX_DEVICES],
    /// Next device address
    next_address: u8,
    /// HCCA
    hcca: u64,
    /// Control ED list head
    control_ed: u64,
    /// Bulk ED list head
    bulk_ed: u64,
    /// DMA buffer
    dma_buffer: u64,
    /// Set when neither list quiescence nor controller reset succeeds.
    dma_quarantined: bool,
}

impl OhciController {
    /// DMA buffer size (64KB)
    const DMA_BUFFER_SIZE: usize = 64 * 1024;

    /// Create a new OHCI controller from a PCI device
    pub async fn new(pci_dev: &PciDevice) -> Result<Self, UsbError> {
        let mmio_base = pci_dev.mmio_base().ok_or(UsbError::NotReady)?;

        // Enable the device (bus master + memory space)
        pci::enable_device(pci_dev);

        // Set up typed register pointers
        let regs = mmio_base as *const ohci_regs::OhciRegs;
        let port_regs_base = mmio_base + ohci_regs::HCRHPORTSTATUS_BASE;

        // Read revision using typed registers
        let regs_ref = unsafe { &*regs };
        let version = regs_ref.hcrevision.read(HCREVISION::REV);
        log::info!("OHCI version: {}.{}", (version >> 4) & 0xF, version & 0xF);

        // Get number of ports from RhDescriptorA
        let num_ports = regs_ref.hcrhdescriptora.read(HCRHDESCRIPTORA::NDP) as u8;
        log::info!("OHCI: {} ports", num_ports);

        // Allocate HCCA (256-byte aligned)
        let hcca_mem = dma::allocate_pages_below_4g(1).ok_or(UsbError::AllocationFailed)?;
        hcca_mem.fill(0);
        let hcca = hcca_mem.as_ptr() as u64;

        // Allocate control ED
        let control_ed_mem = dma::allocate_pages_below_4g(1).ok_or(UsbError::AllocationFailed)?;
        control_ed_mem.fill(0);
        let control_ed = control_ed_mem.as_ptr() as u64;

        // Allocate bulk ED
        let bulk_ed_mem = dma::allocate_pages_below_4g(1).ok_or(UsbError::AllocationFailed)?;
        bulk_ed_mem.fill(0);
        let bulk_ed = bulk_ed_mem.as_ptr() as u64;

        // Allocate DMA buffer
        let dma_pages = Self::DMA_BUFFER_SIZE.div_ceil(4096);
        let dma_buffer_mem =
            dma::allocate_pages_below_4g(dma_pages as u64).ok_or(UsbError::AllocationFailed)?;
        let dma_buffer = dma_buffer_mem.as_ptr() as u64;

        let mut controller = Self {
            pci_address: pci_dev.address,
            regs,
            port_regs_base,
            num_ports: num_ports.min(MAX_PORTS as u8),
            devices: core::array::from_fn(|_| None),
            next_address: 1,
            hcca,
            control_ed,
            bulk_ed,
            dma_buffer,
            dma_quarantined: false,
        };

        controller.init().await?;

        Ok(controller)
    }

    /// Get operational registers reference
    #[inline]
    fn regs(&self) -> &ohci_regs::OhciRegs {
        unsafe { &*self.regs }
    }

    /// Get port registers reference for a specific port
    #[inline]
    fn port(&self, port: u8) -> &ohci_regs::OhciPortRegs {
        unsafe { &*((self.port_regs_base + port as u64 * 4) as *const ohci_regs::OhciPortRegs) }
    }

    fn quiesce_list(&mut self, control: bool) -> bool {
        if control {
            self.regs().hccontrol.modify(HCCONTROL::CLE::CLEAR);
        } else {
            self.regs().hccontrol.modify(HCCONTROL::BLE::CLEAR);
        }
        barrier::mmio_write();

        let stopped = wait_for(100, || {
            if control {
                self.regs().hccontrolcurrented.get() == 0
            } else {
                self.regs().hcbulkcurrented.get() == 0
            }
        });
        if !stopped {
            log::error!(
                "OHCI: {} list did not quiesce; resetting controller",
                if control { "control" } else { "bulk" }
            );
            if !self.reset_controller() {
                log::error!("OHCI: controller reset failed; quarantining DMA state");
            } else {
                log::error!(
                    "OHCI: controller reset leaves registers uninitialized; quarantining DMA state"
                );
            }
            self.dma_quarantined = true;
        }
        stopped
    }

    fn resume_list(&self, control: bool) {
        if control {
            self.regs().hccontrol.modify(HCCONTROL::CLE::SET);
        } else {
            self.regs().hccontrol.modify(HCCONTROL::BLE::SET);
        }
        barrier::mmio_write();
    }

    /// Initialize the controller
    async fn init(&mut self) -> Result<(), UsbError> {
        // Save frame interval (raw access for complex bit manipulation)
        let fminterval = self.regs().hcfminterval.get();
        let fminterval_toggle = fminterval & (1 << 31);

        // Check if BIOS owns the controller (SMM)
        if self.regs().hccontrol.is_set(HCCONTROL::IR) {
            // Request ownership
            self.regs().hccommandstatus.write(HCCOMMANDSTATUS::OCR::SET);
            exec::wait_for(500, || !self.regs().hccontrol.is_set(HCCONTROL::IR)).await;
        }

        // Determine current state
        let current_state = self.regs().hccontrol.read(HCCONTROL::HCFS);

        if current_state != 0 {
            // HCFS::Reset == 0; if not in reset, put into reset
            self.regs().hccontrol.write(HCCONTROL::HCFS::Reset);
            exec::sleep_ms(50).await;
        }

        // Reset the controller
        self.regs().hccommandstatus.write(HCCOMMANDSTATUS::HCR::SET);

        if !wait_for(100, || {
            !self.regs().hccommandstatus.is_set(HCCOMMANDSTATUS::HCR)
        }) {
            return Err(UsbError::Timeout);
        }

        // Now in USB Suspend state, we have 2ms to complete setup

        // Set up dummy EDs for control and bulk lists
        let control_ed = unsafe { &mut *(self.control_ed as *mut EndpointDescriptor) };
        control_ed.control = EndpointDescriptor::CTRL_K; // Skip this ED
        control_ed.next_ed = 0;

        let bulk_ed = unsafe { &mut *(self.bulk_ed as *mut EndpointDescriptor) };
        bulk_ed.control = EndpointDescriptor::CTRL_K;
        bulk_ed.next_ed = 0;

        // Publish HCCA and dummy EDs before programming controller registers
        // and transitioning to Operational.
        flush_cache_range(self.hcca, 256);
        flush_cache_range(self.control_ed, 32);
        flush_cache_range(self.bulk_ed, 32);
        barrier::mmio_write();

        // Set HCCA and ED list heads
        self.regs().hchcca.set(self.hcca as u32);
        self.regs().hccontrolheaded.set(self.control_ed as u32);
        self.regs().hcbulkheaded.set(self.bulk_ed as u32);

        // Restore frame interval with toggle inverted
        // FSLargestDataPacket = ((FrameInterval - 210) * 6 / 7) per OHCI spec
        let frame_interval = fminterval & 0x3FFF;
        let fslpd = ((frame_interval.saturating_sub(210)) * 6) / 7;
        let new_fminterval = frame_interval | (fslpd << 16) | (!fminterval_toggle & (1 << 31));
        self.regs().hcfminterval.set(new_fminterval);

        // Set periodic start (90% of frame interval)
        let periodic_start = ((fminterval & 0x3FFF) * 9) / 10;
        self.regs().hcperiodicstart.set(periodic_start);

        // Clear interrupt status (W1C - write all 1s to clear)
        self.regs().hcinterruptstatus.set(0xFFFFFFFF);

        // Enable control and bulk lists, go operational
        self.regs()
            .hccontrol
            .write(HCCONTROL::CLE::SET + HCCONTROL::BLE::SET + HCCONTROL::HCFS::Operational);

        // Power on all ports (LPSC - Local Power Status Change)
        self.regs().hcrhstatus.write(HCRHSTATUS::LPSC::SET);

        exec::sleep_ms(100).await; // Wait for power to stabilize

        log::info!("OHCI controller initialized");
        Ok(())
    }

    /// Internal control transfer
    fn control_transfer_internal(
        &mut self,
        device: super::controller::TransferTarget,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: Option<&mut [u8]>,
    ) -> Result<usize, UsbError> {
        if self.dma_quarantined {
            return Err(UsbError::NotReady);
        }
        let is_in = (request_type & 0x80) != 0;
        let data_len = data.as_ref().map(|h| h.len()).unwrap_or(0);
        if data_len > 4096 || data_len > u16::MAX as usize {
            return Err(UsbError::InvalidParameter);
        }

        // Build setup packet
        let setup_addr = self.dma_buffer;
        let setup_packet = SetupPacket::new(request_type, request, value, index, data_len as u16);
        unsafe {
            ptr::copy_nonoverlapping(setup_packet.as_bytes().as_ptr(), setup_addr as *mut u8, 8);
        }

        // Allocate ED and TDs
        let ed_addr = self.dma_buffer + 64;
        let td_base = ed_addr + 32;
        let data_buffer = td_base + 128;

        // Copy data for OUT
        if let Some(ref d) = data
            && !is_in
        {
            unsafe {
                ptr::copy_nonoverlapping(d.as_ptr(), data_buffer as *mut u8, d.len());
            }
        }

        // Create ED
        let ed = unsafe { &mut *(ed_addr as *mut EndpointDescriptor) };
        *ed = EndpointDescriptor::new(
            device.address,
            0,
            device.ep0_max_packet,
            device.speed == UsbSpeed::Low,
            None,
        );

        // Create TDs
        let setup_td = unsafe { &mut *(td_base as *mut TransferDescriptor) };
        let status_td_addr;

        if data_len > 0 {
            let data_td = unsafe { &mut *((td_base + 16) as *mut TransferDescriptor) };
            let status_td = unsafe { &mut *((td_base + 32) as *mut TransferDescriptor) };

            *setup_td = TransferDescriptor::setup(setup_addr as u32, (td_base + 16) as u32);
            *data_td = TransferDescriptor::data(
                data_buffer as u32,
                data_len,
                is_in,
                true,
                (td_base + 32) as u32,
            );
            status_td_addr = td_base + 32;
            ed.head_td = td_base as u32;
            ed.tail_td = (td_base + 48) as u32;
            *status_td = TransferDescriptor::status(!is_in, ed.tail_td);
        } else {
            let status_td = unsafe { &mut *((td_base + 16) as *mut TransferDescriptor) };

            *setup_td = TransferDescriptor::setup(setup_addr as u32, (td_base + 16) as u32);
            status_td_addr = td_base + 16;
            ed.head_td = td_base as u32;
            ed.tail_td = (td_base + 32) as u32;
            *status_td = TransferDescriptor::status(true, ed.tail_td);
        }

        flush_cache_range(setup_addr, 8);
        flush_cache_range(ed_addr, 32);
        flush_cache_range(td_base, 48);
        if data_len > 0 {
            if is_in {
                invalidate_cache_range(data_buffer, data_len);
            } else {
                flush_cache_range(data_buffer, data_len);
            }
        }
        barrier::dma_write();

        // Insert ED into control list
        let head_ed = unsafe { &mut *(self.control_ed as *mut EndpointDescriptor) };
        ed.next_ed = head_ed.next_ed;
        flush_cache_range(ed_addr, 32);
        head_ed.next_ed = ed_addr as u32;
        flush_cache_range(self.control_ed, 32);
        barrier::mmio_write();

        // Tell controller list is filled
        self.regs().hccommandstatus.write(HCCOMMANDSTATUS::CLF::SET);

        // Wait for completion
        let status_td = unsafe { &*(status_td_addr as *const TransferDescriptor) };
        let timeout = Timeout::from_ms(5000);

        let completed = loop {
            invalidate_cache_range(status_td_addr, 16);
            invalidate_cache_range(ed_addr, 16);
            barrier::dma_read();
            // A failed SETUP/DATA TD halts the ED before STATUS runs.
            // For success, wait for HeadP to reach TailP: the controller
            // may still be about to write HeadP after updating STATUS.
            // SAFETY: the ED stays allocated, and the cell is used only here.
            let head = unsafe { DmaCell::from_ptr(&raw mut ed.head_td) }.get();
            if head & EndpointDescriptor::HEAD_HALTED != 0 || head & !0xf == ed.tail_td {
                break true;
            }
            if timeout.is_expired() {
                break false;
            }
            core::hint::spin_loop();
        };
        let resume_list = !completed && self.quiesce_list(true);
        if self.dma_quarantined {
            return Err(UsbError::Timeout);
        }

        // Remove ED from the list only after a timed-out controller has stopped
        // fetching it.
        head_ed.next_ed = ed.next_ed;
        flush_cache_range(self.control_ed, 32);
        barrier::dma_write();

        invalidate_cache_range(td_base, 48);
        invalidate_cache_range(ed_addr, 32);

        // Check result
        if !completed {
            if resume_list {
                self.resume_list(true);
            }
            return Err(UsbError::Timeout);
        }

        let data_td =
            (data_len > 0).then(|| unsafe { &*((td_base + 16) as *const TransferDescriptor) });
        let failed = [Some(&*setup_td), data_td, Some(status_td)]
            .into_iter()
            .flatten()
            .find(|td| td.has_error());
        if let Some(failed) = failed {
            let cc = failed.condition_code();
            if cc == TransferDescriptor::CC_STALL {
                return Err(UsbError::Stall);
            }
            return Err(UsbError::TransactionError);
        }

        // Copy data for IN
        if let Some(d) = data
            && is_in
        {
            let data_td = unsafe { &*((td_base + 16) as *const TransferDescriptor) };
            let transferred = data_td
                .transferred(data_buffer as u32, data_len)
                .ok_or(UsbError::TransactionError)?;
            invalidate_cache_range(data_buffer, transferred);
            // SAFETY: `transferred` is at most `data_len`, the length of both.
            unsafe {
                ptr::copy_nonoverlapping(data_buffer as *const u8, d.as_mut_ptr(), transferred);
            }
            return Ok(transferred);
        }

        Ok(data_len)
    }
}

impl UsbController for OhciController {
    fn controller_type(&self) -> &'static str {
        "OHCI"
    }

    fn pci_address(&self) -> PciAddress {
        self.pci_address
    }

    fn control_transfer(
        &mut self,
        device: u8,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: Option<&mut [u8]>,
    ) -> Result<usize, UsbError> {
        let target = self
            .get_device(device)
            .ok_or(UsbError::DeviceNotFound)?
            .target();
        self.control_transfer_internal(target, request_type, request, value, index, data)
    }

    fn get_device_mut(&mut self, address: u8) -> Option<&mut UsbDevice> {
        self.devices
            .iter_mut()
            .find_map(|h| h.as_mut().filter(|h| h.address == address))
    }

    fn bulk_transfer(
        &mut self,
        device: u8,
        endpoint: u8,
        is_in: bool,
        data: &mut [u8],
    ) -> Result<usize, UsbError> {
        if self.dma_quarantined {
            return Err(UsbError::NotReady);
        }
        let dev = self.get_device(device).ok_or(UsbError::DeviceNotFound)?;

        let pipe = dev.bulk(endpoint, is_in)?;
        let ep_info = pipe.info;

        let max_packet = ep_info.max_packet_size;
        let address = dev.address;
        let is_low_speed = dev.speed == UsbSpeed::Low;
        // OHCI TDs can span up to 8KB (two 4KB pages), but we limit to
        // 4096 bytes per TD to avoid crossing page boundaries and to stay
        // within safe limits for all controllers.
        let max_per_td = if max_packet > 0 {
            4096usize.min(data.len())
        } else {
            4096usize
        };

        let ed_addr = self.dma_buffer;
        let td_addr = ed_addr + 32;
        let data_buffer = td_addr + 32;

        let mut total_transferred = 0usize;
        let mut offset = 0usize;
        let mut toggle = pipe.toggle;

        while offset < data.len() {
            let chunk = (data.len() - offset).min(max_per_td);

            // Copy data for OUT
            if !is_in {
                unsafe {
                    ptr::copy_nonoverlapping(
                        data.as_ptr().add(offset),
                        data_buffer as *mut u8,
                        chunk,
                    );
                }
            }

            // Create ED
            let ed = unsafe { &mut *(ed_addr as *mut EndpointDescriptor) };
            *ed = EndpointDescriptor::new(
                address,
                endpoint,
                max_packet,
                is_low_speed,
                Some(if is_in { Direction::In } else { Direction::Out }),
            );

            // Create TD for this chunk
            let td = unsafe { &mut *(td_addr as *mut TransferDescriptor) };
            *td = TransferDescriptor::data(
                data_buffer as u32,
                chunk,
                is_in,
                toggle,
                (td_addr + 16) as u32,
            );
            td.control &= !TransferDescriptor::CTRL_DI_NONE;
            td.control |= 0 << TransferDescriptor::CTRL_DI_SHIFT;

            ed.head_td = td_addr as u32 | if toggle { 2 } else { 0 };
            ed.tail_td = (td_addr + 16) as u32;

            flush_cache_range(ed_addr, 32);
            flush_cache_range(td_addr, 32);
            if is_in {
                invalidate_cache_range(data_buffer, chunk);
            } else {
                flush_cache_range(data_buffer, chunk);
            }
            barrier::dma_write();

            // Insert into bulk list
            let head_ed = unsafe { &mut *(self.bulk_ed as *mut EndpointDescriptor) };
            ed.next_ed = head_ed.next_ed;
            flush_cache_range(ed_addr, 32);
            head_ed.next_ed = ed_addr as u32;
            flush_cache_range(self.bulk_ed, 32);
            barrier::mmio_write();

            // Trigger bulk list
            self.regs().hccommandstatus.write(HCCOMMANDSTATUS::BLF::SET);

            // The TD status can be published before the final ED writeback.
            // Wait for the controller's HeadP, not just the TD condition code,
            // before unlinking and rebuilding this ED for the next command.
            let timeout = Timeout::from_ms(5000);
            let completed = loop {
                invalidate_cache_range(ed_addr, 32);
                barrier::dma_read();
                // SAFETY: the ED stays allocated, and the cell is used only here.
                let head = unsafe { DmaCell::from_ptr(&raw mut ed.head_td) }.get();
                if head & EndpointDescriptor::HEAD_HALTED != 0 || head & !0xf == ed.tail_td {
                    break true;
                }
                if timeout.is_expired() {
                    break false;
                }
                core::hint::spin_loop();
            };
            let resume_list = !completed && self.quiesce_list(false);
            if self.dma_quarantined {
                return Err(UsbError::Timeout);
            }

            // Remove from the list only after a timed-out controller has stopped
            // fetching this ED and TD.
            head_ed.next_ed = ed.next_ed;
            flush_cache_range(self.bulk_ed, 32);
            barrier::dma_write();

            invalidate_cache_range(td_addr, 32);
            invalidate_cache_range(ed_addr, 32);

            // Check result
            if !completed {
                if resume_list {
                    self.resume_list(false);
                }
                return Err(UsbError::Timeout);
            }

            if td.has_error() {
                if td.condition_code() == TransferDescriptor::CC_STALL {
                    return Err(UsbError::Stall);
                }
                return Err(UsbError::TransactionError);
            }

            // Calculate transferred for this chunk
            let transferred = td
                .transferred(data_buffer as u32, chunk)
                .ok_or(UsbError::TransactionError)?;

            // Get toggle from hardware
            // SAFETY: the ED stays allocated, and the cell is used only here.
            let head = unsafe { DmaCell::from_ptr(&raw mut ed.head_td) }.get();
            toggle = head & EndpointDescriptor::HEAD_TOGGLE != 0;

            // Copy data for IN
            if is_in && transferred > 0 {
                invalidate_cache_range(data_buffer, transferred);
                unsafe {
                    ptr::copy_nonoverlapping(
                        data_buffer as *const u8,
                        data.as_mut_ptr().add(offset),
                        transferred,
                    );
                }
            }

            total_transferred += transferred;
            offset += chunk;

            // Short packet means transfer is done
            if transferred < chunk {
                break;
            }
        }

        // Update toggle
        if let Some(dev) = self.get_device_mut(device) {
            dev.set_bulk_toggle(is_in, toggle);
        }

        Ok(total_transferred)
    }

    fn devices(&self) -> &[Option<UsbDevice>] {
        &self.devices
    }
}

impl OhciController {
    /// Clean up the controller before handing off to the OS
    ///
    /// This must be called before ExitBootServices to ensure Linux's OHCI
    /// driver can properly initialize the controller. Following libpayload's
    /// ohci_shutdown pattern.
    fn reset_controller(&mut self) -> bool {
        // 1. Stop the controller (disable all list processing)
        self.regs().hccontrol.modify(
            HCCONTROL::PLE::CLEAR
                + HCCONTROL::CLE::CLEAR
                + HCCONTROL::BLE::CLEAR
                + HCCONTROL::IE::CLEAR,
        );

        // 2. Reset the controller and confirm HCR clears.
        self.regs().hccommandstatus.write(HCCOMMANDSTATUS::HCR::SET);
        let reset_ok = wait_for(100, || {
            !self.regs().hccommandstatus.is_set(HCCOMMANDSTATUS::HCR)
        });

        // 3. Put controller in reset state
        self.regs().hccontrol.set(0);
        crate::time::delay_ms(10);
        reset_ok
    }

    pub fn cleanup(&mut self) {
        log::debug!("OHCI cleanup: stopping and resetting controller");
        if !self.reset_controller() {
            log::warn!("OHCI cleanup: HCR did not clear within timeout");
        }
        log::debug!("OHCI cleanup complete");
    }
}

impl PortController for OhciController {
    fn root_ports(&self) -> (RootKind, u8) {
        (RootKind::Ohci, self.num_ports)
    }

    fn legacy_devices(&mut self) -> Option<(&mut [Option<UsbDevice>], &mut u8)> {
        Some((&mut self.devices, &mut self.next_address))
    }

    fn legacy_control(
        &mut self,
        device: &UsbDevice,
        request: Control,
        data: Option<&mut [u8]>,
    ) -> Result<usize, UsbError> {
        self.control_transfer_internal(
            device.target(),
            request.ty,
            request.request,
            request.value,
            request.index,
            data,
        )
    }

    #[cfg_attr(
        not(feature = "xhci"),
        expect(
            clippy::needless_update,
            reason = "extra fields exist when the xhci feature is enabled"
        )
    )]
    fn root_status(&self, port: u8) -> RootStatus {
        let status = self.port(port).portsc.extract();
        RootStatus {
            connected: status.is_set(HCRHPORTSTATUS::CCS),
            changed: status.is_set(HCRHPORTSTATUS::CSC),
            enabled: status.is_set(HCRHPORTSTATUS::PES),
            resetting: status.is_set(HCRHPORTSTATUS::PRS),
            low_speed: status.is_set(HCRHPORTSTATUS::LSDA),
            ..RootStatus::default()
        }
    }

    fn root_command(&mut self, port: u8, command: RootCommand) {
        self.port(port).portsc.write(match command {
            RootCommand::ClearChanges => {
                HCRHPORTSTATUS::CSC::SET
                    + HCRHPORTSTATUS::PESC::SET
                    + HCRHPORTSTATUS::PSSC::SET
                    + HCRHPORTSTATUS::OCIC::SET
                    + HCRHPORTSTATUS::PRSC::SET
            }
            RootCommand::Reset => HCRHPORTSTATUS::PRS::SET,
            RootCommand::AckReset => HCRHPORTSTATUS::PRSC::SET,
            // Writing bit 0 clears Port Enable (reading it reports CCS).
            RootCommand::Disable => HCRHPORTSTATUS::CCS::SET,
            _ => unreachable!(),
        });
    }
}
