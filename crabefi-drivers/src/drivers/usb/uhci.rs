//! UHCI (USB 1.1) Host Controller Interface driver
//!
//! This module provides support for USB 1.1 full/low-speed devices via the
//! Universal Host Controller Interface (Intel's USB 1.x controller).
//!
//! # References
//! - UHCI Design Guide Revision 1.1
//! - libpayload uhci.c

use super::controller::{SetupPacket, UsbController, UsbDevice, UsbError, UsbSpeed};
use super::port::{Control, PortController, RootCommand, RootKind, RootStatus};
use super::uhci_regs::{PORTSC, USBCMD, USBSTS, UhciRegs};
use crate::arch::{flush_cache_range, invalidate_cache_range};
use crate::barrier;
use crate::dma::{self, DmaCell};
use crate::drivers::pci::{self, PciAddress, PciDevice};
use crate::exec;
use crate::time::{Timeout, wait_for};
use core::ptr;
use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};

// ============================================================================
// UHCI Data Structures
// ============================================================================

/// Frame List Pointer (entry in frame list)
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct FrameListPointer(pub u32);

impl FrameListPointer {
    /// Terminate bit
    pub const TERMINATE: u32 = 1 << 0;
    /// QH/TD select (1 = QH)
    pub const QH: u32 = 1 << 1;

    /// Create a terminated pointer
    pub fn terminated() -> Self {
        Self(Self::TERMINATE)
    }
}

/// Queue Head (16 bytes, 16-byte aligned)
#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
pub struct QueueHead {
    /// Head Link Pointer (horizontal)
    pub head_link: u32,
    /// Element Link Pointer (vertical - to TDs)
    pub element_link: u32,
    /// Reserved for software use
    pub reserved: [u32; 2],
}

impl QueueHead {
    /// Terminate bit
    pub const TERMINATE: u32 = 1 << 0;
    /// QH/TD select
    pub const QH: u32 = 1 << 1;

    /// # Safety
    /// `addr` must identify a live, aligned QH. The CPU may access its element
    /// link only according to the schedule publication and retirement rules.
    unsafe fn element_link_at<'a>(addr: u64) -> &'a DmaCell<u32> {
        let qh = addr as *mut Self;
        // SAFETY: the link is a live DMA word, and no Rust reference aliases it.
        unsafe { DmaCell::from_ptr(&raw mut (*qh).element_link) }
    }

    /// Create a new QH
    pub fn new() -> Self {
        Self {
            head_link: Self::TERMINATE,
            element_link: Self::TERMINATE,
            reserved: [0; 2],
        }
    }
}

/// Transfer Descriptor (32 bytes, 16-byte aligned)
#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
pub struct TransferDescriptor {
    /// Link Pointer
    pub link_ptr: u32,
    /// Control and Status
    pub ctrl_sts: u32,
    /// Token
    pub token: u32,
    /// Buffer Pointer
    pub buffer_ptr: u32,
    /// Reserved for software use
    pub reserved: [u32; 4],
}

/// Options for one DATA packet; SETUP and STATUS use fixed options.
struct DataPacket {
    is_in: bool,
    toggle: bool,
    detect_short_packet: bool,
    speed: UsbSpeed,
}

tock_registers::register_bitfields![u32, TD_TOKEN [MAX_LENGTH OFFSET(21) NUMBITS(11) []]];

impl TransferDescriptor {
    /// # Safety
    /// `addr` must identify a live, aligned TD with no Rust reference to its status.
    unsafe fn status_at<'a>(addr: u64) -> &'a DmaCell<u32> {
        let td = addr as *mut Self;
        // SAFETY: the caller guarantees a live TD and no aliasing CPU access.
        unsafe { DmaCell::from_ptr(&raw mut (*td).ctrl_sts) }
    }

    // Link Pointer bits
    pub const LP_TERMINATE: u32 = 1 << 0;
    pub const LP_QH: u32 = 1 << 1;
    pub const LP_DEPTH_FIRST: u32 = 1 << 2;

    // Control/Status bits
    pub const CS_ACTLEN_MASK: u32 = 0x7FF; // Actual length
    pub const CS_STATUS_SHIFT: u32 = 16;
    pub const CS_BITSTUFF: u32 = 1 << 17;
    pub const CS_CRC_TIMEOUT: u32 = 1 << 18;
    pub const CS_NAK: u32 = 1 << 19;
    pub const CS_BABBLE: u32 = 1 << 20;
    pub const CS_DATABUFFER: u32 = 1 << 21;
    pub const CS_STALLED: u32 = 1 << 22;
    pub const CS_ACTIVE: u32 = 1 << 23;
    pub const CS_IOC: u32 = 1 << 24;
    pub const CS_IOS: u32 = 1 << 25;
    pub const CS_LOWSPEED: u32 = 1 << 26;
    pub const CS_CERR_SHIFT: u32 = 27;
    pub const CS_CERR_MASK: u32 = 3 << 27;
    pub const CS_SPD: u32 = 1 << 29;
    pub const CS_ERROR_MASK: u32 = Self::CS_BITSTUFF
        | Self::CS_CRC_TIMEOUT
        | Self::CS_BABBLE
        | Self::CS_DATABUFFER
        | Self::CS_STALLED;

    // Token bits
    pub const TK_PID_MASK: u32 = 0xFF;
    pub const TK_PID_SETUP: u32 = 0x2D;
    pub const TK_PID_IN: u32 = 0x69;
    pub const TK_PID_OUT: u32 = 0xE1;
    pub const TK_DEVADDR_SHIFT: u32 = 8;
    pub const TK_DEVADDR_MASK: u32 = 0x7F << 8;
    pub const TK_ENDPOINT_SHIFT: u32 = 15;
    pub const TK_ENDPOINT_MASK: u32 = 0xF << 15;
    pub const TK_TOGGLE: u32 = 1 << 19;
    pub const TK_MAXLEN_SHIFT: u32 = 21;
    pub const TK_MAXLEN_MASK: u32 = 0x7FF << 21;

    /// Create a SETUP TD
    // Sequential TD field setup reads clearer than one large struct literal.
    #[expect(
        clippy::field_reassign_with_default,
        reason = "existing descriptor/controller setup"
    )]
    pub fn setup(device: u8, buffer: u32, next: u32, is_low_speed: bool) -> Self {
        let mut td = Self::default();
        td.link_ptr = if next != 0 {
            next | Self::LP_DEPTH_FIRST
        } else {
            Self::LP_TERMINATE
        };
        td.ctrl_sts = Self::CS_ACTIVE | (3 << Self::CS_CERR_SHIFT);
        if is_low_speed {
            td.ctrl_sts |= Self::CS_LOWSPEED;
        }
        td.token = Self::TK_PID_SETUP
            | ((device as u32) << Self::TK_DEVADDR_SHIFT)
            | (7 << Self::TK_MAXLEN_SHIFT); // 8 bytes - 1
        td.buffer_ptr = buffer;
        td
    }

    /// Create a DATA TD.
    fn data(
        device: u8,
        endpoint: u8,
        buffer: u32,
        length: u16,
        next: u32,
        packet: DataPacket,
    ) -> Self {
        let link_ptr = if next != 0 {
            next | Self::LP_DEPTH_FIRST
        } else {
            Self::LP_TERMINATE
        };
        let mut ctrl_sts = Self::CS_ACTIVE | (3 << Self::CS_CERR_SHIFT);
        if packet.speed == UsbSpeed::Low {
            ctrl_sts |= Self::CS_LOWSPEED;
        }
        if packet.detect_short_packet {
            ctrl_sts |= Self::CS_SPD;
        }
        let pid = if packet.is_in {
            Self::TK_PID_IN
        } else {
            Self::TK_PID_OUT
        };
        // MaxLen encodes byte count minus one; all ones encodes a null packet.
        let max_length = length
            .checked_sub(1)
            .map_or(TD_TOKEN::MAX_LENGTH.mask, u32::from);
        let token = pid
            | (u32::from(device) << Self::TK_DEVADDR_SHIFT)
            | (u32::from(endpoint) << Self::TK_ENDPOINT_SHIFT)
            | TD_TOKEN::MAX_LENGTH.val(max_length).value
            | if packet.toggle { Self::TK_TOGGLE } else { 0 };
        Self {
            link_ptr,
            ctrl_sts,
            token,
            buffer_ptr: buffer,
            ..Self::default()
        }
    }

    /// Create a STATUS TD
    // Sequential TD field setup reads clearer than one large struct literal.
    #[expect(
        clippy::field_reassign_with_default,
        reason = "existing descriptor/controller setup"
    )]
    pub fn status(device: u8, is_in: bool, next: u32, is_low_speed: bool) -> Self {
        let mut td = Self::default();
        td.link_ptr = if next != 0 {
            next | Self::LP_DEPTH_FIRST
        } else {
            Self::LP_TERMINATE
        };
        td.ctrl_sts = Self::CS_ACTIVE | Self::CS_IOC | (3 << Self::CS_CERR_SHIFT);
        if is_low_speed {
            td.ctrl_sts |= Self::CS_LOWSPEED;
        }
        td.token = if is_in {
            Self::TK_PID_IN
        } else {
            Self::TK_PID_OUT
        } | ((device as u32) << Self::TK_DEVADDR_SHIFT)
            | Self::TK_TOGGLE
            | (0x7FF << Self::TK_MAXLEN_SHIFT); // Null packet
        td.buffer_ptr = 0;
        td
    }

    /// Check if TD is active
    pub fn is_active(&self) -> bool {
        (self.ctrl_sts & Self::CS_ACTIVE) != 0
    }

    /// Check if TD has error
    pub fn has_error(&self) -> bool {
        (self.ctrl_sts & Self::CS_ERROR_MASK) != 0
    }

    /// Get actual length
    pub fn actual_length(&self) -> usize {
        Self::length_in(self.ctrl_sts)
    }

    /// The actual length in a control and status dword.
    fn length_in(ctrl_sts: u32) -> usize {
        let actlen = ctrl_sts & Self::CS_ACTLEN_MASK;
        if actlen == Self::CS_ACTLEN_MASK {
            0
        } else {
            (actlen + 1) as usize
        }
    }
}

// ============================================================================
// UHCI Controller
// ============================================================================

/// Maximum number of devices
const MAX_DEVICES: usize = 8;

/// UHCI Host Controller
pub struct UhciController {
    /// PCI address
    pci_address: PciAddress,
    /// I/O base address
    io_base: u16,
    /// Number of ports (usually 2)
    num_ports: u8,
    /// Devices
    devices: [Option<UsbDevice>; MAX_DEVICES],
    /// Next device address
    next_address: u8,
    /// Frame list
    frame_list: u64,
    /// QH for bulk/control
    qh: u64,
    /// DMA buffer
    dma_buffer: u64,
    /// Set when neither schedule halt nor HCRESET succeeds.
    dma_quarantined: bool,
}

impl UhciController {
    /// DMA buffer size (64KB)
    const DMA_BUFFER_SIZE: usize = 64 * 1024;
    /// Frame list entries
    const FRAME_LIST_SIZE: usize = 1024;

    /// Create a new UHCI controller from a PCI device
    pub async fn new(pci_dev: &PciDevice) -> Result<Self, UsbError> {
        // UHCI uses I/O ports, not MMIO
        // BAR4 (or BAR0 on some) contains the I/O base
        let io_base = pci_dev.io_base().ok_or(UsbError::NotReady)?.get();

        // Enable the device (bus master + I/O space)
        pci::enable_device(pci_dev);

        log::info!("UHCI controller at I/O base {:#x}", io_base);

        // Allocate frame list (4KB aligned)
        let frame_list_mem = dma::allocate_pages_below_4g(1).ok_or(UsbError::AllocationFailed)?;
        let frame_list = frame_list_mem.as_ptr() as u64;

        // Allocate QH
        let qh_mem = dma::allocate_pages_below_4g(1).ok_or(UsbError::AllocationFailed)?;
        qh_mem.fill(0);
        let qh = qh_mem.as_ptr() as u64;

        // Allocate DMA buffer
        let dma_pages = Self::DMA_BUFFER_SIZE.div_ceil(4096);
        let dma_buffer_mem =
            dma::allocate_pages_below_4g(dma_pages as u64).ok_or(UsbError::AllocationFailed)?;
        let dma_buffer = dma_buffer_mem.as_ptr() as u64;

        let mut controller = Self {
            pci_address: pci_dev.address,
            io_base,
            num_ports: 2, // UHCI always has 2 root hub ports
            devices: core::array::from_fn(|_| None),
            next_address: 1,
            frame_list,
            qh,
            dma_buffer,
            dma_quarantined: false,
        };

        controller.init().await?;

        // Boot enumerates the bus after EHCI routes any companion ports.

        Ok(controller)
    }

    /// Get typed register accessors for this controller's I/O port range
    #[inline]
    fn regs(&self) -> UhciRegs {
        UhciRegs::new(self.io_base)
    }

    // Stop/start take at most 100 ms each, and reset recovery 160 ms.
    // Reserve this time once, not once per packet of a bulk transfer.
    const TRANSFER_WORK_MS: u64 = 5000 - 360;

    /// Retire a QH before reusing its descriptors. On error UHCI can leave
    /// the link on the failed TD, so clearing it requires a stopped schedule.
    fn retire_qh(&mut self, retired: bool) {
        let halted = !retired && self.stop_schedule();
        if !retired && !halted {
            log::error!("UHCI: schedule did not halt; resetting controller");
            if !self.reset_controller() {
                log::error!("UHCI: HCRESET did not complete; quarantining DMA state");
                self.dma_quarantined = true;
                return;
            }
            // Reset clears FLBASEADD/FRNUM and halts the controller; quarantine
            // so later transfers cannot restart an uninitialized schedule.
            self.dma_quarantined = true;
        }
        // SAFETY: the QH is still live; the prior TD retired or the controller halted.
        unsafe { QueueHead::element_link_at(self.qh) }.set(QueueHead::TERMINATE);
        flush_cache_range(self.qh, core::mem::size_of::<QueueHead>());
        barrier::dma_write();
        if halted && !self.start_schedule() {
            log::error!("UHCI: schedule did not restart; resetting controller");
            if !self.reset_controller() {
                log::error!("UHCI: HCRESET did not complete; quarantining DMA state");
            }
            self.dma_quarantined = true;
        }
    }

    fn stop_schedule(&self) -> bool {
        let regs = self.regs();
        regs.usbcmd().modify(USBCMD::RS::CLEAR);
        barrier::mmio_write();
        wait_for(100, || regs.usbsts().is_set(USBSTS::HCHALTED))
    }

    fn start_schedule(&self) -> bool {
        let regs = self.regs();
        regs.usbcmd().modify(USBCMD::RS::SET);
        barrier::mmio_write();
        wait_for(100, || !regs.usbsts().is_set(USBSTS::HCHALTED))
    }

    /// Disable PIRQ and legacy SMI/trap enables, and acknowledge all pending
    /// legacy events. USBLEGSUP is in PCI configuration space, separate from
    /// the host controller registers reset by HCRESET.
    fn disable_legacy_support(&self) {
        const USBLEGSUP: u16 = 0xc0;
        // Write ones only to the W1C flags, as Linux's uhci_reset_hc does.
        // RMW would preserve pending flags that become set after the read.
        const LEGACY_STATUS_W1C: u16 = 0x8f00;
        pci::write_config_u16(self.pci_address, USBLEGSUP, LEGACY_STATUS_W1C);
    }

    /// Initialize the controller
    async fn init(&mut self) -> Result<(), UsbError> {
        // First disable legacy support (BIOS keyboard emulation via SMM)
        self.disable_legacy_support();

        let regs = self.regs();

        // Stop the controller
        regs.usbcmd().set(0);

        // Wait for halt
        wait_for(100, || regs.usbsts().is_set(USBSTS::HCHALTED));

        // Global reset
        regs.usbcmd().write(USBCMD::GRESET::SET);
        exec::sleep_ms(50).await;
        regs.usbcmd().set(0);
        exec::sleep_ms(10).await;

        // Host controller reset
        regs.usbcmd().write(USBCMD::HCRESET::SET);

        if !exec::wait_for(100, || !regs.usbcmd().is_set(USBCMD::HCRESET)).await {
            return Err(UsbError::Timeout);
        }

        // SAFETY: the aligned QH is allocated below 4 GiB and not yet published.
        unsafe {
            ptr::NonNull::new(self.qh as *mut QueueHead)
                .expect("allocated QH")
                .write(QueueHead::new())
        };

        // Initialize frame list - all point to our QH
        let frame_list = self.frame_list as *mut u32;
        for i in 0..Self::FRAME_LIST_SIZE {
            // SAFETY: the frame list page holds `FRAME_LIST_SIZE` entries.
            unsafe { DmaCell::from_ptr(frame_list.add(i)) }.set(
                (u32::try_from(self.qh).expect("DMA address below 4 GiB")) | FrameListPointer::QH,
            );
        }

        flush_cache_range(self.qh, core::mem::size_of::<QueueHead>());
        flush_cache_range(self.frame_list, Self::FRAME_LIST_SIZE * 4);

        // Set frame list base
        regs.flbaseadd()
            .set(u32::try_from(self.frame_list).expect("DMA address below 4 GiB"));

        // Set frame number to 0
        regs.frnum().set(0);

        // Clear status
        regs.usbsts().set(0xFFFF);

        // Disable interrupts
        regs.usbintr().set(0);

        // Start the controller
        regs.usbcmd()
            .write(USBCMD::RS::SET + USBCMD::CF::SET + USBCMD::MAXP::SET);

        // Wait for running
        exec::wait_for(100, || !regs.usbsts().is_set(USBSTS::HCHALTED)).await;

        exec::sleep_ms(100).await;

        log::info!("UHCI controller initialized");
        Ok(())
    }

    /// Maximum number of data TDs per control transfer
    ///
    /// Supports up to 256-byte transfers with 8-byte packets (low-speed worst case).
    const MAX_DATA_TDS: usize = 32;

    /// Internal control transfer
    ///
    /// In UHCI, each TD handles exactly one USB packet. Control transfers with
    /// data larger than max_packet_size require multiple data TDs, each carrying
    /// up to max_packet_size bytes with alternating DATA0/DATA1 toggles.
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
        let is_low_speed = device.speed == UsbSpeed::Low;
        let max_packet = device.ep0_max_packet.max(8) as usize;

        // Build setup packet at start of DMA buffer
        let setup_addr = self.dma_buffer;
        let setup_len = u16::try_from(data_len).map_err(|_| UsbError::InvalidParameter)?;
        let setup_packet = SetupPacket::new(request_type, request, value, index, setup_len);
        unsafe {
            ptr::copy_nonoverlapping(setup_packet.as_bytes().as_ptr(), setup_addr as *mut u8, 8);
        }

        // DMA buffer layout:
        //   [0..8)       setup packet
        //   [64..)       TDs: setup(1) + data(N) + status(1), each 32 bytes
        //   [2048..)     data buffer  (DMA_BUFFER_SIZE - 2048 bytes available)
        const DATA_BUF_OFFSET: usize = 2048;
        let data_buf_capacity = Self::DMA_BUFFER_SIZE - DATA_BUF_OFFSET;
        if data_len > data_buf_capacity {
            log::warn!(
                "UHCI: control transfer data ({} bytes) exceeds DMA buffer ({})",
                data_len,
                data_buf_capacity,
            );
            return Err(UsbError::InvalidParameter);
        }
        let td_base = self.dma_buffer + 64;
        let data_buffer = self.dma_buffer + DATA_BUF_OFFSET as u64;

        // Copy data for OUT transfers
        if let Some(ref d) = data
            && !is_in
        {
            unsafe {
                ptr::copy_nonoverlapping(d.as_ptr(), data_buffer as *mut u8, d.len());
            }
        }

        // Calculate number of data TDs (one per packet).
        // Reject transfers that would require more TDs than we support rather
        // than silently truncating the data.
        let num_data_tds = if data_len > 0 {
            let n = data_len.div_ceil(max_packet);
            if n > Self::MAX_DATA_TDS {
                log::warn!(
                    "UHCI: control transfer needs {} TDs, max is {}",
                    n,
                    Self::MAX_DATA_TDS,
                );
                return Err(UsbError::InvalidParameter);
            }
            n
        } else {
            0
        };

        // TD addresses
        let setup_td_addr = td_base;
        let first_data_td_addr = td_base + 32;
        let status_td_addr = td_base + 32 * (1 + num_data_tds) as u64;

        // Build setup TD
        let next_after_setup = if num_data_tds > 0 {
            u32::try_from(first_data_td_addr).expect("DMA address below 4 GiB")
        } else {
            u32::try_from(status_td_addr).expect("DMA address below 4 GiB")
        };
        // SAFETY: this aligned TD slot belongs to the unpublished DMA chain.
        let setup_td = unsafe {
            ptr::NonNull::new(setup_td_addr as *mut TransferDescriptor)
                .expect("allocated TD")
                .as_mut()
        };
        *setup_td = TransferDescriptor::setup(
            device.address,
            u32::try_from(setup_addr).expect("DMA address below 4 GiB"),
            next_after_setup,
            is_low_speed,
        );

        // Build data TDs (one per packet, alternating DATA1/DATA0)
        let mut toggle = true; // First data packet after SETUP is DATA1
        let mut remaining = data_len;
        for i in 0..num_data_tds {
            let chunk = remaining.min(max_packet);
            let td_addr = first_data_td_addr + (i as u64) * 32;
            let next_td = if i + 1 < num_data_tds {
                u32::try_from(td_addr + 32).expect("DMA address below 4 GiB")
            } else {
                u32::try_from(status_td_addr).expect("DMA address below 4 GiB")
            };
            let buf_offset = i * max_packet;

            // SAFETY: this aligned TD slot belongs to the unpublished DMA chain.
            let td = unsafe {
                ptr::NonNull::new(td_addr as *mut TransferDescriptor)
                    .expect("allocated TD")
                    .as_mut()
            };
            *td = TransferDescriptor::data(
                device.address,
                0,
                u32::try_from(data_buffer + buf_offset as u64).expect("DMA address below 4 GiB"),
                u16::try_from(chunk).map_err(|_| UsbError::InvalidParameter)?,
                next_td,
                DataPacket {
                    is_in,
                    toggle,
                    detect_short_packet: is_in && i + 1 < num_data_tds,
                    speed: device.speed,
                },
            );
            toggle = !toggle;
            remaining -= chunk;
        }

        // Build status TD (opposite direction from data, DATA1 toggle)
        // SAFETY: this aligned TD slot belongs to the unpublished DMA chain.
        let status_td = unsafe {
            ptr::NonNull::new(status_td_addr as *mut TransferDescriptor)
                .expect("allocated TD")
                .as_mut()
        };
        let status_dir_in = if data_len > 0 { !is_in } else { true };
        *status_td = TransferDescriptor::status(device.address, status_dir_in, 0, is_low_speed);

        flush_cache_range(setup_addr, 8);
        if data_len > 0 {
            if is_in {
                invalidate_cache_range(data_buffer, data_len);
            } else {
                flush_cache_range(data_buffer, data_len);
            }
        }
        flush_cache_range(td_base, 32 * (num_data_tds + 2));
        barrier::dma_write();

        // Point QH element to first TD
        // SAFETY: the live QH has no outstanding transfer and no CPU alias.
        let element_link = unsafe { QueueHead::element_link_at(self.qh) };
        element_link.set(u32::try_from(setup_td_addr).expect("DMA address below 4 GiB"));
        flush_cache_range(self.qh, core::mem::size_of::<QueueHead>());
        barrier::dma_write();

        // Wait for status TD completion. CS_SPD stops vertical traversal on a
        // short packet, so redirect the QH to the status stage when that occurs.
        let timeout = Timeout::from_ms(Self::TRANSFER_WORK_MS);
        let mut repaired_short_packet = false;
        let (result, retired) = loop {
            invalidate_cache_range(td_base, 32 * (num_data_tds + 2));
            invalidate_cache_range(self.qh, core::mem::size_of::<QueueHead>());
            barrier::dma_read();
            // SAFETY: the QH and TDs stay allocated for this transfer, and
            // each cell is used only for the read on its line.
            let retired = element_link.get() & QueueHead::TERMINATE != 0;
            let status = unsafe { TransferDescriptor::status_at(status_td_addr) }.get();
            let setup = unsafe { TransferDescriptor::status_at(setup_td_addr) }.get();
            let data_statuses = (0..num_data_tds).map(|index| unsafe {
                TransferDescriptor::status_at(first_data_td_addr + index as u64 * 32).get()
            });
            if let Some(result) = control_completion(setup, data_statuses, status, retired) {
                break (result, retired);
            }
            if is_in && !repaired_short_packet {
                for i in 0..num_data_tds.saturating_sub(1) {
                    let td_addr = first_data_td_addr + (i as u64) * 32;
                    // SAFETY: the TD is live and hardware may update its status.
                    let status = unsafe { TransferDescriptor::status_at(td_addr) }.get();
                    let expected = (data_len - i * max_packet).min(max_packet);
                    if status & (TransferDescriptor::CS_ACTIVE | TransferDescriptor::CS_ERROR_MASK)
                        == 0
                        && TransferDescriptor::length_in(status) < expected
                    {
                        element_link
                            .set(u32::try_from(status_td_addr).expect("DMA address below 4 GiB"));
                        flush_cache_range(self.qh, core::mem::size_of::<QueueHead>());
                        barrier::dma_write();
                        repaired_short_packet = true;
                        break;
                    }
                }
            }

            if timeout.is_expired() {
                break (Err(UsbError::Timeout), retired);
            }
            core::hint::spin_loop();
        };
        self.retire_qh(retired);
        result?;
        invalidate_cache_range(td_base, 32 * (num_data_tds + 2));
        barrier::dma_read();

        // Copy received data for IN transfers
        if let Some(d) = data
            && is_in
        {
            let mut total = 0usize;
            for i in 0..num_data_tds {
                let td_addr = first_data_td_addr + (i as u64) * 32;
                // SAFETY: this TD still belongs to the DMA chain just retired.
                let status = unsafe { TransferDescriptor::status_at(td_addr) }.get();
                let chunk_transferred = TransferDescriptor::length_in(status);
                let buf_offset = i * max_packet;
                let copy_len = chunk_transferred.min(d.len() - total);
                if copy_len > 0 {
                    invalidate_cache_range(data_buffer + buf_offset as u64, copy_len);
                    unsafe {
                        ptr::copy_nonoverlapping(
                            (data_buffer + buf_offset as u64) as *const u8,
                            d.as_mut_ptr().add(total),
                            copy_len,
                        );
                    }
                }
                total += chunk_transferred;
                // Short packet means device has no more data
                if chunk_transferred < max_packet {
                    break;
                }
            }
            return Ok(total);
        }

        Ok(data_len)
    }
}

/// Active TD errors can still be retried by UHCI. Only an inactive TD
/// reports a terminal error, even if STATUS was never reached.
fn control_completion(
    setup: u32,
    data: impl Iterator<Item = u32>,
    status: u32,
    retired: bool,
) -> Option<Result<(), UsbError>> {
    for td in core::iter::once(setup)
        .chain(data)
        .chain(core::iter::once(status))
    {
        if td & TransferDescriptor::CS_ACTIVE == 0 && td & TransferDescriptor::CS_ERROR_MASK != 0 {
            return Some(Err(if td & TransferDescriptor::CS_STALLED != 0 {
                UsbError::Stall
            } else {
                UsbError::TransactionError
            }));
        }
    }
    (retired && status & TransferDescriptor::CS_ACTIVE == 0).then_some(Ok(()))
}

#[cfg(test)]
mod control_tests {
    use super::*;

    #[test]
    fn terminal_setup_stall_does_not_wait_for_status() {
        assert!(matches!(
            control_completion(
                TransferDescriptor::CS_STALLED,
                [TransferDescriptor::CS_ACTIVE].into_iter(),
                TransferDescriptor::CS_ACTIVE,
                false
            ),
            Some(Err(UsbError::Stall))
        ));
    }
    #[test]
    fn terminal_data_stall_does_not_wait_for_status() {
        assert!(matches!(
            control_completion(
                0,
                [0, TransferDescriptor::CS_STALLED].into_iter(),
                TransferDescriptor::CS_ACTIVE,
                false
            ),
            Some(Err(UsbError::Stall))
        ));
    }
    #[test]
    fn status_error_is_terminal_even_without_link_retirement() {
        assert!(matches!(
            control_completion(
                0,
                [0].into_iter(),
                TransferDescriptor::CS_CRC_TIMEOUT,
                false
            ),
            Some(Err(UsbError::TransactionError))
        ));
        assert!(control_completion(0, [0].into_iter(), 0, false).is_none());
        assert!(matches!(
            control_completion(0, [0].into_iter(), 0, true),
            Some(Ok(()))
        ));
        assert!(
            control_completion(
                0,
                [TransferDescriptor::CS_ACTIVE | TransferDescriptor::CS_CRC_TIMEOUT].into_iter(),
                TransferDescriptor::CS_ACTIVE,
                false
            )
            .is_none()
        );
    }
}

impl UsbController for UhciController {
    fn controller_type(&self) -> &'static str {
        "UHCI"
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

        let speed = dev.speed;
        let address = dev.address;
        // UHCI TDs can encode up to 2048 bytes (11-bit MaxLen field), but we
        // limit to max_packet_size to stay within spec and avoid crossing page
        // boundaries in a single TD.
        let max_packet = ep_info.max_packet_size as usize;
        let max_per_td = if max_packet > 0 { max_packet } else { 64 };

        let td_addr = self.dma_buffer;
        let data_buffer = td_addr + 64;

        let mut total_transferred = 0usize;
        let mut offset = 0usize;
        let mut toggle = pipe.toggle;

        let timeout = Timeout::from_ms(Self::TRANSFER_WORK_MS);
        while offset < data.len() {
            if timeout.is_expired() {
                return Err(UsbError::Timeout);
            }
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

            // Create TD for this chunk
            let mut transfer = TransferDescriptor::data(
                address,
                endpoint,
                u32::try_from(data_buffer).expect("DMA address below 4 GiB"),
                u16::try_from(chunk).map_err(|_| UsbError::InvalidParameter)?,
                0,
                DataPacket {
                    is_in,
                    toggle,
                    detect_short_packet: false,
                    speed,
                },
            );
            transfer.ctrl_sts |= TransferDescriptor::CS_IOC;
            let td = td_addr as *mut TransferDescriptor;
            // SAFETY: the TD is in the DMA buffer, and the controller does not
            // have it now.
            unsafe { td.write(transfer) };

            flush_cache_range(td_addr, 32);
            if is_in {
                invalidate_cache_range(data_buffer, chunk);
            } else {
                flush_cache_range(data_buffer, chunk);
            }
            barrier::dma_write();

            // Point QH to TD
            // SAFETY: the live QH has no outstanding transfer and no CPU alias.
            let element_link = unsafe { QueueHead::element_link_at(self.qh) };
            element_link.set(u32::try_from(td_addr).expect("DMA address below 4 GiB"));
            flush_cache_range(self.qh, core::mem::size_of::<QueueHead>());
            barrier::dma_write();

            // UHCI clears TD.Active before writing the QH element link.
            // Until the link is retired the controller could overwrite the
            // next submission with this transfer's terminate pointer.
            let (status, retired) = loop {
                invalidate_cache_range(td_addr, 32);
                invalidate_cache_range(self.qh, core::mem::size_of::<QueueHead>());
                barrier::dma_read();
                // SAFETY: the TD and QH stay allocated for this transfer.
                let status = unsafe { DmaCell::from_ptr(&raw mut (*td).ctrl_sts) }.get();
                let retired = element_link.get() & QueueHead::TERMINATE != 0;
                if status & TransferDescriptor::CS_ACTIVE == 0
                    && (retired || status & TransferDescriptor::CS_ERROR_MASK != 0)
                {
                    break (Some(status), retired);
                }
                if timeout.is_expired() {
                    break (None, false);
                }
                core::hint::spin_loop();
            };
            self.retire_qh(retired);

            let status = match status {
                // A packet can still get through after the timeout, before the
                // schedule stops.
                None if !self.dma_quarantined => {
                    invalidate_cache_range(td_addr, 32);
                    barrier::dma_read();
                    // SAFETY: the TD stays allocated for this transfer.
                    let status = unsafe { DmaCell::from_ptr(&raw mut (*td).ctrl_sts) }.get();
                    (status & TransferDescriptor::CS_ACTIVE == 0).then_some(status)
                }
                status => status,
            };
            let Some(status) = status else {
                return Err(UsbError::Timeout);
            };
            if status & TransferDescriptor::CS_ERROR_MASK != 0 {
                return Err(if status & TransferDescriptor::CS_STALLED != 0 {
                    UsbError::Stall
                } else {
                    UsbError::TransactionError
                });
            }

            let transferred = TransferDescriptor::length_in(status).min(chunk);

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

            // A later TD can fail, and the device has this one.
            toggle = !toggle;
            if let Some(dev) = self.get_device_mut(device) {
                dev.set_bulk_toggle(is_in, toggle);
            }
            total_transferred += transferred;
            offset += chunk;

            // Short packet means transfer is done (device had less data)
            if transferred < chunk {
                break;
            }
        }

        Ok(total_transferred)
    }

    fn devices(&self) -> &[Option<UsbDevice>] {
        &self.devices
    }
}

impl UhciController {
    /// Clean up the controller before handing off to the OS
    ///
    /// This must be called before ExitBootServices to ensure Linux's UHCI
    /// driver can properly initialize the controller. Following libpayload's
    /// uhci_shutdown and uhci_reset patterns.
    fn reset_controller(&mut self) -> bool {
        let regs = self.regs();

        self.disable_legacy_support();
        regs.usbintr().set(0);
        // 1. Stop the controller
        regs.usbcmd().set(0);

        // 2. Global Reset (hold for at least 10ms per UHCI spec 2.1.1)
        regs.usbcmd().write(USBCMD::GRESET::SET);
        crate::time::delay_ms(50);
        regs.usbcmd().set(0);
        crate::time::delay_ms(10);

        // 3. Host Controller Reset
        regs.usbcmd().write(USBCMD::HCRESET::SET);

        // Wait for reset to complete (should be quick, timeout after 100ms)
        let reset_ok = wait_for(100, || !regs.usbcmd().is_set(USBCMD::HCRESET));

        // Leave both interrupt gates disabled and acknowledge any status
        // latched during the reset, before the OS unmasks the shared GSI.
        regs.usbintr().set(0);
        regs.usbsts().set(0x1f);
        self.disable_legacy_support();
        reset_ok
    }

    pub fn cleanup(&mut self) {
        log::debug!("UHCI cleanup: stopping and resetting controller");
        if !self.reset_controller() {
            log::warn!("UHCI cleanup: HCRESET did not clear within timeout");
        }
        log::debug!("UHCI cleanup complete");
    }
}

impl PortController for UhciController {
    fn root_ports(&self) -> (RootKind, u8) {
        (RootKind::Uhci, self.num_ports)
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

    fn root_status(&self, port: u8) -> RootStatus {
        let status = self.regs().portsc(port).extract();
        RootStatus {
            connected: status.is_set(PORTSC::CCS),
            changed: status.is_set(PORTSC::CSC),
            enabled: status.is_set(PORTSC::PE),
            low_speed: status.is_set(PORTSC::LSDA),
            ..RootStatus::default()
        }
    }

    fn root_command(&mut self, port: u8, command: RootCommand) {
        let reg = self.regs().portsc(port);
        reg.set(root_port_write(reg.get(), command));
    }
}

fn root_port_write(status: u16, command: RootCommand) -> u16 {
    let w1c = PORTSC::CSC::SET + PORTSC::PEC::SET;
    let clear_suspend = matches!(command, RootCommand::Reset | RootCommand::EndReset);
    let command = match command {
        RootCommand::ClearChanges => w1c,
        RootCommand::Reset => PORTSC::PR::SET + PORTSC::PE::CLEAR,
        RootCommand::EndReset => PORTSC::PR::CLEAR,
        RootCommand::Enable => PORTSC::PE::SET,
        RootCommand::Disable => PORTSC::PR::CLEAR + PORTSC::PE::CLEAR,
        _ => unreachable!(),
    };
    // Reset matches the original PR-only write followed by zero;
    // never preserve suspend or resume signalling from a previous owner.
    let clear = if clear_suspend {
        w1c + PORTSC::SUSPEND::SET + PORTSC::RD::SET
    } else {
        w1c
    };
    command.modify(status & !clear.value)
}

#[cfg(test)]
#[test]
fn port_reset_does_not_keep_firmware_suspend_or_ack_connection_change() {
    let status = (PORTSC::SUSPEND::SET + PORTSC::RD::SET + PORTSC::CSC::SET).value;
    assert_eq!(
        root_port_write(status, RootCommand::Reset),
        PORTSC::PR::SET.value
    );
    assert_eq!(
        root_port_write(status | PORTSC::PR::SET.value, RootCommand::EndReset),
        0
    );
}
