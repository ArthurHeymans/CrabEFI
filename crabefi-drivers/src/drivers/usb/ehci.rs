//! EHCI (USB 2.0) Host Controller Interface driver
//!
//! This module provides support for USB 2.0 high-speed devices via the
//! Enhanced Host Controller Interface.
//!
//! # Architecture
//!
//! EHCI uses two main data structures for transfers:
//! - Queue Head (QH): Describes an endpoint and links to transfer descriptors
//! - Queue Element Transfer Descriptor (qTD): Describes a single transfer
//!
//! The controller maintains two schedules:
//! - Asynchronous schedule: For control and bulk transfers (linked list of QHs)
//! - Periodic schedule: For interrupt and isochronous transfers (frame list)
//!
//! # References
//! - EHCI Specification 1.0
//! - U-Boot drivers/usb/host/ehci-hcd.c
//! - libpayload ehci.c

use super::controller::{SetupPacket, UsbController, UsbDevice, UsbError, UsbSpeed};
use super::port::{Control, PortController, RootCommand, RootKind, RootStatus};
use crate::arch::{flush_cache_range, invalidate_cache_range};
use crate::barrier;
use crate::dma::{self, DmaCell};
use crate::drivers::pci::{self, PciAddress, PciDevice};
use crate::exec;
use crate::time::{Timeout, wait_for};
use core::{
    mem,
    ptr::{self, NonNull},
};
use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};
use tock_registers::{LocalRegisterCopy, registers::ReadOnly};

// Import register definitions from ehci_regs module
use super::ehci_regs::{
    // Bitfield types for typed register access
    CAPLENGTH_HCIVERSION,
    CONFIGFLAG,
    DEBUG_CAPABILITY,
    DEBUG_CONTROL,
    DEBUG_PORT_CAP_ID,
    // Register struct types
    EhciCapRegs,
    EhciOpRegs,
    EhciPortRegs,
    HCCPARAMS,
    HCSPARAMS,
    PORTSC,
    QTD_TERMINATE,
    USBCMD,
    USBLEGSUP_CAP_ID,
    USBSTS,
    // QH constants
    qh_ep_caps,
    qh_ep_chars,
    qh_link,
    // qTD constants
    qtd_token,
    // Legacy support
    usblegsup,
};

tock_registers::register_bitfields![u32, QTD_TOKEN [BYTES OFFSET(16) NUMBITS(15) []]];

// ============================================================================
// EHCI Data Structures (Memory-mapped)
// ============================================================================

/// Transfer Overlay - same layout as qTD but without alignment requirements
/// Used inside QH where it must start at offset 16 (not 32)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct QtdOverlay {
    /// Next qTD Pointer
    pub next_qtd: u32,
    /// Alternate Next qTD Pointer
    pub alt_next_qtd: u32,
    /// qTD Token
    pub token: u32,
    /// Buffer Pointer Page 0 + Current Offset
    pub buffer: [u32; 5],
    /// Extended Buffer Pointer (for 64-bit)
    pub buffer_hi: [u32; 5],
}

impl Default for QtdOverlay {
    fn default() -> Self {
        Self {
            next_qtd: Qtd::TERMINATE,
            alt_next_qtd: Qtd::TERMINATE,
            token: 0,
            buffer: [0; 5],
            buffer_hi: [0; 5],
        }
    }
}

/// Queue Element Transfer Descriptor (qTD) - 32 bytes minimum, 32-byte aligned
/// Standalone qTDs must be 32-byte aligned per EHCI spec section 3.5
#[repr(C, align(32))]
#[derive(Clone, Copy)]
pub struct Qtd {
    /// Next qTD Pointer
    pub next_qtd: u32,
    /// Alternate Next qTD Pointer
    pub alt_next_qtd: u32,
    /// qTD Token
    pub token: u32,
    /// Buffer Pointer Page 0 + Current Offset
    pub buffer: [u32; 5],
    /// Extended Buffer Pointer (for 64-bit)
    pub buffer_hi: [u32; 5],
}

impl Default for Qtd {
    fn default() -> Self {
        Self {
            next_qtd: Self::TERMINATE,
            alt_next_qtd: Self::TERMINATE,
            token: 0,
            buffer: [0; 5],
            buffer_hi: [0; 5],
        }
    }
}

impl Qtd {
    fn page_offset(addr: u64) -> usize {
        usize::try_from(addr % 4096).expect("offset within a 4 KiB page")
    }

    fn set_buffer_pointer(&mut self, index: usize, addr: u64) {
        let [a, b, c, d, e, f, g, h] = addr.to_le_bytes();
        self.buffer[index] = u32::from_le_bytes([a, b, c, d]);
        self.buffer_hi[index] = u32::from_le_bytes([e, f, g, h]);
    }

    fn remaining_bytes(token: u32) -> usize {
        QTD_TOKEN::BYTES.read(token) as usize
    }

    /// The token of the qTD at `addr`, which the controller writes back.
    ///
    /// # Safety
    ///
    /// `addr` must be the address of a live qTD, and the cell must be used
    /// under the rules of [`DmaCell::from_ptr`].
    unsafe fn token_at<'a>(addr: u64) -> &'a DmaCell<u32> {
        // SAFETY: the caller guarantees `addr` is a live, aligned qTD.
        unsafe { DmaCell::from_ptr(&raw mut (*(addr as *mut Qtd)).token) }
    }

    // Re-export constants from ehci_regs for compatibility
    pub const TERMINATE: u32 = QTD_TERMINATE;

    // Token status bits
    pub const TOKEN_STATUS_ACTIVE: u32 = qtd_token::STATUS_ACTIVE;
    pub const TOKEN_STATUS_HALTED: u32 = qtd_token::STATUS_HALTED;
    pub const TOKEN_STATUS_BUFFER_ERR: u32 = qtd_token::STATUS_BUFFER_ERR;
    pub const TOKEN_STATUS_BABBLE: u32 = qtd_token::STATUS_BABBLE;
    pub const TOKEN_STATUS_XACT_ERR: u32 = qtd_token::STATUS_XACT_ERR;
    pub const TOKEN_STATUS_MISSED_UFRAME: u32 = qtd_token::STATUS_MISSED_UFRAME;
    pub const TOKEN_STATUS_PERR: u32 = qtd_token::STATUS_PERR;

    // PID codes
    pub const TOKEN_PID_OUT: u32 = qtd_token::PID_OUT;
    pub const TOKEN_PID_IN: u32 = qtd_token::PID_IN;
    pub const TOKEN_PID_SETUP: u32 = qtd_token::PID_SETUP;

    // Token field positions
    pub const TOKEN_CERR_SHIFT: u32 = qtd_token::CERR_SHIFT;
    pub const TOKEN_IOC: u32 = qtd_token::IOC;
    pub const TOKEN_BYTES_SHIFT: u32 = qtd_token::BYTES_SHIFT;
    pub const TOKEN_BYTES_MASK: u32 = qtd_token::BYTES_MASK;
    pub const TOKEN_TOGGLE: u32 = qtd_token::TOGGLE;

    /// Create a new qTD
    pub fn new() -> Self {
        Self::default()
    }

    /// Set up buffers for a transfer
    pub fn max_transfer_len(addr: u64) -> usize {
        let page_window = 5 * 0x1000 - Self::page_offset(addr);
        page_window.min(0x7fff)
    }

    pub fn set_buffers(&mut self, addr: u64, len: usize) -> Result<(), UsbError> {
        if len > Self::max_transfer_len(addr) || addr.checked_add(len as u64).is_none() {
            return Err(UsbError::InvalidParameter);
        }

        self.buffer = [0; 5];
        self.buffer_hi = [0; 5];
        self.set_buffer_pointer(0, addr);

        let pages = (Self::page_offset(addr) + len).div_ceil(0x1000).max(1);
        let first_page = addr & !0x0fff;
        for index in 1..pages {
            let page = first_page
                .checked_add((index * 0x1000) as u64)
                .ok_or(UsbError::InvalidParameter)?;
            self.set_buffer_pointer(index, page);
        }
        Ok(())
    }

    /// Check if qTD is active
    pub fn is_active(&self) -> bool {
        (self.token & Self::TOKEN_STATUS_ACTIVE) != 0
    }

    /// Check if qTD has error
    pub fn has_error(&self) -> bool {
        (self.token
            & (Self::TOKEN_STATUS_HALTED
                | Self::TOKEN_STATUS_BUFFER_ERR
                | Self::TOKEN_STATUS_BABBLE
                | Self::TOKEN_STATUS_XACT_ERR))
            != 0
    }

    /// Check if qTD is halted (stalled)
    pub fn is_halted(&self) -> bool {
        (self.token & Self::TOKEN_STATUS_HALTED) != 0
    }

    /// Get actual bytes transferred
    pub fn bytes_transferred(&self, total: usize) -> usize {
        let remaining = Self::remaining_bytes(self.token);
        total.saturating_sub(remaining)
    }
}

/// Queue Head (QH) - 48 bytes minimum, 32-byte aligned
/// Per EHCI spec section 3.6, the layout is:
/// - DWord 0 (offset 0): Queue Head Horizontal Link Pointer
/// - DWord 1 (offset 4): Endpoint Characteristics
/// - DWord 2 (offset 8): Endpoint Capabilities
/// - DWord 3 (offset 12): Current qTD Pointer
/// - DWords 4-11 (offset 16): Transfer Overlay (embedded qTD)
#[repr(C, align(32))]
#[derive(Clone, Copy)]
pub struct Qh {
    /// Queue Head Horizontal Link Pointer
    pub qh_link: u32,
    /// Endpoint Characteristics
    pub ep_chars: u32,
    /// Endpoint Capabilities
    pub ep_caps: u32,
    /// Current qTD Pointer
    pub current_qtd: u32,
    /// Transfer overlay (qTD that HC uses for state) - must be at offset 16!
    pub overlay: QtdOverlay,
}

impl Default for Qh {
    fn default() -> Self {
        Self {
            qh_link: Self::TERMINATE,
            ep_chars: 0,
            ep_caps: 0,
            current_qtd: 0,
            overlay: QtdOverlay::default(),
        }
    }
}

impl Qh {
    /// # Safety
    /// `addr` must identify a live, aligned QH with no CPU alias to its link word.
    unsafe fn link_at<'a>(addr: u64) -> &'a DmaCell<u32> {
        let qh = addr as *mut Self;
        // SAFETY: the link is a live DMA word, and no Rust reference aliases it.
        unsafe { DmaCell::from_ptr(&raw mut (*qh).qh_link) }
    }

    // Re-export link pointer constants from ehci_regs
    pub const TERMINATE: u32 = qh_link::TERMINATE;
    pub const TYPE_QH: u32 = qh_link::TYPE_QH;

    // Endpoint Characteristics constants
    pub const EP_DEVADDR_MASK: u32 = qh_ep_chars::DEVADDR_MASK;
    pub const EP_ENDPT_SHIFT: u32 = qh_ep_chars::ENDPT_SHIFT;
    pub const EP_EPS_FULL: u32 = qh_ep_chars::EPS_FULL;
    pub const EP_EPS_LOW: u32 = qh_ep_chars::EPS_LOW;
    pub const EP_EPS_HIGH: u32 = qh_ep_chars::EPS_HIGH;
    pub const EP_DTC: u32 = qh_ep_chars::DTC;
    pub const EP_HEAD: u32 = qh_ep_chars::HEAD;
    pub const EP_MAXPKT_SHIFT: u32 = qh_ep_chars::MAXPKT_SHIFT;
    pub const EP_CTRL: u32 = qh_ep_chars::CTRL;
    pub const EP_RL_SHIFT: u32 = qh_ep_chars::RL_SHIFT;

    // Endpoint Capabilities constants
    pub const CAP_SMASK_SHIFT: u32 = qh_ep_caps::SMASK_SHIFT;
    pub const CAP_CMASK_SHIFT: u32 = qh_ep_caps::CMASK_SHIFT;
    pub const CAP_HUBADDR_SHIFT: u32 = qh_ep_caps::HUBADDR_SHIFT;
    pub const CAP_PORTNUM_SHIFT: u32 = qh_ep_caps::PORTNUM_SHIFT;
    pub const CAP_MULT_SHIFT: u32 = qh_ep_caps::MULT_SHIFT;

    /// Create a new QH
    pub fn new() -> Self {
        Self::default()
    }

    /// Configure QH for a device endpoint
    pub fn configure(
        &mut self,
        device_addr: u8,
        endpoint: u8,
        max_packet: u16,
        speed: UsbSpeed,
        is_control: bool,
    ) {
        self.configure_with_hub(device_addr, endpoint, max_packet, speed, is_control, 0, 0);
    }

    /// Configure QH with hub support for split transactions
    // Split-transaction parameters mirror the EHCI QH layout 1:1.
    #[expect(
        clippy::too_many_arguments,
        reason = "existing signature; bundle into a struct if touched further"
    )]
    pub fn configure_with_hub(
        &mut self,
        device_addr: u8,
        endpoint: u8,
        max_packet: u16,
        speed: UsbSpeed,
        is_control: bool,
        hub_addr: u8,
        hub_port: u8,
    ) {
        let eps = match speed {
            UsbSpeed::Low => Self::EP_EPS_LOW,
            UsbSpeed::Full => Self::EP_EPS_FULL,
            _ => Self::EP_EPS_HIGH,
        };

        self.ep_chars = (device_addr as u32 & Self::EP_DEVADDR_MASK)
            | ((endpoint as u32) << Self::EP_ENDPT_SHIFT)
            | eps
            | Self::EP_DTC // Data toggle from qTD
            | ((max_packet as u32) << Self::EP_MAXPKT_SHIFT)
            | (8 << Self::EP_RL_SHIFT); // NAK reload = 8

        if is_control && speed != UsbSpeed::High {
            self.ep_chars |= Self::EP_CTRL;
        }

        // High-bandwidth multiplier = 1
        self.ep_caps = 1 << Self::CAP_MULT_SHIFT;

        // For low/full-speed devices behind a high-speed hub, set hub address
        // and port number for split transactions. Per EHCI 1.0 §3.6.2, S-Mask
        // must be zero for Queue Heads in the Asynchronous Schedule (C-Mask is
        // periodic-only).
        if hub_addr != 0 && speed != UsbSpeed::High {
            self.ep_caps |= (hub_addr as u32) << Self::CAP_HUBADDR_SHIFT;
            self.ep_caps |= (hub_port as u32) << Self::CAP_PORTNUM_SHIFT;
        }
    }

    /// Configure QH for an Interrupt IN endpoint in the Periodic Schedule.
    ///
    /// Per EHCI 1.0 §3.6.2:
    /// - NAK Count Reload (`RL`) must be 0 in the Periodic Schedule.
    /// - `S-Mask` selects the start microframe (microframe 0).
    /// - Low/full-speed devices behind a high-speed hub also set `Hub Addr`,
    ///   `Port Number`, and `C-Mask` (complete splits in microframes 2, 3, 4).
    pub fn configure_periodic_interrupt(
        &mut self,
        device_addr: u8,
        endpoint: u8,
        max_packet: u16,
        speed: UsbSpeed,
        hub_addr: u8,
        hub_port: u8,
    ) {
        let eps = match speed {
            UsbSpeed::Low => Self::EP_EPS_LOW,
            UsbSpeed::Full => Self::EP_EPS_FULL,
            _ => Self::EP_EPS_HIGH,
        };

        self.ep_chars = (device_addr as u32 & Self::EP_DEVADDR_MASK)
            | ((endpoint as u32) << Self::EP_ENDPT_SHIFT)
            | eps
            | Self::EP_DTC // Data toggle from qTD
            | ((max_packet as u32) << Self::EP_MAXPKT_SHIFT);

        self.ep_caps = (1 << Self::CAP_MULT_SHIFT) | (0x01 << Self::CAP_SMASK_SHIFT);

        if hub_addr != 0 && speed != UsbSpeed::High {
            self.ep_caps |= (hub_addr as u32) << Self::CAP_HUBADDR_SHIFT;
            self.ep_caps |= (hub_port as u32) << Self::CAP_PORTNUM_SHIFT;
            self.ep_caps |= 0x1C << Self::CAP_CMASK_SHIFT;
        }
    }
}

// ============================================================================
// EHCI Controller
// ============================================================================

#[cfg(test)]
#[path = "ehci_debug_tests.rs"]
mod debug_port_tests;

/// Maximum number of devices
const MAX_DEVICES: usize = 16;

/// Maximum number of ports
const MAX_PORTS: u8 = 15;

/// Decode the one-based debug BAR number and its MMIO-relative offset.
fn debug_port_address(capability: u32, bars: &[pci::PciBar; 6]) -> Option<u64> {
    let capability = LocalRegisterCopy::<u32, DEBUG_CAPABILITY::Register>::new(capability);
    let index = capability.read(DEBUG_CAPABILITY::BAR).checked_sub(1)? as usize;
    let bar = bars.get(index)?;
    if !matches!(
        bar.bar_type,
        pci::BarType::Memory32 | pci::BarType::Memory64
    ) || bar.address == 0
    {
        return None;
    }
    let offset = u64::from(capability.read(DEBUG_CAPABILITY::OFFSET));
    let end = offset.checked_add(mem::size_of::<u32>() as u64)?;
    // Enumeration is read-only and leaves size zero when the extent is unknown.
    // Honor a supplied extent without destructively sizing a live BAR.
    if bar.size != 0 && end > bar.size {
        return None;
    }
    let address = bar.address.checked_add(offset)?;
    if !offset.is_multiple_of(mem::align_of::<u32>() as u64)
        || !address.is_multiple_of(mem::align_of::<u32>() as u64)
    {
        return None;
    }
    let last = bar.address.checked_add(end.checked_sub(1)?)?;
    if bar.bar_type == pci::BarType::Memory32 && last > u64::from(u32::MAX) {
        return None;
    }
    Some(address)
}

/// Check decode and ownership using exactly one control-register snapshot.
fn debug_port_active(
    command: pci::CommandRegister,
    capability: u32,
    bars: &[pci::PciBar; 6],
    read_control: impl FnOnce(u64) -> u32,
) -> bool {
    // All ones is PCI's absent/error response, not valid memory decode.
    if command.bits() == u16::MAX || !command.contains(pci::CommandRegister::MEMORY_ENABLE) {
        return false;
    }
    let Some(address) = debug_port_address(capability, bars) else {
        return false;
    };
    let control = LocalRegisterCopy::<u32, DEBUG_CONTROL::Register>::new(read_control(address));
    control.get() != u32::MAX
        && control.matches_all(
            DEBUG_CONTROL::OWNER::SET + DEBUG_CONTROL::ENABLED::SET + DEBUG_CONTROL::IN_USE::SET,
        )
}

/// A firmware-owned EHCI debug port must survive driver discovery. Resetting
/// its controller destroys the host's DebugOutput, potentially from inside a
/// log call. Use the standard capability, not board IDs or a fixed BAR offset.
pub(crate) fn debug_port_in_use(device: &PciDevice) -> bool {
    let Ok(Some(capability)) = pci::find_capability(device.address, DEBUG_PORT_CAP_ID) else {
        return false;
    };
    debug_port_active(
        pci::command_register(device.address),
        pci::read_config_u32(device.address, u16::from(capability)),
        &device.bars,
        |address| {
            // SAFETY: as with the controller's other MMIO accesses, the platform
            // must provide CPU-accessible assigned PCI resources and the device
            // must advertise a valid register offset. The helper checks decode,
            // alignment, overflow and any known BAR extent, but cannot establish
            // the platform's CPU mapping or an unknown (zero-sized) BAR extent.
            // This is one read; no writes or ownership changes are performed.
            let control = NonNull::new(address as *mut ReadOnly<u32, DEBUG_CONTROL::Register>)
                .expect("assigned debug-port BAR");
            unsafe { control.as_ref() }.get()
        },
    )
}

/// Persistent Periodic Schedule Interrupt IN endpoint state.
///
/// Backed by a single 4 KiB DMA page below 4 GiB laid out as:
/// - `+0x000`: `Qh` (96 bytes, 32-byte aligned)
/// - `+0x080`: `Qtd` slot 0 (64 bytes, 32-byte aligned)
/// - `+0x0C0`: `Qtd` slot 1 (64 bytes, 32-byte aligned)
/// - `+0x100`: data buffer (up to 3840 bytes, never crosses a 4 KiB page)
///
/// Uses EHCI's two-qTD dummy-tail pattern (§4.10.2): `qtd_addrs[active_idx]` is
/// the armed qTD pointing to the inactive dummy `qtd_addrs[active_idx ^ 1]`.
/// When the active qTD retires, the HC advances to the dummy and idles on its
/// `ACTIVE == 0` token, so re-arming only writes the qTDs and never touches the
/// live QH overlay.
struct PeriodicInterrupt {
    device: u8,
    endpoint: u8,
    qh_addr: u64,
    qtd_addrs: [u64; 2],
    active_idx: usize,
    buf_addr: u64,
    len: usize,
    toggle: bool,
    is_split: bool,
    interval_frames: usize,
}

impl PeriodicInterrupt {
    const QTD0_OFFSET: u64 = 0x80;
    const QTD1_OFFSET: u64 = 0xC0;
    const BUF_OFFSET: u16 = 0x100;
    const MAX_BUF_LEN: usize = 4096 - Self::BUF_OFFSET as usize;

    fn active_qtd(&self) -> u64 {
        self.qtd_addrs[self.active_idx]
    }

    fn dummy_qtd(&self) -> u64 {
        self.qtd_addrs[self.active_idx ^ 1]
    }

    /// Convert USB `bInterval` to a power-of-two frame stride in `1..=8` ms
    /// (never slower than the endpoint's advertised interval per USB 2.0 §5.7.4).
    fn frame_stride(speed: UsbSpeed, b_interval: u8) -> usize {
        let frames = match speed {
            UsbSpeed::High => {
                // High-speed bInterval is 2^(bInterval - 1) microframes (1/8 ms each).
                let exp = b_interval.saturating_sub(1).min(15);
                (1usize << exp) / 8
            }
            _ => usize::from(b_interval),
        };
        match frames {
            0..=1 => 1,
            2..=3 => 2,
            4..=7 => 4,
            _ => 8,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PeriodicRebuild {
    Ok,
    StopTimeout,
    StartTimeout,
}

/// Classify a halted periodic qTD token as Stall vs TransactionError.
///
/// Bit 0 (`STATUS_PERR`) is Ping State on high-speed endpoints and Split ERR
/// on low/full-speed split endpoints (EHCI 1.0 §3.5.3).
fn halted_periodic_error(token: u32, is_split: bool) -> UsbError {
    let mut bus_errors = Qtd::TOKEN_STATUS_BUFFER_ERR
        | Qtd::TOKEN_STATUS_BABBLE
        | Qtd::TOKEN_STATUS_XACT_ERR
        | Qtd::TOKEN_STATUS_MISSED_UFRAME;
    if is_split {
        bus_errors |= Qtd::TOKEN_STATUS_PERR;
    }
    if (token & bus_errors) == 0 {
        UsbError::Stall
    } else {
        UsbError::TransactionError
    }
}

/// Retirement state of the persistent bulk Queue Head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BulkQhState {
    /// Not in the software async schedule and confirmed retired by hardware.
    Detached,
    /// Linked into the async schedule.
    Linked,
    /// Removed from the software async schedule, awaiting hardware retirement
    /// (IAA or confirmed !ASS) before it can be rewritten or re-linked.
    AwaitingRetirement,
}

/// EHCI Host Controller
pub struct EhciController {
    /// PCI address
    pci_address: PciAddress,
    /// Pointer to capability registers (hardware MMIO region — must remain referenced)
    cap_regs: *const EhciCapRegs,
    /// Pointer to operational registers
    op_regs: *const EhciOpRegs,
    /// Base address for port registers (first port at offset 0x44 from op_regs)
    port_regs_base: u64,
    /// Number of ports
    num_ports: u8,
    /// 64-bit addressing supported
    has_64bit: bool,
    /// Devices
    devices: [Option<UsbDevice>; MAX_DEVICES],
    /// Next device address
    next_address: u8,
    /// Async schedule list head QH
    async_qh: u64,
    /// Periodic frame list
    periodic_list: u64,
    /// DMA buffer for transfers
    dma_buffer: u64,
    /// QH pool
    qh_pool: u64,
    /// qTD pool
    qtd_pool: u64,
    /// Bulk transfer QH (kept linked for performance)
    bulk_qh: u64,
    /// Bulk transfer qTD
    bulk_qtd: u64,
    /// Retirement state of the persistent bulk QH
    bulk_qh_state: BulkQhState,
    /// Active periodic Interrupt IN endpoints
    interrupt_polls: alloc::vec::Vec<PeriodicInterrupt>,
    /// Retired periodic QH pages awaiting confirmed schedule stop or reset
    retired_interrupt_pages: alloc::vec::Vec<u64>,
    /// Pending periodic schedule rebuild/restart after a stop or start timeout
    periodic_schedule_dirty: bool,
}

impl EhciController {
    /// DMA buffer size (64KB)
    const DMA_BUFFER_SIZE: usize = 64 * 1024;
    /// Frame list size (1024 entries * 4 bytes)
    const FRAME_LIST_SIZE: usize = 1024;

    /// Create a new EHCI controller from a PCI device
    pub async fn new(pci_dev: &PciDevice) -> Result<Self, UsbError> {
        if debug_port_in_use(pci_dev) {
            return Err(UsbError::NotReady);
        }
        // EHCI uses MMIO from BAR0
        let mmio_base = pci_dev.mmio_base().ok_or(UsbError::NotReady)?;

        // Enable the device (bus master + memory space)
        pci::enable_device(pci_dev);

        Self::init_at_mmio(mmio_base, pci_dev.address, true).await
    }

    /// Create a new EHCI controller from a platform-owned MMIO base address.
    pub async fn new_mmio(mmio_base: u64) -> Result<Self, UsbError> {
        Self::init_at_mmio(mmio_base, PciAddress::new(0, 0, 0, 0), false).await
    }

    async fn init_at_mmio(
        mmio_base: u64,
        pci_address: PciAddress,
        is_pci: bool,
    ) -> Result<Self, UsbError> {
        log::info!("EHCI controller at MMIO base {:#x}", mmio_base);

        // Read capability registers using typed register access
        let cap_regs = mmio_base as *const EhciCapRegs;
        let cap = unsafe { &*cap_regs };

        let cap_length = cap
            .caplength_hciversion
            .read(CAPLENGTH_HCIVERSION::CAPLENGTH);
        let hci_version = cap
            .caplength_hciversion
            .read(CAPLENGTH_HCIVERSION::HCIVERSION);
        let num_ports = u8::try_from(cap.hcsparams.read(HCSPARAMS::N_PORTS))
            .expect("EHCI port count is a four-bit field")
            .min(MAX_PORTS);
        let has_64bit = cap.hccparams.read(HCCPARAMS::AC64) != 0;
        let eecp =
            u8::try_from(cap.hccparams.read(HCCPARAMS::EECP)).expect("EECP is an eight-bit field");

        log::debug!(
            "EHCI: version {:#x}, {} ports, 64-bit: {}, EECP: {:#x}",
            hci_version,
            num_ports,
            has_64bit,
            eecp
        );

        // Calculate operational and port register addresses
        let op_base = mmio_base + u64::from(cap_length);
        let op_regs = op_base as *const EhciOpRegs;
        let port_regs_base = op_base + 0x44; // PORTSC starts at offset 0x44 from op base

        // Allocate memory structures below 4GB for DMA (EHCI uses 32-bit addresses)
        // Async QH (32-byte aligned)
        let async_qh_mem = dma::allocate_pages_below_4g(1).ok_or(UsbError::AllocationFailed)?;
        async_qh_mem.fill(0);
        let async_qh = async_qh_mem.as_ptr() as u64;

        // Periodic frame list (4KB aligned, 4KB)
        let periodic_list_mem =
            dma::allocate_pages_below_4g(1).ok_or(UsbError::AllocationFailed)?;
        let periodic_list = periodic_list_mem.as_ptr() as u64;

        // DMA buffer
        let dma_pages = Self::DMA_BUFFER_SIZE.div_ceil(4096);
        let dma_buffer_mem =
            dma::allocate_pages_below_4g(dma_pages as u64).ok_or(UsbError::AllocationFailed)?;
        let dma_buffer = dma_buffer_mem.as_ptr() as u64;

        // QH pool (enough for multiple QHs)
        let qh_pool_mem = dma::allocate_pages_below_4g(1).ok_or(UsbError::AllocationFailed)?;
        qh_pool_mem.fill(0);
        let qh_pool = qh_pool_mem.as_ptr() as u64;

        // qTD pool (enough for multiple qTDs)
        let qtd_pool_mem = dma::allocate_pages_below_4g(2).ok_or(UsbError::AllocationFailed)?;
        qtd_pool_mem.fill(0);
        let qtd_pool = qtd_pool_mem.as_ptr() as u64;

        // Dedicated bulk transfer structures (kept linked for performance)
        // Use offsets within the pools: bulk_qh at qh_pool+256, bulk_qtd at qtd_pool+512
        let bulk_qh = qh_pool + 256;
        let bulk_qtd = qtd_pool + 512;

        let mut controller = Self {
            pci_address,
            cap_regs,
            op_regs,
            port_regs_base,
            num_ports,
            has_64bit,
            devices: core::array::from_fn(|_| None),
            next_address: 1,
            async_qh,
            periodic_list,
            dma_buffer,
            qh_pool,
            qtd_pool,
            bulk_qh,
            bulk_qtd,
            bulk_qh_state: BulkQhState::Detached,
            interrupt_polls: alloc::vec::Vec::new(),
            retired_interrupt_pages: alloc::vec::Vec::new(),
            periodic_schedule_dirty: false,
        };

        // Take ownership from BIOS (PCI controllers only)
        if is_pci {
            controller.take_ownership(pci_address, eecp)?;
        }

        // Initialize the controller
        controller.init().await?;

        Ok(controller)
    }

    /// Get operational registers reference
    #[inline]
    fn op(&self) -> &EhciOpRegs {
        unsafe { &*self.op_regs }
    }

    /// Get port registers reference
    #[inline]
    fn port(&self, port: u8) -> &EhciPortRegs {
        let addr = self.port_regs_base + (port as u64) * 4;
        let regs = NonNull::new(addr as *mut EhciPortRegs).expect("mapped EHCI port");
        // SAFETY: the caller selects an advertised port at a word-aligned register.
        unsafe { regs.as_ref() }
    }

    /// Take ownership from BIOS via USBLEGSUP extended capability
    fn take_ownership(&mut self, pci_addr: PciAddress, eecp: u8) -> Result<(), UsbError> {
        if eecp == 0 {
            return Ok(());
        }

        let Some(cap_offset) = pci::find_capability_from(pci_addr, eecp, USBLEGSUP_CAP_ID)
            .map_err(|_| UsbError::PciConfig)?
        else {
            return Ok(());
        };
        let cap_offset = cap_offset as u16;
        let cap =
            pci::try_read_config_u32(pci_addr, cap_offset).map_err(|_| UsbError::PciConfig)?;
        log::trace!("EHCI: Found USBLEGSUP at offset {:#x}", cap_offset);

        if (cap & usblegsup::HC_BIOS_OWNED) != 0 {
            log::trace!("EHCI: Requesting ownership from BIOS");
            pci::try_write_config_u32(pci_addr, cap_offset, cap | usblegsup::HC_OS_OWNED)
                .map_err(|_| UsbError::PciConfig)?;

            let timeout = Timeout::from_ms(1000);
            while !timeout.is_expired() {
                let cap = pci::try_read_config_u32(pci_addr, cap_offset)
                    .map_err(|_| UsbError::PciConfig)?;
                if (cap & usblegsup::HC_BIOS_OWNED) == 0 {
                    log::trace!("EHCI: BIOS released ownership");
                    break;
                }
                crate::time::delay_ms(10);
            }

            let cap =
                pci::try_read_config_u32(pci_addr, cap_offset).map_err(|_| UsbError::PciConfig)?;
            if (cap & usblegsup::HC_BIOS_OWNED) != 0 {
                log::error!("EHCI: BIOS did not release controller ownership");
                return Err(UsbError::Timeout);
            }
        }

        // Disable SMI generation only after locating a valid USB legacy capability.
        pci::try_write_config_u32(pci_addr, cap_offset + 4, 0).map_err(|_| UsbError::PciConfig)
    }

    /// Initialize the controller
    async fn init(&mut self) -> Result<(), UsbError> {
        // Stop the controller
        self.op().usbcmd.modify(USBCMD::RS::CLEAR);

        // Wait for halt
        if !exec::wait_for(100, || self.op().usbsts.is_set(USBSTS::HCHALTED)).await {
            log::warn!("EHCI: Controller did not halt");
        }

        // Reset the controller
        self.op().usbcmd.write(USBCMD::HCRESET::SET);

        if !exec::wait_for(250, || !self.op().usbcmd.is_set(USBCMD::HCRESET)).await {
            return Err(UsbError::Timeout);
        }

        exec::sleep_ms(10).await;

        // Set 64-bit segment selector to 0 (if supported)
        if self.has_64bit {
            self.op().ctrldssegment.set(0);
        }

        // Initialize async schedule list head (reclaim list head)
        // SAFETY: reset completed and the async schedule has not started.
        let qh = unsafe {
            NonNull::new(self.async_qh as *mut Qh)
                .expect("allocated EHCI descriptor")
                .as_mut()
        };
        // Point to self (circular list with just the head)
        qh.qh_link = (u32::try_from(self.async_qh).expect("DMA address below 4 GiB")) | Qh::TYPE_QH;
        // Head of reclaim list, high speed
        qh.ep_chars = Qh::EP_HEAD | Qh::EP_EPS_HIGH;
        qh.ep_caps = 1 << Qh::CAP_MULT_SHIFT;
        qh.current_qtd = Qtd::TERMINATE;
        qh.overlay.next_qtd = Qtd::TERMINATE;
        qh.overlay.alt_next_qtd = Qtd::TERMINATE;
        // Halted so HC won't try to process the head
        qh.overlay.token = Qtd::TOKEN_STATUS_HALTED;
        barrier::dma_write();

        // Flush async head to main memory for DMA
        flush_cache_range(self.async_qh, 96);

        // Set async list address
        self.op()
            .asynclistaddr
            .set(u32::try_from(self.async_qh).expect("DMA address below 4 GiB"));

        // Initialize periodic frame list (all terminate)
        let frame_list = unsafe {
            core::slice::from_raw_parts_mut(self.periodic_list as *mut u32, Self::FRAME_LIST_SIZE)
        };
        frame_list.fill(Qh::TERMINATE);
        barrier::dma_write();

        // Flush periodic list to main memory
        flush_cache_range(self.periodic_list, Self::FRAME_LIST_SIZE * 4);

        // Set periodic frame list base
        self.op()
            .periodiclistbase
            .set(u32::try_from(self.periodic_list).expect("DMA address below 4 GiB"));

        // Clear status bits (write 1 to clear)
        self.op().usbsts.set(0x3F);

        // Disable interrupts (we poll)
        self.op().usbintr.set(0);

        // Start the controller with interrupt threshold = 8 microframes
        self.op()
            .usbcmd
            .write(USBCMD::RS::SET + USBCMD::ITC::Micro8);

        // Wait for running
        if !exec::wait_for(100, || !self.op().usbsts.is_set(USBSTS::HCHALTED)).await {
            log::error!("EHCI: Controller did not start");
            return Err(UsbError::Timeout);
        }

        // Set Configure Flag - route all ports to EHCI. Root ports still run
        // the USB 2.0 100 ms attach debounce before resetting, so a short
        // settle after CONFIGFLAG is sufficient here.
        self.op().configflag.write(CONFIGFLAG::CF::SET);

        // Power on root ports when the controller has port power switches
        // (HCSPARAMS.PPC = 1, e.g. Intel PCH EHCI). HCRESET clears PORTSC.PP,
        // so without this even integrated Rate Matching Hubs stay powered off.
        if unsafe { &*self.cap_regs }.hcsparams.is_set(HCSPARAMS::PPC) {
            let w1c = PORTSC::CSC::SET + PORTSC::PEC::SET + PORTSC::OCC::SET;
            for port in 0..self.num_ports {
                let reg = &self.port(port).portsc;
                if !reg.is_set(PORTSC::PP) {
                    reg.set((PORTSC::PP::SET).modify(reg.get() & !w1c.value));
                }
            }
        }

        exec::sleep_ms(20).await;

        log::info!("EHCI controller initialized");
        Ok(())
    }

    // The last 100 ms are reserved for stopping or unlinking the schedule.
    // Start/stop handshakes before submission share the remaining budget.
    const TRANSFER_WORK_MS: u64 = 4900;

    fn wait_async_schedule(&self, running: bool, deadline: &Timeout) -> bool {
        let ready = || self.op().usbsts.is_set(USBSTS::ASS) == running;
        wait_for(100, || ready() || deadline.is_expired());
        ready()
    }

    /// Unlink the persistent bulk QH from the async schedule.
    fn unlink_bulk_qh(&mut self) {
        if self.bulk_qh_state == BulkQhState::Detached {
            return;
        }

        let mut unlinked_now = false;
        if self.bulk_qh_state == BulkQhState::Linked {
            let target_addr = self.bulk_qh;
            let mut current_addr = self.async_qh;

            for _ in 0..16 {
                invalidate_cache_range(current_addr, 64);
                // SAFETY: current_addr walks the EHCI async QH list, which is made
                // only from controller-owned QHs allocated below 4 GiB.
                let current_link = unsafe { Qh::link_at(current_addr) };
                let next_link = current_link.get();
                if (next_link & Qh::TERMINATE) != 0 {
                    break;
                }

                let next_addr = (next_link & !0x1f) as u64;
                if next_addr == target_addr {
                    invalidate_cache_range(self.bulk_qh, 64);
                    // SAFETY: self.bulk_qh is the persistent bulk QH allocated by
                    // this controller and linked into the async schedule.
                    let bulk_link = unsafe { Qh::link_at(self.bulk_qh) };
                    current_link.set(bulk_link.get());
                    barrier::dma_write();
                    flush_cache_range(current_addr, 4);
                    unlinked_now = true;
                    break;
                }

                if next_addr == self.async_qh {
                    break;
                }
                current_addr = next_addr;
            }

            // Software membership is gone once unlinked (or not found); record
            // AwaitingRetirement until hardware confirms IAA or !ASS.
            self.bulk_qh_state = BulkQhState::AwaitingRetirement;
            if !unlinked_now {
                log::debug!("EHCI: persistent bulk QH was not found in async schedule");
            }
        }

        let mut retired = false;
        if unlinked_now && self.op().usbsts.is_set(USBSTS::ASS) {
            self.op().usbsts.write(USBSTS::IAA::SET);
            barrier::mmio_write();
            self.op().usbcmd.modify(USBCMD::IAAD::SET);
            let timeout = Timeout::from_ms(100);
            while !timeout.is_expired() {
                if self.op().usbsts.is_set(USBSTS::IAA) {
                    self.op().usbsts.write(USBSTS::IAA::SET);
                    retired = true;
                    break;
                }
                crate::time::delay_us(10);
            }
        }
        if !retired {
            // Fallback: stop the async schedule so hardware cannot retain a
            // cached pointer to the unlinked QH. If ASS stays set, ASE is left
            // clear and bulk_qh_state stays AwaitingRetirement until hardware
            // confirms !ASS.
            self.op().usbcmd.modify(USBCMD::ASE::CLEAR);
            if wait_for(100, || !self.op().usbsts.is_set(USBSTS::ASS)) {
                retired = true;
            } else {
                log::warn!("EHCI: bulk QH unlink neither acknowledged IAA nor stopped ASS");
            }
        }
        if retired {
            self.bulk_qh_state = BulkQhState::Detached;
        }
    }

    /// Perform a control transfer
    fn control_transfer_internal(
        &mut self,
        device: super::controller::TransferTarget,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: Option<&mut [u8]>,
    ) -> Result<usize, UsbError> {
        let timeout = Timeout::from_ms(Self::TRANSFER_WORK_MS);
        let is_in = (request_type & 0x80) != 0;
        let data_len = data.as_ref().map(|h| h.len()).unwrap_or(0);
        if data_len > Self::DMA_BUFFER_SIZE - 64
            || data_len > u16::MAX as usize
            || data_len > Qtd::max_transfer_len(self.dma_buffer + 64)
        {
            return Err(UsbError::InvalidParameter);
        }

        // Run one-shot control transfers on a quiet async schedule, matching
        // libpayload/U-Boot. Confirm !ASS before touching any shared DMA buffer
        // or descriptor pool so a previous stop timeout cannot race with CPU writes.
        if self.op().usbcmd.is_set(USBCMD::ASE) || self.op().usbsts.is_set(USBSTS::ASS) {
            self.op().usbcmd.modify(USBCMD::ASE::CLEAR);
            if !self.wait_async_schedule(false, &timeout) {
                log::warn!("EHCI: Async schedule failed to stop before control transfer");
                return Err(UsbError::Timeout);
            }
        }

        log::trace!(
            "EHCI: control_transfer dev={} req={:#x} val={:#x} len={}",
            device.address,
            request,
            value,
            data_len
        );

        // Set up buffers - all must be below 4GB
        let setup_addr = self.dma_buffer;
        let data_addr = setup_addr + 64;
        let qh_addr = self.qh_pool + 64; // Use offset to avoid the async head
        let qtd_setup_addr = self.qtd_pool;
        let qtd_data_addr = qtd_setup_addr + 64;
        let qtd_status_addr = qtd_data_addr + 64;

        // Validate addresses are below 4GB (EHCI uses 32-bit addresses)
        debug_assert!(setup_addr < 0x1_0000_0000, "setup_addr above 4GB");
        debug_assert!(qh_addr < 0x1_0000_0000, "qh_addr above 4GB");
        debug_assert!(qtd_setup_addr < 0x1_0000_0000, "qtd_setup_addr above 4GB");

        // Clear the memory regions first
        unsafe {
            core::slice::from_raw_parts_mut(qh_addr as *mut u8, 64).fill(0);
            core::slice::from_raw_parts_mut(qtd_setup_addr as *mut u8, 64).fill(0);
            core::slice::from_raw_parts_mut(qtd_data_addr as *mut u8, 64).fill(0);
            core::slice::from_raw_parts_mut(qtd_status_addr as *mut u8, 64).fill(0);
        }
        barrier::dma_write();

        // Build setup packet (8 bytes)
        let setup_len = u16::try_from(data_len).map_err(|_| UsbError::InvalidParameter)?;
        let setup_packet = SetupPacket::new(request_type, request, value, index, setup_len);
        unsafe {
            ptr::copy_nonoverlapping(setup_packet.as_bytes().as_ptr(), setup_addr as *mut u8, 8);
        }

        // Copy OUT data
        if let Some(ref d) = data
            && !is_in
        {
            unsafe {
                ptr::copy_nonoverlapping(d.as_ptr(), data_addr as *mut u8, d.len());
            }
        }

        // Build qTDs - work backwards from status to setup
        // Status qTD (last in chain)
        // SAFETY: the aligned qTD pool is unpublished while ASE and ASS are clear.
        let qtd_status = unsafe {
            NonNull::new(qtd_status_addr as *mut Qtd)
                .expect("allocated EHCI descriptor")
                .as_mut()
        };
        qtd_status.next_qtd = Qtd::TERMINATE;
        qtd_status.alt_next_qtd = Qtd::TERMINATE;
        qtd_status.token = Qtd::TOKEN_STATUS_ACTIVE
            | (if is_in {
                Qtd::TOKEN_PID_OUT
            } else {
                Qtd::TOKEN_PID_IN
            })
            | Qtd::TOKEN_TOGGLE
            | Qtd::TOKEN_IOC
            | (3 << Qtd::TOKEN_CERR_SHIFT); // Zero length status

        // Data qTD (if needed)
        if data_len > 0 {
            // SAFETY: the aligned qTD pool is unpublished while ASE and ASS are clear.
            let qtd_data = unsafe {
                NonNull::new(qtd_data_addr as *mut Qtd)
                    .expect("allocated EHCI descriptor")
                    .as_mut()
            };
            qtd_data.next_qtd = u32::try_from(qtd_status_addr).expect("DMA address below 4 GiB");
            qtd_data.alt_next_qtd = Qtd::TERMINATE;
            qtd_data.token = Qtd::TOKEN_STATUS_ACTIVE
                | (if is_in {
                    Qtd::TOKEN_PID_IN
                } else {
                    Qtd::TOKEN_PID_OUT
                })
                | Qtd::TOKEN_TOGGLE
                | (3 << Qtd::TOKEN_CERR_SHIFT)
                | QTD_TOKEN::BYTES.val(u32::from(setup_len)).value;
            qtd_data.set_buffers(data_addr, data_len)?;
        }

        // Setup qTD (first in chain)
        let setup_next = if data_len > 0 {
            u32::try_from(qtd_data_addr).expect("DMA address below 4 GiB")
        } else {
            u32::try_from(qtd_status_addr).expect("DMA address below 4 GiB")
        };
        // SAFETY: the aligned qTD pool is unpublished while ASE and ASS are clear.
        let qtd_setup = unsafe {
            NonNull::new(qtd_setup_addr as *mut Qtd)
                .expect("allocated EHCI descriptor")
                .as_mut()
        };
        qtd_setup.next_qtd = setup_next;
        qtd_setup.alt_next_qtd = Qtd::TERMINATE;
        qtd_setup.token = Qtd::TOKEN_STATUS_ACTIVE
            | Qtd::TOKEN_PID_SETUP
            | (3 << Qtd::TOKEN_CERR_SHIFT)
            | QTD_TOKEN::BYTES.val(8).value; // Setup is always 8 bytes
        qtd_setup.set_buffers(setup_addr, 8)?;

        // Build QH for this transfer
        let mut ep_chars = (device.address as u32 & Qh::EP_DEVADDR_MASK)
            | Qh::EP_DTC // Data toggle from qTD
            | ((device.ep0_max_packet as u32) << Qh::EP_MAXPKT_SHIFT)
            | (8 << Qh::EP_RL_SHIFT); // NAK reload = 8

        // Set endpoint speed
        ep_chars |= match device.speed {
            UsbSpeed::Low => Qh::EP_EPS_LOW,
            UsbSpeed::Full => Qh::EP_EPS_FULL,
            _ => Qh::EP_EPS_HIGH,
        };

        // Control Endpoint Flag (C) - ONLY set for non-high-speed control endpoints
        // For high-speed devices, this must ALWAYS be zero per EHCI spec section 3.6.2
        if device.speed != UsbSpeed::High {
            ep_chars |= Qh::EP_CTRL;
        }

        // Build ep_caps with high bandwidth multiplier
        let mut ep_caps = 1u32 << Qh::CAP_MULT_SHIFT;

        // For low/full-speed devices behind a high-speed hub, set hub address
        // and port number for split transactions. Per EHCI 1.0 §3.6.2, S-Mask
        // must be zero for Queue Heads in the Asynchronous Schedule (C-Mask is
        // periodic-only).
        if device.hub_addr != 0 && device.speed != UsbSpeed::High {
            ep_caps |= (device.hub_addr as u32) << Qh::CAP_HUBADDR_SHIFT;
            ep_caps |= (device.hub_port as u32) << Qh::CAP_PORTNUM_SHIFT;
            log::trace!(
                "EHCI: Split transaction for dev {} via hub {}:{}",
                device.address,
                device.hub_addr,
                device.hub_port
            );
        }

        // SAFETY: the schedule is stopped and this QH slot is aligned.
        let qh = unsafe {
            NonNull::new(qh_addr as *mut Qh)
                .expect("allocated EHCI descriptor")
                .as_mut()
        };
        qh.ep_chars = ep_chars;
        qh.ep_caps = ep_caps;
        // Match libpayload/U-Boot: leave Current qTD clear for a freshly
        // linked QH. The controller owns this field once the QH is scheduled.
        qh.current_qtd = 0;
        qh.overlay.next_qtd = u32::try_from(qtd_setup_addr).expect("DMA address below 4 GiB");
        qh.overlay.alt_next_qtd = Qtd::TERMINATE;
        qh.overlay.token = 0; // ACTIVE=0, HALTED=0 -> fetch qTD
        qh.overlay.buffer.fill(0);
        qh.overlay.buffer_hi.fill(0);

        barrier::dma_write();

        // Flush setup packet data to main memory
        flush_cache_range(setup_addr, 8);
        if data_len > 0 {
            if is_in {
                invalidate_cache_range(data_addr, data_len);
            } else {
                flush_cache_range(data_addr, data_len);
            }
        }

        // Flush qTDs to main memory so EHCI can see them
        flush_cache_range(qtd_setup_addr, 64);
        if data_len > 0 {
            flush_cache_range(qtd_data_addr, 64);
        }
        flush_cache_range(qtd_status_addr, 64);

        // Flush QH to main memory
        flush_cache_range(qh_addr, 96);

        // Link QH into async schedule (insert after async head)
        // SAFETY: the async head is live; use its link cell also while the schedule runs.
        let async_link = unsafe { Qh::link_at(self.async_qh) };
        let old_link = async_link.get();
        qh.qh_link = old_link;
        barrier::dma_write();
        flush_cache_range(qh_addr, 4);

        // Now link our QH into the schedule
        async_link.set(u32::try_from(qh_addr).expect("DMA address below 4 GiB") | Qh::TYPE_QH);
        barrier::dma_write();
        flush_cache_range(self.async_qh, 4);

        // Read back for debug
        invalidate_cache_range(self.async_qh, 64);
        invalidate_cache_range(qh_addr, 64);
        invalidate_cache_range(qtd_setup_addr, 64);
        let async_link_readback = async_link.get();
        let qh_ep_chars = qh.ep_chars;
        let qh_current = qh.current_qtd;
        let qh_overlay_next = qh.overlay.next_qtd;
        let qh_overlay_token = qh.overlay.token;
        let qtd_buffer0 = qtd_setup.buffer[0];

        log::trace!(
            "EHCI: QH@{:#x} async_head@{:#x} async_head.link={:#x}",
            qh_addr,
            self.async_qh,
            async_link_readback
        );
        log::trace!(
            "EHCI: QH.ep_chars={:#x} current_qtd={:#x} overlay.next={:#x} overlay.token={:#x}",
            qh_ep_chars,
            qh_current,
            qh_overlay_next,
            qh_overlay_token
        );
        log::trace!(
            "EHCI: setup_qtd@{:#x} buffer[0]={:#x}",
            qtd_setup_addr,
            qtd_buffer0
        );
        log::trace!(
            "EHCI: ASYNCLISTADDR={:#x}, USBCMD={:#x}",
            self.op().asynclistaddr.get(),
            self.op().usbcmd.get()
        );

        // Enable async schedule for this transfer.
        self.op().usbcmd.modify(USBCMD::ASE::SET);
        if !self.wait_async_schedule(true, &timeout) {
            log::error!("EHCI: Async schedule failed to start");
            self.op().usbcmd.modify(USBCMD::ASE::CLEAR);
            async_link.set(old_link);
            barrier::dma_write();
            flush_cache_range(self.async_qh, 4);
            return Err(UsbError::Timeout);
        }

        // Wait for transfer completion
        const ERROR_MASK: u32 = Qtd::TOKEN_STATUS_HALTED
            | Qtd::TOKEN_STATUS_BUFFER_ERR
            | Qtd::TOKEN_STATUS_BABBLE
            | Qtd::TOKEN_STATUS_XACT_ERR;
        let mut poll_count = 0u32;
        while !timeout.is_expired() {
            // Invalidate cache to see updates from EHCI DMA
            invalidate_cache_range(qtd_setup_addr, 64);
            invalidate_cache_range(qtd_status_addr, 64);
            if data_len > 0 {
                invalidate_cache_range(qtd_data_addr, 64);
            }
            barrier::dma_read();

            // SAFETY: the setup and status qTDs stay allocated for this transfer.
            let setup_token = unsafe { Qtd::token_at(qtd_setup_addr) }.get();
            let status_token = unsafe { Qtd::token_at(qtd_status_addr) }.get();

            // Check if setup qTD completed (ACTIVE bit cleared)
            if (setup_token & Qtd::TOKEN_STATUS_ACTIVE) == 0 {
                if (setup_token & ERROR_MASK) != 0 {
                    break;
                }
                // Setup done, check if we need to wait for data/status
                if data_len > 0 {
                    // SAFETY: the data qTD stays allocated for this transfer.
                    let data_token = unsafe { Qtd::token_at(qtd_data_addr) }.get();
                    if (data_token & ERROR_MASK) != 0 {
                        break;
                    }
                    if (data_token & Qtd::TOKEN_STATUS_ACTIVE) != 0 {
                        poll_count += 1;
                        if poll_count.is_multiple_of(100000) {
                            log::trace!("EHCI: waiting for data qTD, token={:#x}", data_token);
                        }
                        crate::time::delay_us(1);
                        continue;
                    }
                }
                if (status_token & Qtd::TOKEN_STATUS_ACTIVE) == 0 {
                    break; // All done
                }
            }

            poll_count += 1;
            if poll_count.is_multiple_of(100000) {
                log::trace!(
                    "EHCI: waiting, setup_token={:#x} status_token={:#x} usbsts={:#x}",
                    setup_token,
                    status_token,
                    self.op().usbsts.get()
                );
            }
            crate::time::delay_us(1);
        }

        // Unlink QH before stopping the schedule through MMIO.
        async_link.set(old_link);
        flush_cache_range(self.async_qh, 64);
        barrier::mmio_write();

        // Stop the async schedule after the one-shot transfer. This avoids
        // relying on IAAD for transient QHs and matches libpayload's model.
        self.op().usbcmd.modify(USBCMD::ASE::CLEAR);
        if !wait_for(100, || !self.op().usbsts.is_set(USBSTS::ASS)) {
            log::warn!("EHCI: Async schedule failed to stop after control transfer");
            return Err(UsbError::Timeout);
        }

        // Invalidate caches one more time to get final state
        invalidate_cache_range(qtd_setup_addr, 64);
        invalidate_cache_range(qtd_status_addr, 64);
        if data_len > 0 {
            invalidate_cache_range(qtd_data_addr, 64);
            if is_in {
                invalidate_cache_range(data_addr, data_len);
            }
        }
        barrier::dma_read();

        // SAFETY: the qTDs stay allocated for this transfer.
        let final_setup_token = unsafe { Qtd::token_at(qtd_setup_addr) }.get();
        let final_status_token = unsafe { Qtd::token_at(qtd_status_addr) }.get();
        let final_data_token = if data_len > 0 {
            unsafe { Qtd::token_at(qtd_data_addr) }.get()
        } else {
            0
        };

        // Check for errors (HALTED, BABBLE, BUFFER_ERR, XACT_ERR)
        if (final_setup_token & ERROR_MASK) != 0
            || (final_data_token & ERROR_MASK) != 0
            || (final_status_token & ERROR_MASK) != 0
        {
            log::debug!(
                "EHCI: transfer error, setup={:#x} data={:#x} status={:#x}",
                final_setup_token,
                final_data_token,
                final_status_token
            );
            if (final_data_token & Qtd::TOKEN_STATUS_HALTED) != 0 {
                return Err(UsbError::Stall);
            }
            if (final_setup_token & Qtd::TOKEN_STATUS_HALTED) != 0
                || (final_status_token & Qtd::TOKEN_STATUS_HALTED) != 0
            {
                return Err(UsbError::Stall);
            }
            return Err(UsbError::TransactionError);
        }

        if (final_status_token & Qtd::TOKEN_STATUS_ACTIVE) != 0 {
            log::error!(
                "EHCI: transfer timeout, setup={:#x} data={:#x} status={:#x}",
                final_setup_token,
                final_data_token,
                final_status_token
            );
            return Err(UsbError::Timeout);
        }

        if data_len > 0 {
            // Copy IN data
            if let Some(d) = data
                && is_in
            {
                // Calculate bytes transferred: original - remaining
                let remaining = Qtd::remaining_bytes(final_data_token);
                let transferred = data_len.saturating_sub(remaining);
                unsafe {
                    ptr::copy_nonoverlapping(
                        data_addr as *const u8,
                        d.as_mut_ptr(),
                        transferred.min(d.len()),
                    );
                }
                log::trace!("EHCI: control transfer complete, {} bytes", transferred);
                return Ok(transferred);
            }
        }

        log::trace!("EHCI: control transfer complete (no data phase)");
        Ok(data_len)
    }

    /// Perform a bulk transfer (optimized - keeps QH linked)
    fn bulk_transfer_internal(
        &mut self,
        device: super::controller::TransferTarget,
        pipe: super::controller::BulkEndpoint,
        is_in: bool,
        data: &mut [u8],
    ) -> Result<(usize, bool), UsbError> {
        let timeout = Timeout::from_ms(Self::TRANSFER_WORK_MS);
        let endpoint_info = pipe.info;
        let endpoint = endpoint_info.number;
        let toggle = pipe.toggle;
        let max_packet = endpoint_info.max_packet_size;
        if max_packet == 0 {
            return Err(UsbError::InvalidParameter);
        }

        // Use DMA buffer for data. One qTD has a 15-bit byte count and five
        // buffer pointers, so reject requests that cannot be represented.
        let data_addr = self.dma_buffer;
        if data.len() > Self::DMA_BUFFER_SIZE || data.len() > Qtd::max_transfer_len(data_addr) {
            return Err(UsbError::InvalidParameter);
        }
        // Stop the async schedule and confirm !ASS before reusing the shared
        // bounce buffer or rewriting the persistent bulk QH/qTD. Per EHCI §4.8,
        // wait for ASS to match ASE before toggling ASE.
        if self.op().usbcmd.is_set(USBCMD::ASE) {
            if !self.op().usbsts.is_set(USBSTS::ASS) && !self.wait_async_schedule(true, &timeout) {
                log::warn!("EHCI: Async schedule did not settle before bulk transfer");
                return Err(UsbError::Timeout);
            }
            self.op().usbcmd.modify(USBCMD::ASE::CLEAR);
        }
        if self.op().usbsts.is_set(USBSTS::ASS) && !self.wait_async_schedule(false, &timeout) {
            log::warn!("EHCI: Async schedule failed to stop before bulk transfer");
            return Err(UsbError::Timeout);
        }
        if self.bulk_qh_state == BulkQhState::AwaitingRetirement {
            // Hardware has now confirmed !ASS, so the previously unlinked QH is
            // retired and must be re-linked before starting the async schedule.
            self.bulk_qh_state = BulkQhState::Detached;
        }
        let qh_addr = self.bulk_qh;
        let qtd_addr = self.bulk_qtd;

        // Prepare the bounce buffer before device ownership. IN must discard
        // any dirty CPU lines before DMA starts, not only after completion.
        if is_in {
            invalidate_cache_range(data_addr, data.len());
        } else {
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), data_addr as *mut u8, data.len());
            }
            flush_cache_range(data_addr, data.len());
        }

        // Build qTD
        // SAFETY: the async schedule has stopped; the aligned qTD is CPU-owned.
        let qtd = unsafe {
            NonNull::new(qtd_addr as *mut Qtd)
                .expect("allocated EHCI descriptor")
                .as_mut()
        };
        qtd.next_qtd = Qtd::TERMINATE;
        qtd.alt_next_qtd = Qtd::TERMINATE;
        qtd.token = Qtd::TOKEN_STATUS_ACTIVE
            | (if is_in {
                Qtd::TOKEN_PID_IN
            } else {
                Qtd::TOKEN_PID_OUT
            })
            | (if toggle { Qtd::TOKEN_TOGGLE } else { 0 })
            | Qtd::TOKEN_IOC
            | (3 << Qtd::TOKEN_CERR_SHIFT)
            | QTD_TOKEN::BYTES
                .val(u32::try_from(data.len()).expect("transfer fits in one qTD"))
                .value;
        qtd.set_buffers(data_addr, data.len())?;

        flush_cache_range(qtd_addr, 64);
        barrier::dma_write();

        // Invalidate hardware-updated QH cache lines after !ASS before rewriting.
        invalidate_cache_range(qh_addr, 96);
        // Configure QH - always update for correct device/endpoint
        // SAFETY: the schedule is stopped and this QH slot is aligned.
        let qh = unsafe {
            NonNull::new(qh_addr as *mut Qh)
                .expect("allocated EHCI descriptor")
                .as_mut()
        };

        // Link QH into async schedule if not already linked
        let newly_linked = self.bulk_qh_state == BulkQhState::Detached;
        if newly_linked {
            *qh = Qh::new();

            // Link QH into async schedule (keep it linked)
            invalidate_cache_range(self.async_qh, 64);
            // SAFETY: the stopped schedule still owns this live, aligned head.
            let async_link = unsafe { Qh::link_at(self.async_qh) };
            qh.qh_link = async_link.get();
            async_link.set(u32::try_from(qh_addr).expect("DMA address below 4 GiB") | Qh::TYPE_QH);
            self.bulk_qh_state = BulkQhState::Linked;
        }

        // Always reconfigure QH for current device/endpoint (ep_chars changes per transfer)
        // Include hub address/port for split transactions if device is behind a hub
        qh.configure_with_hub(
            device.address,
            endpoint,
            max_packet,
            device.speed,
            false,
            device.hub_addr,
            device.hub_port,
        );

        // Update QH overlay to point to new qTD
        qh.overlay.next_qtd = u32::try_from(qtd_addr).expect("DMA address below 4 GiB");
        qh.overlay.alt_next_qtd = Qtd::TERMINATE;
        qh.overlay.token = 0; // Clear ACTIVE to let HC fetch new qTD

        // Flush QH first so the HC sees valid fields before following async_qh.qh_link
        flush_cache_range(qh_addr, 96);
        if newly_linked {
            flush_cache_range(self.async_qh, 64);
        }
        barrier::mmio_write();

        // Enable async schedule if not already running in hardware.
        if !self.op().usbcmd.is_set(USBCMD::ASE) || !self.op().usbsts.is_set(USBSTS::ASS) {
            self.op().usbcmd.modify(USBCMD::ASE::SET);
            if !self.wait_async_schedule(true, &timeout) {
                log::warn!("EHCI: Async schedule failed to start for bulk transfer");
                self.unlink_bulk_qh();
                return Err(UsbError::Timeout);
            }
        }

        // SAFETY: the qTD stays allocated for this transfer.
        let qtd_token = unsafe { Qtd::token_at(qtd_addr) };
        while !timeout.is_expired() {
            invalidate_cache_range(qtd_addr, 64);
            barrier::dma_read();
            if (qtd_token.get() & Qtd::TOKEN_STATUS_ACTIVE) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        // Check results
        invalidate_cache_range(qtd_addr, 64);
        barrier::dma_read();
        let token = qtd_token.get();

        if (token & Qtd::TOKEN_STATUS_ACTIVE) != 0 {
            self.unlink_bulk_qh();
            return Err(UsbError::Timeout);
        }

        if (token
            & (Qtd::TOKEN_STATUS_HALTED
                | Qtd::TOKEN_STATUS_BUFFER_ERR
                | Qtd::TOKEN_STATUS_BABBLE
                | Qtd::TOKEN_STATUS_XACT_ERR))
            != 0
        {
            self.unlink_bulk_qh();
            if (token & Qtd::TOKEN_STATUS_HALTED) != 0 {
                return Err(UsbError::Stall);
            }
            return Err(UsbError::TransactionError);
        }

        // Calculate bytes transferred
        let remaining = Qtd::remaining_bytes(token);
        let transferred = data.len().saturating_sub(remaining);

        // The controller counts the packets, also an empty one at the end.
        let new_toggle = token & Qtd::TOKEN_TOGGLE != 0;

        // Copy IN data from DMA buffer
        if is_in && transferred > 0 {
            invalidate_cache_range(data_addr, transferred);
            unsafe {
                ptr::copy_nonoverlapping(data_addr as *const u8, data.as_mut_ptr(), transferred);
            }
        }

        Ok((transferred, new_toggle))
    }

    fn wait_periodic_schedule(&self, running: bool) -> bool {
        wait_for(100, || self.op().usbsts.is_set(USBSTS::PSS) == running)
    }

    /// Stop the periodic schedule per EHCI 1.0 §4.6: wait until `PSS == PSE`
    /// before clearing `PSE`, then wait until `PSS == 0`.
    fn stop_periodic_schedule(&self) -> bool {
        let pse = self.op().usbcmd.is_set(USBCMD::PSE);
        if !self.wait_periodic_schedule(pse) {
            log::warn!("EHCI: Periodic schedule status did not settle before stop");
            return false;
        }
        if pse {
            self.op().usbcmd.modify(USBCMD::PSE::CLEAR);
            if !self.wait_periodic_schedule(false) {
                log::warn!("EHCI: Periodic schedule did not stop");
                return false;
            }
        }
        true
    }

    /// Prepare the initial active qTD + dummy qTD pair and point the QH overlay
    /// at the active qTD before linking the QH into the periodic schedule.
    fn init_periodic_interrupt(poll: &PeriodicInterrupt) -> Result<(), UsbError> {
        invalidate_cache_range(poll.buf_addr, poll.len);

        // SAFETY: the aligned qTDs and QH share a DMA page not yet linked into the schedule.
        let dummy = unsafe {
            NonNull::new(poll.dummy_qtd() as *mut Qtd)
                .expect("allocated EHCI descriptor")
                .as_mut()
        };
        *dummy = Qtd::default();
        dummy.next_qtd = Qtd::TERMINATE;
        dummy.alt_next_qtd = Qtd::TERMINATE;
        flush_cache_range(poll.dummy_qtd(), 64);

        // SAFETY: this is the other aligned qTD in the unpublished page.
        let active = unsafe {
            NonNull::new(poll.active_qtd() as *mut Qtd)
                .expect("allocated EHCI descriptor")
                .as_mut()
        };
        *active = Qtd::default();
        active.next_qtd = u32::try_from(poll.dummy_qtd()).expect("DMA address below 4 GiB");
        active.alt_next_qtd = Qtd::TERMINATE;
        active.set_buffers(poll.buf_addr, poll.len)?;
        active.token = Qtd::TOKEN_STATUS_ACTIVE
            | Qtd::TOKEN_PID_IN
            | if poll.toggle { Qtd::TOKEN_TOGGLE } else { 0 }
            | (3 << Qtd::TOKEN_CERR_SHIFT)
            | QTD_TOKEN::BYTES
                .val(u32::try_from(poll.len).expect("interrupt report fits in one qTD"))
                .value;
        flush_cache_range(poll.active_qtd(), 64);

        // SAFETY: the aligned QH is in the unpublished page.
        let qh = unsafe {
            NonNull::new(poll.qh_addr as *mut Qh)
                .expect("allocated EHCI descriptor")
                .as_mut()
        };
        qh.current_qtd = 0;
        qh.overlay.next_qtd = u32::try_from(poll.active_qtd()).expect("DMA address below 4 GiB");
        qh.overlay.alt_next_qtd = Qtd::TERMINATE;
        qh.overlay.token = 0;
        barrier::dma_write();
        flush_cache_range(poll.qh_addr, 96);
        Ok(())
    }

    /// Re-arm a retired periodic Interrupt IN endpoint without touching the
    /// live QH overlay (EHCI 1.0 §4.10.2 dummy-tail protocol).
    ///
    /// After `active_qtd` retires, the HC advances to `dummy_qtd` and idles on
    /// its `ACTIVE == 0` token. We turn the retired qTD into the new dummy,
    /// populate the old dummy's fields, and write its `ACTIVE` token last.
    fn rearm_periodic_interrupt(poll: &mut PeriodicInterrupt) -> Result<(), UsbError> {
        let new_dummy_addr = poll.active_qtd();
        let new_active_addr = poll.dummy_qtd();

        invalidate_cache_range(poll.buf_addr, poll.len);

        // SAFETY: the aligned qTD is retired, so hardware no longer owns it.
        let new_dummy = unsafe {
            NonNull::new(new_dummy_addr as *mut Qtd)
                .expect("allocated EHCI descriptor")
                .as_mut()
        };
        *new_dummy = Qtd::default();
        new_dummy.next_qtd = Qtd::TERMINATE;
        new_dummy.alt_next_qtd = Qtd::TERMINATE;
        flush_cache_range(new_dummy_addr, 64);

        let mut prepared = Qtd {
            next_qtd: u32::try_from(new_dummy_addr).expect("DMA address below 4 GiB"),
            ..Qtd::default()
        };
        prepared.set_buffers(poll.buf_addr, poll.len)?;
        let new_active = new_active_addr as *mut Qtd;
        // SAFETY: the aligned dummy slots are in the live DMA page. The HC can
        // poll the token, but it does not consume these fields until ACTIVE.
        unsafe {
            DmaCell::from_ptr(&raw mut (*new_active).next_qtd).set(prepared.next_qtd);
            DmaCell::from_ptr(&raw mut (*new_active).alt_next_qtd).set(prepared.alt_next_qtd);
            DmaCell::from_ptr(&raw mut (*new_active).buffer).set(prepared.buffer);
            DmaCell::from_ptr(&raw mut (*new_active).buffer_hi).set(prepared.buffer_hi);
        }
        barrier::dma_write();
        flush_cache_range(new_active_addr, 64);

        let token = Qtd::TOKEN_STATUS_ACTIVE
            | Qtd::TOKEN_PID_IN
            | if poll.toggle { Qtd::TOKEN_TOGGLE } else { 0 }
            | (3 << Qtd::TOKEN_CERR_SHIFT)
            | QTD_TOKEN::BYTES
                .val(u32::try_from(poll.len).expect("interrupt report fits in one qTD"))
                .value;
        // Publishing `ACTIVE` last makes the prepared qTD live.
        // SAFETY: the dummy qTD remains allocated; publication is through its token cell.
        unsafe { Qtd::token_at(new_active_addr) }.set(token);
        barrier::dma_write();
        flush_cache_range(new_active_addr, 64);

        poll.active_idx ^= 1;
        Ok(())
    }

    /// Rebuild the periodic frame list from `self.interrupt_polls` while the
    /// periodic schedule is confirmed stopped, free `self.retired_interrupt_pages`,
    /// and restart the schedule if any polls remain.
    ///
    /// Distinguishes a stop timeout before linking from a start timeout after
    /// linking so callers never free a page already referenced by the frame list,
    /// and marks `periodic_schedule_dirty` so a subsequent poll recovers the
    /// schedule once `PSS` settles.
    fn rebuild_periodic_list(&mut self) -> PeriodicRebuild {
        if !self.stop_periodic_schedule() {
            self.periodic_schedule_dirty = true;
            return PeriodicRebuild::StopTimeout;
        }

        // Chain active periodic QHs in a singly-linked list. Invalidate each
        // QH first so non-coherent targets do not write back stale overlay
        // lines when flushing `qh_link`.
        for i in 0..self.interrupt_polls.len() {
            let next_link = self
                .interrupt_polls
                .get(i + 1)
                .map_or(Qh::TERMINATE, |next| {
                    (u32::try_from(next.qh_addr).expect("DMA address below 4 GiB")) | Qh::TYPE_QH
                });
            let qh_addr = self.interrupt_polls[i].qh_addr;
            invalidate_cache_range(qh_addr, 96);
            barrier::dma_read();
            // SAFETY: the schedule is stopped and this QH slot is aligned.
            let qh = unsafe {
                NonNull::new(qh_addr as *mut Qh)
                    .expect("allocated EHCI descriptor")
                    .as_mut()
            };
            qh.qh_link = next_link;
            barrier::dma_write();
            flush_cache_range(qh_addr, 96);
        }

        let head_link = self.interrupt_polls.first().map_or(Qh::TERMINATE, |head| {
            (u32::try_from(head.qh_addr).expect("DMA address below 4 GiB")) | Qh::TYPE_QH
        });
        let stride = self
            .interrupt_polls
            .iter()
            .map(|poll| poll.interval_frames)
            .min()
            .unwrap_or(8);

        // SAFETY: `self.periodic_list` is a 4 KiB page of 1024 frame links.
        let frame_list = unsafe {
            core::slice::from_raw_parts_mut(self.periodic_list as *mut u32, Self::FRAME_LIST_SIZE)
        };
        for (i, slot) in frame_list.iter_mut().enumerate() {
            *slot = if i.is_multiple_of(stride) {
                head_link
            } else {
                Qh::TERMINATE
            };
        }
        barrier::dma_write();
        flush_cache_range(self.periodic_list, Self::FRAME_LIST_SIZE * 4);
        barrier::mmio_write();

        // Schedule is confirmed stopped and the frame list no longer references
        // any retired QH pages, so their DMA pages can be safely reclaimed.
        for page in self.retired_interrupt_pages.drain(..) {
            // SAFETY: each page was allocated via `dma::allocate_pages_below_4g(1)`.
            unsafe { dma::free_pages_raw(page, 1) };
        }

        if !self.interrupt_polls.is_empty() {
            self.op().usbcmd.modify(USBCMD::PSE::SET);
            if !self.wait_periodic_schedule(true) {
                log::warn!("EHCI: Periodic schedule did not start");
                self.periodic_schedule_dirty = true;
                return PeriodicRebuild::StartTimeout;
            }
        }

        self.periodic_schedule_dirty = false;
        PeriodicRebuild::Ok
    }

    fn remove_interrupt_polls_for_devices(&mut self, addresses: &[u8]) {
        let mut removed = false;
        let mut i = 0;
        while i < self.interrupt_polls.len() {
            if addresses.contains(&self.interrupt_polls[i].device) {
                let page = self.interrupt_polls.swap_remove(i).qh_addr;
                self.retired_interrupt_pages.push(page);
                removed = true;
            } else {
                i += 1;
            }
        }
        if removed {
            let _ = self.rebuild_periodic_list();
        }
    }

    /// Non-blocking persistent Interrupt IN transfer over the Periodic Schedule.
    ///
    /// Matches xHCI's contract: returns `Ok(0)` when no report has arrived yet,
    /// `Ok(n)` when `n` bytes were received, or an error on stall/bus failure.
    fn interrupt_transfer_internal(
        &mut self,
        device_addr: u8,
        endpoint: u8,
        data: &mut [u8],
    ) -> Result<usize, UsbError> {
        if endpoint == 0 || endpoint > 15 || data.len() > PeriodicInterrupt::MAX_BUF_LEN {
            return Err(UsbError::InvalidParameter);
        }
        if data.is_empty() {
            return Ok(0);
        }

        // Recover any pending schedule rebuild/restart from a prior stop/start
        // timeout before treating an idle qTD as a normal pending report.
        if self.periodic_schedule_dirty && self.rebuild_periodic_list() != PeriodicRebuild::Ok {
            return Err(UsbError::Timeout);
        }

        if let Some(index) = self
            .interrupt_polls
            .iter()
            .position(|poll| poll.device == device_addr && poll.endpoint == endpoint)
        {
            let poll = &self.interrupt_polls[index];
            if poll.len != data.len() {
                return Err(UsbError::InvalidParameter);
            }

            let active_addr = poll.active_qtd();
            invalidate_cache_range(active_addr, 64);
            barrier::dma_read();
            // SAFETY: controller-owned qTD in the periodic poll page.
            let token = unsafe { Qtd::token_at(active_addr) }.get();

            if (token & Qtd::TOKEN_STATUS_ACTIVE) != 0 {
                return Ok(0);
            }

            // Per EHCI 1.0 §4.15.1.1, a transaction error recovered by CERR
            // retries leaves XactErr set without Halted. Only Halted indicates
            // a terminal error on the endpoint.
            if (token & Qtd::TOKEN_STATUS_HALTED) != 0 {
                let removed = self.interrupt_polls.swap_remove(index);
                self.retired_interrupt_pages.push(removed.qh_addr);
                let _ = self.rebuild_periodic_list();
                return Err(halted_periodic_error(token, removed.is_split));
            }

            let remaining = Qtd::remaining_bytes(token);
            let transferred = poll.len.saturating_sub(remaining).min(data.len());
            if transferred > 0 {
                invalidate_cache_range(poll.buf_addr, transferred);
                barrier::dma_read();
                // SAFETY: `poll.buf_addr` holds `transferred <= data.len()` bytes.
                unsafe {
                    ptr::copy_nonoverlapping(
                        poll.buf_addr as *const u8,
                        data.as_mut_ptr(),
                        transferred,
                    );
                }
            }

            let poll = &mut self.interrupt_polls[index];
            // EHCI writes back the next expected data toggle bit into the
            // retired qTD token (§3.5.3 / §4.10.3).
            poll.toggle = (token & Qtd::TOKEN_TOGGLE) != 0;
            Self::rearm_periodic_interrupt(poll)?;
            return Ok(transferred);
        }

        // First poll for this endpoint: allocate a periodic QH/qTD/buffer page
        // and link it into the periodic frame list.
        let dev = self
            .get_device(device_addr)
            .ok_or(UsbError::DeviceNotFound)?;
        let ep_info = [dev.interrupt_in, dev.mouse_interrupt_in]
            .into_iter()
            .flatten()
            .find(|ep| ep.number == endpoint);
        let dev = dev.target();
        let max_packet = ep_info
            .map(|ep| ep.max_packet_size & 0x7ff)
            .filter(|&size| size > 0)
            .unwrap_or_else(|| {
                u16::try_from(data.len().min(64)).expect("fallback packet size is capped at 64")
            });
        let interval_frames = ep_info.map_or(8, |ep| {
            PeriodicInterrupt::frame_stride(dev.speed, ep.interval)
        });
        let is_split = dev.hub_addr != 0 && dev.speed != UsbSpeed::High;

        let page = dma::allocate_pages_below_4g(1).ok_or(UsbError::AllocationFailed)?;
        page.fill(0);
        let qh_addr = page.as_ptr() as u64;
        let poll = PeriodicInterrupt {
            device: device_addr,
            endpoint,
            qh_addr,
            qtd_addrs: [
                qh_addr + PeriodicInterrupt::QTD0_OFFSET,
                qh_addr + PeriodicInterrupt::QTD1_OFFSET,
            ],
            active_idx: 0,
            buf_addr: qh_addr + u64::from(PeriodicInterrupt::BUF_OFFSET),
            len: data.len(),
            toggle: false,
            is_split,
            interval_frames,
        };

        // SAFETY: the aligned QH is in the unpublished page.
        let qh = unsafe {
            NonNull::new(poll.qh_addr as *mut Qh)
                .expect("allocated EHCI descriptor")
                .as_mut()
        };
        *qh = Qh::new();
        qh.configure_periodic_interrupt(
            dev.address,
            endpoint,
            max_packet,
            dev.speed,
            dev.hub_addr,
            dev.hub_port,
        );
        Self::init_periodic_interrupt(&poll)?;

        self.interrupt_polls.push(poll);
        match self.rebuild_periodic_list() {
            PeriodicRebuild::Ok => Ok(0),
            PeriodicRebuild::StopTimeout => {
                // Schedule never stopped, so this QH was never linked into the
                // frame list and its page is safe to reclaim immediately.
                if let Some(unlinked) = self.interrupt_polls.pop() {
                    unsafe { dma::free_pages_raw(unlinked.qh_addr, 1) };
                }
                Err(UsbError::Timeout)
            }
            PeriodicRebuild::StartTimeout => {
                // The QH is already linked into the frame list; retain
                // ownership and let a later poll retry starting the schedule.
                Err(UsbError::Timeout)
            }
        }
    }

    /// Clean up the controller before handing off to the OS
    pub fn cleanup(&mut self) {
        log::debug!("EHCI cleanup: stopping controller");

        // Disable schedules and stop controller
        self.op()
            .usbcmd
            .modify(USBCMD::ASE::CLEAR + USBCMD::PSE::CLEAR + USBCMD::RS::CLEAR);

        // Wait for halt
        wait_for(100, || self.op().usbsts.is_set(USBSTS::HCHALTED));

        // Reset
        self.op().usbcmd.write(USBCMD::HCRESET::SET);

        let reset_done = wait_for(250, || !self.op().usbcmd.is_set(USBCMD::HCRESET));

        // Clear configure flag
        self.op().configflag.set(0);

        if reset_done {
            for poll in self.interrupt_polls.drain(..) {
                // SAFETY: controller reset completed, so DMA has stopped and
                // each page was allocated via `dma::allocate_pages_below_4g(1)`.
                unsafe { dma::free_pages_raw(poll.qh_addr, 1) };
            }
            for page in self.retired_interrupt_pages.drain(..) {
                unsafe { dma::free_pages_raw(page, 1) };
            }
        } else {
            self.interrupt_polls.clear();
            self.retired_interrupt_pages.clear();
        }
        self.periodic_schedule_dirty = false;

        log::debug!("EHCI cleanup complete");
    }
}

// ============================================================================
// UsbController Implementation
// ============================================================================

impl UsbController for EhciController {
    fn controller_type(&self) -> &'static str {
        "EHCI"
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
        log::trace!(
            "EHCI: bulk_transfer dev={} ep={} is_in={} len={}",
            device,
            endpoint,
            is_in,
            data.len()
        );
        let dev = self.get_device(device).ok_or(UsbError::DeviceNotFound)?;
        let pipe = dev.bulk(endpoint, is_in)?;
        let (transferred, new_toggle) =
            self.bulk_transfer_internal(dev.target(), pipe, is_in, data)?;

        // Update toggle
        if let Some(dev) = self.get_device_mut(device) {
            dev.set_bulk_toggle(is_in, new_toggle);
        }

        Ok(transferred)
    }

    fn interrupt_transfer(
        &mut self,
        device: u8,
        endpoint: u8,
        data: &mut [u8],
    ) -> Result<usize, UsbError> {
        self.interrupt_transfer_internal(device, endpoint, data)
    }

    fn devices(&self) -> &[Option<UsbDevice>] {
        &self.devices
    }
}

impl PortController for EhciController {
    fn root_ports(&self) -> (RootKind, u8) {
        (RootKind::Ehci, self.num_ports)
    }

    fn legacy_devices(&mut self) -> Option<(&mut [Option<UsbDevice>], &mut u8)> {
        Some((&mut self.devices, &mut self.next_address))
    }

    fn on_legacy_detach(&mut self, addresses: &[u8]) {
        self.remove_interrupt_polls_for_devices(addresses);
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
        if status.is_set(PORTSC::PO) {
            return RootStatus::default();
        }
        RootStatus {
            connected: status.is_set(PORTSC::CCS),
            changed: status.is_set(PORTSC::CSC),
            enabled: status.is_set(PORTSC::PE),
            resetting: status.is_set(PORTSC::PR),
            low_speed: status.matches_all(PORTSC::LS::KState),
            ..RootStatus::default()
        }
    }

    fn root_command(&mut self, port: u8, command: RootCommand) {
        let reg = &self.port(port).portsc;
        let w1c = PORTSC::CSC::SET + PORTSC::PEC::SET + PORTSC::OCC::SET;
        let command = match command {
            RootCommand::ClearChanges => w1c,
            RootCommand::Reset => PORTSC::PR::SET + PORTSC::PE::CLEAR,
            RootCommand::EndReset => PORTSC::PR::CLEAR,
            RootCommand::Disable => PORTSC::PR::CLEAR + PORTSC::PE::CLEAR,
            RootCommand::Handoff => PORTSC::PO::SET,
            _ => unreachable!(),
        };
        reg.set(command.modify(reg.get() & !w1c.value));
    }
}

/// Identifiers handled by the MMIO EHCI peripheral driver.
pub const EHCI_IDS: &[&str] = &["generic-ehci", "allwinner,sun8i-h3-ehci"];

/// Bind a platform-provided MMIO EHCI controller and register it with the USB stack.
pub fn bind_mmio(device: crate::platform::MmioPeripheral) {
    log::info!(
        "Binding MMIO EHCI controller {:?} at {:#x}",
        device.ids,
        device.base
    );
    match crate::exec::block_on(EhciController::new_mmio(device.base)) {
        Ok(controller) => {
            let _ = super::register_controller(
                PciAddress::new(0, 0, 0, 0),
                super::HostController::Ehci(alloc::boxed::Box::new(controller)),
            );
        }
        Err(e) => {
            log::error!("Failed to init MMIO EHCI at {:#x}: {:?}", device.base, e);
        }
    }
}

#[cfg(test)]
mod qh_tests {
    use super::{PeriodicInterrupt, Qtd, UsbError, UsbSpeed, halted_periodic_error};

    #[test]
    fn periodic_frame_stride_respects_binterval() {
        assert_eq!(PeriodicInterrupt::frame_stride(UsbSpeed::Full, 1), 1);
        assert_eq!(PeriodicInterrupt::frame_stride(UsbSpeed::Full, 3), 2);
        assert_eq!(PeriodicInterrupt::frame_stride(UsbSpeed::Full, 5), 4);
        assert_eq!(PeriodicInterrupt::frame_stride(UsbSpeed::Low, 10), 8);
        assert_eq!(PeriodicInterrupt::frame_stride(UsbSpeed::High, 4), 1);
        assert_eq!(PeriodicInterrupt::frame_stride(UsbSpeed::High, 6), 4);
        assert_eq!(PeriodicInterrupt::frame_stride(UsbSpeed::High, 7), 8);
    }

    #[test]
    fn halted_split_perr_is_transaction_error_while_high_speed_ping_is_stall() {
        let token = Qtd::TOKEN_STATUS_HALTED | Qtd::TOKEN_STATUS_PERR;
        assert!(matches!(
            halted_periodic_error(token, true),
            UsbError::TransactionError
        ));
        assert!(matches!(
            halted_periodic_error(token, false),
            UsbError::Stall
        ));
    }
}
