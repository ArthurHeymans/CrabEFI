//! NVMe driver for CrabEFI
//!
//! This module provides a minimal NVMe driver for reading from NVMe SSDs.
//! It implements the basic NVMe command set needed for booting.

pub mod logic;

use crate::barrier;
use crate::dma::{DmaBuffer, DmaDirection, DmaDomain, DmaMask};
use crate::drivers::mmio::MmioRegion;
use crate::drivers::pci::{self, BarType, PciAddress, PciBar, PciDevice};
use crate::exec;
use crate::time::{Timeout, wait_for};
use core::ptr;
use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};
use tock_registers::register_bitfields;
use tock_registers::registers::{ReadOnly, ReadWrite};

use logic::{
    QueueState, build_prps, cap_timeout_ms, decode_lba_size, effective_queue_depth,
    max_data_transfer_bytes, max_prp_transfer, ready_timeout_ms, sectors_per_chunk,
    supports_4k_page,
};

// NVMe Controller Register definitions using tock-registers
register_bitfields! [
    u64,
    /// Controller Capabilities (CAP)
    CAP [
        /// Maximum Queue Entries Supported (0's based)
        MQES OFFSET(0) NUMBITS(16) [],
        /// Contiguous Queues Required
        CQR OFFSET(16) NUMBITS(1) [],
        /// Arbitration Mechanism Supported
        AMS OFFSET(17) NUMBITS(2) [],
        /// Timeout (in 500ms units)
        TO OFFSET(24) NUMBITS(8) [],
        /// Doorbell Stride (2^(2+DSTRD) bytes)
        DSTRD OFFSET(32) NUMBITS(4) [],
        /// NVM Subsystem Reset Supported
        NSSRS OFFSET(36) NUMBITS(1) [],
        /// Command Sets Supported
        CSS OFFSET(37) NUMBITS(8) [],
        /// Boot Partition Support
        BPS OFFSET(45) NUMBITS(1) [],
        /// Memory Page Size Minimum (2^(12+MPSMIN) bytes)
        MPSMIN OFFSET(48) NUMBITS(4) [],
        /// Memory Page Size Maximum (2^(12+MPSMAX) bytes)
        MPSMAX OFFSET(52) NUMBITS(4) [],
        /// Controller Ready With Media mode supported
        CRMS_CRWMS OFFSET(59) NUMBITS(1) [],
        /// Controller Ready Independent of Media mode supported
        CRMS_CRIMS OFFSET(60) NUMBITS(1) []
    ]
];

register_bitfields! [
    u32,
    /// Version (VS)
    VS [
        /// Tertiary Version Number
        TER OFFSET(0) NUMBITS(8) [],
        /// Minor Version Number
        MNR OFFSET(8) NUMBITS(8) [],
        /// Major Version Number
        MJR OFFSET(16) NUMBITS(16) []
    ],
    /// Controller Configuration (CC)
    CC [
        /// Enable
        EN OFFSET(0) NUMBITS(1) [],
        /// I/O Command Set Selected
        CSS OFFSET(4) NUMBITS(3) [],
        /// Memory Page Size (2^(12+MPS) bytes)
        MPS OFFSET(7) NUMBITS(4) [],
        /// Arbitration Mechanism Selected
        AMS OFFSET(11) NUMBITS(3) [],
        /// Shutdown Notification
        SHN OFFSET(14) NUMBITS(2) [],
        /// I/O Submission Queue Entry Size (2^IOSQES bytes)
        IOSQES OFFSET(16) NUMBITS(4) [],
        /// I/O Completion Queue Entry Size (2^IOCQES bytes)
        IOCQES OFFSET(20) NUMBITS(4) []
    ],
    /// Controller Status (CSTS)
    CSTS [
        /// Ready
        RDY OFFSET(0) NUMBITS(1) [],
        /// Controller Fatal Status
        CFS OFFSET(1) NUMBITS(1) [],
        /// Shutdown Status
        SHST OFFSET(2) NUMBITS(2) [],
        /// NVM Subsystem Reset Occurred
        NSSRO OFFSET(4) NUMBITS(1) [],
        /// Processing Paused
        PP OFFSET(5) NUMBITS(1) []
    ],
    /// Admin Queue Attributes (AQA)
    AQA [
        /// Admin Submission Queue Size (0's based)
        ASQS OFFSET(0) NUMBITS(12) [],
        /// Admin Completion Queue Size (0's based)
        ACQS OFFSET(16) NUMBITS(12) []
    ],
    /// Controller Ready Timeouts (CRTO)
    CRTO [
        /// Controller Ready With Media Timeout (in 500ms units)
        CRWMT OFFSET(0) NUMBITS(16) [],
        /// Controller Ready Independent of Media Timeout (in 500ms units)
        CRIMT OFFSET(16) NUMBITS(16) []
    ]
];

/// NVMe controller registers memory map
#[repr(C)]
pub struct NvmeRegisters {
    /// Controller Capabilities
    pub cap: ReadOnly<u64, CAP::Register>,
    /// Version
    pub vs: ReadOnly<u32, VS::Register>,
    /// Interrupt Mask Set
    pub intms: ReadWrite<u32>,
    /// Interrupt Mask Clear
    pub intmc: ReadWrite<u32>,
    /// Controller Configuration
    pub cc: ReadWrite<u32, CC::Register>,
    /// Reserved
    _reserved0: u32,
    /// Controller Status
    pub csts: ReadOnly<u32, CSTS::Register>,
    /// NVM Subsystem Reset (optional)
    pub nssr: ReadWrite<u32>,
    /// Admin Queue Attributes
    pub aqa: ReadWrite<u32, AQA::Register>,
    /// Admin Submission Queue Base Address, low DWORD
    pub asq_low: ReadWrite<u32>,
    /// Admin Submission Queue Base Address, high DWORD
    pub asq_high: ReadWrite<u32>,
    /// Admin Completion Queue Base Address, low DWORD
    pub acq_low: ReadWrite<u32>,
    /// Admin Completion Queue Base Address, high DWORD
    pub acq_high: ReadWrite<u32>,
    /// Registers between ACQ (0x30) and CRTO (0x68)
    _reserved1: [u32; 12],
    /// Controller Ready Timeouts
    pub crto: ReadOnly<u32, CRTO::Register>,
}

/// NVMe admin commands
mod admin_cmd {
    pub const DELETE_SQ: u8 = 0x00;
    pub const CREATE_SQ: u8 = 0x01;
    pub const DELETE_CQ: u8 = 0x04;
    pub const CREATE_CQ: u8 = 0x05;
    pub const IDENTIFY: u8 = 0x06;
    /// Security Send (for TCG Opal, IEEE 1667, etc.)
    pub const SECURITY_SEND: u8 = 0x81;
    /// Security Receive (for TCG Opal, IEEE 1667, etc.)
    pub const SECURITY_RECEIVE: u8 = 0x82;
}

/// NVMe I/O commands
mod io_cmd {
    pub const READ: u8 = 0x02;
}

const ADMIN_QUEUE_LIMIT: u16 = 16;
const IO_QUEUE_LIMIT: u16 = 64;
const CONTROLLER_PAGE_SIZE: usize = 4096;
/// Smallest staging area. A single page split every transfer into 4 KiB
/// commands; an 832 KiB boot loader then took 208 commands instead of four.
const MIN_STAGING_BYTES: usize = 256 * 1024;

/// NSIDs in one Identify CNS 02h (active namespace ID list) page.
///
/// The NVMe base specification fixes this data structure at 4 KiB of 32-bit
/// NSIDs; controllers with more active namespaces are read page by page.
const ACTIVE_NSID_LIST_ENTRIES: usize = 1024;
/// CNS 02h rejects these values as starting cursors.
const FIRST_INVALID_NSID_CURSOR: u32 = 0xFFFF_FFFE;
const COMMAND_TIMEOUT_MS: u64 = 5000;
const SHUTDOWN_TIMEOUT_MS: u64 = 5000;
/// Maximum retries for I/O reads that fail with `DNR=0` (retryable error).
const IO_READ_MAX_RETRIES: u8 = 3;
/// Cap on sequential `1..=NN` namespace scan when CNS `0x02` is unsupported.
const MAX_SEQUENTIAL_NSID_SCAN: u32 = 1024;
/// NVMe 1.1 `VS` register value; Identify CNS `0x02` (Active NSID List) was
/// introduced in NVMe 1.1 (NVMe 1.0 Identify CDW10 only had a 1-bit CNS field).
const NVME_VS_1_1: u32 = 0x0001_0100;

/// NVMe Submission Queue Entry (64 bytes)
#[repr(C, align(64))]
#[derive(Clone, Copy, Default)]
struct SubmissionQueueEntry {
    /// Command Dword 0: Opcode, Fused, reserved, PSDT, CID
    cdw0: u32,
    /// Namespace ID
    nsid: u32,
    /// Reserved
    cdw2: u32,
    /// Reserved
    cdw3: u32,
    /// Metadata Pointer
    mptr: u64,
    /// Data Pointer (PRP Entry 1)
    prp1: u64,
    /// Data Pointer (PRP Entry 2 or PRP List pointer)
    prp2: u64,
    /// Command Dwords 10-15 (command specific)
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
    cdw13: u32,
    cdw14: u32,
    cdw15: u32,
}

impl SubmissionQueueEntry {
    fn new() -> Self {
        Self::default()
    }

    fn set_opcode(&mut self, opcode: u8) {
        self.cdw0 = (self.cdw0 & 0xFFFFFF00) | (opcode as u32);
    }

    fn set_cid(&mut self, cid: u16) {
        self.cdw0 = (self.cdw0 & 0x0000FFFF) | ((cid as u32) << 16);
    }
}

/// NVMe Completion Queue Entry (16 bytes)
#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
struct CompletionQueueEntry {
    /// Command specific result
    dw0: u32,
    /// Reserved
    dw1: u32,
    /// Submission Queue Head Pointer & SQ Identifier
    sq_head_sqid: u32,
    /// Status Field & Command Identifier
    status_cid: u32,
}

impl CompletionQueueEntry {
    fn status_code(&self) -> u8 {
        ((self.status_cid >> 17) & 0xFF) as u8
    }

    fn status_code_type(&self) -> u8 {
        ((self.status_cid >> 25) & 0x7) as u8
    }

    fn phase(&self) -> bool {
        // Phase bit is bit 16 of the status_cid field (DW3)
        // DW3 layout: bits 0-15 = CID, bit 16 = Phase, bits 17-31 = Status
        (self.status_cid & 0x10000) != 0
    }

    fn cid(&self) -> u16 {
        // Command ID is in bits 0-15 of DW3
        (self.status_cid & 0xFFFF) as u16
    }

    fn sq_head(&self) -> u16 {
        (self.sq_head_sqid & 0xffff) as u16
    }

    fn sq_id(&self) -> u16 {
        (self.sq_head_sqid >> 16) as u16
    }

    fn is_error(&self) -> bool {
        self.status_code() != 0 || self.status_code_type() != 0
    }

    fn do_not_retry(&self) -> bool {
        // DW3 bit 31 = DNR (Do Not Retry, NVMe Base Spec §4.6.1.2).
        (self.status_cid & (1 << 31)) != 0
    }

    fn is_retryable_io_error(&self) -> bool {
        if !self.is_error() || self.do_not_retry() {
            return false;
        }
        // Retry Media/Data Integrity errors (SCT=2) and transient Internal
        // Errors (SCT=0, SC=0x06) when DNR=0.
        self.status_code_type() == 2 || (self.status_code_type() == 0 && self.status_code() == 0x06)
    }

    fn is_cns02_permanent_error(&self) -> bool {
        if !self.is_error() {
            return false;
        }
        // Treat DNR=1 or Generic Command Status Invalid Opcode (0x01) /
        // Invalid Field in Command (0x02) as a permanent rejection of CNS 02h.
        self.do_not_retry()
            || (self.status_code_type() == 0 && matches!(self.status_code(), 0x01 | 0x02))
    }
}

/// NVMe Identify Controller data structure (first 256 bytes of interest)
#[repr(C)]
#[derive(Clone, Copy)]
struct IdentifyController {
    /// PCI Vendor ID
    vid: u16,
    /// PCI Subsystem Vendor ID
    ssvid: u16,
    /// Serial Number (20 bytes)
    sn: [u8; 20],
    /// Model Number (40 bytes)
    mn: [u8; 40],
    /// Firmware Revision (8 bytes)
    fr: [u8; 8],
    /// Recommended Arbitration Burst
    rab: u8,
    /// IEEE OUI Identifier
    ieee: [u8; 3],
    /// Controller Multi-Path I/O and Namespace Sharing Capabilities
    cmic: u8,
    /// Maximum Data Transfer Size
    mdts: u8,
    /// Controller ID
    cntlid: u16,
    /// Version
    ver: u32,
    /// RTD3 Resume Latency
    rtd3r: u32,
    /// RTD3 Entry Latency
    rtd3e: u32,
    /// Optional Asynchronous Events Supported
    oaes: u32,
    /// Controller Attributes
    ctratt: u32,
    /// Read Recovery Levels Supported
    rrls: u16,
    /// Reserved
    _reserved1: [u8; 9],
    /// Controller Type
    cntrltype: u8,
    /// FRU Globally Unique Identifier
    fguid: [u8; 16],
    /// Command Retry Delay Times
    crdt1: u16,
    crdt2: u16,
    crdt3: u16,
    /// Reserved
    _reserved2: [u8; 106],
    /// NVM Subsystem Report
    nvmsr: u8,
    /// VPD Write Cycle Information
    vwci: u8,
    /// Management Endpoint Capabilities
    mec: u8,
    /// Optional Admin Command Support
    oacs: u16,
    /// Abort Command Limit
    acl: u8,
    /// Asynchronous Event Request Limit
    aerl: u8,
    /// Firmware Updates
    frmw: u8,
    /// Log Page Attributes
    lpa: u8,
    /// Error Log Page Entries
    elpe: u8,
    /// Number of Power States Support
    npss: u8,
    /// Admin Vendor Specific Command Configuration
    avscc: u8,
    /// Autonomous Power State Transition Attributes
    apsta: u8,
    /// Warning Composite Temperature Threshold
    wctemp: u16,
    /// Critical Composite Temperature Threshold
    cctemp: u16,
    /// Maximum Time for Firmware Activation
    mtfa: u16,
    /// Host Memory Buffer Preferred Size
    hmpre: u32,
    /// Host Memory Buffer Minimum Size
    hmmin: u32,
    /// Total NVM Capacity (16 bytes)
    tnvmcap: [u8; 16],
    /// Unallocated NVM Capacity (16 bytes)
    unvmcap: [u8; 16],
}

/// NVMe Identify Namespace data structure (first portion of interest)
#[repr(C)]
#[derive(Clone, Copy)]
struct IdentifyNamespace {
    /// Namespace Size (in logical blocks)
    nsze: u64,
    /// Namespace Capacity (in logical blocks)
    ncap: u64,
    /// Namespace Utilization (in logical blocks)
    nuse: u64,
    /// Namespace Features
    nsfeat: u8,
    /// Number of LBA Formats
    nlbaf: u8,
    /// Formatted LBA Size
    flbas: u8,
    /// Metadata Capabilities
    mc: u8,
    /// End-to-end Data Protection Capabilities
    dpc: u8,
    /// End-to-end Data Protection Type Settings
    dps: u8,
    /// Namespace Multi-path I/O and Namespace Sharing Capabilities
    nmic: u8,
    /// Reservation Capabilities
    rescap: u8,
    /// Format Progress Indicator
    fpi: u8,
    /// Deallocate Logical Block Features
    dlfeat: u8,
    /// Namespace Atomic Write Unit Normal
    nawun: u16,
    /// Namespace Atomic Write Unit Power Fail
    nawupf: u16,
    /// Namespace Atomic Compare & Write Unit
    nacwu: u16,
    /// Namespace Atomic Boundary Size Normal
    nabsn: u16,
    /// Namespace Atomic Boundary Offset
    nabo: u16,
    /// Namespace Atomic Boundary Size Power Fail
    nabspf: u16,
    /// Namespace Optimal I/O Boundary
    noiob: u16,
    /// NVM Capacity (16 bytes)
    nvmcap: [u8; 16],
    /// Namespace Preferred Write Granularity
    npwg: u16,
    /// Namespace Preferred Write Alignment
    npwa: u16,
    /// Namespace Preferred Deallocate Granularity
    npdg: u16,
    /// Namespace Preferred Deallocate Alignment
    npda: u16,
    /// Namespace Optimal Write Size
    nows: u16,
    /// Reserved
    _reserved: [u8; 18],
    /// ANA Group Identifier
    anagrpid: u32,
    /// Reserved
    _reserved2: [u8; 3],
    /// Namespace Attributes
    nsattr: u8,
    /// NVM Set Identifier
    nvmsetid: u16,
    /// Endurance Group Identifier
    endgid: u16,
    /// Namespace Globally Unique Identifier
    nguid: [u8; 16],
    /// IEEE Extended Unique Identifier
    eui64: [u8; 8],
    /// LBA Format 0 Support
    lbaf: [u32; 16],
}

/// LBA Format descriptor
#[derive(Debug, Clone, Copy)]
pub struct LbaFormat {
    /// Logical block size (power of 2)
    pub lba_size: u32,
    /// Metadata size
    pub metadata_size: u16,
    /// Relative performance (0=best, 3=degraded)
    pub relative_perf: u8,
}

/// NVMe namespace information
#[derive(Debug, Clone, Copy)]
pub struct NvmeNamespace {
    /// Namespace ID
    pub nsid: u32,
    /// Number of logical blocks
    pub num_blocks: u64,
    /// Block size in bytes
    pub block_size: u32,
}

/// Doorbell registers start at this MMIO offset (NVMe §3.1).
const DOORBELL_BASE: u64 = 0x1000;

/// NVMe controller
pub struct NvmeController {
    /// PCI address (bus:device.function)
    pci_address: PciAddress,
    /// Pointer to memory-mapped registers (mutable — we write CC, AQA, ASQ, ACQ, etc.)
    regs: *mut NvmeRegisters,
    /// Bounds-checked doorbell window (queue notification registers past 0x1000).
    doorbells: MmioRegion,
    /// Doorbell stride (in bytes)
    doorbell_stride: usize,
    /// Capability value captured before controller programming.
    initial_cap: u64,
    /// Explicit platform DMA translation and coherency domain.
    dma_domain: DmaDomain,
    /// Admin queue bookkeeping and owned DMA allocations.
    admin_queue: QueueState,
    admin_sq_dma: DmaBuffer,
    admin_cq_dma: DmaBuffer,
    /// I/O queue bookkeeping and owned DMA allocations.
    io_queue: QueueState,
    io_sq_dma: Option<DmaBuffer>,
    io_cq_dma: Option<DmaBuffer>,
    /// Detected namespaces
    namespaces: alloc::vec::Vec<NvmeNamespace>,
    /// Permanent Identify payload, retained across command timeouts.
    identify: DmaBuffer,
    /// Controller memory page size selected in CC.MPS.
    controller_page_size: usize,
    /// Controller-imposed Maximum Data Transfer Size from Identify Controller `MDTS`, if nonzero.
    max_transfer_bytes: Option<usize>,
    /// Number of namespaces (`NN`) reported by Identify Controller.
    num_namespaces: u32,
    /// Page-backed staging area: `MIN_STAGING_BYTES`, or the largest accepted
    /// logical block if that is bigger; less if the DMA window has no room.
    staging: Option<DmaBuffer>,
    /// One page containing PRP-list entries for transfers over two pages.
    prp_list: DmaBuffer,
    /// A timed-out data command still owns shared DMA memory.
    dma_quarantined: bool,
}

/// NVMe error type
#[derive(Debug)]
pub enum NvmeError {
    /// Controller not ready
    NotReady,
    /// Command failed
    CommandFailed(u8, u8),
    /// Timeout waiting for completion
    Timeout,
    /// No namespaces found
    NoNamespaces,
    /// Invalid namespace
    InvalidNamespace,
    /// Allocation failed
    AllocationFailed,
    /// Invalid parameter
    InvalidParameter,
    /// Controller capabilities cannot be safely programmed by this driver.
    UnsupportedCapability,
    /// Namespace LBA or metadata format is unsupported.
    UnsupportedLbaFormat,
    /// Queue has no safe slot or command identifier.
    QueueFull,
    /// DMA ownership synchronization failed.
    DmaError,
    /// No explicit platform DMA translation domain is available.
    DmaDomainUnavailable,
    /// A completion entry did not match a submitted command or queue.
    MalformedCompletion,
}

/// Validate the ordered prefix and return the cursor for a full page. In
/// particular a repeated page must not restart discovery at the same cursor.
fn active_nsid_page(
    ids: &[u32; ACTIVE_NSID_LIST_ENTRIES],
    after: u32,
) -> Result<(&[u32], Option<u32>), NvmeError> {
    let mut previous = after;
    for (index, &id) in ids.iter().enumerate() {
        if id == 0 {
            return Ok((&ids[..index], None));
        }
        if id <= previous || id == u32::MAX {
            return Err(NvmeError::InvalidNamespace);
        }
        previous = id;
    }
    // A controller may not accept a cursor of FFFFFFFEh or FFFFFFFFh.
    Ok((
        ids,
        (previous < FIRST_INVALID_NSID_CURSOR).then_some(previous),
    ))
}

/// Identify each namespace in order, stopping when `visit` returns false.
fn walk_active_namespaces<T>(
    controller: &mut T,
    mut read_page: impl FnMut(&mut T, u32) -> Result<[u32; ACTIVE_NSID_LIST_ENTRIES], NvmeError>,
    mut visit: impl FnMut(&mut T, u32) -> Result<bool, NvmeError>,
) -> Result<(), NvmeError> {
    let mut after = 0;
    loop {
        let ids = read_page(controller, after)?;
        let (ids, next) = active_nsid_page(&ids, after).inspect_err(|_| {
            log::error!("NVMe: invalid active NSID list after {after}");
        })?;
        for &id in ids {
            if !visit(controller, id)? {
                return Ok(());
            }
        }
        let Some(next) = next else { return Ok(()) };
        after = next;
    }
}

#[cfg(test)]
mod namespace_page_tests {
    use super::*;

    #[test]
    fn walk_visits_namespaces_on_both_pages_with_the_correct_cursor() {
        let first = core::array::from_fn(|index| (index as u32 + 1) * 2);
        let mut second = [0; ACTIVE_NSID_LIST_ENTRIES];
        second[..2].copy_from_slice(&[2051, 2054]);
        let mut visited = alloc::vec::Vec::new();
        let mut next_page = [(0, first), (2048, second)].into_iter();
        walk_active_namespaces(
            &mut visited,
            |_, cursor| {
                let (expected_cursor, page) = next_page.next().expect("unexpected Identify page");
                assert_eq!(cursor, expected_cursor);
                Ok(page)
            },
            |visited, id| {
                visited.push(id);
                Ok(true)
            },
        )
        .unwrap();
        assert!(next_page.next().is_none());
        assert_eq!(visited[..ACTIVE_NSID_LIST_ENTRIES], first);
        assert_eq!(visited[ACTIVE_NSID_LIST_ENTRIES..], [2051, 2054]);
        assert!(active_nsid_page(&first, 2048).is_err());
    }
}

/// Validate BAR0 before constructing a typed register reference. BAR sizes may
/// be unknown because PCI enumeration deliberately does not probe live BARs.
fn validate_register_bar(bar: &PciBar) -> Result<(), NvmeError> {
    // Even the minimum doorbell stride needs four doorbells for our admin
    // and I/O queue pairs; reject an unusable window before reading CAP.
    let register_size = DOORBELL_BASE + 4 * core::mem::size_of::<u32>() as u64;
    if !bar.is_addressable_memory()
        || !bar.address.is_multiple_of(CONTROLLER_PAGE_SIZE as u64)
        || bar.address.checked_add(register_size).is_none()
        || (bar.size != 0 && bar.size < register_size)
        || ((bar.bar_type == BarType::Memory32 || cfg!(target_pointer_width = "32"))
            && bar
                .address
                .checked_add(register_size)
                .is_none_or(|end| end > 1u64 << 32))
    {
        return Err(NvmeError::InvalidParameter);
    }
    Ok(())
}

#[cfg(test)]
mod bar_tests {
    use super::*;

    #[test]
    fn validates_register_bar_before_mmio_access() {
        let valid = PciBar {
            bar_type: BarType::Memory64,
            address: 0xf000_0000,
            size: 0,
            prefetchable: false,
        };
        assert!(validate_register_bar(&valid).is_ok());
        for bar in [
            PciBar {
                address: 0,
                ..valid
            },
            PciBar {
                address: 0xf000_0010,
                ..valid
            },
            PciBar {
                address: u64::MAX - 0xfff,
                ..valid
            },
            PciBar {
                bar_type: BarType::Io,
                ..valid
            },
            PciBar { size: 8, ..valid },
            PciBar {
                bar_type: BarType::Memory32,
                address: 1u64 << 32,
                ..valid
            },
        ] {
            assert!(matches!(
                validate_register_bar(&bar),
                Err(NvmeError::InvalidParameter)
            ));
        }
    }
}

impl NvmeController {
    fn admin_sq_ptr(&self) -> *mut SubmissionQueueEntry {
        self.admin_sq_dma.cpu_address() as *mut SubmissionQueueEntry
    }

    fn admin_cq_ptr(&self) -> *mut CompletionQueueEntry {
        self.admin_cq_dma.cpu_address() as *mut CompletionQueueEntry
    }

    fn io_sq_ptr(&self) -> Option<*mut SubmissionQueueEntry> {
        self.io_sq_dma
            .as_ref()
            .map(|dma| dma.cpu_address() as *mut SubmissionQueueEntry)
    }

    fn io_cq_ptr(&self) -> Option<*mut CompletionQueueEntry> {
        self.io_cq_dma
            .as_ref()
            .map(|dma| dma.cpu_address() as *mut CompletionQueueEntry)
    }

    /// Create a new NVMe controller from a PCI device
    pub async fn new(pci_dev: &PciDevice) -> Result<Self, NvmeError> {
        // NVMe controller registers are in BAR0 (BAR1 is its upper half for
        // a 64-bit BAR), not an arbitrary later memory BAR.
        let bar = &pci_dev.bars[0];
        validate_register_bar(bar)?;
        let mmio_base = bar.address;
        let regs = mmio_base as *mut NvmeRegisters;
        let dma_domain = pci::dma_domain(pci_dev.address).ok_or(NvmeError::DmaDomainUnavailable)?;

        // Enable the device (bus master + memory space)
        pci::enable_device(pci_dev);

        // Read capabilities using typed register access
        // SAFETY: the platform supplies mapped PCI resources. BAR0's type,
        // alignment and register range were validated before enabling decode.
        let regs_ref = unsafe { &*regs };
        let cap = regs_ref.cap.get();
        let doorbell_stride = 4usize << regs_ref.cap.read(CAP::DSTRD);
        let mqes = regs_ref.cap.read(CAP::MQES) as u16;
        let max_queue_entries = usize::from(mqes) + 1;
        if !supports_4k_page(
            regs_ref.cap.read(CAP::MPSMIN) as u8,
            regs_ref.cap.read(CAP::MPSMAX) as u8,
        ) {
            log::error!("NVMe: controller does not support 4 KiB memory pages");
            return Err(NvmeError::UnsupportedCapability);
        }
        let admin_depth = effective_queue_depth(ADMIN_QUEUE_LIMIT, mqes);
        let io_depth = effective_queue_depth(IO_QUEUE_LIMIT, mqes);
        if admin_depth < 2 || io_depth < 2 {
            return Err(NvmeError::UnsupportedCapability);
        }

        log::debug!("NVMe CAP: {:#018x}", cap);
        log::debug!("  Doorbell stride: {} bytes", doorbell_stride);
        log::debug!("  Max queue entries: {}", max_queue_entries);

        // Read version using typed register access
        let major = regs_ref.vs.read(VS::MJR);
        let minor = regs_ref.vs.read(VS::MNR);
        let tertiary = regs_ref.vs.read(VS::TER);
        log::info!("NVMe version: {}.{}.{}", major, minor, tertiary);

        let admin_sq_dma = DmaBuffer::allocate_in_domain(
            usize::from(admin_depth) * core::mem::size_of::<SubmissionQueueEntry>(),
            DmaMask::bits64(),
            dma_domain,
        )
        .map_err(|_| NvmeError::AllocationFailed)?;
        let admin_cq_dma = DmaBuffer::allocate_in_domain(
            usize::from(admin_depth) * core::mem::size_of::<CompletionQueueEntry>(),
            DmaMask::bits64(),
            dma_domain,
        )
        .map_err(|_| NvmeError::AllocationFailed)?;
        let identify =
            DmaBuffer::allocate_in_domain(CONTROLLER_PAGE_SIZE, DmaMask::bits64(), dma_domain)
                .map_err(|_| NvmeError::AllocationFailed)?;
        let prp_list =
            DmaBuffer::allocate_in_domain(CONTROLLER_PAGE_SIZE, DmaMask::bits64(), dma_domain)
                .map_err(|_| NvmeError::AllocationFailed)?;

        // Doorbell window covers the admin pair (queue 0) and the single I/O
        // pair (queue 1): relative offsets [0, 3 * stride + 4). Out-of-range
        // writes below panic with the offset instead of corrupting MMIO.
        let doorbell_end = DOORBELL_BASE + (3 * doorbell_stride + 4) as u64;
        if (bar.size != 0 && doorbell_end > bar.size)
            || (bar.bar_type == BarType::Memory32
                && mmio_base
                    .checked_add(doorbell_end)
                    .is_none_or(|end| end > 1u64 << 32))
        {
            return Err(NvmeError::InvalidParameter);
        }
        // SAFETY: PCI BAR base for this controller, valid for its lifetime.
        let doorbells = unsafe {
            MmioRegion::try_new(
                mmio_base
                    .checked_add(DOORBELL_BASE)
                    .ok_or(NvmeError::InvalidParameter)?,
                3 * doorbell_stride + 4,
            )
            .map_err(|e| {
                log::error!("NVMe doorbell window invalid at {mmio_base:#x}: {e}");
                NvmeError::InvalidParameter
            })?
        };

        let mut controller = Self {
            pci_address: pci_dev.address,
            regs,
            doorbells,
            doorbell_stride,
            initial_cap: cap,
            dma_domain,
            admin_queue: QueueState::new(admin_depth),
            admin_sq_dma,
            admin_cq_dma,
            io_queue: QueueState::new(io_depth),
            io_sq_dma: None,
            io_cq_dma: None,
            namespaces: alloc::vec::Vec::new(),
            identify,
            controller_page_size: CONTROLLER_PAGE_SIZE,
            max_transfer_bytes: None,
            num_namespaces: 0,
            staging: None,
            prp_list,
            dma_quarantined: false,
        };

        if let Err(error) = controller.init().await {
            let regs = unsafe { &*controller.regs };
            regs.cc.modify(CC::EN::CLEAR + CC::SHN.val(0));
            let disabled = exec::wait_for(cap_timeout_ms(regs.cap.read(CAP::TO)), || {
                regs.csts.read(CSTS::RDY) == 0
            })
            .await;
            if !disabled {
                log::error!(
                    "NVMe {}: initialization failed and RDY stayed set; leaking DMA allocations",
                    controller.pci_address
                );
                core::mem::forget(controller);
            }
            return Err(error);
        }
        Ok(controller)
    }

    /// Write a doorbell register (doorbells are outside the typed register struct).
    ///
    /// Takes a region-relative offset from [`Self::doorbell_offset`]; the
    /// bounds check turns a driver bug into a panic instead of a wild MMIO write.
    #[inline]
    fn write_doorbell(&self, offset: u64, value: u32) {
        // Order queue-memory updates before notifying the controller through MMIO.
        barrier::mmio_write();
        self.doorbells.write32(offset, value);
    }

    /// Write a 64-bit NVMe queue-base register as ordered low/high DWORDs.
    ///
    /// NVMe queue-base address registers must be programmed by writing the low
    /// DWORD first and the high DWORD second. This also matches Linux, EDK2 DXE,
    /// SeaBIOS, and U-Boot and avoids controllers that do not accept a native
    /// 64-bit MMIO transaction for ASQ or ACQ.
    #[inline]
    fn write_queue_base(low: &ReadWrite<u32>, high: &ReadWrite<u32>, address: u64) {
        low.set(address as u32);
        high.set((address >> 32) as u32);
    }

    /// Read a 64-bit NVMe queue-base register as low/high DWORDs.
    #[inline]
    fn read_queue_base(low: &ReadWrite<u32>, high: &ReadWrite<u32>) -> u64 {
        u64::from(low.get()) | (u64::from(high.get()) << 32)
    }

    /// Get doorbell register offset for a queue, relative to [`DOORBELL_BASE`].
    fn doorbell_offset(&self, queue_id: u16, is_completion: bool) -> u64 {
        let idx = (queue_id as u64) * 2 + if is_completion { 1 } else { 0 };
        idx * (self.doorbell_stride as u64)
    }

    /// Ring the submission queue doorbell
    fn ring_sq_doorbell(&mut self, queue_id: u16, tail: u16) {
        let offset = self.doorbell_offset(queue_id, false);
        self.write_doorbell(offset, tail as u32);
    }

    /// Ring the completion queue doorbell
    fn ring_cq_doorbell(&mut self, queue_id: u16, head: u16) {
        let offset = self.doorbell_offset(queue_id, true);
        self.write_doorbell(offset, head as u32);
    }

    /// Initialize the controller
    async fn init(&mut self) -> Result<(), NvmeError> {
        // SAFETY: `self.regs` points to MMIO registers mapped by PCI BAR.
        // The pointer is valid for the lifetime of the NvmeController.
        let regs = unsafe { &*self.regs };

        // CAP.TO specifies the maximum disable transition time in 500 ms
        // units. A zero value still permits one 500 ms unit.
        let disable_timeout_ms = cap_timeout_ms(regs.cap.read(CAP::TO));

        // Disable the controller
        regs.cc.modify(CC::EN::CLEAR);

        if !exec::wait_for(disable_timeout_ms, || regs.csts.read(CSTS::RDY) == 0).await {
            log::error!(
                "NVMe: Timeout waiting {} ms for controller to disable",
                disable_timeout_ms
            );
            return Err(NvmeError::Timeout);
        }

        // Set admin queue attributes
        let admin_qsize = u32::from(self.admin_queue.depth - 1);
        regs.aqa
            .write(AQA::ASQS.val(admin_qsize) + AQA::ACQS.val(admin_qsize));

        // Program 64-bit queue addresses as low then high DWORD writes, as
        // required for NVMe queue-base registers.
        let admin_sq_address = self.admin_sq_dma.dma_address();
        let admin_cq_address = self.admin_cq_dma.dma_address();
        Self::write_queue_base(&regs.asq_low, &regs.asq_high, admin_sq_address);
        Self::write_queue_base(&regs.acq_low, &regs.acq_high, admin_cq_address);

        let programmed_asq = Self::read_queue_base(&regs.asq_low, &regs.asq_high);
        let programmed_acq = Self::read_queue_base(&regs.acq_low, &regs.acq_high);
        log::debug!(
            "NVMe admin queues: AQA={:#010x}, ASQ={:#018x}, ACQ={:#018x}",
            regs.aqa.get(),
            programmed_asq,
            programmed_acq
        );
        if programmed_asq != admin_sq_address || programmed_acq != admin_cq_address {
            log::error!(
                "NVMe admin queue register readback mismatch: expected ASQ={:#018x} ACQ={:#018x}",
                admin_sq_address,
                admin_cq_address
            );
            return Err(NvmeError::NotReady);
        }

        // Configure controller:
        // - Memory Page Size (MPS) = 0 (4KB)
        // - Command Set Selected (CSS) = 0 (NVM)
        // - Arbitration Mechanism Selected (AMS) = 0 (Round Robin)
        // - Shutdown Notification (SHN) = 0
        // - I/O Submission Queue Entry Size (IOSQES) = 6 (64 bytes)
        // - I/O Completion Queue Entry Size (IOCQES) = 4 (16 bytes)
        regs.cc.write(
            CC::CSS.val(0)
                + CC::MPS.val(0)
                + CC::AMS.val(0)
                + CC::SHN.val(0)
                + CC::IOSQES.val(6)
                + CC::IOCQES.val(4),
        );

        // NVMe 2.0 controllers may advertise the wider Controller Ready With
        // Media timeout in CRTO. Use the larger value because some devices
        // report a CRTO value smaller than the legacy CAP.TO value.
        let enable_timeout_ms = ready_timeout_ms(
            regs.cap.read(CAP::TO),
            regs.cap
                .is_set(CAP::CRMS_CRWMS)
                .then(|| u64::from(regs.crto.read(CRTO::CRWMT))),
        );

        let reread_cap = regs.cap.get();
        let reread_mqes = regs.cap.read(CAP::MQES) as u16;
        if !supports_4k_page(
            regs.cap.read(CAP::MPSMIN) as u8,
            regs.cap.read(CAP::MPSMAX) as u8,
        ) || effective_queue_depth(ADMIN_QUEUE_LIMIT, reread_mqes) < self.admin_queue.depth
            || effective_queue_depth(IO_QUEUE_LIMIT, reread_mqes) < self.io_queue.depth
            || regs.cap.read(CAP::DSTRD) != ((self.initial_cap >> 32) & 0xf)
        {
            log::error!(
                "NVMe: CAP changed incompatibly while enabling ({:#018x} -> {:#018x})",
                self.initial_cap,
                reread_cap
            );
            return Err(NvmeError::UnsupportedCapability);
        }
        log::debug!("NVMe CAP after CC programming: {:#018x}", regs.cap.get());
        regs.cc.modify(CC::EN::SET);

        exec::wait_for(enable_timeout_ms, || {
            regs.csts.read(CSTS::RDY) != 0 || regs.csts.read(CSTS::CFS) != 0
        })
        .await;
        if regs.csts.read(CSTS::CFS) != 0 {
            log::error!("Controller fatal status!");
            return Err(NvmeError::NotReady);
        }
        if regs.csts.read(CSTS::RDY) == 0 {
            return Err(NvmeError::NotReady);
        }
        log::debug!("NVMe controller ready");

        log::info!("NVMe controller initialized");

        // Identify controller
        self.identify_controller()?;

        // Create I/O queues
        self.create_io_queues()?;

        // Identify namespaces
        self.identify_namespaces()?;

        Ok(())
    }

    fn submit_admin_command(&mut self, mut cmd: SubmissionQueueEntry) -> Result<u16, NvmeError> {
        self.refresh_dma_quarantine();
        if self.dma_quarantined {
            return Err(NvmeError::QueueFull);
        }
        let (cid, slot) = self.admin_queue.reserve().ok_or(NvmeError::QueueFull)?;
        cmd.set_cid(cid);
        unsafe { ptr::write_volatile(self.admin_sq_ptr().add(slot as usize), cmd) };
        self.admin_sq_dma
            .sync_for_device(0..self.admin_sq_dma.len(), DmaDirection::ToDevice)
            .map_err(|_| NvmeError::DmaError)?;
        self.ring_sq_doorbell(0, self.admin_queue.sq_tail);
        Ok(cid)
    }

    fn submit_io_command(&mut self, mut cmd: SubmissionQueueEntry) -> Result<u16, NvmeError> {
        self.refresh_dma_quarantine();
        if self.dma_quarantined {
            return Err(NvmeError::QueueFull);
        }
        let (cid, slot) = self.io_queue.reserve().ok_or(NvmeError::QueueFull)?;
        cmd.set_cid(cid);
        let io_sq = self.io_sq_ptr().ok_or(NvmeError::NotReady)?;
        unsafe { ptr::write_volatile(io_sq.add(slot as usize), cmd) };
        let dma = self.io_sq_dma.as_ref().ok_or(NvmeError::NotReady)?;
        dma.sync_for_device(0..dma.len(), DmaDirection::ToDevice)
            .map_err(|_| NvmeError::DmaError)?;
        self.ring_sq_doorbell(1, self.io_queue.sq_tail);
        Ok(cid)
    }

    fn drain_cq(
        cq: *mut CompletionQueueEntry,
        state: &mut QueueState,
        queue_id: u16,
        requested_cid: Option<u16>,
    ) -> (Option<CompletionQueueEntry>, bool, bool) {
        let mut requested = None;
        let mut drained = false;
        for _ in 0..state.depth {
            let head = state.cq_head as usize;
            let observed = unsafe { ptr::read_volatile(cq.add(head)) };
            if observed.phase() != state.cq_phase {
                break;
            }
            barrier::dma_read();
            let entry = unsafe { ptr::read_volatile(cq.add(head)) };
            if entry.phase() != state.cq_phase {
                break;
            }
            let cid = entry.cid();
            let sq_head = entry.sq_head();
            // `retire` validates the CID and SQ head before changing state.
            let Some(pending) = (entry.sq_id() == queue_id)
                .then(|| state.retire(cid, sq_head))
                .flatten()
            else {
                log::error!(
                    "NVMe CQ{}: rejecting malformed completion CID {} SQID {} SQHD {}",
                    queue_id,
                    cid,
                    entry.sq_id(),
                    sq_head,
                );
                return (requested, drained, true);
            };
            if pending.timed_out {
                log::warn!("NVMe CQ{}: consumed late completion CID {}", queue_id, cid);
            }
            if requested_cid == Some(cid) {
                requested = Some(entry);
            }
            state.advance_cq();
            drained = true;
        }
        (requested, drained, false)
    }

    fn refresh_dma_quarantine(&mut self) {
        if self
            .admin_cq_dma
            .sync_for_cpu(0..self.admin_cq_dma.len(), DmaDirection::FromDevice)
            .is_err()
        {
            self.dma_quarantined = true;
            return;
        }
        let admin_cq = self.admin_cq_ptr();
        let (admin_entry, admin_drained, admin_malformed) =
            Self::drain_cq(admin_cq, &mut self.admin_queue, 0, None);
        debug_assert!(admin_entry.is_none());
        if admin_drained {
            self.ring_cq_doorbell(0, self.admin_queue.cq_head);
        }
        if admin_malformed {
            self.dma_quarantined = true;
            return;
        }
        if let Some(io_cq) = self.io_cq_ptr() {
            let Some(io_cq_dma) = self.io_cq_dma.as_ref() else {
                self.dma_quarantined = true;
                return;
            };
            if io_cq_dma
                .sync_for_cpu(0..io_cq_dma.len(), DmaDirection::FromDevice)
                .is_err()
            {
                self.dma_quarantined = true;
                return;
            }
            let (io_entry, io_drained, io_malformed) =
                Self::drain_cq(io_cq, &mut self.io_queue, 1, None);
            debug_assert!(io_entry.is_none());
            if io_drained {
                self.ring_cq_doorbell(1, self.io_queue.cq_head);
            }
            if io_malformed {
                self.dma_quarantined = true;
                return;
            }
        }
        self.dma_quarantined = self
            .admin_queue
            .pending()
            .chain(self.io_queue.pending())
            .any(|pending| pending.timed_out);
    }

    fn wait_completion_raw(
        &mut self,
        queue_id: u16,
        cid: u16,
    ) -> Result<CompletionQueueEntry, NvmeError> {
        let timeout = Timeout::from_ms(COMMAND_TIMEOUT_MS);
        while !timeout.is_expired() {
            let (entry, drained, malformed, head) = if queue_id == 0 {
                self.admin_cq_dma
                    .sync_for_cpu(0..self.admin_cq_dma.len(), DmaDirection::FromDevice)
                    .map_err(|_| NvmeError::DmaError)?;
                let admin_cq = self.admin_cq_ptr();
                let (entry, drained, malformed) =
                    Self::drain_cq(admin_cq, &mut self.admin_queue, 0, Some(cid));
                (entry, drained, malformed, self.admin_queue.cq_head)
            } else {
                let dma = self.io_cq_dma.as_ref().ok_or(NvmeError::NotReady)?;
                dma.sync_for_cpu(0..dma.len(), DmaDirection::FromDevice)
                    .map_err(|_| NvmeError::DmaError)?;
                let io_cq = self.io_cq_ptr().ok_or(NvmeError::NotReady)?;
                let (entry, drained, malformed) =
                    Self::drain_cq(io_cq, &mut self.io_queue, 1, Some(cid));
                (entry, drained, malformed, self.io_queue.cq_head)
            };
            if drained {
                self.ring_cq_doorbell(queue_id, head);
            }
            if malformed {
                self.dma_quarantined = true;
                return Err(NvmeError::MalformedCompletion);
            }
            if let Some(entry) = entry {
                return Ok(entry);
            }
            core::hint::spin_loop();
        }
        let cq = if queue_id == 0 {
            self.admin_cq_ptr()
        } else {
            self.io_cq_ptr().ok_or(NvmeError::NotReady)?
        };
        let state = if queue_id == 0 {
            &mut self.admin_queue
        } else {
            &mut self.io_queue
        };
        state.mark_timed_out(cid);
        self.dma_quarantined = true;
        let regs = unsafe { &*self.regs };
        let current = unsafe { ptr::read_volatile(cq.add(state.cq_head as usize)) };
        log::error!(
            "NVMe {} CQ timeout: requested CID={}, SQ head/tail={}/{}, CQ head/phase={}/{}, CSTS={:#x}, CQE cid={} phase={}",
            self.pci_address,
            cid,
            state.sq_head,
            state.sq_tail,
            state.cq_head,
            state.cq_phase as u8,
            regs.csts.get(),
            current.cid(),
            current.phase() as u8
        );
        for pending in state.pending() {
            log::error!(
                "NVMe pending CID={} timed_out={}",
                pending.cid,
                pending.timed_out
            );
        }
        Err(NvmeError::Timeout)
    }

    fn wait_completion(
        &mut self,
        queue_id: u16,
        cid: u16,
    ) -> Result<CompletionQueueEntry, NvmeError> {
        let entry = self.wait_completion_raw(queue_id, cid)?;
        if entry.is_error() {
            Err(NvmeError::CommandFailed(
                entry.status_code_type(),
                entry.status_code(),
            ))
        } else {
            Ok(entry)
        }
    }

    fn wait_admin_completion(&mut self, cid: u16) -> Result<CompletionQueueEntry, NvmeError> {
        self.wait_completion(0, cid)
    }

    /// Identify the controller
    fn identify_controller(&mut self) -> Result<(), NvmeError> {
        self.identify.as_mut_slice().fill(0);
        let identify_addr = self.identify.dma_address();
        self.identify
            .sync_for_device(0..self.identify.len(), DmaDirection::FromDevice)
            .map_err(|_| NvmeError::DmaError)?;
        let mut cmd = SubmissionQueueEntry::new();
        cmd.set_opcode(admin_cmd::IDENTIFY);
        cmd.prp1 = identify_addr;
        cmd.cdw10 = 0x01;
        let cid = self.submit_admin_command(cmd)?;
        self.wait_admin_completion(cid)?;
        self.identify
            .sync_for_cpu(0..self.identify.len(), DmaDirection::FromDevice)
            .map_err(|_| NvmeError::DmaError)?;
        let ctrl = unsafe { &*(self.identify.cpu_address() as *const IdentifyController) };
        let min_mps = ((self.initial_cap >> 48) & 0xf) as u32;
        let min_page_size = CONTROLLER_PAGE_SIZE
            .checked_shl(min_mps)
            .unwrap_or(CONTROLLER_PAGE_SIZE);
        self.max_transfer_bytes = max_data_transfer_bytes(ctrl.mdts, min_page_size);
        let identify_bytes = self.identify.as_slice();
        self.num_namespaces = identify_bytes
            .get(516..520)
            .and_then(|bytes| bytes.try_into().ok())
            .map_or(0, u32::from_le_bytes);
        let model = core::str::from_utf8(&ctrl.mn).unwrap_or("Unknown").trim();
        let serial = core::str::from_utf8(&ctrl.sn).unwrap_or("Unknown").trim();
        let firmware = core::str::from_utf8(&ctrl.fr).unwrap_or("Unknown").trim();
        log::info!(
            "NVMe Controller: {} (S/N: {}, FW: {})",
            model,
            serial,
            firmware
        );
        Ok(())
    }

    /// Create I/O submission and completion queues
    fn create_io_queues(&mut self) -> Result<(), NvmeError> {
        let io_sq_dma = DmaBuffer::allocate_in_domain(
            usize::from(self.io_queue.depth) * core::mem::size_of::<SubmissionQueueEntry>(),
            DmaMask::bits64(),
            self.dma_domain,
        )
        .map_err(|_| NvmeError::AllocationFailed)?;
        let io_cq_dma = DmaBuffer::allocate_in_domain(
            usize::from(self.io_queue.depth) * core::mem::size_of::<CompletionQueueEntry>(),
            DmaMask::bits64(),
            self.dma_domain,
        )
        .map_err(|_| NvmeError::AllocationFailed)?;
        self.io_sq_dma = Some(io_sq_dma);
        self.io_cq_dma = Some(io_cq_dma);

        // Create I/O Completion Queue (queue ID = 1)
        let mut cmd = SubmissionQueueEntry::new();
        cmd.set_opcode(admin_cmd::CREATE_CQ);
        cmd.prp1 = self
            .io_cq_dma
            .as_ref()
            .ok_or(NvmeError::NotReady)?
            .dma_address();
        cmd.cdw10 = (u32::from(self.io_queue.depth - 1) << 16) | 1; // QSIZE | QCQID
        cmd.cdw11 = 0x01; // PC=1 (physically contiguous), IEN=0, IV=0

        let cid = self.submit_admin_command(cmd)?;
        self.wait_admin_completion(cid)?;
        log::debug!("Created I/O completion queue 1");

        // Create I/O Submission Queue (queue ID = 1)
        let mut cmd = SubmissionQueueEntry::new();
        cmd.set_opcode(admin_cmd::CREATE_SQ);
        cmd.prp1 = self
            .io_sq_dma
            .as_ref()
            .ok_or(NvmeError::NotReady)?
            .dma_address();
        cmd.cdw10 = (u32::from(self.io_queue.depth - 1) << 16) | 1; // QSIZE | QSQID
        cmd.cdw11 = (1 << 16) | 0x01; // CQID=1 | PC=1

        let cid = self.submit_admin_command(cmd)?;
        self.wait_admin_completion(cid)?;
        log::debug!("Created I/O submission queue 1");

        Ok(())
    }

    /// Identify namespaces
    fn identify_namespaces(&mut self) -> Result<(), NvmeError> {
        let visit_namespace = |controller: &mut Self, nsid: u32| -> Result<bool, NvmeError> {
            let Some(namespace) = controller.identify_namespace(nsid)? else {
                return Ok(true);
            };
            if controller.namespaces.try_reserve(1).is_err() {
                log::error!("NVMe: out of heap; stopping namespace discovery at {nsid}");
                if controller.namespaces.is_empty() {
                    return Err(NvmeError::AllocationFailed);
                }
                return Ok(false);
            }
            controller.namespaces.push(namespace);
            Ok(true)
        };

        let vs = self.nvme_version();
        if vs < NVME_VS_1_1 {
            // Pre-NVMe 1.1 Identify CDW10 only had a 1-bit CNS field, so do
            // not send CNS 02h at all; scan 1..=NN directly.
            log::info!(
                "NVMe {}: version {:#010x} < 1.1; scanning NSIDs sequentially",
                self.pci_address,
                vs
            );
            self.scan_namespaces_sequentially(visit_namespace)?;
        } else {
            match self.active_namespace_ids_raw(0)? {
                Ok(first_page) => {
                    let mut first_page = Some(first_page);
                    walk_active_namespaces(
                        self,
                        |controller, after| match first_page.take() {
                            Some(page) if after == 0 => Ok(page),
                            _ => controller.active_namespace_ids(after),
                        },
                        visit_namespace,
                    )?;
                }
                Err(entry) if entry.is_cns02_permanent_error() && self.num_namespaces > 0 => {
                    // Devices with Linux NVME_QUIRK_IDENTIFY_CNS reject the
                    // initial Identify CNS 02h request; fall back to 1..=NN.
                    log::info!(
                        "NVMe {}: Identify CNS 02h rejected (SCT={}, SC={:#x}, DNR={}); falling back to sequential scan",
                        self.pci_address,
                        entry.status_code_type(),
                        entry.status_code(),
                        entry.do_not_retry() as u8
                    );
                    self.scan_namespaces_sequentially(visit_namespace)?;
                }
                Err(entry) => {
                    return Err(NvmeError::CommandFailed(
                        entry.status_code_type(),
                        entry.status_code(),
                    ));
                }
            }
        }
        if self.namespaces.is_empty() {
            return Err(NvmeError::NoNamespaces);
        }
        let largest_block = self
            .namespaces
            .iter()
            .map(|namespace| namespace.block_size as usize)
            .max()
            .unwrap_or(0);
        // A DMA window without that much contiguous space gets a smaller
        // staging area, down to the one page (or block) it always needed.
        let floor = largest_block.max(CONTROLLER_PAGE_SIZE);
        let mut size = largest_block.max(MIN_STAGING_BYTES);
        let staging = loop {
            match DmaBuffer::allocate_in_domain(size, DmaMask::bits64(), self.dma_domain) {
                Ok(staging) => break staging,
                Err(_) if size > floor => size = (size / 2).max(floor),
                Err(_) => return Err(NvmeError::AllocationFailed),
            }
        };
        self.staging = Some(staging);
        Ok(())
    }

    /// Scan NSIDs `1..=NN` sequentially, capped at [`MAX_SEQUENTIAL_NSID_SCAN`].
    fn scan_namespaces_sequentially(
        &mut self,
        mut visit: impl FnMut(&mut Self, u32) -> Result<bool, NvmeError>,
    ) -> Result<(), NvmeError> {
        let limit = self.num_namespaces.min(MAX_SEQUENTIAL_NSID_SCAN);
        if self.num_namespaces > MAX_SEQUENTIAL_NSID_SCAN {
            log::warn!(
                "NVMe {}: controller reports NN={} namespaces; truncating sequential scan to 1..={}",
                self.pci_address,
                self.num_namespaces,
                limit
            );
        }
        for nsid in 1..=limit {
            if !visit(self, nsid)? {
                break;
            }
        }
        Ok(())
    }

    /// Read one Identify CNS 02h page, returning the raw error CQE if the
    /// controller rejected the command.
    fn active_namespace_ids_raw(
        &mut self,
        after: u32,
    ) -> Result<Result<[u32; ACTIVE_NSID_LIST_ENTRIES], CompletionQueueEntry>, NvmeError> {
        self.identify.as_mut_slice().fill(0);
        self.identify
            .sync_for_device(0..self.identify.len(), DmaDirection::FromDevice)
            .map_err(|_| NvmeError::DmaError)?;
        let mut cmd = SubmissionQueueEntry::new();
        cmd.set_opcode(admin_cmd::IDENTIFY);
        cmd.nsid = after;
        cmd.prp1 = self.identify.dma_address();
        cmd.cdw10 = 0x02;
        let cid = self.submit_admin_command(cmd)?;
        let entry = self.wait_completion_raw(0, cid)?;
        if entry.is_error() {
            return Ok(Err(entry));
        }
        self.identify
            .sync_for_cpu(0..self.identify.len(), DmaDirection::FromDevice)
            .map_err(|_| NvmeError::DmaError)?;
        let mut namespace_ids = [0u32; ACTIVE_NSID_LIST_ENTRIES];
        namespace_ids.copy_from_slice(unsafe {
            core::slice::from_raw_parts(
                self.identify.cpu_address() as *const u32,
                ACTIVE_NSID_LIST_ENTRIES,
            )
        });
        Ok(Ok(namespace_ids))
    }

    /// Read one Identify CNS 02h page: the active NSIDs greater than `after`.
    fn active_namespace_ids(
        &mut self,
        after: u32,
    ) -> Result<[u32; ACTIVE_NSID_LIST_ENTRIES], NvmeError> {
        self.active_namespace_ids_raw(after)?.map_err(|entry| {
            NvmeError::CommandFailed(entry.status_code_type(), entry.status_code())
        })
    }

    /// Identify one active namespace; `None` if CrabEFI cannot use it.
    fn identify_namespace(&mut self, nsid: u32) -> Result<Option<NvmeNamespace>, NvmeError> {
        self.identify.as_mut_slice().fill(0);
        self.identify
            .sync_for_device(0..self.identify.len(), DmaDirection::FromDevice)
            .map_err(|_| NvmeError::DmaError)?;
        let mut cmd = SubmissionQueueEntry::new();
        cmd.set_opcode(admin_cmd::IDENTIFY);
        cmd.nsid = nsid;
        cmd.prp1 = self.identify.dma_address();
        let cid = self.submit_admin_command(cmd)?;
        self.wait_admin_completion(cid)?;
        self.identify
            .sync_for_cpu(0..self.identify.len(), DmaDirection::FromDevice)
            .map_err(|_| NvmeError::DmaError)?;
        let ns = unsafe { &*(self.identify.cpu_address() as *const IdentifyNamespace) };
        if ns.nsze == 0 {
            log::warn!("NVMe namespace {} has zero size; skipping", nsid);
            return Ok(None);
        }
        let Some(block_size) = decode_lba_size(ns.flbas, ns.nlbaf, &ns.lbaf) else {
            log::warn!(
                "NVMe namespace {} has unsupported LBA/metadata format",
                nsid
            );
            return Ok(None);
        };
        let prp_limit =
            max_prp_transfer(self.controller_page_size).ok_or(NvmeError::UnsupportedLbaFormat)?;
        let max_transfer = self
            .max_transfer_bytes
            .map_or(prp_limit, |mdts| prp_limit.min(mdts));
        if block_size as usize > max_transfer {
            log::warn!(
                "NVMe namespace {} LBA size {} exceeds transfer limit {}",
                nsid,
                block_size,
                max_transfer
            );
            return Ok(None);
        }
        let namespace = NvmeNamespace {
            nsid,
            num_blocks: ns.nsze,
            block_size,
        };
        let size_mb = namespace
            .num_blocks
            .saturating_mul(u64::from(namespace.block_size))
            / (1024 * 1024);
        log::info!(
            "NVMe Namespace {}: {} blocks x {} bytes = {} MB",
            nsid,
            namespace.num_blocks,
            namespace.block_size,
            size_mb
        );
        Ok(Some(namespace))
    }

    /// Get the first namespace
    pub fn get_namespace(&self, nsid: u32) -> Option<&NvmeNamespace> {
        self.namespaces.iter().find(|ns| ns.nsid == nsid)
    }

    /// Get the default namespace (usually namespace 1)
    pub fn default_namespace(&self) -> Option<&NvmeNamespace> {
        self.namespaces.first()
    }

    /// Get the PCI address of this controller
    pub fn pci_address(&self) -> PciAddress {
        self.pci_address
    }

    /// Read sectors from a namespace.
    ///
    /// Uses an internal page-aligned DMA buffer to avoid corruption when
    /// callers pass misaligned buffers (e.g., stack buffers).
    ///
    pub fn read_sectors(
        &mut self,
        nsid: u32,
        start_lba: u64,
        num_sectors: u32,
        buffer: &mut [u8],
    ) -> Result<(), NvmeError> {
        let ns = self
            .get_namespace(nsid)
            .ok_or(NvmeError::InvalidNamespace)?;
        let block_size = ns.block_size as usize;
        let namespace_blocks = ns.num_blocks;
        if num_sectors == 0 {
            return Err(NvmeError::InvalidParameter);
        }
        let required_len = usize::try_from(num_sectors)
            .ok()
            .and_then(|count| count.checked_mul(block_size))
            .ok_or(NvmeError::InvalidParameter)?;
        if buffer.len() != required_len {
            return Err(NvmeError::InvalidParameter);
        }
        let end_lba = start_lba
            .checked_add(u64::from(num_sectors))
            .ok_or(NvmeError::InvalidParameter)?;
        if end_lba > namespace_blocks {
            return Err(NvmeError::InvalidParameter);
        }
        let staging_len = self.staging.as_ref().ok_or(NvmeError::NotReady)?.len();
        let max_chunk_bytes = self
            .max_transfer_bytes
            .map_or(staging_len, |mdts| staging_len.min(mdts));
        let chunk_limit = sectors_per_chunk(block_size, max_chunk_bytes)
            .ok_or(NvmeError::UnsupportedLbaFormat)?;
        let mut remaining = num_sectors;
        let mut current_lba = start_lba;
        let mut byte_offset = 0usize;
        while remaining != 0 {
            let chunk = remaining.min(chunk_limit);
            let chunk_len = (chunk as usize)
                .checked_mul(block_size)
                .ok_or(NvmeError::InvalidParameter)?;
            let end = byte_offset
                .checked_add(chunk_len)
                .ok_or(NvmeError::InvalidParameter)?;
            let chunk_buffer = buffer
                .get_mut(byte_offset..end)
                .ok_or(NvmeError::InvalidParameter)?;
            self.read_sectors_internal(nsid, current_lba, chunk, chunk_buffer)?;
            remaining -= chunk;
            current_lba += u64::from(chunk);
            byte_offset = end;
        }
        Ok(())
    }

    /// Internal read function that uses the page-aligned DMA buffer.
    ///
    /// The caller MUST ensure that `num_sectors * block_size <= 4096` (one page),
    /// as the DMA buffer is exactly one page. This is enforced by an assertion.
    fn read_sectors_internal(
        &mut self,
        nsid: u32,
        start_lba: u64,
        num_sectors: u32,
        buffer: &mut [u8],
    ) -> Result<(), NvmeError> {
        let block_size = self
            .get_namespace(nsid)
            .ok_or(NvmeError::InvalidNamespace)?
            .block_size as usize;
        let transfer_size = (num_sectors as usize)
            .checked_mul(block_size)
            .ok_or(NvmeError::InvalidParameter)?;
        if num_sectors == 0 || num_sectors > 65536 || buffer.len() != transfer_size {
            return Err(NvmeError::InvalidParameter);
        }

        let (prp1, prp2) = {
            let staging = self.staging.as_ref().ok_or(NvmeError::NotReady)?;
            if transfer_size > staging.len() {
                return Err(NvmeError::InvalidParameter);
            }
            let list_address = self.prp_list.dma_address();
            let list = unsafe {
                core::slice::from_raw_parts_mut(
                    self.prp_list.cpu_address() as *mut u64,
                    self.controller_page_size / core::mem::size_of::<u64>(),
                )
            };
            let prps = build_prps(
                staging.dma_address(),
                transfer_size,
                self.controller_page_size,
                list_address,
                list,
            )
            .ok_or(NvmeError::UnsupportedLbaFormat)?;
            self.prp_list
                .sync_for_device(0..self.prp_list.len(), DmaDirection::ToDevice)
                .map_err(|_| NvmeError::DmaError)?;
            staging
                .sync_for_device(0..staging.len(), DmaDirection::FromDevice)
                .map_err(|_| NvmeError::DmaError)?;
            (prps.prp1, prps.prp2)
        };

        let mut cmd = SubmissionQueueEntry::new();
        cmd.set_opcode(io_cmd::READ);
        cmd.nsid = nsid;
        cmd.prp1 = prp1;
        cmd.prp2 = prp2;
        cmd.cdw10 = start_lba as u32;
        cmd.cdw11 = (start_lba >> 32) as u32;
        cmd.cdw12 = num_sectors - 1;

        for attempt in 0..=IO_READ_MAX_RETRIES {
            let cid = self.submit_io_command(cmd)?;
            let entry = self.wait_completion_raw(1, cid)?;
            if !entry.is_error() {
                break;
            }
            if entry.is_retryable_io_error() && attempt < IO_READ_MAX_RETRIES {
                log::warn!(
                    "NVMe {}: retryable read error (SCT={}, SC={:#x}) on NSID {} LBA {}, retrying ({}/{})",
                    self.pci_address,
                    entry.status_code_type(),
                    entry.status_code(),
                    nsid,
                    start_lba,
                    attempt + 1,
                    IO_READ_MAX_RETRIES
                );
                continue;
            }
            return Err(NvmeError::CommandFailed(
                entry.status_code_type(),
                entry.status_code(),
            ));
        }
        let staging = self.staging.as_ref().ok_or(NvmeError::NotReady)?;
        staging
            .sync_for_cpu(0..staging.len(), DmaDirection::FromDevice)
            .map_err(|_| NvmeError::DmaError)?;
        let data = staging
            .as_slice()
            .get(..transfer_size)
            .ok_or(NvmeError::InvalidParameter)?;
        buffer.copy_from_slice(data);
        Ok(())
    }

    // ========================================================================
    // Security Commands (TCG Opal, IEEE 1667)
    // ========================================================================

    /// NVMe Security Receive (admin opcode 0x82)
    ///
    /// Receives data from the security subsystem (e.g., TCG Opal response).
    ///
    /// # Arguments
    /// * `nsid` - Namespace ID (use 0 for controller-level operations)
    /// * `protocol_id` - Security Protocol ID (0x00=enumerate, 0x01=TCG, 0xEE=IEEE 1667)
    /// * `sp_specific` - Protocol-specific value (e.g., ComID for TCG)
    /// * `buffer` - Buffer to receive data
    ///
    /// # Returns
    /// Number of bytes transferred on success
    pub fn security_receive(
        &mut self,
        nsid: u32,
        protocol_id: u8,
        sp_specific: u16,
        buffer: &mut [u8],
    ) -> Result<usize, NvmeError> {
        if buffer.is_empty() || buffer.len() > 4096 {
            return Err(NvmeError::InvalidParameter);
        }

        log::debug!(
            "NVMe Security Receive: nsid={}, protocol={:#x}, sp_specific={:#x}, len={}",
            nsid,
            protocol_id,
            sp_specific,
            buffer.len()
        );

        // Build security receive command
        // CDW10: Security Protocol ID (bits 31:24), reserved (bits 23:16), SP Specific (bits 15:0)
        // CDW11: Allocation Length (transfer length in dwords)
        let mut cmd = SubmissionQueueEntry::new();
        cmd.set_opcode(admin_cmd::SECURITY_RECEIVE);
        let staging = self.staging.as_ref().ok_or(NvmeError::NotReady)?;
        if buffer.len() > staging.len() {
            return Err(NvmeError::InvalidParameter);
        }
        staging
            .sync_for_device(0..staging.len(), DmaDirection::FromDevice)
            .map_err(|_| NvmeError::DmaError)?;
        cmd.nsid = nsid;
        cmd.prp1 = staging.dma_address();
        cmd.cdw10 = ((protocol_id as u32) << 24) | (sp_specific as u32);
        cmd.cdw11 = buffer.len() as u32; // Allocation length in bytes per NVMe spec

        let cid = self.submit_admin_command(cmd)?;
        self.wait_admin_completion(cid)?;

        let bytes_transferred = buffer.len();
        let staging = self.staging.as_ref().ok_or(NvmeError::NotReady)?;
        staging
            .sync_for_cpu(0..staging.len(), DmaDirection::FromDevice)
            .map_err(|_| NvmeError::DmaError)?;
        unsafe {
            ptr::copy_nonoverlapping(
                staging.cpu_address() as *const u8,
                buffer.as_mut_ptr(),
                bytes_transferred,
            );
        }

        log::debug!(
            "NVMe Security Receive: {} bytes transferred",
            bytes_transferred
        );
        Ok(bytes_transferred)
    }

    /// NVMe Security Send (admin opcode 0x81)
    ///
    /// Sends data to the security subsystem (e.g., TCG Opal command).
    ///
    /// # Arguments
    /// * `nsid` - Namespace ID (use 0 for controller-level operations)
    /// * `protocol_id` - Security Protocol ID (0x00=enumerate, 0x01=TCG, 0xEE=IEEE 1667)
    /// * `sp_specific` - Protocol-specific value (e.g., ComID for TCG)
    /// * `buffer` - Buffer containing data to send
    ///
    /// # Returns
    /// Ok(()) on success
    pub fn security_send(
        &mut self,
        nsid: u32,
        protocol_id: u8,
        sp_specific: u16,
        buffer: &[u8],
    ) -> Result<(), NvmeError> {
        if buffer.is_empty() || buffer.len() > 4096 {
            return Err(NvmeError::InvalidParameter);
        }

        log::debug!(
            "NVMe Security Send: nsid={}, protocol={:#x}, sp_specific={:#x}, len={}",
            nsid,
            protocol_id,
            sp_specific,
            buffer.len()
        );

        let staging = self.staging.as_mut().ok_or(NvmeError::NotReady)?;
        if buffer.len() > staging.len() {
            return Err(NvmeError::InvalidParameter);
        }
        staging.as_mut_slice()[..buffer.len()].copy_from_slice(buffer);
        staging
            .sync_for_device(0..staging.len(), DmaDirection::ToDevice)
            .map_err(|_| NvmeError::DmaError)?;
        let staging_address = staging.dma_address();

        // Build security send command
        // CDW10: Security Protocol ID (bits 31:24), reserved (bits 23:16), SP Specific (bits 15:0)
        // CDW11: Transfer Length (in dwords)
        let mut cmd = SubmissionQueueEntry::new();
        cmd.set_opcode(admin_cmd::SECURITY_SEND);
        cmd.nsid = nsid;
        cmd.prp1 = staging_address;
        cmd.cdw10 = ((protocol_id as u32) << 24) | (sp_specific as u32);
        cmd.cdw11 = buffer.len() as u32; // Transfer length in bytes per NVMe spec

        let cid = self.submit_admin_command(cmd)?;
        self.wait_admin_completion(cid)?;

        log::debug!("NVMe Security Send: success");
        Ok(())
    }

    /// Get the list of namespaces
    pub fn namespaces(&self) -> &[NvmeNamespace] {
        &self.namespaces
    }

    /// Get the NVMe version from the controller
    pub fn nvme_version(&self) -> u32 {
        let regs = unsafe { &*self.regs };
        regs.vs.get()
    }

    fn discard_unregistered(self) {
        let regs = unsafe { &*self.regs };
        regs.cc.modify(CC::EN::CLEAR + CC::SHN.val(0));
        if !wait_for(cap_timeout_ms(regs.cap.read(CAP::TO)), || {
            regs.csts.read(CSTS::RDY) == 0
        }) {
            log::error!(
                "NVMe {}: RDY stayed set; retaining DMA allocations for unregistered controller",
                self.pci_address
            );
            core::mem::forget(self);
        }
    }

    fn delete_io_queues(&mut self) {
        if self.dma_quarantined || self.io_sq_dma.is_none() || self.io_cq_dma.is_none() {
            return;
        }
        let regs = unsafe { &*self.regs };
        let csts = regs.csts.extract();
        if csts.read(CSTS::RDY) == 0 || csts.read(CSTS::CFS) != 0 || csts.read(CSTS::SHST) != 0 {
            log::warn!(
                "NVMe {}: skipping I/O queue deletion on non-ready controller (CSTS={:#x})",
                self.pci_address,
                csts.get()
            );
            return;
        }
        // Delete I/O SQ 1 before I/O CQ 1 per NVMe Base Spec §5.5.
        // Gate DELETE_CQ on successful DELETE_SQ so we never attempt to delete
        // a completion queue that still has an associated submission queue.
        let mut del_sq = SubmissionQueueEntry::new();
        del_sq.set_opcode(admin_cmd::DELETE_SQ);
        del_sq.cdw10 = 1;
        let sq_deleted = self
            .submit_admin_command(del_sq)
            .and_then(|cid| self.wait_admin_completion(cid))
            .is_ok();
        if !sq_deleted || self.dma_quarantined {
            log::warn!(
                "NVMe {}: skipping I/O CQ 1 deletion after I/O SQ 1 deletion did not succeed",
                self.pci_address
            );
            return;
        }
        let mut del_cq = SubmissionQueueEntry::new();
        del_cq.set_opcode(admin_cmd::DELETE_CQ);
        del_cq.cdw10 = 1;
        if let Err(err) = self
            .submit_admin_command(del_cq)
            .and_then(|cid| self.wait_admin_completion(cid))
        {
            log::warn!(
                "NVMe {}: failed to delete I/O CQ 1 before shutdown: {:?}",
                self.pci_address,
                err
            );
        }
    }

    fn shutdown_controller(&mut self) {
        self.refresh_dma_quarantine();
        self.delete_io_queues();
        let regs = unsafe { &*self.regs };
        let cc_before = regs.cc.get();
        let csts_before = regs.csts.get();
        regs.cc.modify(CC::SHN.val(1));
        if !wait_for(SHUTDOWN_TIMEOUT_MS, || regs.csts.read(CSTS::SHST) == 2) {
            log::error!(
                "NVMe {}: shutdown timeout; leaving CC.EN set until PCI bus mastering is disabled (budget={}ms CC={:#x} CSTS={:#x})",
                self.pci_address,
                SHUTDOWN_TIMEOUT_MS,
                regs.cc.get(),
                regs.csts.get()
            );
        } else {
            // CAP.TO applies to the ready transition after EN is cleared, not
            // to normal shutdown completion.
            regs.cc.modify(CC::EN::CLEAR + CC::SHN.val(0));
            let disable_budget = cap_timeout_ms(regs.cap.read(CAP::TO));
            if !wait_for(disable_budget, || regs.csts.read(CSTS::RDY) == 0) {
                log::error!(
                    "NVMe {}: HANDOFF UNSAFE, RDY stayed set (budget={}ms CC={:#x} CSTS={:#x}, initial CC={:#x} CSTS={:#x})",
                    self.pci_address,
                    disable_budget,
                    regs.cc.get(),
                    regs.csts.get(),
                    cc_before,
                    csts_before
                );
                for pending in self.admin_queue.pending().chain(self.io_queue.pending()) {
                    log::error!(
                        "NVMe pending CID={} timed_out={}",
                        pending.cid,
                        pending.timed_out
                    );
                }
            } else {
                self.dma_quarantined = false;
                log::debug!("NVMe {}: SHST complete and RDY=0", self.pci_address);
            }
        }
        if regs.csts.read(CSTS::CFS) != 0 {
            log::error!(
                "NVMe {}: controller fatal status at shutdown",
                self.pci_address
            );
        }
    }
}

/// Registry of initialized NVMe controllers
static NVME_CONTROLLERS: super::ControllerRegistry<NvmeController> =
    super::ControllerRegistry::new("NVMe");

/// Initialize a single NVMe controller from a PCI device
///
/// Called by the PCI driver model when an NVMe device is discovered.
///
/// # Arguments
/// * `dev` - The PCI device to initialize as an NVMe controller
// Failures are logged at the error site; callers only branch on success.
#[allow(clippy::result_unit_err)]
pub fn init_device(dev: &pci::PciDevice) -> Result<(), ()> {
    exec::block_on(init_controller(dev)).and_then(|c| register_controller(dev.address, c))
}

/// Bring up an NVMe controller and its namespaces without publishing it.
// Failures are logged at the error site; callers only branch on success.
#[allow(clippy::result_unit_err)]
pub async fn init_controller(dev: &pci::PciDevice) -> Result<NvmeController, ()> {
    log::info!(
        "Initializing NVMe controller at {}: {:04x}:{:04x}",
        dev.address,
        dev.vendor_id,
        dev.device_id
    );

    NvmeController::new(dev).await.map_err(|e| {
        log::error!(
            "Failed to initialize NVMe controller at {}: {:?}",
            dev.address,
            e
        );
    })
}

/// Publish a controller from [`init_controller`] for block I/O.
// Failures are logged at the error site; callers only branch on success.
#[allow(clippy::result_unit_err)]
pub fn register_controller(address: pci::PciAddress, controller: NvmeController) -> Result<(), ()> {
    NVME_CONTROLLERS
        .register(controller, NvmeController::discard_unregistered)
        .map_err(|e| log::error!("NVMe: not registering controller at {}: {}", address, e))?;
    log::info!("NVMe controller at {} initialized", address);
    Ok(())
}

/// Shutdown all NVMe controllers
///
/// Called during ExitBootServices to prepare for OS handoff.
/// Currently a placeholder — the OS will reset controllers during its own init.
pub fn shutdown() {
    NVME_CONTROLLERS.for_each_mut(NvmeController::shutdown_controller);
    NVME_CONTROLLERS.shutdown_log();
}

/// Initialize NVMe controllers (legacy entry point)
///
/// Scans PCI bus for NVMe controllers and initializes each one.
/// Prefer using `init_device()` via the PCI driver model instead.
pub fn init() {
    log::info!("Initializing NVMe controllers...");

    let nvme_devices = pci::find_nvme_controllers();

    if nvme_devices.is_empty() {
        log::info!("No NVMe controllers found");
        return;
    }

    for dev in nvme_devices.iter() {
        let _ = init_device(dev);
    }

    log::info!(
        "NVMe initialization complete: {} controllers",
        NVME_CONTROLLERS.count()
    );
}

/// Access one NVMe controller while retaining exclusive registry ownership.
pub fn with_controller<R>(index: usize, f: impl FnOnce(&mut NvmeController) -> R) -> Option<R> {
    NVME_CONTROLLERS.with_mut(index, f)
}

/// Return the number of registered NVMe controllers.
pub fn controller_count() -> usize {
    NVME_CONTROLLERS.count()
}

// SAFETY: NvmeController contains raw pointers to MMIO registers and DMA buffers.
// These are:
// 1. Mapped from PCI BAR addresses that remain valid for the device's lifetime
// 2. DMA buffers allocated via the EFI page allocator that persist until shutdown
// 3. Only accessed while holding the NVME_CONTROLLERS mutex
// The firmware is single-threaded; concurrent hardware access is not possible.
unsafe impl Send for NvmeController {}
