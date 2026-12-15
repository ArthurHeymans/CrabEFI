//! AHCI (Advanced Host Controller Interface) driver for CrabEFI
//!
//! This module provides a minimal AHCI driver for reading from SATA devices.
//! It implements the basic AHCI command set needed for booting.

mod debounce;
pub mod logic;
pub mod regs;

use crate::barrier;
use crate::dma::{DmaBuffer, DmaDirection, DmaMask};
use crate::drivers::block::Transfer;
use crate::drivers::pci::{self, PciDevice};
use crate::exec;
use crate::time::{Timeout, wait_for};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ptr;
use tock_registers::LocalRegisterCopy;
use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};

use logic::{
    AtaAddressing, AtapiSense, AtapiSenseDisposition, SignatureKind, atapi_tfd_needs_request_sense,
    classify_signature, encode_read_fis, identify_geometry, read_range_valid,
};
use regs::*;

/// Command Header (32 bytes)
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CommandHeader {
    /// DW0: Command FIS Length (0-4), flags (5-15), PRDTL (16-31)
    pub dw0: u32,
    /// DW1: Physical Region Descriptor Byte Count (updated by HBA)
    pub prdbc: u32,
    /// DW2: Command Table Base Address (low)
    pub ctba: u32,
    /// DW3: Command Table Base Address (high)
    pub ctbau: u32,
    /// DW4-7: Reserved
    pub reserved: [u32; 4],
}

impl CommandHeader {
    /// Set command FIS length (in DWORDs)
    fn set_cfl(&mut self, len: u8) {
        self.dw0 = (self.dw0 & !0x1F) | ((len as u32) & 0x1F);
    }

    /// Set write bit
    fn set_write(&mut self, write: bool) {
        if write {
            self.dw0 |= 1 << 6;
        } else {
            self.dw0 &= !(1 << 6);
        }
    }

    /// Set PRDT length (stored in upper 16 bits of DW0)
    fn set_prdtl(&mut self, len: u16) {
        self.dw0 = (self.dw0 & 0xFFFF) | ((len as u32) << 16);
    }

    /// Set command table address
    fn set_ctba(&mut self, addr: u64) {
        self.ctba = addr as u32;
        self.ctbau = (addr >> 32) as u32;
    }

    /// Initialise a command header for an ATAPI command
    fn init_atapi(&mut self) {
        self.dw0 = 0;
        self.set_cfl(5);
        self.set_write(false);
        self.set_prdtl(1);
        self.dw0 |= 1 << 5; // ATAPI bit
        self.prdbc = 0;
    }
}

/// Extract the ATA model string from an IDENTIFY buffer (words 27-46).
///
/// ATA strings are stored with bytes swapped within each 16-bit word.
/// Returns a 40-byte buffer containing the model string.
fn extract_ata_model(identify: &[u16]) -> [u8; 40] {
    let mut model = [0u8; 40];
    for i in 0..20 {
        let word = identify[27 + i];
        model[i * 2] = (word >> 8) as u8;
        model[i * 2 + 1] = (word & 0xFF) as u8;
    }
    model
}

/// FIS Register - Host to Device (20 bytes)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct FisRegH2D {
    /// FIS Type (0x27)
    pub fis_type: u8,
    /// Port multiplier, Command bit
    pub pm_c: u8,
    /// Command register
    pub command: u8,
    /// Feature register (low)
    pub feature_l: u8,
    /// LBA low (bits 0-7)
    pub lba0: u8,
    /// LBA mid (bits 8-15)
    pub lba1: u8,
    /// LBA high (bits 16-23)
    pub lba2: u8,
    /// Device register
    pub device: u8,
    /// LBA (bits 24-31)
    pub lba3: u8,
    /// LBA (bits 32-39)
    pub lba4: u8,
    /// LBA (bits 40-47)
    pub lba5: u8,
    /// Feature register (high)
    pub feature_h: u8,
    /// Count (low)
    pub count_l: u8,
    /// Count (high)
    pub count_h: u8,
    /// Isochronous command completion
    pub icc: u8,
    /// Control register
    pub control: u8,
    /// Reserved
    pub reserved: [u8; 4],
}

impl FisRegH2D {
    fn new() -> Self {
        Self {
            fis_type: FIS_TYPE_REG_H2D,
            pm_c: 0x80, // Command bit set
            ..Default::default()
        }
    }

    fn set_command(&mut self, cmd: u8) {
        self.command = cmd;
    }
}

/// Physical Region Descriptor Table Entry (16 bytes)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct PrdtEntry {
    /// Data Base Address (low)
    pub dba: u32,
    /// Data Base Address (high)
    pub dbau: u32,
    /// Reserved
    pub reserved: u32,
    /// Byte Count (bit 0 = interrupt on completion, bits 1-21 = byte count - 1)
    pub dbc: u32,
}

impl PrdtEntry {
    fn set_address(&mut self, addr: u64) {
        self.dba = addr as u32;
        self.dbau = (addr >> 32) as u32;
    }

    fn set_byte_count(&mut self, count: u32, interrupt: bool) -> Result<(), AhciError> {
        if count == 0 || count > 4 * 1024 * 1024 {
            return Err(AhciError::InvalidParameter);
        }
        self.dbc = (count - 1) | if interrupt { 1u32 << 31 } else { 0 };
        Ok(())
    }
}

/// Command Table (varies by PRDT length, minimum 128 bytes)
#[repr(C, align(128))]
pub struct CommandTable {
    /// Command FIS (64 bytes)
    pub cfis: [u8; 64],
    /// ATAPI Command (16 bytes)
    pub acmd: [u8; 16],
    /// Reserved (48 bytes)
    pub reserved: [u8; 48],
    /// PRDT entries (up to 65535, but we only use a few)
    pub prdt: [PrdtEntry; 8],
}

impl Default for CommandTable {
    fn default() -> Self {
        Self {
            cfis: [0; 64],
            acmd: [0; 16],
            reserved: [0; 48],
            prdt: [PrdtEntry::default(); 8],
        }
    }
}

/// Received FIS structure (256 bytes)
#[repr(C, align(256))]
#[derive(Clone, Copy)]
pub struct ReceivedFis {
    /// DMA Setup FIS
    pub dsfis: [u8; 28],
    pub reserved0: [u8; 4],
    /// PIO Setup FIS
    pub psfis: [u8; 20],
    pub reserved1: [u8; 12],
    /// D2H Register FIS
    pub rfis: [u8; 20],
    pub reserved2: [u8; 4],
    /// Set Device Bits FIS
    pub sdbfis: [u8; 8],
    /// Unknown FIS
    pub ufis: [u8; 64],
    pub reserved3: [u8; 96],
}

impl Default for ReceivedFis {
    fn default() -> Self {
        Self {
            dsfis: [0; 28],
            reserved0: [0; 4],
            psfis: [0; 20],
            reserved1: [0; 12],
            rfis: [0; 20],
            reserved2: [0; 4],
            sdbfis: [0; 8],
            ufis: [0; 64],
            reserved3: [0; 96],
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WritePolicy {
    ReadOnly,
    WriteThrough,
    Flush,
    FlushExt,
}

impl WritePolicy {
    fn identify(words: &[u16; 256], addressing: AtaAddressing) -> Self {
        let commands = LocalRegisterCopy::new(words[83]);
        let features = LocalRegisterCopy::new(words[82]);
        if commands.matches_all(IDENTIFY_COMMANDS::VALIDITY::Valid) {
            if addressing == AtaAddressing::Lba48
                && commands.is_set(IDENTIFY_COMMANDS::FLUSH_CACHE_EXT)
            {
                return Self::FlushExt;
            }
            if commands.is_set(IDENTIFY_COMMANDS::FLUSH_CACHE) {
                return Self::Flush;
            }
            if !features.is_set(IDENTIFY_FEATURES::WRITE_CACHE) {
                return Self::WriteThrough;
            }
        }
        // Never accept writes if we cannot establish durability.
        Self::ReadOnly
    }
}

/// AHCI Port state
pub struct AhciPort {
    /// Port number
    pub port_num: u8,
    /// Owns all memory programmed into CLB/FB/CTBA registers.
    cmd_list_dma: DmaBuffer,
    _received_fis_dma: DmaBuffer,
    cmd_tables_dma: DmaBuffer,
    /// Device type
    pub device_type: DeviceType,
    /// Sector count (for SATA drives)
    pub sector_count: u64,
    /// Sector size
    pub sector_size: u32,
    /// ATA address encoding selected from IDENTIFY DEVICE.
    addressing: Option<AtaAddressing>,
    write_policy: WritePolicy,
    /// An external SATA (eSATA) port: PxCMD.ESP on an HBA with CAP.SXS, as
    /// Linux decides.
    pub esata: bool,
    /// A hot-plug capable port (PxCMD.HPCP), such as a drive bay. Linux also
    /// treats these as external, but some desktop boards set it on internal
    /// connectors (see [`crate::BootPolicy::internal_hot_plug_sata`]).
    pub hot_plug: bool,
}

impl AhciPort {
    pub(super) fn read_only(&self) -> bool {
        self.write_policy == WritePolicy::ReadOnly
    }

    /// The medium can change: optical and other ATAPI packet devices.
    pub fn removable_media(&self) -> bool {
        self.device_type == DeviceType::Satapi
    }

    fn command_header_ptr(&self, slot: u8) -> *mut CommandHeader {
        (self.cmd_list_dma.cpu_address() as *mut CommandHeader).wrapping_add(slot as usize)
    }

    fn command_table_ptr(&self, slot: u8) -> *mut CommandTable {
        let offset = slot as usize * core::mem::size_of::<CommandTable>();
        (self.cmd_tables_dma.cpu_address() as *mut u8).wrapping_add(offset) as *mut CommandTable
    }
}

/// Device type detected on port
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceType {
    None,
    Sata,
    Satapi,
    Semb,
    PortMultiplier,
}

const PCI_VENDOR_ID_INTEL: u16 = 0x8086;
const INTEL_PCS_6: u16 = 0x92;

fn needs_intel_pcs_quirk(pci_dev: &PciDevice) -> bool {
    if pci_dev.vendor_id != PCI_VENDOR_ID_INTEL {
        return false;
    }

    // Linux marks Cougar Point/Patsburg/Panther Point AHCI and RAID IDs with
    // AHCI_HFLAG_INTEL_PCS_QUIRK.  X220 is CPT-M AHCI (8086:1c03).
    matches!(
        pci_dev.device_id,
        0x1c02
            | 0x1c03
            | 0x1c04
            | 0x1c05
            | 0x1c06
            | 0x1c07
            | 0x1d02
            | 0x1d04
            | 0x1d06
            | 0x1e02
            | 0x1e03
            | 0x1e04
            | 0x1e05
            | 0x1e06
            | 0x1e07
            | 0x1e0e
    )
}

/// AHCI Controller
pub struct AhciController {
    /// PCI address (bus:device.function)
    pci_address: pci::PciAddress,
    /// MMIO base address (for port register calculation)
    mmio_base: u64,
    /// Number of command slots
    num_cmd_slots: u8,
    /// Ports implemented bitmap
    ports_implemented: u32,
    /// Whether PxCMD.CLO is implemented.
    supports_clo: bool,
    /// Address mask applied to every HBA-visible allocation.
    dma_mask: DmaMask,
    /// Bitmap of ports whose recovery failed; commands must not reuse their
    /// command lists or tables until the port is reinitialized.
    quarantined_ports: core::sync::atomic::AtomicU32,
    /// Active ports
    ports: heapless::Vec<AhciPort, 32>,
}

/// AHCI error type
#[derive(Debug)]
pub enum AhciError {
    /// No device on port
    NoDevice,
    /// Port not ready
    PortNotReady,
    /// Device completed command with a task-file error (`PxTFD.STS.ERR`) and no
    /// host-bus/interface transport fault.
    DeviceError { tfd: u32 },
    /// Host-bus, interface, overflow, or unexpected `BSY`/`DRQ` transport error.
    TransportError { is: u32, tfd: u32 },
    /// Timeout
    Timeout,
    /// Allocation failed
    AllocationFailed,
    /// Invalid parameter
    InvalidParameter,
    /// AHCI mode could not be established.
    AhciModeUnavailable,
    /// Host reset did not complete.
    ResetFailed,
    /// Port recovery could not produce a usable link/engine.
    RecoveryFailed,
    /// Device does not advertise usable LBA addressing.
    UnsupportedAddressing,
    /// No explicit platform DMA translation domain is available.
    DmaDomainUnavailable,
    /// DMA allocation or synchronization failed.
    DmaError,
}

impl core::fmt::Display for AhciError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AhciError::NoDevice => write!(f, "no device on port"),
            AhciError::PortNotReady => write!(f, "port not ready"),
            AhciError::DeviceError { tfd } => write!(f, "device error (TFD={:#x})", tfd),
            AhciError::TransportError { is, tfd } => {
                write!(f, "transport error (IS={:#x}, TFD={:#x})", is, tfd)
            }
            AhciError::Timeout => write!(f, "timeout"),
            AhciError::AllocationFailed => write!(f, "allocation failed"),
            AhciError::InvalidParameter => write!(f, "invalid parameter"),
            AhciError::AhciModeUnavailable => write!(f, "AHCI mode unavailable"),
            AhciError::ResetFailed => write!(f, "HBA reset failed"),
            AhciError::RecoveryFailed => write!(f, "port recovery failed"),
            AhciError::UnsupportedAddressing => write!(f, "unsupported ATA addressing"),
            AhciError::DmaDomainUnavailable => write!(f, "DMA domain unavailable"),
            AhciError::DmaError => write!(f, "DMA synchronization failed"),
        }
    }
}

impl AhciController {
    /// Get reference to port registers
    #[inline]
    fn port_regs(&self, port: u8) -> &AhciPortRegisters {
        let port_addr = self.mmio_base + PORT_BASE + (port as u64) * PORT_SIZE;
        unsafe { &*(port_addr as *const AhciPortRegisters) }
    }

    fn apply_intel_pcs_quirk(&self, pci_dev: &PciDevice) {
        if !needs_intel_pcs_quirk(pci_dev) {
            return;
        }

        // Intel PCH SATA exposes a PCI PCS register which gates physical ports.
        // Linux's ahci_intel_pcs_quirk() enables every implemented AHCI port
        // after controller reset; without this, the X220 dock/SATAPI port can
        // be visible in PI but fail commands.
        let port_map = (self.ports_implemented & 0x3f) as u16;
        let pcs = pci::read_config16(pci_dev.address, INTEL_PCS_6);
        if (pcs & port_map) != port_map {
            let new_pcs = pcs | port_map;
            pci::write_config16(pci_dev.address, INTEL_PCS_6, new_pcs);
            log::debug!(
                "AHCI: Intel PCS quirk enabled ports ({:#06x} -> {:#06x})",
                pcs,
                new_pcs
            );
        }
    }

    fn enable_ahci_mode(hba: &AhciHbaRegisters) -> Result<(), AhciError> {
        for _ in 0..5 {
            hba.ghc.modify(GHC::AE::SET);
            if hba.ghc.is_set(GHC::AE) {
                return Ok(());
            }
            crate::time::delay_us(10_000);
        }
        Err(AhciError::AhciModeUnavailable)
    }

    fn bios_handoff(hba: &AhciHbaRegisters) -> Result<(), AhciError> {
        if !hba.cap2.is_set(CAP2::BOH) || !hba.bohc.is_set(BOHC::BOS) {
            return Ok(());
        }
        hba.bohc.modify(BOHC::OOS::SET);
        if wait_for(1000, || {
            !hba.bohc.is_set(BOHC::BOS) && !hba.bohc.is_set(BOHC::BB)
        }) {
            Ok(())
        } else {
            log::error!("AHCI: BIOS/OS handoff failed, BOHC={:#x}", hba.bohc.get());
            Err(AhciError::ResetFailed)
        }
    }

    fn reset_hba(hba: &AhciHbaRegisters) -> Result<(), AhciError> {
        hba.ghc.modify(GHC::HR::SET);
        if !wait_for(1000, || !hba.ghc.is_set(GHC::HR)) {
            return Err(AhciError::ResetFailed);
        }
        Self::enable_ahci_mode(hba)
    }

    fn allocate_dma(&self, len: usize) -> Result<DmaBuffer, AhciError> {
        let domain = pci::dma_domain(self.pci_address).ok_or(AhciError::DmaDomainUnavailable)?;
        DmaBuffer::allocate_in_domain(len, self.dma_mask, domain)
            .map_err(|_| AhciError::AllocationFailed)
    }

    /// Create a new AHCI controller from a PCI device
    pub async fn new(pci_dev: &PciDevice) -> Result<Self, AhciError> {
        // Per the AHCI specification the HBA register block (ABAR) lives in
        // BAR5 (PCI config offset 0x24). Other memory BARs on SATA controllers
        // (e.g. Intel's BAR0/BAR1) decode unrelated register blocks, so the
        // generic "first memory BAR" helper must not be used here.
        let abar = &pci_dev.bars[5];
        if !abar.is_addressable_memory() {
            return Err(AhciError::NoDevice);
        }
        let mmio_base = abar.address;
        let hba_regs = mmio_base as *const AhciHbaRegisters;

        // Enable the device (bus master + memory space)
        pci::enable_device(pci_dev);

        log::debug!("AHCI: ABAR (BAR5) at {:#x}", mmio_base);

        let hba = unsafe { &*hba_regs };

        Self::enable_ahci_mode(hba)?;
        Self::bios_handoff(hba)?;
        log::debug!("AHCI: Resetting HBA...");
        Self::reset_hba(hba)?;
        log::debug!("AHCI: HBA reset complete, AHCI mode enabled");

        // Read capabilities using typed access
        let num_cmd_slots = (hba.cap.read(CAP::NCS) + 1) as u8;
        let num_ports = (hba.cap.read(CAP::NP) + 1) as u8;
        let ports_implemented = hba.pi.get();
        let supports_sss = hba.cap.is_set(CAP::SSS);
        let supports_clo = hba.cap.is_set(CAP::SCLO);
        let dma_mask = if hba.cap.is_set(CAP::S64A) {
            DmaMask::bits64()
        } else {
            DmaMask::bits32()
        };

        // Read version
        let major = hba.vs.read(VS::MJR);
        let minor = hba.vs.read(VS::MNR);
        log::info!("AHCI version: {}.{}", major, minor);
        log::debug!(
            "AHCI CAP: {:#x}, ports={}, cmd_slots={}, SSS={}",
            hba.cap.get(),
            num_ports,
            num_cmd_slots,
            supports_sss
        );

        let mut controller = Self {
            pci_address: pci_dev.address,
            mmio_base,
            num_cmd_slots,
            ports_implemented,
            supports_clo,
            dma_mask,
            quarantined_ports: core::sync::atomic::AtomicU32::new(0),
            ports: heapless::Vec::new(),
        };

        controller.apply_intel_pcs_quirk(pci_dev);

        // Initialize ports (pass SSS capability)
        controller.init_ports_with_sss(supports_sss).await?;

        Ok(controller)
    }

    fn elapsed_ms(start: u64) -> u64 {
        let freq = crate::time::counter_frequency();
        if freq == 0 {
            return 0;
        }
        crate::time::read_counter()
            .saturating_sub(start)
            .saturating_mul(1000)
            / freq
    }

    /// Bring up the SATA link of one port.
    ///
    /// Waits for an established link and gives DET=1/slow links one COMRESET.
    /// Only touches this port's registers, so ports can be brought up
    /// concurrently.
    async fn establish_link(&self, port_num: u8, supports_sss: bool) -> bool {
        let t0 = crate::time::read_counter();
        let port_regs = self.port_regs(port_num);

        // If staggered spin-up is supported, spin up the device
        if supports_sss {
            port_regs.cmd.modify(PORT_CMD::SUD::SET);
        }

        // Links train in parallel in hardware; one shared 100 ms budget.
        exec::wait_for(100, || {
            port_regs.ssts.read(PORT_SSTS::DET) == 3 && port_regs.ssts.read(PORT_SSTS::IPM) == 1
        })
        .await;

        let mut det = port_regs.ssts.read(PORT_SSTS::DET);
        let mut did_comreset = false;
        if det != 3 {
            did_comreset = true;
            if self.comreset_port_async(port_num).await {
                det = port_regs.ssts.read(PORT_SSTS::DET);
            }
        }
        let ipm = port_regs.ssts.read(PORT_SSTS::IPM);
        log::debug!(
            "AHCI Port {}: link {} in {}ms (DET={}, IPM={}, comreset={})",
            port_num,
            if det == 3 { "up" } else { "down" },
            Self::elapsed_ms(t0),
            det,
            ipm,
            did_comreset
        );
        det == 3
    }

    /// Initialize all implemented ports (with staggered spin-up support)
    async fn init_ports_with_sss(&mut self, supports_sss: bool) -> Result<(), AhciError> {
        let implemented: Vec<u8> = (0..32u8)
            .filter(|port_num| self.ports_implemented & (1 << port_num) != 0)
            .collect();

        log::debug!(
            "AHCI: init {} implemented ports (PI={:#x}, SSS={})",
            implemented.len(),
            self.ports_implemented,
            supports_sss
        );

        let probed: Vec<(u8, Option<AhciPort>)> = if supports_sss {
            // Staggered spin-up limits inrush current: spin up and bring up
            // one drive at a time.
            let mut results = Vec::with_capacity(implemented.len());
            for port_num in implemented {
                let port = if self.establish_link(port_num, true).await {
                    self.probe_port(port_num).await
                } else {
                    None
                };
                results.push((port_num, port));
            }
            results
        } else {
            // Bring up links and wait for drive readiness across all ports
            // concurrently so slow drives and empty ports overlap.
            let this: &Self = self;
            let ports = exec::join_all(
                implemented
                    .iter()
                    .map(|&port_num| {
                        Box::pin(async move {
                            if this.establish_link(port_num, false).await {
                                this.probe_port(port_num).await
                            } else {
                                None
                            }
                        }) as exec::BoxFuture<'_, Option<AhciPort>>
                    })
                    .collect(),
            )
            .await;
            implemented.into_iter().zip(ports).collect()
        };

        for (port_num, port) in probed {
            if let Some(port) = port
                && let Err(port) = self.ports.push(port)
            {
                log::warn!("AHCI: Failed to add port {} - port list full", port_num);
                self.discard_port_logged(port);
            }
        }

        log::info!("AHCI: {} ports initialized", self.ports.len());
        Ok(())
    }

    /// Initialize a port with an established link and return it if usable.
    async fn probe_port(&self, port_num: u8) -> Option<AhciPort> {
        log::debug!("AHCI: Probing port {}...", port_num);

        // Clear error and interrupt status before init
        let port_regs = self.port_regs(port_num);
        port_regs.serr.set(0xFFFFFFFF);
        port_regs.is.set(0xFFFFFFFF);

        // Device is connected - initialize the port
        match self.init_port(port_num).await {
            Ok(port) => {
                if port.device_type == DeviceType::Sata {
                    log::info!(
                        "AHCI Port {}: SATA drive, {} sectors",
                        port_num,
                        port.sector_count
                    );
                    Some(port)
                } else if port.device_type == DeviceType::Satapi {
                    if port.sector_count == 0 {
                        log::info!(
                            "AHCI Port {}: SATAPI device has no readable media; stopping unused port",
                            port_num
                        );
                        self.discard_port_logged(port);
                        None
                    } else {
                        log::info!(
                            "AHCI Port {}: SATAPI device, {} sectors (sector_size={})",
                            port_num,
                            port.sector_count,
                            port.sector_size
                        );
                        Some(port)
                    }
                } else {
                    log::info!(
                        "AHCI Port {}: {:?} device is unsupported; stopping port",
                        port_num,
                        port.device_type
                    );
                    self.discard_port_logged(port);
                    None
                }
            }
            Err(e) => {
                log::error!("Failed to initialize port {}: {:?}", port_num, e);
                None
            }
        }
    }

    /// Initialize a single port
    async fn init_port(&self, port_num: u8) -> Result<AhciPort, AhciError> {
        // Stop command processing
        self.stop_port(port_num)?;

        let cmd_list_dma = self.allocate_dma(1024)?;
        let received_fis_dma = self.allocate_dma(256)?;
        let cmd_tables_dma = self
            .allocate_dma(usize::from(self.num_cmd_slots) * core::mem::size_of::<CommandTable>())?;
        let cmd_list_addr = cmd_list_dma.dma_address();
        let cmd_list_cpu = cmd_list_dma.cpu_address();
        let received_fis_addr = received_fis_dma.dma_address();
        let cmd_tables_page = cmd_tables_dma.dma_address();

        for i in 0..self.num_cmd_slots as usize {
            let table_addr = cmd_tables_page + (i * core::mem::size_of::<CommandTable>()) as u64;

            // Set command table address in command header
            let header = unsafe { &mut *(cmd_list_cpu as *mut CommandHeader).add(i) };
            header.set_ctba(table_addr);
        }

        // Publish initial command headers and prepare the received-FIS area
        // before programming CLB/FB and enabling FIS reception.
        cmd_list_dma
            .sync_for_device(0..cmd_list_dma.len(), DmaDirection::Bidirectional)
            .map_err(|_| AhciError::DmaError)?;
        received_fis_dma
            .sync_for_device(0..received_fis_dma.len(), DmaDirection::FromDevice)
            .map_err(|_| AhciError::DmaError)?;
        barrier::mmio_write();

        // Set command list and FIS addresses (re-borrow port_regs for this block)
        {
            let port_regs = self.port_regs(port_num);
            port_regs.clb.set(cmd_list_addr as u32);
            port_regs.clbu.set((cmd_list_addr >> 32) as u32);
            port_regs.fb.set(received_fis_addr as u32);
            port_regs.fbu.set((received_fis_addr >> 32) as u32);

            // Clear error register
            port_regs.serr.set(0xFFFFFFFF);

            // Clear interrupt status
            port_regs.is.set(0xFFFFFFFF);
        }
        self.clear_port_quarantine(port_num);

        let mut port = AhciPort {
            port_num,
            cmd_list_dma,
            _received_fis_dma: received_fis_dma,
            cmd_tables_dma,
            device_type: DeviceType::None,
            sector_count: 0,
            sector_size: 512,
            addressing: None,
            write_policy: WritePolicy::ReadOnly,
            esata: {
                // SAFETY: the HBA registers mapped at probe time.
                let hba = unsafe { &*(self.mmio_base as *const AhciHbaRegisters) };
                hba.cap.is_set(CAP::SXS) && self.port_regs(port_num).cmd.is_set(PORT_CMD::ESP)
            },
            hot_plug: self.port_regs(port_num).cmd.is_set(PORT_CMD::HPCP),
        };

        // AHCI 1.3.1 §10.3.1: enable FIS receive before waiting for the
        // initial D2H Register FIS / BSY=0, and only set PxCMD.ST once
        // BSY and DRQ are both clear.
        let t_ready = crate::time::read_counter();
        if let Err(error) = self.enable_fis_receive(port_num) {
            self.discard_port_logged(port);
            return Err(error);
        }

        // Put port into active state and wait for ready.
        self.port_regs(port_num).cmd.modify(PORT_CMD::ICC::Active);
        // Spinning disks may stay busy for seconds while spinning up.
        let ready = exec::wait_for(30000, || {
            let regs = self.port_regs(port_num);
            !regs.tfd.is_set(PORT_TFD::STS_BSY) && !regs.tfd.is_set(PORT_TFD::STS_DRQ)
        })
        .await;

        if !ready {
            log::warn!(
                "AHCI Port {}: device busy after start; issuing COMRESET",
                port_num
            );
            if !self.comreset_port_async(port_num).await {
                self.discard_port_logged(port);
                return Err(AhciError::PortNotReady);
            }
            if let Err(error) = self.enable_fis_receive(port_num) {
                self.discard_port_logged(port);
                return Err(error);
            }
            self.port_regs(port_num).cmd.modify(PORT_CMD::ICC::Active);
            if !exec::wait_for(5000, || {
                let regs = self.port_regs(port_num);
                !regs.tfd.is_set(PORT_TFD::STS_BSY) && !regs.tfd.is_set(PORT_TFD::STS_DRQ)
            })
            .await
            {
                self.discard_port_logged(port);
                return Err(AhciError::PortNotReady);
            }
        }
        let ready_ms = Self::elapsed_ms(t_ready);

        if let Err(error) = self.start_command_engine(port_num) {
            self.discard_port_logged(port);
            return Err(error);
        }

        // Read the signature
        let sig = self.port_regs(port_num).sig.get();

        let device_type = match classify_signature(sig) {
            Some(SignatureKind::Sata) => DeviceType::Sata,
            Some(SignatureKind::Satapi) => DeviceType::Satapi,
            Some(SignatureKind::Semb) => DeviceType::Semb,
            Some(SignatureKind::PortMultiplier) => DeviceType::PortMultiplier,
            None => {
                log::warn!("AHCI port {}: invalid signature {:#x}", port_num, sig);
                self.discard_port_logged(port);
                return Err(AhciError::NoDevice);
            }
        };
        port.device_type = device_type;

        // Identify the device
        let t_id = crate::time::read_counter();
        if device_type == DeviceType::Sata {
            if let Err(error) = self.identify_device(&mut port) {
                self.discard_port_logged(port);
                return Err(error);
            }
        } else if device_type == DeviceType::Satapi {
            if let Err(error) = self.identify_device_atapi(&mut port) {
                self.discard_port_logged(port);
                return Err(error);
            }
        } else {
            self.discard_port_logged(port);
            return Err(AhciError::NoDevice);
        }
        let id_ms = Self::elapsed_ms(t_id);
        log::debug!(
            "AHCI Port {}: ready={}ms identify={}ms",
            port_num,
            ready_ms,
            id_ms
        );

        Ok(port)
    }

    /// Stop command processing on a port
    fn discard_port(&self, port: AhciPort) -> Result<(), AhciError> {
        match self.stop_port(port.port_num) {
            Ok(()) => Ok(()),
            Err(error) => {
                // The HBA may still own these pages. Leak rather than returning
                // them to the allocator while DMA can continue.
                core::mem::forget(port);
                Err(error)
            }
        }
    }

    fn discard_port_logged(&self, port: AhciPort) {
        let port_num = port.port_num;
        if let Err(error) = self.discard_port(port) {
            log::error!(
                "AHCI Port {}: could not quiesce discarded port: {:?}",
                port_num,
                error
            );
        }
    }

    fn finish_dma_command(
        buffer: DmaBuffer,
        result: Result<(), AhciError>,
    ) -> Result<DmaBuffer, AhciError> {
        match result {
            Ok(()) => Ok(buffer),
            Err(error @ AhciError::RecoveryFailed) => {
                core::mem::forget(buffer);
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    fn stop_port(&self, port_num: u8) -> Result<(), AhciError> {
        let port_regs = self.port_regs(port_num);

        // Clear ST (Start) bit
        port_regs.cmd.modify(PORT_CMD::ST::CLEAR);

        // Wait for CR (Command List Running) to clear (AHCI spec: up to 500ms)
        let cr_cleared = wait_for(500, || !port_regs.cmd.is_set(PORT_CMD::CR));
        if !cr_cleared {
            log::error!("AHCI Port {}: Timeout waiting for CR to clear", port_num);
        }

        // Always clear FRE (FIS Receive Enable) even if CR timed out so
        // shutdown/recovery still attempts to stop FIS DMA writes.
        port_regs.cmd.modify(PORT_CMD::FRE::CLEAR);

        // Wait for FR (FIS Receive Running) to clear
        let fr_cleared = wait_for(500, || !port_regs.cmd.is_set(PORT_CMD::FR));
        if !fr_cleared {
            log::error!("AHCI Port {}: Timeout waiting for FR to clear", port_num);
        }

        if !cr_cleared || !fr_cleared {
            return Err(AhciError::RecoveryFailed);
        }
        Ok(())
    }

    /// Enable FIS receive on a stopped port before waiting for readiness.
    fn enable_fis_receive(&self, port_num: u8) -> Result<(), AhciError> {
        let port_regs = self.port_regs(port_num);
        if !wait_for(500, || !port_regs.cmd.is_set(PORT_CMD::CR)) {
            return Err(AhciError::RecoveryFailed);
        }
        port_regs.cmd.modify(PORT_CMD::FRE::SET);
        Ok(())
    }

    /// Enable the command engine on an idle (`!BSY && !DRQ`) port.
    fn start_command_engine(&self, port_num: u8) -> Result<(), AhciError> {
        let port_regs = self.port_regs(port_num);
        if !wait_for(500, || !port_regs.cmd.is_set(PORT_CMD::CR)) {
            return Err(AhciError::RecoveryFailed);
        }
        port_regs.cmd.modify(PORT_CMD::ST::SET);
        Ok(())
    }

    fn is_port_quarantined(&self, port_num: u8) -> bool {
        let mask = 1u32.checked_shl(u32::from(port_num)).unwrap_or(0);
        self.quarantined_ports
            .load(core::sync::atomic::Ordering::Acquire)
            & mask
            != 0
    }

    fn quarantine_port(&self, port_num: u8) {
        if let Some(mask) = 1u32.checked_shl(u32::from(port_num)) {
            self.quarantined_ports
                .fetch_or(mask, core::sync::atomic::Ordering::Release);
        }
    }

    fn clear_port_quarantine(&self, port_num: u8) {
        if let Some(mask) = 1u32.checked_shl(u32::from(port_num)) {
            self.quarantined_ports
                .fetch_and(!mask, core::sync::atomic::Ordering::Release);
        }
    }

    /// Find a free command slot
    fn find_free_slot(&self, port_num: u8) -> Option<u8> {
        if self.is_port_quarantined(port_num) {
            return None;
        }
        let port_regs = self.port_regs(port_num);
        let sact = port_regs.sact.get();
        let ci = port_regs.ci.get();
        let slots = sact | ci;

        (0..self.num_cmd_slots).find(|&i| slots & (1 << i) == 0)
    }

    /// Issue a command and wait for completion
    ///
    /// On error or timeout, performs port recovery per AHCI spec section 6.2.2:
    /// stops the command engine, clears error bits, and restarts.
    fn issue_command(&self, port: &AhciPort, slot: u8) -> Result<(), AhciError> {
        self.issue_command_with_timeout(port, slot, 30000)
    }

    /// Identify a SATA device
    fn identify_device(&self, port: &mut AhciPort) -> Result<(), AhciError> {
        let slot = self
            .find_free_slot(port.port_num)
            .ok_or(AhciError::PortNotReady)?;

        // Allocate buffer for identify data (512 bytes)
        let mut buffer = self.allocate_dma(512)?;
        buffer.as_mut_slice().fill(0);
        let buffer_addr = buffer.dma_address();
        buffer
            .sync_for_device(0..buffer.len(), DmaDirection::FromDevice)
            .map_err(|_| AhciError::DmaError)?;

        // Setup command header
        let header = unsafe { &mut *port.command_header_ptr(slot) };
        header.dw0 = 0;
        header.set_cfl(5); // 5 DWORDs for H2D FIS
        header.set_write(false);
        header.set_prdtl(1);
        header.prdbc = 0;

        // Setup command table
        let table = unsafe { &mut *port.command_table_ptr(slot) };
        *table = CommandTable::default();

        // Setup FIS
        let fis = unsafe { &mut *(table.cfis.as_mut_ptr() as *mut FisRegH2D) };
        *fis = FisRegH2D::new();
        fis.set_command(ATA_CMD_IDENTIFY);

        // Setup PRDT
        table.prdt[0].set_address(buffer_addr);
        table.prdt[0].set_byte_count(512, true)?;

        // Issue command
        let result = self.issue_command(port, slot);
        let buffer = Self::finish_dma_command(buffer, result)?;

        buffer
            .sync_for_cpu(0..buffer.len(), DmaDirection::FromDevice)
            .map_err(|_| AhciError::DmaError)?;
        let identify =
            unsafe { core::slice::from_raw_parts(buffer.cpu_address() as *const u16, 256) };

        let identify_array: &[u16; 256] = identify
            .try_into()
            .map_err(|_| AhciError::UnsupportedAddressing)?;
        let geometry = identify_geometry(identify_array).ok_or(AhciError::UnsupportedAddressing)?;
        port.addressing = Some(geometry.addressing);
        port.write_policy = WritePolicy::identify(identify_array, geometry.addressing);
        port.sector_count = geometry.sector_count;
        port.sector_size = geometry.sector_size;

        let model = extract_ata_model(identify);
        let model_str = core::str::from_utf8(&model).unwrap_or("Unknown").trim();

        log::info!(
            "AHCI Port {}: {} - {} sectors x {} bytes = {} MB",
            port.port_num,
            model_str,
            port.sector_count,
            port.sector_size,
            (port.sector_count * port.sector_size as u64) / (1024 * 1024)
        );

        Ok(())
    }

    /// Identify a SATAPI device (CD/DVD)
    fn identify_device_atapi(&self, port: &mut AhciPort) -> Result<(), AhciError> {
        let slot = self
            .find_free_slot(port.port_num)
            .ok_or(AhciError::PortNotReady)?;

        // Allocate buffer for identify data (512 bytes)
        let mut buffer = self.allocate_dma(512)?;
        buffer.as_mut_slice().fill(0);
        buffer
            .sync_for_device(0..buffer.len(), DmaDirection::FromDevice)
            .map_err(|_| AhciError::DmaError)?;

        // IDENTIFY PACKET DEVICE is an ATA command, not an ATA PACKET command.
        // Do not set the AHCI command-header ATAPI bit here; that bit is only
        // for command 0xA0 with a CDB in CommandTable::acmd.
        let header = unsafe { &mut *port.command_header_ptr(slot) };
        header.dw0 = 0;
        header.set_cfl(5);
        header.set_write(false);
        header.set_prdtl(1);
        header.prdbc = 0;

        // Setup command table
        let table = unsafe { &mut *port.command_table_ptr(slot) };
        *table = CommandTable::default();

        // Setup FIS for IDENTIFY PACKET DEVICE
        let fis = unsafe { &mut *(table.cfis.as_mut_ptr() as *mut FisRegH2D) };
        *fis = FisRegH2D::new();
        fis.set_command(ATA_CMD_IDENTIFY_PACKET);

        // Setup PRDT
        let buffer_addr = buffer.dma_address();
        table.prdt[0].set_address(buffer_addr);
        table.prdt[0].set_byte_count(512, true)?;

        // Issue command. Match Linux's first IDENTIFY/IDENTIFY PACKET timeout
        // budget: long enough for real devices, but not a 30s boot stall when
        // the dock bay is empty or confused.
        let result = self.issue_command_with_timeout(port, slot, 5000);
        let buffer = Self::finish_dma_command(buffer, result)?;
        buffer
            .sync_for_cpu(0..buffer.len(), DmaDirection::FromDevice)
            .map_err(|_| AhciError::DmaError)?;
        let identify =
            unsafe { core::slice::from_raw_parts(buffer.cpu_address() as *const u16, 256) };

        let model = extract_ata_model(identify);
        let model_str = core::str::from_utf8(&model).unwrap_or("Unknown").trim();

        log::info!("AHCI Port {}: ATAPI device: {}", port.port_num, model_str);

        // Now get the capacity using READ CAPACITY
        self.read_capacity_atapi(port)?;

        Ok(())
    }

    /// Maximum immediate retries for ATAPI `UNIT ATTENTION` during capacity probe.
    const ATAPI_MAX_UNIT_ATTENTION_RETRIES: u32 = 3;
    /// Maximum delayed retries for ATAPI `NOT READY (04h/01h: becoming ready)`.
    const ATAPI_MAX_BECOMING_READY_RETRIES: u32 = 20;
    /// Delay between `NOT READY (04h/01h)` retries in microseconds (100 ms).
    const ATAPI_BECOMING_READY_DELAY_US: u64 = 100_000;

    /// Read capacity from ATAPI device using SCSI READ CAPACITY(10).
    ///
    /// On a device `CHECK CONDITION` with `NOT READY` or `UNIT ATTENTION` in
    /// `PxTFD`, issues SCSI `REQUEST SENSE` to inspect Sense Key / ASC / ASCQ:
    /// - `UNIT ATTENTION` (`0x06`): cleared by `REQUEST SENSE`, retry immediately.
    /// - `NOT READY` (`0x02`, `04h/01h`): becoming ready, wait and retry.
    /// - All other sense codes (including `3Ah` medium not present) and all
    ///   transport errors fail immediately.
    fn read_capacity_atapi(&self, port: &mut AhciPort) -> Result<(), AhciError> {
        let mut ua_retries = 0u32;
        let mut not_ready_retries = 0u32;
        loop {
            match self.read_capacity_atapi_once(port) {
                Ok(()) => return Ok(()),
                Err(AhciError::DeviceError { tfd }) if atapi_tfd_needs_request_sense(tfd) => {
                    let Some(sense) = self.request_sense_atapi(port)? else {
                        return Err(AhciError::DeviceError { tfd });
                    };
                    match sense.disposition() {
                        AtapiSenseDisposition::RetryImmediate
                            if ua_retries < Self::ATAPI_MAX_UNIT_ATTENTION_RETRIES =>
                        {
                            ua_retries += 1;
                            log::debug!(
                                "AHCI Port {}: ATAPI READ CAPACITY(10) UNIT ATTENTION (SK={:#04x} ASC={:#04x} ASCQ={:#04x}), retry {}/{}",
                                port.port_num,
                                sense.sense_key,
                                sense.asc,
                                sense.ascq,
                                ua_retries,
                                Self::ATAPI_MAX_UNIT_ATTENTION_RETRIES
                            );
                        }
                        AtapiSenseDisposition::RetryAfterDelay
                            if not_ready_retries < Self::ATAPI_MAX_BECOMING_READY_RETRIES =>
                        {
                            not_ready_retries += 1;
                            log::debug!(
                                "AHCI Port {}: ATAPI READ CAPACITY(10) becoming ready (SK={:#04x} ASC={:#04x} ASCQ={:#04x}), retry {}/{}",
                                port.port_num,
                                sense.sense_key,
                                sense.asc,
                                sense.ascq,
                                not_ready_retries,
                                Self::ATAPI_MAX_BECOMING_READY_RETRIES
                            );
                            crate::time::delay_us(Self::ATAPI_BECOMING_READY_DELAY_US);
                        }
                        _ => {
                            log::debug!(
                                "AHCI Port {}: ATAPI READ CAPACITY(10) non-retryable sense (SK={:#04x} ASC={:#04x} ASCQ={:#04x})",
                                port.port_num,
                                sense.sense_key,
                                sense.asc,
                                sense.ascq
                            );
                            return Err(AhciError::DeviceError { tfd });
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Issue SCSI `REQUEST SENSE` (18 bytes) via ATAPI PACKET to read and clear
    /// the current sense state.
    fn request_sense_atapi(&self, port: &AhciPort) -> Result<Option<AtapiSense>, AhciError> {
        const SENSE_LEN: u32 = 18;
        let slot = self
            .find_free_slot(port.port_num)
            .ok_or(AhciError::PortNotReady)?;

        let mut buffer = self.allocate_dma(SENSE_LEN as usize)?;
        buffer.as_mut_slice().fill(0);
        let buffer_addr = buffer.dma_address();
        buffer
            .sync_for_device(0..buffer.len(), DmaDirection::FromDevice)
            .map_err(|_| AhciError::DmaError)?;

        let header = unsafe { &mut *port.command_header_ptr(slot) };
        header.init_atapi();

        let table = unsafe { &mut *port.command_table_ptr(slot) };
        *table = CommandTable::default();

        let fis = unsafe { &mut *(table.cfis.as_mut_ptr() as *mut FisRegH2D) };
        *fis = FisRegH2D::new();
        fis.set_command(ATA_CMD_PACKET);
        fis.feature_l = 1; // DMA mode (required for AHCI DMA transfers)
        fis.lba1 = SENSE_LEN as u8;
        fis.lba2 = 0;

        table.acmd[0] = SCSI_CMD_REQUEST_SENSE;
        table.acmd[4] = SENSE_LEN as u8;

        table.prdt[0].set_address(buffer_addr);
        table.prdt[0].set_byte_count(SENSE_LEN, true)?;

        let result = self.issue_command_with_timeout(port, slot, 5000);
        let buffer = Self::finish_dma_command(buffer, result)?;

        buffer
            .sync_for_cpu(0..buffer.len(), DmaDirection::FromDevice)
            .map_err(|_| AhciError::DmaError)?;
        Ok(AtapiSense::parse(&buffer.as_slice()[..SENSE_LEN as usize]))
    }

    /// Issue one SCSI READ CAPACITY(10) command via ATAPI PACKET.
    fn read_capacity_atapi_once(&self, port: &mut AhciPort) -> Result<(), AhciError> {
        let slot = self
            .find_free_slot(port.port_num)
            .ok_or(AhciError::PortNotReady)?;

        // Allocate buffer for capacity data (8 bytes)
        let mut buffer = self.allocate_dma(8)?;
        buffer.as_mut_slice().fill(0);
        let buffer_addr = buffer.dma_address();
        buffer
            .sync_for_device(0..buffer.len(), DmaDirection::FromDevice)
            .map_err(|_| AhciError::DmaError)?;

        // Setup command header (set ATAPI bit)
        let header = unsafe { &mut *port.command_header_ptr(slot) };
        header.init_atapi();

        // Setup command table
        let table = unsafe { &mut *port.command_table_ptr(slot) };
        *table = CommandTable::default();

        // Setup FIS for ATAPI PACKET command
        let fis = unsafe { &mut *(table.cfis.as_mut_ptr() as *mut FisRegH2D) };
        *fis = FisRegH2D::new();
        fis.set_command(ATA_CMD_PACKET);
        fis.feature_l = 1; // DMA mode (required for AHCI DMA transfers)
        fis.lba1 = 8; // Byte count limit (low)
        fis.lba2 = 0; // Byte count limit (high)

        // Setup ATAPI command (SCSI READ CAPACITY(10))
        table.acmd[0] = SCSI_CMD_READ_CAPACITY_10;

        // Setup PRDT
        table.prdt[0].set_address(buffer_addr);
        table.prdt[0].set_byte_count(8, true)?;

        let result = self.issue_command_with_timeout(port, slot, 5000);
        let buffer = Self::finish_dma_command(buffer, result)?;

        buffer
            .sync_for_cpu(0..buffer.len(), DmaDirection::FromDevice)
            .map_err(|_| AhciError::DmaError)?;
        let data = &buffer.as_slice()[..8];
        let last_lba = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let block_size = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        if block_size == 0 {
            log::warn!(
                "AHCI Port {}: ATAPI reported zero block size",
                port.port_num
            );
            return Err(AhciError::UnsupportedAddressing);
        }

        port.sector_count = (last_lba as u64) + 1;
        port.sector_size = block_size;

        log::info!(
            "AHCI Port {}: ATAPI capacity: {} sectors x {} bytes = {} MB",
            port.port_num,
            port.sector_count,
            port.sector_size,
            (port.sector_count * port.sector_size as u64) / (1024 * 1024)
        );

        Ok(())
    }

    /// Maximum sectors per ATA READ DMA EXT command (64KB at 512-byte sectors)
    const MAX_SATA_SECTORS_PER_CMD: u32 = 128;
    /// Maximum sectors per ATAPI PACKET READ(10) command (32KB at 2048-byte sectors)
    /// Limited by the 16-bit byte count field in the PACKET FIS
    const MAX_ATAPI_SECTORS_PER_CMD: u32 = 16;
    /// Maximum number of retries for a failed read
    const MAX_RETRIES: u32 = 3;

    /// Read sectors from a port with automatic chunking and retry
    ///
    /// Large reads are split into chunks appropriate for the device type:
    /// - SATA: 128 sectors (64KB) per ATA READ DMA EXT
    /// - SATAPI: 16 sectors (32KB) per SCSI READ(10) via ATAPI PACKET
    ///
    /// Each chunk is retried up to 3 times on transient errors.
    ///
    pub fn read_sectors_into(
        &mut self,
        port_index: usize,
        start_lba: u64,
        num_sectors: u32,
        buffer: &mut [u8],
    ) -> Result<(), AhciError> {
        self.transfer(port_index, start_lba, num_sectors, Transfer::Read(buffer))
    }

    pub(super) fn transfer(
        &mut self,
        port_index: usize,
        start_lba: u64,
        num_sectors: u32,
        buffer: Transfer<'_>,
    ) -> Result<(), AhciError> {
        if num_sectors == 0 {
            return Err(AhciError::InvalidParameter);
        }
        let port = self
            .ports
            .get(port_index)
            .ok_or(AhciError::InvalidParameter)?;
        let required_len = usize::try_from(num_sectors)
            .ok()
            .and_then(|count| count.checked_mul(port.sector_size as usize))
            .ok_or(AhciError::InvalidParameter)?;
        if buffer.len() != required_len {
            return Err(AhciError::InvalidParameter);
        }
        if start_lba
            .checked_add(u64::from(num_sectors))
            .is_none_or(|end| end > port.sector_count)
        {
            return Err(AhciError::InvalidParameter);
        }

        let device_type = port.device_type;
        let sector_size = port.sector_size;
        let max_chunk = if device_type == DeviceType::Satapi {
            Self::MAX_ATAPI_SECTORS_PER_CMD
        } else {
            Self::MAX_SATA_SECTORS_PER_CMD
        };

        buffer.chunks(
            start_lba,
            sector_size as usize,
            max_chunk,
            |lba, count, chunk| {
                match chunk {
                    Transfer::Read(data) => self.read_chunk_with_retry(
                        port_index,
                        device_type,
                        lba,
                        count,
                        data,
                        sector_size,
                    ),
                    // A failed command may already have written part of the range.
                    Transfer::Write(_) => self.transfer_sata(port_index, lba, count, chunk),
                }
            },
        )
    }

    /// Read a single chunk with retry logic
    fn read_chunk_with_retry(
        &mut self,
        port_index: usize,
        device_type: DeviceType,
        lba: u64,
        num_sectors: u32,
        buffer: &mut [u8],
        sector_size: u32,
    ) -> Result<(), AhciError> {
        let mut attempt = 1;
        loop {
            let result = if device_type == DeviceType::Satapi {
                self.read_sectors_atapi(port_index, lba, num_sectors, buffer, sector_size)
            } else {
                self.transfer_sata(port_index, lba, num_sectors, Transfer::Read(buffer))
            };

            match result {
                Ok(()) => return Ok(()),
                Err(AhciError::RecoveryFailed) => return Err(AhciError::RecoveryFailed),
                Err(AhciError::DeviceError { tfd })
                    if device_type == DeviceType::Satapi
                        && atapi_tfd_needs_request_sense(tfd)
                        && attempt < Self::MAX_RETRIES =>
                {
                    let Some(sense) = self
                        .ports
                        .get(port_index)
                        .ok_or(AhciError::InvalidParameter)
                        .and_then(|port| self.request_sense_atapi(port))?
                    else {
                        return Err(AhciError::DeviceError { tfd });
                    };
                    match sense.disposition() {
                        AtapiSenseDisposition::RetryImmediate => {}
                        AtapiSenseDisposition::RetryAfterDelay => {
                            crate::time::delay_us(Self::ATAPI_BECOMING_READY_DELAY_US);
                        }
                        AtapiSenseDisposition::Fail => {
                            return Err(AhciError::DeviceError { tfd });
                        }
                    }
                    log::warn!(
                        "AHCI port {}: ATAPI read LBA {} sense (SK={:#04x} ASC={:#04x} ASCQ={:#04x}), retry {}/{}",
                        self.ports.get(port_index).map_or(0, |port| port.port_num),
                        lba,
                        sense.sense_key,
                        sense.asc,
                        sense.ascq,
                        attempt,
                        Self::MAX_RETRIES
                    );
                    attempt += 1;
                }
                Err(e) if attempt < Self::MAX_RETRIES => {
                    log::warn!(
                        "AHCI port {}: read LBA {} failed ({:?}), retry {}/{}",
                        self.ports.get(port_index).map_or(0, |port| port.port_num),
                        lba,
                        e,
                        attempt,
                        Self::MAX_RETRIES
                    );
                    crate::time::delay_us(1000);
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub(super) fn flush(&self, port_index: usize) -> Result<(), AhciError> {
        let port = self
            .get_port(port_index)
            .ok_or(AhciError::InvalidParameter)?;
        let mut fis = FisRegH2D::new();
        fis.command = match port.write_policy {
            WritePolicy::ReadOnly | WritePolicy::WriteThrough => return Ok(()),
            WritePolicy::Flush => ATA_CMD_FLUSH_CACHE,
            WritePolicy::FlushExt => ATA_CMD_FLUSH_CACHE_EXT,
        };
        self.issue_sata(port, fis, None)
    }

    fn issue_sata(
        &self,
        port: &AhciPort,
        fis: FisRegH2D,
        data: Option<(&DmaBuffer, &Transfer<'_>)>,
    ) -> Result<(), AhciError> {
        let slot = self
            .find_free_slot(port.port_num)
            .ok_or(AhciError::PortNotReady)?;
        // SAFETY: this inactive slot owns a DMA header and table for the port.
        let (header, table) = unsafe {
            (
                &mut *port.command_header_ptr(slot),
                &mut *port.command_table_ptr(slot),
            )
        };
        header.dw0 = 0;
        header.set_cfl(5);
        header.prdbc = 0;
        *table = CommandTable::default();
        if let Some((bounce, transfer)) = data {
            header.set_write(transfer.is_write());
            header.set_prdtl(1);
            table.prdt[0].set_address(bounce.dma_address());
            table.prdt[0].set_byte_count(bounce.len() as u32, true)?;
        }
        // SAFETY: CFIS holds a full register FIS with byte alignment.
        unsafe { table.cfis.as_mut_ptr().cast::<FisRegH2D>().write(fis) };
        self.issue_command(port, slot)
    }

    fn transfer_sata(
        &mut self,
        port_index: usize,
        start_lba: u64,
        num_sectors: u32,
        buffer: Transfer<'_>,
    ) -> Result<(), AhciError> {
        let port = self
            .ports
            .get(port_index)
            .ok_or(AhciError::InvalidParameter)?;
        let addressing = port.addressing.ok_or(AhciError::UnsupportedAddressing)?;
        if !read_range_valid(addressing, port.sector_count, start_lba, num_sectors) {
            return Err(AhciError::InvalidParameter);
        }
        let byte_count = num_sectors
            .checked_mul(port.sector_size)
            .ok_or(AhciError::InvalidParameter)?;
        let mut bounce = self.allocate_dma(byte_count as usize)?;
        buffer
            .prepare(&mut bounce)
            .map_err(|_| AhciError::DmaError)?;
        let encoded = encode_read_fis(addressing, start_lba, num_sectors)
            .ok_or(AhciError::InvalidParameter)?;
        let mut fis = FisRegH2D::new();
        fis.command = match (&buffer, addressing) {
            (Transfer::Read(_), _) => encoded.command,
            (Transfer::Write(_), AtaAddressing::Lba28) => ATA_CMD_WRITE_DMA,
            (Transfer::Write(_), AtaAddressing::Lba48) => ATA_CMD_WRITE_DMA_EXT,
        };
        fis.lba0 = encoded.lba[0];
        fis.lba1 = encoded.lba[1];
        fis.lba2 = encoded.lba[2];
        fis.lba3 = encoded.lba[3];
        fis.lba4 = encoded.lba[4];
        fis.lba5 = encoded.lba[5];
        fis.device = encoded.device;
        fis.count_l = encoded.count_low;
        fis.count_h = encoded.count_high;
        let result = self.issue_sata(port, fis, Some((&bounce, &buffer)));
        let bounce = Self::finish_dma_command(bounce, result)?;
        buffer.complete(&bounce).map_err(|_| AhciError::DmaError)
    }

    /// Read sectors from a SATAPI device using ATAPI PACKET
    fn read_sectors_atapi(
        &mut self,
        port_index: usize,
        start_lba: u64,
        num_sectors: u32,
        buffer: &mut [u8],
        sector_size: u32,
    ) -> Result<(), AhciError> {
        let port = self
            .ports
            .get(port_index)
            .ok_or(AhciError::InvalidParameter)?;
        if start_lba > u32::MAX as u64
            || num_sectors == 0
            || num_sectors > u16::MAX as u32
            || start_lba
                .checked_add(num_sectors as u64)
                .is_none_or(|end| end > port.sector_count)
        {
            return Err(AhciError::InvalidParameter);
        }
        let port_num = port.port_num;
        let cmd_list = port.cmd_list_dma.cpu_address() as *mut CommandHeader;
        let cmd_tables = port.cmd_tables_dma.cpu_address() as *mut u8;
        let byte_count = num_sectors
            .checked_mul(sector_size)
            .ok_or(AhciError::InvalidParameter)?;
        let bounce = self.allocate_dma(byte_count as usize)?;
        bounce
            .sync_for_device(0..bounce.len(), DmaDirection::FromDevice)
            .map_err(|_| AhciError::DmaError)?;
        let slot = self
            .find_free_slot(port_num)
            .ok_or(AhciError::PortNotReady)?;
        let header = unsafe { &mut *cmd_list.add(slot as usize) };
        header.init_atapi();
        let table = unsafe {
            &mut *(cmd_tables.add(slot as usize * core::mem::size_of::<CommandTable>())
                as *mut CommandTable)
        };
        *table = CommandTable::default();
        let fis = unsafe { &mut *(table.cfis.as_mut_ptr() as *mut FisRegH2D) };
        *fis = FisRegH2D::new();
        fis.set_command(ATA_CMD_PACKET);
        fis.feature_l = 1;
        let byte_count_hint = byte_count.min(0xfffe);
        fis.lba1 = byte_count_hint as u8;
        fis.lba2 = (byte_count_hint >> 8) as u8;
        table.acmd[0] = SCSI_CMD_READ_10;
        table.acmd[2] = (start_lba >> 24) as u8;
        table.acmd[3] = (start_lba >> 16) as u8;
        table.acmd[4] = (start_lba >> 8) as u8;
        table.acmd[5] = start_lba as u8;
        table.acmd[7] = (num_sectors >> 8) as u8;
        table.acmd[8] = num_sectors as u8;
        table.prdt[0].set_address(bounce.dma_address());
        table.prdt[0].set_byte_count(byte_count, true)?;
        let result = self.issue_command(port, slot);
        let bounce = Self::finish_dma_command(bounce, result)?;
        bounce
            .sync_for_cpu(0..bounce.len(), DmaDirection::FromDevice)
            .map_err(|_| AhciError::DmaError)?;
        buffer.copy_from_slice(bounce.as_slice());
        Ok(())
    }

    fn has_transport_fatal(is: LocalRegisterCopy<u32, PORT_IS::Register>) -> bool {
        is.is_set(PORT_IS::HBFS)
            || is.is_set(PORT_IS::HBDS)
            || is.is_set(PORT_IS::IFS)
            || is.is_set(PORT_IS::OFS)
    }

    fn classify_command_failure(
        is: LocalRegisterCopy<u32, PORT_IS::Register>,
        tfd: LocalRegisterCopy<u32, PORT_TFD::Register>,
    ) -> AhciError {
        if !Self::has_transport_fatal(is)
            && tfd.is_set(PORT_TFD::STS_ERR)
            && !tfd.is_set(PORT_TFD::STS_BSY)
            && !tfd.is_set(PORT_TFD::STS_DRQ)
        {
            AhciError::DeviceError { tfd: tfd.get() }
        } else {
            AhciError::TransportError {
                is: is.get(),
                tfd: tfd.get(),
            }
        }
    }

    fn issue_command_with_timeout(
        &self,
        port: &AhciPort,
        slot: u8,
        timeout_ms: u64,
    ) -> Result<(), AhciError> {
        let port_num = port.port_num;
        if self.is_port_quarantined(port_num) {
            return Err(AhciError::PortNotReady);
        }
        port.cmd_tables_dma
            .sync_for_device(0..port.cmd_tables_dma.len(), DmaDirection::ToDevice)
            .map_err(|_| AhciError::DmaError)?;
        port.cmd_list_dma
            .sync_for_device(0..port.cmd_list_dma.len(), DmaDirection::Bidirectional)
            .map_err(|_| AhciError::DmaError)?;
        barrier::mmio_write();
        let port_regs = self.port_regs(port_num);
        port_regs.is.set(u32::MAX);
        port_regs.serr.set(u32::MAX);
        port_regs.ci.set(1 << slot);
        let timeout = Timeout::from_ms(timeout_ms);
        let mut failure = None;
        while !timeout.is_expired() {
            let is = port_regs.is.extract();
            if is.is_set(PORT_IS::TFES) || Self::has_transport_fatal(is) {
                let tfd = port_regs.tfd.extract();
                let combined_is = LocalRegisterCopy::new(is.get() | port_regs.is.get());
                failure = Some(Self::classify_command_failure(combined_is, tfd));
                break;
            }
            if port_regs.ci.get() & (1 << slot) == 0 {
                let tfd = port_regs.tfd.extract();
                let post_is = port_regs.is.extract();
                if tfd.is_set(PORT_TFD::STS_ERR)
                    || tfd.is_set(PORT_TFD::STS_BSY)
                    || tfd.is_set(PORT_TFD::STS_DRQ)
                    || post_is.is_set(PORT_IS::TFES)
                    || Self::has_transport_fatal(post_is)
                {
                    failure = Some(Self::classify_command_failure(post_is, tfd));
                    break;
                }
                port.cmd_list_dma
                    .sync_for_cpu(0..port.cmd_list_dma.len(), DmaDirection::Bidirectional)
                    .map_err(|_| AhciError::DmaError)?;
                return Ok(());
            }
            core::hint::spin_loop();
        }
        let failure = failure.unwrap_or(AhciError::Timeout);
        let mmio_diag = self.capture_port_mmio_diagnostics(port_num);
        match self.quiesce_port_for_recovery(port_num) {
            Ok(()) => {
                // Snapshot DMA diagnostics while CR and FR are confirmed clear,
                // before restarting FRE/ST.
                self.log_port_diagnostics(port, slot, timeout_ms, mmio_diag, true);
                self.restart_port_after_recovery(port_num);
                Err(failure)
            }
            Err(_) => {
                self.quarantine_port(port_num);
                self.log_port_diagnostics(port, slot, timeout_ms, mmio_diag, false);
                Err(AhciError::RecoveryFailed)
            }
        }
    }

    fn capture_port_mmio_diagnostics(&self, port_num: u8) -> [u32; 8] {
        let regs = self.port_regs(port_num);
        [
            regs.cmd.get(),
            regs.ci.get(),
            regs.sact.get(),
            regs.is.get(),
            regs.serr.get(),
            regs.tfd.get(),
            regs.ssts.get(),
            regs.sig.get(),
        ]
    }

    fn log_port_diagnostics(
        &self,
        port: &AhciPort,
        slot: u8,
        timeout_ms: u64,
        mmio: [u32; 8],
        engines_stopped: bool,
    ) {
        if engines_stopped
            && port
                .cmd_list_dma
                .sync_for_cpu(0..port.cmd_list_dma.len(), DmaDirection::Bidirectional)
                .is_ok()
            && port
                ._received_fis_dma
                .sync_for_cpu(0..port._received_fis_dma.len(), DmaDirection::FromDevice)
                .is_ok()
        {
            barrier::dma_read();
            let prdbc = unsafe { ptr::read_volatile(port.command_header_ptr(slot)) }.prdbc;
            let rfis_base = port._received_fis_dma.cpu_address() as *const u8;
            // ReceivedFis.rfis starts at offset 0x40; bytes 2 and 3 are D2H status/error.
            let d2h_status = unsafe { ptr::read_volatile(rfis_base.add(0x42)) };
            let d2h_error = unsafe { ptr::read_volatile(rfis_base.add(0x43)) };
            log::error!(
                "AHCI {} port {} slot {} failure (budget={}ms): CMD={:#x} CI={:#x} SACT={:#x} IS={:#x} SERR={:#x} TFD={:#x} SSTS={:#x} SIG={:#x} PRDBC={} D2H status/error={:#04x}/{:#04x}",
                self.pci_address,
                port.port_num,
                slot,
                timeout_ms,
                mmio[0],
                mmio[1],
                mmio[2],
                mmio[3],
                mmio[4],
                mmio[5],
                mmio[6],
                mmio[7],
                prdbc,
                d2h_status,
                d2h_error
            );
        } else {
            log::error!(
                "AHCI {} port {} slot {} failure (budget={}ms, DMA diagnostics omitted): CMD={:#x} CI={:#x} SACT={:#x} IS={:#x} SERR={:#x} TFD={:#x} SSTS={:#x} SIG={:#x}",
                self.pci_address,
                port.port_num,
                slot,
                timeout_ms,
                mmio[0],
                mmio[1],
                mmio[2],
                mmio[3],
                mmio[4],
                mmio[5],
                mmio[6],
                mmio[7],
            );
        }
    }

    fn kick_engine_with_clo(&self, port_num: u8) -> bool {
        if !self.supports_clo {
            return false;
        }
        let regs = self.port_regs(port_num);
        regs.cmd.modify(PORT_CMD::CLO::SET);
        wait_for(500, || !regs.cmd.is_set(PORT_CMD::CLO))
    }

    async fn debounce_link(&self, port_num: u8) -> bool {
        let regs = self.port_regs(port_num);
        let timeout = Timeout::from_ms(2000);
        debounce::debounce(
            || regs.ssts.read(PORT_SSTS::DET),
            || timeout.is_expired(),
            exec::sleep_ms,
        )
        .await
    }

    fn comreset_port(&self, port_num: u8) -> bool {
        exec::block_on(self.comreset_port_async(port_num))
    }

    async fn comreset_port_async(&self, port_num: u8) -> bool {
        let regs = self.port_regs(port_num);
        regs.cmd.modify(PORT_CMD::ST::CLEAR);
        if !wait_for(500, || !regs.cmd.is_set(PORT_CMD::CR)) {
            log::error!(
                "AHCI port {}: COMRESET aborted because CR stayed set",
                port_num
            );
            return false;
        }
        regs.cmd.modify(PORT_CMD::FRE::CLEAR);
        if !wait_for(500, || !regs.cmd.is_set(PORT_CMD::FR)) {
            log::error!(
                "AHCI port {}: COMRESET aborted because FR stayed set",
                port_num
            );
            return false;
        }
        let saved_sctl = regs.sctl.get() & !0xf;
        regs.sctl.set(saved_sctl | 1);
        let _ = regs.sctl.get();
        exec::sleep_ms(1).await;
        regs.sctl.set(saved_sctl);
        let _ = regs.sctl.get();
        regs.cmd.modify(PORT_CMD::ICC::Active);
        self.debounce_link(port_num).await
    }

    fn quiesce_port_for_recovery(&self, port_num: u8) -> Result<(), AhciError> {
        let regs = self.port_regs(port_num);
        let stopped = self.stop_port(port_num).is_ok();
        let busy = regs.tfd.is_set(PORT_TFD::STS_BSY) || regs.tfd.is_set(PORT_TFD::STS_DRQ);
        let clo_ok = !busy || self.kick_engine_with_clo(port_num);
        if busy && !clo_ok {
            log::warn!(
                "AHCI {} port {}: CLO unavailable or timed out; falling back to COMRESET",
                self.pci_address,
                port_num
            );
        }
        let need_reset = !stopped
            || !clo_ok
            || regs.ci.get() != 0
            || regs.tfd.is_set(PORT_TFD::STS_BSY)
            || regs.tfd.is_set(PORT_TFD::STS_DRQ)
            || regs.ssts.read(PORT_SSTS::DET) != 3;
        if need_reset && !self.comreset_port(port_num) {
            log::error!(
                "AHCI {} port {}: COMRESET failed/offline",
                self.pci_address,
                port_num
            );
            return Err(AhciError::RecoveryFailed);
        }
        regs.serr.set(u32::MAX);
        regs.is.set(u32::MAX);
        let hba = unsafe { &*(self.mmio_base as *const AhciHbaRegisters) };
        hba.is.set(1 << port_num);
        if !wait_for(5000, || {
            regs.ssts.read(PORT_SSTS::DET) == 3
                && !regs.tfd.is_set(PORT_TFD::STS_BSY)
                && !regs.tfd.is_set(PORT_TFD::STS_DRQ)
                && regs.ci.get() == 0
                && regs.sact.get() == 0
                && !regs.cmd.is_set(PORT_CMD::CR)
                && !regs.cmd.is_set(PORT_CMD::FR)
        }) {
            log::error!(
                "AHCI {} port {}: recovery did not reach a ready link (CMD={:#x} CI={:#x} SACT={:#x} SSTS={:#x} TFD={:#x})",
                self.pci_address,
                port_num,
                regs.cmd.get(),
                regs.ci.get(),
                regs.sact.get(),
                regs.ssts.get(),
                regs.tfd.get()
            );
            return Err(AhciError::RecoveryFailed);
        }
        Ok(())
    }

    fn restart_port_after_recovery(&self, port_num: u8) {
        let regs = self.port_regs(port_num);
        regs.cmd.modify(PORT_CMD::FRE::SET);
        regs.cmd.modify(PORT_CMD::ST::SET);
        log::warn!(
            "AHCI {} port {} recovered: CMD={:#x} SSTS={:#x} TFD={:#x}",
            self.pci_address,
            port_num,
            regs.cmd.get(),
            regs.ssts.get(),
            regs.tfd.get()
        );
    }

    /// Get the number of active ports
    pub fn num_active_ports(&self) -> usize {
        self.ports.len()
    }

    /// Get port info
    pub fn get_port(&self, index: usize) -> Option<&AhciPort> {
        self.ports.get(index)
    }

    /// Get the PCI address of this controller
    pub fn pci_address(&self) -> pci::PciAddress {
        self.pci_address
    }

    // ========================================================================
    // Security Commands (TCG Opal, IEEE 1667)
    // ========================================================================

    /// ATA TRUSTED RECEIVE (command 0x5C)
    ///
    /// Receives data from the security subsystem (e.g., TCG Opal response).
    ///
    /// # Arguments
    /// * `port_index` - Port index
    /// * `protocol_id` - Security Protocol ID (0x00=enumerate, 0x01=TCG, 0xEE=IEEE 1667)
    /// * `sp_specific` - Protocol-specific value (e.g., ComID for TCG)
    /// * `buffer` - Buffer to receive data
    ///
    /// # Returns
    /// Number of bytes transferred on success
    pub fn trusted_receive(
        &mut self,
        port_index: usize,
        protocol_id: u8,
        sp_specific: u16,
        buffer: &mut [u8],
    ) -> Result<usize, AhciError> {
        if port_index >= self.ports.len() {
            return Err(AhciError::InvalidParameter);
        }

        if buffer.is_empty() || buffer.len() > 65536 {
            return Err(AhciError::InvalidParameter);
        }

        log::debug!(
            "AHCI Trusted Receive: port={}, protocol={:#x}, sp_specific={:#x}, len={}",
            port_index,
            protocol_id,
            sp_specific,
            buffer.len()
        );

        let port_num = self.ports[port_index].port_num;
        let cmd_list = self.ports[port_index].cmd_list_dma.cpu_address() as *mut CommandHeader;
        let cmd_tables = self.ports[port_index].cmd_tables_dma.cpu_address() as *mut u8;

        let slot = self
            .find_free_slot(port_num)
            .ok_or(AhciError::PortNotReady)?;

        // Allocate an aligned DMA buffer large enough for the protocol's
        // 512-byte-block rounded transfer length.
        let transfer_blocks = (buffer.len() as u32).div_ceil(512);
        let transfer_len = (transfer_blocks as usize) * 512;
        let dma_buffer = self.allocate_dma(transfer_len)?;
        let dma_addr = dma_buffer.dma_address();
        dma_buffer
            .sync_for_device(0..dma_buffer.len(), DmaDirection::FromDevice)
            .map_err(|_| AhciError::DmaError)?;

        // Setup command header
        let header = unsafe { &mut *cmd_list.add(slot as usize) };
        header.dw0 = 0;
        header.set_cfl(5); // 5 DWORDs for H2D FIS
        header.set_write(false); // Read from device
        header.set_prdtl(1);
        header.prdbc = 0;

        // Setup command table
        let table = unsafe {
            &mut *(cmd_tables.add(slot as usize * core::mem::size_of::<CommandTable>())
                as *mut CommandTable)
        };
        *table = CommandTable::default();

        // Setup FIS for TRUSTED RECEIVE DMA
        // The ATA TRUSTED RECEIVE DMA command layout:
        // - Command: 0x5C
        // - Features (7:0): Security Protocol
        // - LBA (15:0): Transfer Length in 512-byte blocks
        // - LBA (31:24): Security Protocol Specific (high byte)
        // - Device (7:0): Security Protocol Specific (low byte) | 0x40 (LBA mode)
        let fis = unsafe { &mut *(table.cfis.as_mut_ptr() as *mut FisRegH2D) };
        *fis = FisRegH2D::new();
        fis.set_command(ATA_CMD_TRUSTED_RECEIVE_DMA);
        fis.feature_l = protocol_id;

        // Transfer length in 512-byte blocks
        fis.lba0 = (transfer_blocks & 0xFF) as u8;
        fis.lba1 = ((transfer_blocks >> 8) & 0xFF) as u8;
        fis.lba2 = 0;
        fis.lba3 = (sp_specific >> 8) as u8;
        fis.device = ((sp_specific & 0xFF) as u8) | 0x40; // LBA mode

        // Setup PRDT
        table.prdt[0].set_address(dma_addr);
        table.prdt[0].set_byte_count(transfer_blocks * 512, true)?;

        // Issue command
        let result = self.issue_command(&self.ports[port_index], slot);
        let dma_buffer = Self::finish_dma_command(dma_buffer, result)?;

        dma_buffer
            .sync_for_cpu(0..dma_buffer.len(), DmaDirection::FromDevice)
            .map_err(|_| AhciError::DmaError)?;
        unsafe {
            core::ptr::copy_nonoverlapping(
                dma_buffer.cpu_address() as *const u8,
                buffer.as_mut_ptr(),
                buffer.len(),
            );
        }
        log::debug!("AHCI Trusted Receive: {} bytes transferred", buffer.len());
        Ok(buffer.len())
    }

    /// ATA TRUSTED SEND (command 0x5E)
    ///
    /// Sends data to the security subsystem (e.g., TCG Opal command).
    ///
    /// # Arguments
    /// * `port_index` - Port index
    /// * `protocol_id` - Security Protocol ID (0x00=enumerate, 0x01=TCG, 0xEE=IEEE 1667)
    /// * `sp_specific` - Protocol-specific value (e.g., ComID for TCG)
    /// * `buffer` - Buffer containing data to send
    ///
    /// # Returns
    /// Ok(()) on success
    pub fn trusted_send(
        &mut self,
        port_index: usize,
        protocol_id: u8,
        sp_specific: u16,
        buffer: &[u8],
    ) -> Result<(), AhciError> {
        if port_index >= self.ports.len() {
            return Err(AhciError::InvalidParameter);
        }

        if buffer.is_empty() || buffer.len() > 65536 {
            return Err(AhciError::InvalidParameter);
        }

        log::debug!(
            "AHCI Trusted Send: port={}, protocol={:#x}, sp_specific={:#x}, len={}",
            port_index,
            protocol_id,
            sp_specific,
            buffer.len()
        );

        let port_num = self.ports[port_index].port_num;
        let cmd_list = self.ports[port_index].cmd_list_dma.cpu_address() as *mut CommandHeader;
        let cmd_tables = self.ports[port_index].cmd_tables_dma.cpu_address() as *mut u8;

        let slot = self
            .find_free_slot(port_num)
            .ok_or(AhciError::PortNotReady)?;

        // Allocate an aligned DMA buffer large enough for the protocol's
        // 512-byte-block rounded transfer length.
        let transfer_blocks = (buffer.len() as u32).div_ceil(512);
        let transfer_len = (transfer_blocks as usize) * 512;
        let mut dma_buffer = self.allocate_dma(transfer_len)?;
        let dma_addr = dma_buffer.dma_address();

        // Zero-fill rounded padding before device ownership.
        dma_buffer.as_mut_slice().fill(0);
        dma_buffer.as_mut_slice()[..buffer.len()].copy_from_slice(buffer);
        dma_buffer
            .sync_for_device(0..dma_buffer.len(), DmaDirection::ToDevice)
            .map_err(|_| AhciError::DmaError)?;

        // Setup command header
        let header = unsafe { &mut *cmd_list.add(slot as usize) };
        header.dw0 = 0;
        header.set_cfl(5); // 5 DWORDs for H2D FIS
        header.set_write(true); // Write to device
        header.set_prdtl(1);
        header.prdbc = 0;

        // Setup command table
        let table = unsafe {
            &mut *(cmd_tables.add(slot as usize * core::mem::size_of::<CommandTable>())
                as *mut CommandTable)
        };
        *table = CommandTable::default();

        // Setup FIS for TRUSTED SEND DMA
        // The ATA TRUSTED SEND DMA command layout:
        // - Command: 0x5E
        // - Features (7:0): Security Protocol
        // - LBA (15:0): Transfer Length in 512-byte blocks
        // - LBA (31:24): Security Protocol Specific (high byte)
        // - Device (7:0): Security Protocol Specific (low byte) | 0x40 (LBA mode)
        let fis = unsafe { &mut *(table.cfis.as_mut_ptr() as *mut FisRegH2D) };
        *fis = FisRegH2D::new();
        fis.set_command(ATA_CMD_TRUSTED_SEND_DMA);
        fis.feature_l = protocol_id;

        // Transfer length in 512-byte blocks
        fis.lba0 = (transfer_blocks & 0xFF) as u8;
        fis.lba1 = ((transfer_blocks >> 8) & 0xFF) as u8;
        fis.lba2 = 0;
        fis.lba3 = (sp_specific >> 8) as u8;
        fis.device = ((sp_specific & 0xFF) as u8) | 0x40; // LBA mode

        // Setup PRDT
        table.prdt[0].set_address(dma_addr);
        table.prdt[0].set_byte_count(transfer_blocks * 512, true)?;

        // Issue command
        let result = self.issue_command(&self.ports[port_index], slot);
        let _dma_buffer = Self::finish_dma_command(dma_buffer, result)?;
        log::debug!("AHCI Trusted Send: success");
        Ok(())
    }

    fn discard_unregistered(mut self) {
        let hba = unsafe { &*(self.mmio_base as *const AhciHbaRegisters) };
        hba.ghc.modify(GHC::IE::CLEAR);
        while let Some(port) = self.ports.pop() {
            self.discard_port_logged(port);
        }
    }

    fn shutdown_controller(&mut self) {
        let hba = unsafe { &*(self.mmio_base as *const AhciHbaRegisters) };
        hba.ghc.modify(GHC::IE::CLEAR);
        for port_num in 0..32u8 {
            if self.ports_implemented & (1 << port_num) == 0 {
                continue;
            }
            let regs = self.port_regs(port_num);
            regs.ie.set(0);
            if self.stop_port(port_num).is_err() {
                log::error!(
                    "AHCI {} port {}: handoff quiesce failed CMD={:#x} CI={:#x} SACT={:#x}",
                    self.pci_address,
                    port_num,
                    regs.cmd.get(),
                    regs.ci.get(),
                    regs.sact.get()
                );
            } else {
                log::debug!(
                    "AHCI {} port {} quiesced: ST/CR/FRE/FR clear",
                    self.pci_address,
                    port_num
                );
            }
            regs.is.set(u32::MAX);
            regs.serr.set(u32::MAX);
            hba.is.set(1 << port_num);
        }
    }
}

/// Registry of initialized AHCI controllers
static AHCI_CONTROLLERS: super::ControllerRegistry<AhciController> =
    super::ControllerRegistry::new("AHCI");

/// Initialize a single AHCI controller from a PCI device
///
/// Called by the PCI driver model when an AHCI device is discovered.
///
/// # Arguments
/// * `dev` - The PCI device to initialize as an AHCI controller
// Failures are logged at the error site; callers only branch on success.
#[allow(clippy::result_unit_err)]
pub fn init_device(dev: &pci::PciDevice) -> Result<(), ()> {
    exec::block_on(init_controller(dev)).and_then(|c| register_controller(dev.address, c))
}

/// Bring up an AHCI controller and its ports without publishing it.
// Failures are logged at the error site; callers only branch on success.
#[allow(clippy::result_unit_err)]
pub async fn init_controller(dev: &pci::PciDevice) -> Result<AhciController, ()> {
    log::info!(
        "Initializing AHCI controller at {}: {:04x}:{:04x}",
        dev.address,
        dev.vendor_id,
        dev.device_id
    );

    AhciController::new(dev).await.map_err(|e| {
        log::error!(
            "Failed to initialize AHCI controller at {}: {:?}",
            dev.address,
            e
        );
    })
}

/// Publish a controller from [`init_controller`] for block I/O.
// Failures are logged at the error site; callers only branch on success.
#[allow(clippy::result_unit_err)]
pub fn register_controller(address: pci::PciAddress, controller: AhciController) -> Result<(), ()> {
    AHCI_CONTROLLERS
        .register(controller, AhciController::discard_unregistered)
        .map_err(|e| log::error!("AHCI: not registering controller at {}: {}", address, e))?;
    log::info!("AHCI controller at {} initialized", address);
    Ok(())
}

/// Shutdown all AHCI controllers
///
/// Called during ExitBootServices to prepare for OS handoff.
pub fn shutdown() {
    AHCI_CONTROLLERS.for_each_mut(AhciController::shutdown_controller);
    AHCI_CONTROLLERS.shutdown_log();
}

/// Initialize AHCI controllers (legacy entry point)
///
/// Scans PCI bus for AHCI controllers and initializes each one.
/// Prefer using `init_device()` via the PCI driver model instead.
pub fn init() {
    log::info!("Initializing AHCI controllers...");

    let ahci_devices = pci::find_ahci_controllers();

    if ahci_devices.is_empty() {
        log::info!("No AHCI controllers found");
        return;
    }

    for dev in ahci_devices.iter() {
        let _ = init_device(dev);
    }

    log::info!(
        "AHCI initialization complete: {} controllers",
        AHCI_CONTROLLERS.count()
    );
}

/// Access one AHCI controller while retaining exclusive registry ownership.
pub fn with_controller<R>(index: usize, f: impl FnOnce(&mut AhciController) -> R) -> Option<R> {
    AHCI_CONTROLLERS.with_mut(index, f)
}

/// Return the number of registered AHCI controllers.
pub fn controller_count() -> usize {
    AHCI_CONTROLLERS.count()
}

// SAFETY: AhciController contains raw pointers to MMIO registers and DMA buffers.
// All access is serialized through the AHCI_CONTROLLERS mutex and firmware is single-threaded.
unsafe impl Send for AhciController {}

// SAFETY: AhciPort contains raw pointers to DMA buffers.
// All port access is serialized through the parent AhciController which is mutex-protected.
unsafe impl Send for AhciPort {}
