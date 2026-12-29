//! Unified polled Intel 1G PCIe Ethernet driver.
//!
//! Covers discrete and ICH/PCH-integrated copper Intel controllers:
//! - Legacy / discrete 8254x and 8257x: 82540EM, 82574L, 82573L (ThinkPad X60/T60)
//! - ICH/PCH-integrated GbE: 82566MM (ThinkPad X61/T61), 82567LM
//!   (ThinkPad X200/T400), 82577LM (ThinkPad X201), 82579LM (ThinkPad X220),
//!   I217-LM/V (LPT), I219-LM/V (Lenovo M900 Tiny, ThinkPad T480)
//! - Modern 82576 / I210 / I211 / I350 copper controllers
//!
//! I225/I226 is omitted until its advanced-TX path is verified on hardware.

pub mod ich;
pub mod nvm;
pub mod phy;
pub mod regs;

use alloc::boxed::Box;
use core::mem::{self, MaybeUninit};
use core::ptr;

use crate::barrier;
use crate::dma::{DmaBuffer, DmaCoherency, DmaDomain, DmaMask};
use crate::drivers::mmio::MmioRegion;
use crate::drivers::net::{
    ETHERNET_HEADER_LEN, ETHERNET_MAX_FRAME_LEN, ETHERNET_MIN_FRAME_LEN, MacAddress, NetDevice,
    NetDeviceLocation, NetError, ReceiveFilters, dma_address_words,
};
use crate::drivers::pci::{self, BarType, PciAddress, PciDevice};
use crate::time;

pub use ich::PchGen;
use nvm::Nvm;
use phy::SwFlagGuard;
use regs::{
    ADV_RXD_ERR_RXE, AdvRxDescRead, AdvRxDescWb, CTRL, EECD, LegacyRxDesc, LegacyTxDesc,
    MTA_ENTRIES, Q_DBAH, Q_DBAL, Q_DCTL, Q_DH, Q_DLEN, Q_DT, Q_SRRCTL, QDCTL, RAH, RCTL, REG_CTRL,
    REG_EECD, REG_ICR, REG_IMC, REG_MTA, REG_RAH0, REG_RAL0, REG_RCTL, REG_RLPML, REG_STATUS,
    REG_TCTL, RXD_STAT_DD, RXD_STAT_EOP, RXQ_BASE_LEGACY, RXQ_BASE_MODERN, SPT_FLASH_BASE, SRRCTL,
    STATUS, TCTL, TXD_CMD_EOP, TXD_CMD_IFCS, TXD_CMD_RS, TXD_STAT_DD, TXQ_BASE_LEGACY,
    TXQ_BASE_MODERN, modify_reg, poll_until, read_reg, write_reg,
};

/// Intel PCI Vendor ID.
pub const INTEL_VENDOR_ID: u16 = 0x8086;

/// Number of RX descriptors in the ring (32 * 2 KiB = 64 KiB RX buffer pool).
const NUM_RX_DESC: u16 = 32;
/// Number of TX descriptors in the ring (16 * 2 KiB = 32 KiB TX buffer pool).
/// One slot is always reserved so `TDT` never wraps onto `TDH`.
const NUM_TX_DESC: u16 = 16;
/// Fixed per-descriptor packet buffer size in bytes (matches RCTL BSIZE=2048 / SRRCTL=2).
const PACKET_BUF_SIZE: u16 = 2048;

const RX_DESC_SIZE: usize = core::mem::size_of::<LegacyRxDesc>();
const TX_DESC_SIZE: usize = core::mem::size_of::<LegacyTxDesc>();
const RX_RING_BYTES: usize = NUM_RX_DESC as usize * RX_DESC_SIZE;
const TX_RING_BYTES: usize = NUM_TX_DESC as usize * TX_DESC_SIZE;
const RX_BUFS_BYTES: usize = NUM_RX_DESC as usize * PACKET_BUF_SIZE as usize;
const TX_BUFS_BYTES: usize = NUM_TX_DESC as usize * PACKET_BUF_SIZE as usize;

/// Minimum MMIO BAR0 size required for legacy register blocks (`0x0000..0x8000`).
const MIN_MMIO_LEGACY: usize = 0x8000;
/// Minimum MMIO BAR0 size required for modern queues and SPT in-BAR0 flash (`0xE000+`).
const MIN_MMIO_EXTENDED: usize = 0x10000;

/// Hardware family governing reset, semaphore, NVM, PHY, and queue layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntelFamily {
    /// Legacy 8254x (`82540EM`): 8254x EERD, no PCIe GIO master disable.
    Legacy8254x,
    /// Discrete PCIe GbE (`82573L`, `82574L`): modern EERD, PCIe GIO.
    DiscretePcie,
    /// Modern 82576/I210/I211/I350: modern queues (`0xC000`/`0xE000`),
    /// `AdvOneBuf` RX descriptors, `RXDCTL`/`TXDCTL.ENABLE`, PCIe GIO.
    ModernIgb { has_eerd: bool },
    /// ICH/PCH-integrated GbE (`82566`/`82567`/`82577`/`82579`/`I217`/`I219`):
    /// `EXTCNF_CTRL.SWFLAG` semaphore, flash NVM, paged PHY, PCIe GIO.
    IchPch(PchGen),
}

impl IntelFamily {
    pub const fn uses_modern_queues(self) -> bool {
        matches!(self, Self::ModernIgb { .. })
    }

    pub const fn has_pcie_gio(self) -> bool {
        !matches!(self, Self::Legacy8254x)
    }

    pub const fn is_ich_pch(self) -> bool {
        matches!(self, Self::IchPch(_))
    }

    pub const fn pch_gen(self) -> Option<PchGen> {
        match self {
            Self::IchPch(pch) => Some(pch),
            _ => None,
        }
    }

    const fn min_bar0_size(self) -> usize {
        match self {
            Self::ModernIgb { .. } | Self::IchPch(PchGen::Spt) => MIN_MMIO_EXTENDED,
            _ => MIN_MMIO_LEGACY,
        }
    }
}

/// Static table entry describing a supported Intel PCI Ethernet controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntelDeviceInfo {
    pub device_id: u16,
    pub name: &'static str,
    pub family: IntelFamily,
}

impl IntelDeviceInfo {
    /// Basic MII registers use address 2 on integrated BM and HV PHYs.
    const fn phy_addr(self) -> u32 {
        match (self.family.pch_gen(), self.device_id) {
            (Some(PchGen::Ich9), 0x10e5) => 2,
            (Some(PchGen::Ich8 | PchGen::Ich9) | None, _) => 1,
            _ => 2,
        }
    }
}

/// Supported Intel 1G Ethernet PCI device IDs (discrete copper + ICH/PCH-integrated).
pub const SUPPORTED_DEVICES: &[IntelDeviceInfo] = &[
    // Legacy & discrete PCIe GbE
    IntelDeviceInfo {
        device_id: 0x100e,
        name: "Intel 82540EM",
        family: IntelFamily::Legacy8254x,
    },
    IntelDeviceInfo {
        device_id: 0x10d3,
        name: "Intel 82574L",
        family: IntelFamily::DiscretePcie,
    },
    IntelDeviceInfo {
        device_id: 0x109a,
        name: "Intel 82573L",
        family: IntelFamily::DiscretePcie,
    },
    // ICH8-M (ThinkPad X61/T61)
    IntelDeviceInfo {
        device_id: 0x1049,
        name: "Intel 82566MM (ICH8)",
        family: IntelFamily::IchPch(PchGen::Ich8),
    },
    IntelDeviceInfo {
        device_id: 0x104a,
        name: "Intel 82566DM (ICH8)",
        family: IntelFamily::IchPch(PchGen::Ich8),
    },
    IntelDeviceInfo {
        device_id: 0x104b,
        name: "Intel 82566DC (ICH8)",
        family: IntelFamily::IchPch(PchGen::Ich8),
    },
    IntelDeviceInfo {
        device_id: 0x104d,
        name: "Intel 82566MC (ICH8)",
        family: IntelFamily::IchPch(PchGen::Ich8),
    },
    // ICH9-M (ThinkPad X200/T400)
    IntelDeviceInfo {
        device_id: 0x10f5,
        name: "Intel 82567LM (ICH9)",
        family: IntelFamily::IchPch(PchGen::Ich9),
    },
    IntelDeviceInfo {
        device_id: 0x10bf,
        name: "Intel 82567LF (ICH9)",
        family: IntelFamily::IchPch(PchGen::Ich9),
    },
    IntelDeviceInfo {
        device_id: 0x10cb,
        name: "Intel 82567V (ICH9)",
        family: IntelFamily::IchPch(PchGen::Ich9),
    },
    IntelDeviceInfo {
        device_id: 0x10bd,
        name: "Intel 82566DM-2 (ICH9)",
        family: IntelFamily::IchPch(PchGen::Ich9),
    },
    IntelDeviceInfo {
        device_id: 0x10e5,
        name: "Intel 82567LM-4 (ICH9)",
        family: IntelFamily::IchPch(PchGen::Ich9),
    },
    IntelDeviceInfo {
        device_id: 0x294c,
        name: "Intel 82566DC-2 (ICH9)",
        family: IntelFamily::IchPch(PchGen::Ich9),
    },
    // 5-series PCH (ThinkPad X201)
    IntelDeviceInfo {
        device_id: 0x10ea,
        name: "Intel 82577LM (PCH)",
        family: IntelFamily::IchPch(PchGen::Pch),
    },
    IntelDeviceInfo {
        device_id: 0x10eb,
        name: "Intel 82577LC (PCH)",
        family: IntelFamily::IchPch(PchGen::Pch),
    },
    IntelDeviceInfo {
        device_id: 0x10ef,
        name: "Intel 82578DM (PCH)",
        family: IntelFamily::IchPch(PchGen::Pch),
    },
    IntelDeviceInfo {
        device_id: 0x10f0,
        name: "Intel 82578DC (PCH)",
        family: IntelFamily::IchPch(PchGen::Pch),
    },
    // 6-series PCH2 (ThinkPad X220)
    IntelDeviceInfo {
        device_id: 0x1502,
        name: "Intel 82579LM (PCH2)",
        family: IntelFamily::IchPch(PchGen::Pch2),
    },
    IntelDeviceInfo {
        device_id: 0x1503,
        name: "Intel 82579V (PCH2)",
        family: IntelFamily::IchPch(PchGen::Pch2),
    },
    // 8-series LPT
    IntelDeviceInfo {
        device_id: 0x153a,
        name: "Intel I217-LM (LPT)",
        family: IntelFamily::IchPch(PchGen::Lpt),
    },
    IntelDeviceInfo {
        device_id: 0x153b,
        name: "Intel I217-V (LPT)",
        family: IntelFamily::IchPch(PchGen::Lpt),
    },
    // Sunrise Point PCH (Lenovo M900 Tiny, ThinkPad T480)
    IntelDeviceInfo {
        device_id: 0x156f,
        name: "Intel I219-LM (SPT)",
        family: IntelFamily::IchPch(PchGen::Spt),
    },
    IntelDeviceInfo {
        device_id: 0x1570,
        name: "Intel I219-V (SPT)",
        family: IntelFamily::IchPch(PchGen::Spt),
    },
    IntelDeviceInfo {
        device_id: 0x15b7,
        name: "Intel I219-LM2 (SPT-H)",
        family: IntelFamily::IchPch(PchGen::Spt),
    },
    IntelDeviceInfo {
        device_id: 0x15b8,
        name: "Intel I219-V2 (SPT-H)",
        family: IntelFamily::IchPch(PchGen::Spt),
    },
    IntelDeviceInfo {
        device_id: 0x15d7,
        name: "Intel I219-LM4 (SPT-LP)",
        family: IntelFamily::IchPch(PchGen::Spt),
    },
    IntelDeviceInfo {
        device_id: 0x15d8,
        name: "Intel I219-V4 (SPT-LP)",
        family: IntelFamily::IchPch(PchGen::Spt),
    },
    IntelDeviceInfo {
        device_id: 0x15e3,
        name: "Intel I219-LM5 (SPT)",
        family: IntelFamily::IchPch(PchGen::Spt),
    },
    IntelDeviceInfo {
        device_id: 0x15d6,
        name: "Intel I219-V5 (SPT)",
        family: IntelFamily::IchPch(PchGen::Spt),
    },
    // Modern copper GbE (82576, I350, I210, I211)
    IntelDeviceInfo {
        device_id: 0x10c9,
        name: "Intel 82576",
        family: IntelFamily::ModernIgb { has_eerd: true },
    },
    IntelDeviceInfo {
        device_id: 0x1521,
        name: "Intel I350 Copper",
        family: IntelFamily::ModernIgb { has_eerd: true },
    },
    IntelDeviceInfo {
        device_id: 0x1533,
        name: "Intel I210 Copper",
        family: IntelFamily::ModernIgb { has_eerd: true },
    },
    IntelDeviceInfo {
        device_id: 0x157b,
        name: "Intel I210 Flashless Copper",
        family: IntelFamily::ModernIgb { has_eerd: false },
    },
    IntelDeviceInfo {
        device_id: 0x1539,
        name: "Intel I211 Copper",
        family: IntelFamily::ModernIgb { has_eerd: false },
    },
];

/// Look up device metadata for a PCI vendor/device ID pair.
pub fn lookup_device(vendor_id: u16, device_id: u16) -> Option<IntelDeviceInfo> {
    if vendor_id != INTEL_VENDOR_ID {
        return None;
    }
    SUPPORTED_DEVICES
        .iter()
        .copied()
        .find(|d| d.device_id == device_id)
}

#[derive(Clone, Copy)]
struct QueueLayout {
    rxq_base: usize,
    txq_base: usize,
    modern: bool,
}

impl QueueLayout {
    const fn for_family(family: IntelFamily) -> Self {
        if family.uses_modern_queues() {
            Self {
                rxq_base: RXQ_BASE_MODERN,
                txq_base: TXQ_BASE_MODERN,
                modern: true,
            }
        } else {
            Self {
                rxq_base: RXQ_BASE_LEGACY,
                txq_base: TXQ_BASE_LEGACY,
                modern: false,
            }
        }
    }
}

struct RxCompletion {
    eop: bool,
    has_err: bool,
    len: usize,
}

/// Active DMA ring allocations owned by a started [`IntelNic`].
struct ActiveRings {
    rx_ring: DmaBuffer,
    rx_bufs: DmaBuffer,
    tx_ring: DmaBuffer,
    tx_bufs: DmaBuffer,
    modern: bool,
    rx_next: u16,
    /// Set while discarding a multi-descriptor (non-EOP) RX frame so its
    /// trailing EOP descriptor is not delivered as a fresh packet.
    rx_dropping_fragment: bool,
    tx_head: u16,
    tx_tail: u16,
    tx_in_flight: u16,
}

impl ActiveRings {
    fn reap_completed_tx(&mut self) {
        while self.tx_in_flight > 0 && self.is_tx_desc_done(self.tx_head) {
            self.tx_head = (self.tx_head + 1) % NUM_TX_DESC;
            self.tx_in_flight -= 1;
        }
    }

    fn rx_buf_cpu_ptr(&self, slot: u16) -> Result<*const u8, NetError> {
        debug_assert!(slot < NUM_RX_DESC);
        let base =
            usize::try_from(self.rx_bufs.cpu_address()).map_err(|_| NetError::DeviceError)?;
        let offset = usize::from(slot) * usize::from(PACKET_BUF_SIZE);
        let addr = base.checked_add(offset).ok_or(NetError::DeviceError)?;
        Ok(addr as *const u8)
    }

    fn tx_buf_cpu_ptr(&self, slot: u16) -> Result<*mut u8, NetError> {
        debug_assert!(slot < NUM_TX_DESC);
        let base =
            usize::try_from(self.tx_bufs.cpu_address()).map_err(|_| NetError::DeviceError)?;
        let offset = usize::from(slot) * usize::from(PACKET_BUF_SIZE);
        let addr = base.checked_add(offset).ok_or(NetError::DeviceError)?;
        Ok(addr as *mut u8)
    }

    fn write_rx_desc_arm(&self, slot: u16) {
        let buf_dma = self.rx_bufs.dma_address() + u64::from(slot) * u64::from(PACKET_BUF_SIZE);
        let slot = usize::from(slot);
        if self.modern {
            let desc = AdvRxDescRead {
                pkt_addr: buf_dma,
                hdr_addr: 0,
            };
            self.rx_ring.cells()[slot].set(desc);
        } else {
            let desc = LegacyRxDesc {
                buffer_addr: buf_dma,
                length: 0,
                checksum: 0,
                status: 0,
                errors: 0,
                special: 0,
            };
            self.rx_ring.cells()[slot].set(desc);
        }
    }

    fn poll_rx_desc(&self, slot: u16) -> Option<RxCompletion> {
        let slot = usize::from(slot);
        if self.modern {
            let desc = &self.rx_ring.cells::<AdvRxDescWb>()[slot];
            let status_error = desc.get().status_error;
            if (status_error & u32::from(RXD_STAT_DD)) == 0 {
                return None;
            }
            barrier::dma_read();
            // Re-read: the load above may have seen `length` before the barrier.
            let length = desc.get().length;
            Some(RxCompletion {
                eop: (status_error & u32::from(RXD_STAT_EOP)) != 0,
                has_err: (status_error & ADV_RXD_ERR_RXE) != 0,
                len: usize::from(length),
            })
        } else {
            let desc = &self.rx_ring.cells::<LegacyRxDesc>()[slot];
            let status = desc.get().status;
            if (status & RXD_STAT_DD) == 0 {
                return None;
            }
            barrier::dma_read();
            // Re-read: the load above may have seen the payload fields before
            // the barrier.
            let completed = desc.get();
            Some(RxCompletion {
                eop: (status & RXD_STAT_EOP) != 0,
                has_err: completed.errors != 0,
                len: usize::from(completed.length),
            })
        }
    }

    fn is_tx_desc_done(&self, slot: u16) -> bool {
        let status = self.tx_ring.cells::<LegacyTxDesc>()[usize::from(slot)]
            .get()
            .status;
        if (status & TXD_STAT_DD) != 0 {
            barrier::dma_read();
            true
        } else {
            false
        }
    }
}

enum NicState {
    /// Idle; a MAC reset is required before enabling DMA.
    Unreset,
    /// Stopped after a clean reset; can restart without flapping the PHY link.
    Stopped,
    /// Active DMA rings running.
    Running(ActiveRings),
    /// DMA rings retained because hardware quiescence could not be verified.
    Quarantined(ActiveRings),
}

impl NicState {
    fn running_rings_mut(&mut self) -> Option<&mut ActiveRings> {
        match self {
            Self::Running(rings) => Some(rings),
            Self::Unreset | Self::Stopped | Self::Quarantined(_) => None,
        }
    }
}

/// Polled Intel 1G Ethernet controller instance.
pub struct IntelNic {
    pci_address: PciAddress,
    info: IntelDeviceInfo,
    layout: QueueLayout,
    mmio: MmioRegion,
    nvm: Nvm,
    dma_domain: DmaDomain,
    mac: MacAddress,
    filters: ReceiveFilters,
    state: NicState,
}

impl Drop for IntelNic {
    fn drop(&mut self) {
        // Never submit a flush descriptor through a quarantined queue.
        let _ = self.stop();
        if let NicState::Quarantined(rings) = mem::replace(&mut self.state, NicState::Stopped) {
            mem::forget(rings);
        }
    }
}

impl IntelNic {
    fn mask_interrupts(&self) {
        self.mmio.write32(REG_IMC as u64, u32::MAX);
        let _ = self.mmio.read32(REG_ICR as u64);
    }

    fn read_mac_from_ral(&self) -> MacAddress {
        let ral = self.mmio.read32(REG_RAL0 as u64);
        let rah = self.mmio.read32(REG_RAH0 as u64);
        let [a, b, c, d] = ral.to_le_bytes();
        let [e, f, ..] = rah.to_le_bytes();
        MacAddress([a, b, c, d, e, f])
    }

    fn write_mac_to_ral(&self, mac: MacAddress, valid: bool) {
        let b = mac.as_bytes();
        let ral = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let rah_val = RAH::RAH.val(u32::from(u16::from_le_bytes([b[4], b[5]])))
            + if valid { RAH::AV::SET } else { RAH::AV::CLEAR };
        self.mmio.write32(REG_RAL0 as u64, ral);
        write_reg(&self.mmio, REG_RAH0, rah_val);
    }

    fn disable_pcie_master(&self) -> bool {
        if !self.info.family.has_pcie_gio() {
            return true;
        }
        modify_reg(&self.mmio, REG_CTRL, CTRL::GIO_MASTER_DISABLE::SET);
        barrier::mmio_write();

        let ok = poll_until(50, 100, || {
            (!read_reg::<STATUS::Register>(&self.mmio, REG_STATUS).is_set(STATUS::GIO_MASTER_EN))
                .then_some(())
        });
        if ok.is_none() {
            log::warn!("{}: GIO_MASTER_DISABLE timed out", self.info.name);
            return false;
        }
        true
    }

    fn reset_mac(&self) -> Result<(), NetError> {
        // Stop RX/TX and drain PCIe master DMA before issuing MAC reset.
        self.mmio.write32(REG_RCTL as u64, 0);
        self.mmio.write32(REG_TCTL as u64, 0);
        self.mask_interrupts();
        barrier::mmio_write();
        if !self.disable_pcie_master() {
            return Err(NetError::DeviceError);
        }

        if let Some(pch) = self.info.family.pch_gen() {
            // Exit SPT ULP before asserting MAC/PHY reset so the PHY is reachable.
            if pch == PchGen::Spt {
                // Firmware may have left queues we do not own. Never DMA through them.
                if ich::flush_required(&self.mmio, self.pci_address)? {
                    return Err(NetError::DeviceError);
                }
                ich::disable_ulp_spt(&self.mmio, self.info.name)?;
            }
            ich::pre_reset_workarounds(&self.mmio, pch);
        }

        let sw_guard = SwFlagGuard::acquire(&self.mmio, self.info.family, self.info.name)
            .ok_or(NetError::DeviceError)?;

        let mut ctrl = read_reg::<CTRL::Register>(&self.mmio, REG_CTRL);
        ctrl.modify(CTRL::RST::SET);
        if self.info.family.is_ich_pch() && ich::phy_reset_allowed(&self.mmio) {
            ctrl.modify(CTRL::PHY_RST::SET);
        }
        self.mmio.write32(REG_CTRL as u64, ctrl.get());
        // Hardware auto-clears SWFLAG on MAC reset.
        sw_guard.consume_for_reset();
        barrier::mmio_write();

        // Wait up to 50 ms for CTRL.RST to self-clear.
        if poll_until(50, 100, || {
            (!read_reg::<CTRL::Register>(&self.mmio, REG_CTRL).is_set(CTRL::RST)).then_some(())
        })
        .is_none()
        {
            log::warn!("{}: MAC reset timed out", self.info.name);
            return Err(NetError::DeviceError);
        }

        // Wait for post-reset hardware NVM reload (warn-only on timeout so slow
        // PCH PHY/NVM reloads do not abort boot).
        if let Some(pch) = self.info.family.pch_gen()
            && pch.uses_lan_init_done()
        {
            if poll_until(300, 100, || {
                read_reg::<STATUS::Register>(&self.mmio, REG_STATUS)
                    .is_set(STATUS::LAN_INIT_DONE)
                    .then_some(())
            })
            .is_none()
            {
                log::warn!(
                    "{}: LAN_INIT_DONE did not assert within 300 ms after MAC reset",
                    self.info.name
                );
            }
            // Clear LAN_INIT_DONE for the next init event.
            modify_reg(&self.mmio, REG_STATUS, STATUS::LAN_INIT_DONE::CLEAR);
        } else if self.info.family.has_pcie_gio()
            && poll_until(20, 100, || {
                read_reg::<EECD::Register>(&self.mmio, REG_EECD)
                    .is_set(EECD::AUTO_RD)
                    .then_some(())
            })
            .is_none()
        {
            log::warn!(
                "{}: EECD.AUTO_RD did not complete after MAC reset",
                self.info.name
            );
        }

        if let Some(pch) = self.info.family.pch_gen() {
            ich::post_reset_workarounds(&self.mmio, pch);
        }

        self.mask_interrupts();
        Ok(())
    }

    fn program_filters(&self, rx_enable: bool) {
        let accept_unicast = self.filters.contains(ReceiveFilters::UNICAST)
            || self.filters.contains(ReceiveFilters::PROMISCUOUS);
        self.write_mac_to_ral(self.mac, accept_unicast);

        let mut rctl = RCTL::BSIZE::Bytes2048 + RCTL::SECRC::SET;
        if rx_enable {
            rctl += RCTL::EN::SET;
        }
        if self.filters.contains(ReceiveFilters::BROADCAST)
            || self.filters.contains(ReceiveFilters::PROMISCUOUS)
        {
            rctl += RCTL::BAM::SET;
        }
        if self.filters.contains(ReceiveFilters::PROMISCUOUS) {
            rctl += RCTL::UPE::SET + RCTL::MPE::SET;
        }
        if self.filters.contains(ReceiveFilters::PROMISCUOUS_MULTICAST) {
            rctl += RCTL::MPE::SET;
        }
        write_reg(&self.mmio, REG_RCTL, rctl);
    }

    fn wait_queue_enable(&self, dctl_offset: usize, want_enabled: bool) -> Result<(), NetError> {
        modify_reg(
            &self.mmio,
            dctl_offset,
            if want_enabled {
                QDCTL::ENABLE::SET
            } else {
                QDCTL::ENABLE::CLEAR
            },
        );
        barrier::mmio_write();

        if poll_until(50, 100, || {
            (read_reg::<QDCTL::Register>(&self.mmio, dctl_offset).is_set(QDCTL::ENABLE)
                == want_enabled)
                .then_some(())
        })
        .is_none()
        {
            log::warn!(
                "{}: queue DCTL@{:#x} enable={} timed out",
                self.info.name,
                dctl_offset,
                want_enabled
            );
            return Err(NetError::DeviceError);
        }
        Ok(())
    }

    /// Stop RX/TX queues and isolate DMA. Returns `true` only if DMA quiesce
    /// was verified (so releasing ring memory is safe).
    fn stop_hardware(&mut self, running: Option<&ActiveRings>) -> bool {
        self.mmio.write32(REG_RCTL as u64, 0);
        let mut quiet = true;
        if self.info.family.pch_gen() == Some(PchGen::Spt) {
            match ich::flush_required(&self.mmio, self.pci_address) {
                Ok(false) => {}
                Ok(true) => {
                    self.state = NicState::Unreset;
                    quiet = running.is_some_and(|rings| {
                        ich::flush_spt(&self.mmio, self.pci_address, rings).is_ok()
                    });
                }
                Err(_) => quiet = false,
            }
        }
        // Even a failed flush must close both DMA gates before quarantine.
        self.mmio.write32(REG_TCTL as u64, 0);
        barrier::mmio_write();
        if self.layout.modern {
            quiet &= self
                .wait_queue_enable(self.layout.rxq_base + Q_DCTL, false)
                .is_ok();
            quiet &= self
                .wait_queue_enable(self.layout.txq_base + Q_DCTL, false)
                .is_ok();
        }
        if self.info.family.has_pcie_gio() {
            quiet &= self.disable_pcie_master();
        } else {
            let _ = self.mmio.read32(REG_STATUS as u64);
            time::delay_ms(10);
            quiet &= self.reset_mac().is_ok();
        }
        if pci::set_bus_master(self.pci_address, false).is_err() {
            quiet = false;
        }
        self.mask_interrupts();
        barrier::mmio_write();
        quiet
    }

    /// Skip to a valid frame and return its slot and length.
    ///
    /// The device can still write the descriptor, so the length is read only
    /// here, where it is checked.
    fn advance_rx_to_valid_frame(&mut self) -> Option<(u16, usize)> {
        let rxq = self.layout.rxq_base;
        let rings = self.state.running_rings_mut()?;

        for _ in 0..NUM_RX_DESC {
            let slot = rings.rx_next;
            let comp = rings.poll_rx_desc(slot)?;

            let drop_this = if rings.rx_dropping_fragment {
                if comp.eop {
                    rings.rx_dropping_fragment = false;
                }
                true
            } else if !comp.eop {
                rings.rx_dropping_fragment = true;
                true
            } else {
                comp.has_err || !(ETHERNET_HEADER_LEN..=ETHERNET_MAX_FRAME_LEN).contains(&comp.len)
            };

            if !drop_this {
                return Some((slot, comp.len));
            }

            rings.write_rx_desc_arm(slot);
            barrier::mmio_write();
            rings.rx_next = (slot + 1) % NUM_RX_DESC;
            self.mmio.write32((rxq + Q_DT) as u64, u32::from(slot));
        }
        None
    }

    /// Probe and construct a stopped [`IntelNic`] from a discovered PCI device.
    pub fn probe_and_create(device: &PciDevice) -> Result<Self, NetError> {
        let info =
            lookup_device(device.vendor_id, device.device_id).ok_or(NetError::Unsupported)?;

        let bar = &device.bars[0];
        let min_mmio = info.family.min_bar0_size();
        if !matches!(bar.bar_type, BarType::Memory32 | BarType::Memory64)
            || bar.address == 0
            || (bar.size != 0 && bar.size < min_mmio as u64)
        {
            log::warn!(
                "IntelNet {}: invalid BAR0 {:?} addr={:#x} size={:#x}",
                device.address,
                bar.bar_type,
                bar.address,
                bar.size
            );
            return Err(NetError::DeviceError);
        }
        let mmio_size = if bar.size == 0 {
            min_mmio
        } else {
            usize::try_from(bar.size).map_err(|_| NetError::DeviceError)?
        };

        let dma_domain = pci::dma_domain(device.address).ok_or(NetError::DeviceError)?;
        if dma_domain.coherency == DmaCoherency::NonCoherent {
            log::warn!(
                "IntelNet {}: skipping non-coherent DMA domain",
                device.address
            );
            return Err(NetError::Unsupported);
        }

        pci::enable_memory_without_bus_master(device.address).map_err(|e| {
            log::warn!("IntelNet {}: PCI config failed: {:?}", device.address, e);
            NetError::DeviceError
        })?;

        // SAFETY: PCI BAR0 was validated above as a non-null memory BAR at least
        // `min_mmio` bytes wide in the platform's mapped PCI MMIO space.
        let mmio = unsafe { MmioRegion::try_new(bar.address, mmio_size) }
            .map_err(|_| NetError::DeviceError)?;

        let nvm = match info.family {
            IntelFamily::Legacy8254x => Nvm::Eerd8254x,
            IntelFamily::DiscretePcie | IntelFamily::ModernIgb { has_eerd: true } => {
                Nvm::EerdModern
            }
            IntelFamily::ModernIgb { has_eerd: false } => Nvm::None,
            IntelFamily::IchPch(pch) if pch.flash_in_bar0() => {
                match mmio.try_subregion(SPT_FLASH_BASE as u64, 0x100) {
                    Ok(regs) => Nvm::Flash { regs, is_spt: true },
                    Err(_) => Nvm::None,
                }
            }
            IntelFamily::IchPch(_) => {
                let bar1 = &device.bars[1];
                if matches!(bar1.bar_type, BarType::Memory32 | BarType::Memory64)
                    && bar1.address != 0
                {
                    let len = match bar1.size {
                        0 => Ok(0x1000),
                        size => usize::try_from(size),
                    };
                    let flash = len.ok().and_then(|len| {
                        // SAFETY: PCI BAR1 is the flash register MMIO window.
                        unsafe { MmioRegion::try_new(bar1.address, len) }.ok()
                    });
                    match flash {
                        Some(regs) => Nvm::Flash {
                            regs,
                            is_spt: false,
                        },
                        None => Nvm::None,
                    }
                } else {
                    Nvm::None
                }
            }
        };

        let mut nic = Self {
            pci_address: device.address,
            info,
            layout: QueueLayout::for_family(info.family),
            mmio,
            nvm,
            dma_domain,
            mac: MacAddress::ZERO,
            filters: ReceiveFilters::UNICAST | ReceiveFilters::BROADCAST,
            state: NicState::Unreset,
        };

        nic.mmio.write32(REG_RCTL as u64, 0);
        nic.mmio.write32(REG_TCTL as u64, 0);
        nic.mask_interrupts();

        let ral_mac = nic.read_mac_from_ral();
        let mac = if ral_mac.is_valid_unicast() {
            ral_mac
        } else if let Some(nvm_mac) = nic.nvm.read_mac(&nic.mmio)
            && nvm_mac.is_valid_unicast()
        {
            nvm_mac
        } else {
            log::warn!(
                "{} ({}): no valid MAC in RAL0/RAH0 ({}) or NVM",
                info.name,
                device.address,
                ral_mac
            );
            return Err(NetError::DeviceError);
        };
        nic.mac = mac;

        log::info!(
            "Net: bound {} at PCI {} (MAC {}, stopped/lazy)",
            nic.info.name,
            nic.pci_address,
            nic.mac
        );

        Ok(nic)
    }

    fn start_queues(&mut self, force_mac_reset: bool) -> Result<(), NetError> {
        if matches!(self.state, NicState::Running(_)) {
            return Ok(());
        }

        let rx_ring_len = u32::try_from(RX_RING_BYTES).map_err(|_| NetError::DeviceError)?;
        let tx_ring_len = u32::try_from(TX_RING_BYTES).map_err(|_| NetError::DeviceError)?;
        let max_rx_len =
            u32::try_from(ETHERNET_MAX_FRAME_LEN + 4).map_err(|_| NetError::DeviceError)?;
        let needs_reset =
            force_mac_reset || matches!(self.state, NicState::Unreset | NicState::Quarantined(_));
        let prev_unreset = matches!(self.state, NicState::Unreset);
        let mut rings = match mem::replace(&mut self.state, NicState::Stopped) {
            NicState::Running(r) => {
                self.state = NicState::Running(r);
                return Ok(());
            }
            NicState::Quarantined(r) => {
                if !self.stop_hardware(None) {
                    self.state = NicState::Quarantined(r);
                    return Err(NetError::DeviceError);
                }
                r
            }
            NicState::Unreset | NicState::Stopped => {
                let alloc = (|| -> Result<ActiveRings, NetError> {
                    let rx_ring = DmaBuffer::allocate_in_domain(
                        RX_RING_BYTES,
                        DmaMask::bits64(),
                        self.dma_domain,
                    )?;
                    let rx_bufs = DmaBuffer::allocate_in_domain(
                        RX_BUFS_BYTES,
                        DmaMask::bits64(),
                        self.dma_domain,
                    )?;
                    let tx_ring = DmaBuffer::allocate_in_domain(
                        TX_RING_BYTES,
                        DmaMask::bits64(),
                        self.dma_domain,
                    )?;
                    let tx_bufs = DmaBuffer::allocate_in_domain(
                        TX_BUFS_BYTES,
                        DmaMask::bits64(),
                        self.dma_domain,
                    )?;

                    if (rx_ring.dma_address() & 0x7f) != 0 || (tx_ring.dma_address() & 0x7f) != 0 {
                        return Err(NetError::DeviceError);
                    }

                    Ok(ActiveRings {
                        rx_ring,
                        rx_bufs,
                        tx_ring,
                        tx_bufs,
                        modern: self.layout.modern,
                        rx_next: 0,
                        rx_dropping_fragment: false,
                        tx_head: 0,
                        tx_tail: 0,
                        tx_in_flight: 0,
                    })
                })();
                match alloc {
                    Ok(r) => r,
                    Err(err) => {
                        if prev_unreset {
                            self.state = NicState::Unreset;
                        }
                        return Err(err);
                    }
                }
            }
        };

        if needs_reset {
            if let Err(err) = self.reset_mac() {
                self.state = NicState::Unreset;
                return Err(err);
            }

            let mut ctrl_val = CTRL::FD::SET
                + CTRL::GIO_MASTER_DISABLE::CLEAR
                + CTRL::LRST::CLEAR
                + CTRL::SLU::SET
                + CTRL::VME::CLEAR
                + CTRL::ILOS::CLEAR
                + CTRL::FRCSPD::CLEAR
                + CTRL::FRCDPLX::CLEAR;
            if !self.layout.modern {
                ctrl_val += CTRL::ASDE::SET;
            }
            modify_reg(&self.mmio, REG_CTRL, ctrl_val);

            for i in 0..MTA_ENTRIES {
                self.mmio.write32((REG_MTA + i * 4) as u64, 0);
            }
        } else {
            // Re-enabling after stop() without MAC reset: ensure GIO master is enabled.
            modify_reg(
                &self.mmio,
                REG_CTRL,
                CTRL::GIO_MASTER_DISABLE::CLEAR + CTRL::SLU::SET,
            );
        }

        rings.rx_next = 0;
        rings.rx_dropping_fragment = false;
        rings.tx_head = 0;
        rings.tx_tail = 0;
        rings.tx_in_flight = 0;

        for i in 0..NUM_RX_DESC {
            rings.write_rx_desc_arm(i);
        }
        let tx_bufs_dma = rings.tx_bufs.dma_address();
        for i in 0..NUM_TX_DESC {
            let desc = LegacyTxDesc {
                buffer_addr: tx_bufs_dma + u64::from(i) * u64::from(PACKET_BUF_SIZE),
                length: 0,
                cso: 0,
                cmd: 0,
                status: TXD_STAT_DD,
                css: 0,
                special: 0,
            };
            rings.tx_ring.cells()[usize::from(i)].set(desc);
        }
        let (rx_ring_dma, tx_ring_dma) = (rings.rx_ring.dma_address(), rings.tx_ring.dma_address());
        barrier::mmio_write();

        let rxq = self.layout.rxq_base;
        let txq = self.layout.txq_base;
        let modern = self.layout.modern;

        let setup_result: Result<(), NetError> = (|| {
            if modern {
                self.wait_queue_enable(rxq + Q_DCTL, false)?;
                self.wait_queue_enable(txq + Q_DCTL, false)?;
            }

            pci::set_bus_master(self.pci_address, true).map_err(|_| NetError::DeviceError)?;

            let [rx_addr_low, rx_addr_high] = dma_address_words(rx_ring_dma);
            self.mmio.write32((rxq + Q_DBAL) as u64, rx_addr_low);
            self.mmio.write32((rxq + Q_DBAH) as u64, rx_addr_high);
            self.mmio.write32((rxq + Q_DLEN) as u64, rx_ring_len);
            self.mmio.write32((rxq + Q_DH) as u64, 0);
            self.mmio.write32((rxq + Q_DT) as u64, 0);

            if modern {
                self.mmio.write32(REG_RLPML as u64, max_rx_len);
                write_reg(
                    &self.mmio,
                    rxq + Q_SRRCTL,
                    SRRCTL::BSIZEPACKET.val(u32::from(PACKET_BUF_SIZE / 1024))
                        + SRRCTL::DESCTYPE::AdvOneBuf
                        + SRRCTL::DROP_EN::SET,
                );
            }

            let [tx_addr_low, tx_addr_high] = dma_address_words(tx_ring_dma);
            self.mmio.write32((txq + Q_DBAL) as u64, tx_addr_low);
            self.mmio.write32((txq + Q_DBAH) as u64, tx_addr_high);
            self.mmio.write32((txq + Q_DLEN) as u64, tx_ring_len);
            self.mmio.write32((txq + Q_DH) as u64, 0);
            self.mmio.write32((txq + Q_DT) as u64, 0);

            self.program_filters(true);
            write_reg(
                &self.mmio,
                REG_TCTL,
                TCTL::EN::SET + TCTL::PSP::SET + TCTL::CT.val(0x0f) + TCTL::COLD.val(0x40),
            );

            if modern {
                self.wait_queue_enable(rxq + Q_DCTL, true)?;
                self.wait_queue_enable(txq + Q_DCTL, true)?;
            }

            barrier::mmio_write();
            self.mmio
                .write32((rxq + Q_DT) as u64, u32::from(NUM_RX_DESC - 1));
            Ok(())
        })();

        if let Err(err) = setup_result {
            if !self.stop_hardware(None) {
                self.state = NicState::Quarantined(rings);
            }
            return Err(err);
        }

        self.state = NicState::Running(rings);

        if !self.is_link_up()
            && let Some(guard) = SwFlagGuard::acquire(&self.mmio, self.info.family, self.info.name)
        {
            guard.ensure_autoneg_started(self.info.phy_addr());
        }

        log::info!(
            "{} ({}): started (link={})",
            self.info.name,
            self.pci_address,
            if self.is_link_up() { "up" } else { "down" }
        );
        Ok(())
    }
}

impl NetDevice for IntelNic {
    fn mac_address(&self) -> MacAddress {
        self.mac
    }

    fn location(&self) -> NetDeviceLocation {
        NetDeviceLocation::Pci(self.pci_address)
    }

    fn model_name(&self) -> &'static str {
        self.info.name
    }

    fn is_link_up(&self) -> bool {
        read_reg::<STATUS::Register>(&self.mmio, REG_STATUS).is_set(STATUS::LU)
    }

    fn start(&mut self) -> Result<(), NetError> {
        self.start_queues(false)
    }

    fn stop(&mut self) -> Result<(), NetError> {
        let next_stopped = if self.info.family.has_pcie_gio() {
            NicState::Stopped
        } else {
            NicState::Unreset
        };
        match mem::replace(&mut self.state, next_stopped) {
            NicState::Unreset => {
                self.state = NicState::Unreset;
                Ok(())
            }
            NicState::Stopped => Ok(()),
            NicState::Quarantined(rings) => {
                if !self.stop_hardware(None) {
                    self.state = NicState::Quarantined(rings);
                    return Err(NetError::DeviceError);
                }
                self.state = NicState::Unreset;
                Ok(())
            }
            NicState::Running(rings) => {
                if self.stop_hardware(Some(&rings)) {
                    Ok(())
                } else {
                    self.state = NicState::Quarantined(rings);
                    Err(NetError::DeviceError)
                }
            }
        }
    }

    fn reset(&mut self) -> Result<(), NetError> {
        self.stop()?;
        self.start_queues(true)
    }

    fn set_receive_filters(&mut self, filters: ReceiveFilters) -> Result<(), NetError> {
        self.filters = filters;
        if matches!(self.state, NicState::Running(_)) {
            self.program_filters(true);
            barrier::mmio_write();
        }
        Ok(())
    }

    fn transmit(&mut self, frame: &[u8]) -> Result<(), NetError> {
        if !(ETHERNET_HEADER_LEN..=ETHERNET_MAX_FRAME_LEN).contains(&frame.len()) {
            return Err(NetError::InvalidParameter);
        }
        let txq = self.layout.txq_base;
        let rings = self.state.running_rings_mut().ok_or(NetError::NotStarted)?;
        rings.reap_completed_tx();

        if rings.tx_in_flight >= NUM_TX_DESC - 1 {
            return Err(NetError::NotReady);
        }

        let slot = rings.tx_tail;
        if !rings.is_tx_desc_done(slot) {
            return Err(NetError::NotReady);
        }

        let send_len = frame.len().max(ETHERNET_MIN_FRAME_LEN);
        let desc_len = u16::try_from(send_len).map_err(|_| NetError::InvalidParameter)?;
        let dst = rings.tx_buf_cpu_ptr(slot)?;
        // SAFETY: `tx_bufs` owns `PACKET_BUF_SIZE` bytes per slot and `send_len <= PACKET_BUF_SIZE`.
        unsafe {
            ptr::copy_nonoverlapping(frame.as_ptr(), dst, frame.len());
            if send_len > frame.len() {
                ptr::write_bytes(dst.add(frame.len()), 0, send_len - frame.len());
            }
        }

        let desc = LegacyTxDesc {
            buffer_addr: rings.tx_bufs.dma_address() + u64::from(slot) * u64::from(PACKET_BUF_SIZE),
            length: desc_len,
            cso: 0,
            cmd: TXD_CMD_EOP | TXD_CMD_IFCS | TXD_CMD_RS,
            status: 0,
            css: 0,
            special: 0,
        };
        // `slot` is exclusively owned by the CPU until `TDT` advances below.
        rings.tx_ring.cells()[usize::from(slot)].set(desc);

        rings.tx_tail = (slot + 1) % NUM_TX_DESC;
        rings.tx_in_flight += 1;

        barrier::mmio_write();
        self.mmio
            .write32((txq + Q_DT) as u64, u32::from(rings.tx_tail));
        Ok(())
    }

    fn receive(&mut self, buf: &mut [MaybeUninit<u8>]) -> Result<usize, NetError> {
        if !matches!(self.state, NicState::Running(_)) {
            return Err(NetError::NotStarted);
        }
        let (slot, len) = self.advance_rx_to_valid_frame().ok_or(NetError::NotReady)?;

        let rxq = self.layout.rxq_base;
        let rings = self.state.running_rings_mut().ok_or(NetError::NotStarted)?;

        if len > buf.len() {
            return Err(NetError::BufferTooSmall { required: len });
        }

        let src = rings.rx_buf_cpu_ptr(slot)?;
        // SAFETY: `len <= buf.len()` and `len <= ETHERNET_MAX_FRAME_LEN`, which is
        // less than `PACKET_BUF_SIZE`.
        unsafe { ptr::copy_nonoverlapping(src, buf.as_mut_ptr().cast::<u8>(), len) };

        rings.write_rx_desc_arm(slot);
        barrier::mmio_write();
        rings.rx_next = (slot + 1) % NUM_RX_DESC;
        self.mmio.write32((rxq + Q_DT) as u64, u32::from(slot));
        Ok(len)
    }

    fn has_rx_packet(&mut self) -> bool {
        matches!(self.state, NicState::Running(_)) && self.advance_rx_to_valid_frame().is_some()
    }
}

/// PCI driver entry point: probe a PCI Ethernet device for Intel support.
pub fn probe_pci(device: &PciDevice) -> bool {
    lookup_device(device.vendor_id, device.device_id).is_some()
}

/// PCI driver entry point: initialize a matched Intel Ethernet controller
/// in its lazy stopped state.
pub(crate) async fn init_controller(
    device: &PciDevice,
) -> Result<Box<dyn NetDevice + Send>, NetError> {
    IntelNic::probe_and_create(device).map(|nic| Box::new(nic) as Box<dyn NetDevice + Send>)
}
