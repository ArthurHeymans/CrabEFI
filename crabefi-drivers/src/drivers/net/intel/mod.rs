//! Unified polled Intel 1G PCIe Ethernet driver (`e1000`, `e1000e`, `igb`).
//!
//! Covers discrete copper Intel controllers found across QEMU and server/bench
//! hardware:
//! - Legacy / `e1000` / `e1000e`: 82540EM (QEMU `e1000`), 82574L (QEMU `e1000e`),
//!   82573L (ThinkPad X60)
//! - Modern `igb`: 82576 (QEMU `igb`), I210 copper (MJ11-EC1, Tyan S8030/S8040),
//!   I211 copper, I350 copper
//!
//! PCH-integrated GbE (I219/82567) and `igc` (I225/I226) are intentionally
//! omitted until their dedicated reset/SWFLAG/ULP and advanced-TX paths are
//! implemented and verified on hardware.

pub mod regs;

use alloc::boxed::Box;
use core::mem::{self, MaybeUninit};
use core::ptr;

use bitflags::bitflags;
use tock_registers::LocalRegisterCopy;

use crate::barrier;
use crate::dma::{DmaBuffer, DmaCoherency, DmaDomain, DmaMask};
use crate::drivers::mmio::MmioRegion;
use crate::drivers::net::{
    ETHERNET_HEADER_LEN, ETHERNET_MAX_FRAME_LEN, ETHERNET_MIN_FRAME_LEN, MacAddress, NetDevice,
    NetDeviceLocation, NetError, ReceiveFilters,
};
use crate::drivers::pci::{self, BarType, PciAddress, PciDevice};
use crate::time;

use regs::{
    ADV_RXD_ERR_RXE, AdvRxDescRead, AdvRxDescWb, CTRL, EECD, EERD_8254X, EERD_MODERN, LegacyRxDesc,
    LegacyTxDesc, MDIC, MTA_ENTRIES, Q_DBAH, Q_DBAL, Q_DCTL, Q_DH, Q_DLEN, Q_DT, Q_SRRCTL, QDCTL,
    RAH, RCTL, REG_CTRL, REG_EECD, REG_EERD, REG_ICR, REG_IMC, REG_MDIC, REG_MTA, REG_RAH0,
    REG_RAL0, REG_RCTL, REG_RLPML, REG_STATUS, REG_TCTL, RXD_STAT_DD, RXD_STAT_EOP,
    RXQ_BASE_LEGACY, RXQ_BASE_MODERN, SRRCTL, STATUS, TCTL, TXD_CMD_EOP, TXD_CMD_IFCS, TXD_CMD_RS,
    TXD_STAT_DD, TXQ_BASE_LEGACY, TXQ_BASE_MODERN,
};

/// Intel PCI Vendor ID.
pub const INTEL_VENDOR_ID: u16 = 0x8086;

/// Number of RX descriptors in the ring (32 * 2 KiB = 64 KiB RX buffer pool).
const NUM_RX_DESC: usize = 32;
/// Number of TX descriptors in the ring (16 * 2 KiB = 32 KiB TX buffer pool).
/// One slot is always reserved so `TDT` never wraps onto `TDH`.
const NUM_TX_DESC: usize = 16;
/// Fixed per-descriptor packet buffer size in bytes (matches RCTL BSIZE=2048 / SRRCTL=2).
const PACKET_BUF_SIZE: usize = 2048;

const RX_DESC_SIZE: usize = core::mem::size_of::<LegacyRxDesc>();
const TX_DESC_SIZE: usize = core::mem::size_of::<LegacyTxDesc>();
const RX_RING_BYTES: usize = NUM_RX_DESC * RX_DESC_SIZE;
const TX_RING_BYTES: usize = NUM_TX_DESC * TX_DESC_SIZE;
const RX_BUFS_BYTES: usize = NUM_RX_DESC * PACKET_BUF_SIZE;
const TX_BUFS_BYTES: usize = NUM_TX_DESC * PACKET_BUF_SIZE;

/// Minimum MMIO BAR0 size required for legacy (`e1000`/`e1000e`) registers.
const MIN_MMIO_LEGACY: usize = 0x8000;
/// Minimum MMIO BAR0 size required for modern (`igb`) queue registers (`0xE000+`).
const MIN_MMIO_MODERN: usize = 0x10000;

/// IEEE 802.3 Clause 22 MII register addresses.
const MII_BMCR: u32 = 0;
const MII_BMSR: u32 = 1;
/// BMCR: Full Duplex (0x0100) | Restart AN (0x0200) | Enable AN (0x1000).
const BMCR_AN_RESTART: u16 = 0x1300;
/// BMCR: Autonegotiation Enable (0x1000).
const BMCR_AN_ENABLE: u16 = 0x1000;
/// BMSR: Link Status (bit 2).
const BMSR_LINK_STATUS: u16 = 1 << 2;
/// BMSR: Autonegotiation Complete (bit 5).
const BMSR_AN_COMPLETE: u16 = 1 << 5;

bitflags! {
    /// Per-family hardware quirks for supported discrete copper Intel NICs.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct IntelQuirks: u32 {
        /// Uses `igb` queue bases (`0xC000`/`0xE000`), `SRRCTL` with
        /// `AdvOneBuf` RX descriptors, and `RXDCTL.ENABLE`/`TXDCTL.ENABLE`.
        const MODERN_QUEUES = 1 << 0;
        /// Uses 8254x `EERD` bit layout (`DONE=bit 4`, `ADDR=bits 15:8`).
        const EERD_8254X    = 1 << 1;
        /// Uses modern `EERD` bit layout (`DONE=bit 1`, `ADDR=bits 15:2`).
        const EERD_MODERN   = 1 << 2;
        /// Supports PCIe `CTRL.GIO_MASTER_DISABLE` / `STATUS.GIO_MASTER_EN`.
        const PCIE_GIO      = 1 << 3;
    }
}

/// Static table entry describing a supported Intel PCI Ethernet controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntelDeviceInfo {
    pub device_id: u16,
    pub name: &'static str,
    pub quirks: IntelQuirks,
}

/// Supported discrete copper Intel 1G Ethernet PCI device IDs.
pub const SUPPORTED_DEVICES: &[IntelDeviceInfo] = &[
    // QEMU / discrete e1000 & e1000e
    IntelDeviceInfo {
        device_id: 0x100e,
        name: "Intel 82540EM (e1000)",
        quirks: IntelQuirks::EERD_8254X,
    },
    IntelDeviceInfo {
        device_id: 0x10d3,
        name: "Intel 82574L (e1000e)",
        quirks: IntelQuirks::EERD_MODERN.union(IntelQuirks::PCIE_GIO),
    },
    IntelDeviceInfo {
        device_id: 0x109a,
        name: "Intel 82573L (e1000e)",
        quirks: IntelQuirks::EERD_MODERN.union(IntelQuirks::PCIE_GIO),
    },
    // igb copper: 82576 (QEMU igb), I350, I210, I211
    IntelDeviceInfo {
        device_id: 0x10c9,
        name: "Intel 82576 (igb)",
        quirks: IntelQuirks::MODERN_QUEUES
            .union(IntelQuirks::EERD_MODERN)
            .union(IntelQuirks::PCIE_GIO),
    },
    IntelDeviceInfo {
        device_id: 0x1521,
        name: "Intel I350 Copper (igb)",
        quirks: IntelQuirks::MODERN_QUEUES
            .union(IntelQuirks::EERD_MODERN)
            .union(IntelQuirks::PCIE_GIO),
    },
    IntelDeviceInfo {
        device_id: 0x1533,
        name: "Intel I210 Copper (igb)",
        quirks: IntelQuirks::MODERN_QUEUES
            .union(IntelQuirks::EERD_MODERN)
            .union(IntelQuirks::PCIE_GIO),
    },
    IntelDeviceInfo {
        device_id: 0x157b,
        name: "Intel I210 Flashless Copper (igb)",
        quirks: IntelQuirks::MODERN_QUEUES.union(IntelQuirks::PCIE_GIO),
    },
    IntelDeviceInfo {
        device_id: 0x1539,
        name: "Intel I211 Copper (igb)",
        quirks: IntelQuirks::MODERN_QUEUES.union(IntelQuirks::PCIE_GIO),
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

/// Active DMA ring allocations owned by a started [`IntelNic`].
struct ActiveRings {
    rx_ring: DmaBuffer,
    rx_bufs: DmaBuffer,
    tx_ring: DmaBuffer,
    tx_bufs: DmaBuffer,
    rx_next: usize,
    /// Set while discarding a multi-descriptor (non-EOP) RX frame so its
    /// trailing EOP descriptor is not delivered as a fresh packet.
    rx_dropping_fragment: bool,
    tx_head: usize,
    tx_tail: usize,
    tx_in_flight: usize,
}

impl ActiveRings {
    fn reap_completed_tx(&mut self) {
        while self.tx_in_flight > 0 && self.is_tx_desc_done(self.tx_head) {
            self.tx_head = (self.tx_head + 1) % NUM_TX_DESC;
            self.tx_in_flight -= 1;
        }
    }
    fn rx_desc_ptr<T>(&self, slot: usize) -> *mut T {
        debug_assert!(slot < NUM_RX_DESC);
        debug_assert_eq!(core::mem::size_of::<T>(), RX_DESC_SIZE);
        (self.rx_ring.cpu_address() as usize + slot * RX_DESC_SIZE) as *mut T
    }

    fn tx_desc_ptr(&self, slot: usize) -> *mut LegacyTxDesc {
        debug_assert!(slot < NUM_TX_DESC);
        (self.tx_ring.cpu_address() as usize + slot * TX_DESC_SIZE) as *mut LegacyTxDesc
    }

    fn rx_buf_cpu_ptr(&self, slot: usize) -> *const u8 {
        debug_assert!(slot < NUM_RX_DESC);
        (self.rx_bufs.cpu_address() as usize + slot * PACKET_BUF_SIZE) as *const u8
    }

    fn tx_buf_cpu_ptr(&self, slot: usize) -> *mut u8 {
        debug_assert!(slot < NUM_TX_DESC);
        (self.tx_bufs.cpu_address() as usize + slot * PACKET_BUF_SIZE) as *mut u8
    }

    fn write_rx_desc_arm(&self, slot: usize, modern: bool) {
        let buf_dma = self.rx_bufs.dma_address() + (slot * PACKET_BUF_SIZE) as u64;
        if modern {
            let desc = AdvRxDescRead {
                pkt_addr: buf_dma,
                hdr_addr: 0,
            };
            // SAFETY: `rx_ring` owns `NUM_RX_DESC` 16-byte aligned slots.
            unsafe { ptr::write_volatile(self.rx_desc_ptr::<AdvRxDescRead>(slot), desc) };
        } else {
            let desc = LegacyRxDesc {
                buffer_addr: buf_dma,
                length: 0,
                checksum: 0,
                status: 0,
                errors: 0,
                special: 0,
            };
            // SAFETY: `rx_ring` owns `NUM_RX_DESC` 16-byte aligned slots.
            unsafe { ptr::write_volatile(self.rx_desc_ptr::<LegacyRxDesc>(slot), desc) };
        }
    }

    /// Read the completion status of RX descriptor `slot` using volatile loads
    /// and a DMA acquire barrier before reading write-back fields.
    ///
    /// Returns `None` if `DD` is not set yet, or `Some((eop, has_err, len))`.
    fn poll_rx_desc(&self, slot: usize, modern: bool) -> Option<(bool, bool, usize)> {
        if modern {
            let p = self.rx_desc_ptr::<AdvRxDescWb>(slot);
            // SAFETY: reading the status_error field atomically via volatile load.
            let status_error = unsafe { ptr::read_volatile(ptr::addr_of!((*p).status_error)) };
            if (status_error & u32::from(RXD_STAT_DD)) == 0 {
                return None;
            }
            barrier::dma_read();
            let length = unsafe { ptr::read_volatile(ptr::addr_of!((*p).length)) };
            let eop = (status_error & u32::from(RXD_STAT_EOP)) != 0;
            let has_err = (status_error & ADV_RXD_ERR_RXE) != 0;
            Some((eop, has_err, usize::from(length)))
        } else {
            let p = self.rx_desc_ptr::<LegacyRxDesc>(slot);
            // SAFETY: reading the status byte via volatile load before payload fields.
            let status = unsafe { ptr::read_volatile(ptr::addr_of!((*p).status)) };
            if (status & RXD_STAT_DD) == 0 {
                return None;
            }
            barrier::dma_read();
            let length = unsafe { ptr::read_volatile(ptr::addr_of!((*p).length)) };
            let errors = unsafe { ptr::read_volatile(ptr::addr_of!((*p).errors)) };
            let eop = (status & RXD_STAT_EOP) != 0;
            Some((eop, errors != 0, usize::from(length)))
        }
    }

    fn is_tx_desc_done(&self, slot: usize) -> bool {
        let p = self.tx_desc_ptr(slot);
        // SAFETY: `tx_ring` owns `NUM_TX_DESC` 16-byte aligned descriptors.
        let status = unsafe { ptr::read_volatile(ptr::addr_of!((*p).status)) };
        if (status & TXD_STAT_DD) != 0 {
            barrier::dma_read();
            true
        } else {
            false
        }
    }
}

enum NicState {
    Stopped,
    Running(ActiveRings),
    /// DMA rings retained because hardware quiescence could not be verified.
    Quarantined(ActiveRings),
}

impl NicState {
    fn running_rings_mut(&mut self) -> Option<&mut ActiveRings> {
        match self {
            Self::Running(rings) => Some(rings),
            Self::Stopped | Self::Quarantined(_) => None,
        }
    }
}

/// Polled Intel 1G Ethernet controller instance.
pub struct IntelNic {
    pci_address: PciAddress,
    info: IntelDeviceInfo,
    mmio: MmioRegion,
    dma_domain: DmaDomain,
    mac: MacAddress,
    filters: ReceiveFilters,
    /// Whether the MAC has already been reset at least once; preserved across
    /// `stop()` -> `start()` so retries do not flap the PHY link.
    mac_initialized: bool,
    state: NicState,
}

impl Drop for IntelNic {
    fn drop(&mut self) {
        match mem::replace(&mut self.state, NicState::Stopped) {
            NicState::Stopped => {}
            NicState::Running(rings) | NicState::Quarantined(rings) => {
                if !self.stop_hardware() {
                    // Keep DMA ring pages leaked rather than freeing them while
                    // hardware may still be performing DMA.
                    mem::forget(rings);
                }
            }
        }
    }
}

impl IntelNic {
    const fn rxq_base(&self) -> usize {
        if self.info.quirks.contains(IntelQuirks::MODERN_QUEUES) {
            RXQ_BASE_MODERN
        } else {
            RXQ_BASE_LEGACY
        }
    }

    const fn txq_base(&self) -> usize {
        if self.info.quirks.contains(IntelQuirks::MODERN_QUEUES) {
            TXQ_BASE_MODERN
        } else {
            TXQ_BASE_LEGACY
        }
    }

    fn read32(&self, offset: usize) -> u32 {
        self.mmio.read32(offset as u64)
    }

    fn write32(&self, offset: usize, value: u32) {
        self.mmio.write32(offset as u64, value);
    }

    fn mask_interrupts(&self) {
        self.write32(REG_IMC, u32::MAX);
        let _ = self.read32(REG_ICR);
    }

    fn mdic_read(&self, reg: u32) -> Option<u16> {
        let mut mdic = LocalRegisterCopy::<u32, MDIC::Register>::new(0);
        mdic.modify(MDIC::REGADD.val(reg) + MDIC::PHYADD.val(1) + MDIC::OP::Read);
        self.write32(REG_MDIC, mdic.get());
        let deadline = time::Timeout::from_ms(10);
        while !deadline.is_expired() {
            let cur = LocalRegisterCopy::<u32, MDIC::Register>::new(self.read32(REG_MDIC));
            if cur.is_set(MDIC::E) {
                return None;
            }
            if cur.is_set(MDIC::R) {
                return Some(cur.read(MDIC::DATA) as u16);
            }
            time::delay_us(50);
        }
        None
    }

    fn mdic_write(&self, reg: u32, data: u16) -> bool {
        let mut mdic = LocalRegisterCopy::<u32, MDIC::Register>::new(0);
        mdic.modify(
            MDIC::DATA.val(u32::from(data))
                + MDIC::REGADD.val(reg)
                + MDIC::PHYADD.val(1)
                + MDIC::OP::Write,
        );
        self.write32(REG_MDIC, mdic.get());
        let deadline = time::Timeout::from_ms(10);
        while !deadline.is_expired() {
            let cur = LocalRegisterCopy::<u32, MDIC::Register>::new(self.read32(REG_MDIC));
            if cur.is_set(MDIC::E) {
                return false;
            }
            if cur.is_set(MDIC::R) {
                return true;
            }
            time::delay_us(50);
        }
        false
    }

    /// Kick Clause 22 PHY autonegotiation once if link is down and autoneg is
    /// not already in progress (non-blocking).
    fn ensure_phy_autoneg_started(&self) {
        if self.is_link_up() {
            return;
        }
        let (Some(bmcr), Some(bmsr)) = (self.mdic_read(MII_BMCR), self.mdic_read(MII_BMSR)) else {
            return;
        };
        let an_enabled = (bmcr & BMCR_AN_ENABLE) != 0;
        let an_done = (bmsr & BMSR_AN_COMPLETE) != 0;
        let link_up = (bmsr & BMSR_LINK_STATUS) != 0;
        // If autoneg is enabled and still running, don't restart it.
        if an_enabled && !an_done && !link_up {
            return;
        }
        let _ = self.mdic_write(MII_BMCR, BMCR_AN_RESTART);
    }

    fn read_mac_from_ral(&self) -> MacAddress {
        let ral = self.read32(REG_RAL0);
        let rah = self.read32(REG_RAH0);
        MacAddress([
            (ral & 0xff) as u8,
            ((ral >> 8) & 0xff) as u8,
            ((ral >> 16) & 0xff) as u8,
            ((ral >> 24) & 0xff) as u8,
            (rah & 0xff) as u8,
            ((rah >> 8) & 0xff) as u8,
        ])
    }

    fn write_mac_to_ral(&self, mac: MacAddress, valid: bool) {
        let b = mac.as_bytes();
        let ral = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let mut rah = LocalRegisterCopy::<u32, RAH::Register>::new(0);
        rah.modify(RAH::RAH.val(u32::from(u16::from_le_bytes([b[4], b[5]]))));
        if valid {
            rah.modify(RAH::AV::SET);
        }
        self.write32(REG_RAL0, ral);
        self.write32(REG_RAH0, rah.get());
    }

    fn read_eeprom_word(&self, word_addr: u16) -> Option<u16> {
        if self.info.quirks.contains(IntelQuirks::EERD_8254X) {
            let mut cmd = LocalRegisterCopy::<u32, EERD_8254X::Register>::new(0);
            cmd.modify(EERD_8254X::ADDR.val(u32::from(word_addr)) + EERD_8254X::START::SET);
            self.write32(REG_EERD, cmd.get());
            for _ in 0..10_000 {
                let val =
                    LocalRegisterCopy::<u32, EERD_8254X::Register>::new(self.read32(REG_EERD));
                if val.is_set(EERD_8254X::DONE) {
                    return Some(val.read(EERD_8254X::DATA) as u16);
                }
                time::delay_us(1);
            }
            None
        } else if self.info.quirks.contains(IntelQuirks::EERD_MODERN) {
            let mut cmd = LocalRegisterCopy::<u32, EERD_MODERN::Register>::new(0);
            cmd.modify(EERD_MODERN::ADDR.val(u32::from(word_addr)) + EERD_MODERN::START::SET);
            self.write32(REG_EERD, cmd.get());
            for _ in 0..10_000 {
                let val =
                    LocalRegisterCopy::<u32, EERD_MODERN::Register>::new(self.read32(REG_EERD));
                if val.is_set(EERD_MODERN::DONE) {
                    return Some(val.read(EERD_MODERN::DATA) as u16);
                }
                time::delay_us(1);
            }
            None
        } else {
            None
        }
    }

    fn read_mac_from_eeprom(&self) -> Option<MacAddress> {
        let w0 = self.read_eeprom_word(0)?;
        let w1 = self.read_eeprom_word(1)?;
        let w2 = self.read_eeprom_word(2)?;
        let b0 = w0.to_le_bytes();
        let b1 = w1.to_le_bytes();
        let b2 = w2.to_le_bytes();
        Some(MacAddress([b0[0], b0[1], b1[0], b1[1], b2[0], b2[1]]))
    }

    /// Halt PCIe bus-master transactions via `CTRL.GIO_MASTER_DISABLE` and wait
    /// for `STATUS.GIO_MASTER_EN` to clear.
    fn disable_pcie_master(&self) -> bool {
        if !self.info.quirks.contains(IntelQuirks::PCIE_GIO) {
            return true;
        }
        let mut ctrl = LocalRegisterCopy::<u32, CTRL::Register>::new(self.read32(REG_CTRL));
        ctrl.modify(CTRL::GIO_MASTER_DISABLE::SET);
        self.write32(REG_CTRL, ctrl.get());
        barrier::mmio_write();

        let deadline = time::Timeout::from_ms(50);
        while !deadline.is_expired() {
            let status = LocalRegisterCopy::<u32, STATUS::Register>::new(self.read32(REG_STATUS));
            if !status.is_set(STATUS::GIO_MASTER_EN) {
                return true;
            }
            time::delay_us(100);
        }
        log::warn!("{}: GIO_MASTER_DISABLE timed out", self.info.name);
        false
    }

    fn reset_mac(&self) -> Result<(), NetError> {
        // Stop RX/TX and drain PCIe master DMA before issuing MAC reset.
        self.write32(REG_RCTL, 0);
        self.write32(REG_TCTL, 0);
        self.mask_interrupts();
        barrier::mmio_write();
        if !self.disable_pcie_master() {
            return Err(NetError::DeviceError);
        }

        let mut ctrl = LocalRegisterCopy::<u32, CTRL::Register>::new(self.read32(REG_CTRL));
        ctrl.modify(CTRL::RST::SET);
        self.write32(REG_CTRL, ctrl.get());
        barrier::mmio_write();

        // Wait up to 50 ms for CTRL.RST to self-clear.
        let deadline = time::Timeout::from_ms(50);
        let mut cleared = false;
        while !deadline.is_expired() {
            let cur = LocalRegisterCopy::<u32, CTRL::Register>::new(self.read32(REG_CTRL));
            if !cur.is_set(CTRL::RST) {
                cleared = true;
                break;
            }
            time::delay_us(100);
        }
        if !cleared {
            log::warn!("{}: MAC reset timed out", self.info.name);
            return Err(NetError::DeviceError);
        }

        // Wait for hardware NVM auto-read to complete on PCIe parts (82540EM has
        // no EECD.AUTO_RD bit, so skip the 20 ms wait there).
        if self.info.quirks.contains(IntelQuirks::PCIE_GIO) {
            let auto_rd_deadline = time::Timeout::from_ms(20);
            let mut auto_rd_done = false;
            while !auto_rd_deadline.is_expired() {
                let eecd = LocalRegisterCopy::<u32, EECD::Register>::new(self.read32(REG_EECD));
                if eecd.is_set(EECD::AUTO_RD) {
                    auto_rd_done = true;
                    break;
                }
                time::delay_us(100);
            }
            if !auto_rd_done {
                log::warn!(
                    "{}: NVM auto-read timed out after MAC reset",
                    self.info.name
                );
                return Err(NetError::DeviceError);
            }
        }

        self.mask_interrupts();
        Ok(())
    }

    fn program_filters(&self, rx_enable: bool) {
        let accept_unicast = self.filters.contains(ReceiveFilters::UNICAST)
            || self.filters.contains(ReceiveFilters::PROMISCUOUS);
        self.write_mac_to_ral(self.mac, accept_unicast);

        let mut rctl = LocalRegisterCopy::<u32, RCTL::Register>::new(0);
        rctl.modify(RCTL::BSIZE::Bytes2048 + RCTL::SECRC::SET);
        if rx_enable {
            rctl.modify(RCTL::EN::SET);
        }
        if self.filters.contains(ReceiveFilters::BROADCAST)
            || self.filters.contains(ReceiveFilters::PROMISCUOUS)
        {
            rctl.modify(RCTL::BAM::SET);
        }
        if self.filters.contains(ReceiveFilters::PROMISCUOUS) {
            rctl.modify(RCTL::UPE::SET + RCTL::MPE::SET);
        }
        if self.filters.contains(ReceiveFilters::PROMISCUOUS_MULTICAST) {
            rctl.modify(RCTL::MPE::SET);
        }
        self.write32(REG_RCTL, rctl.get());
    }

    fn wait_queue_enable(&self, dctl_offset: usize, want_enabled: bool) -> Result<(), NetError> {
        let mut dctl = LocalRegisterCopy::<u32, QDCTL::Register>::new(self.read32(dctl_offset));
        if want_enabled {
            dctl.modify(QDCTL::ENABLE::SET);
        } else {
            dctl.modify(QDCTL::ENABLE::CLEAR);
        }
        self.write32(dctl_offset, dctl.get());
        barrier::mmio_write();

        let deadline = time::Timeout::from_ms(50);
        while !deadline.is_expired() {
            let cur = LocalRegisterCopy::<u32, QDCTL::Register>::new(self.read32(dctl_offset));
            if cur.is_set(QDCTL::ENABLE) == want_enabled {
                return Ok(());
            }
            time::delay_us(100);
        }

        log::warn!(
            "{}: queue DCTL@{:#x} enable={} timed out",
            self.info.name,
            dctl_offset,
            want_enabled
        );
        Err(NetError::DeviceError)
    }

    /// Stop RX/TX queues and isolate DMA. Returns `true` only if DMA quiesce
    /// was verified (so releasing ring memory is safe).
    fn stop_hardware(&mut self) -> bool {
        self.write32(REG_RCTL, 0);
        self.write32(REG_TCTL, 0);
        barrier::mmio_write();

        let mut quiet = true;
        if self.info.quirks.contains(IntelQuirks::MODERN_QUEUES) {
            quiet &= self
                .wait_queue_enable(self.rxq_base() + Q_DCTL, false)
                .is_ok();
            quiet &= self
                .wait_queue_enable(self.txq_base() + Q_DCTL, false)
                .is_ok();
        }
        if self.info.quirks.contains(IntelQuirks::PCIE_GIO) {
            quiet &= self.disable_pcie_master();
        } else {
            // Non-PCIe parts (82540EM) have no GIO_MASTER_DISABLE: flush RX/TX
            // disables, wait briefly for in-flight DMA to drain, and reset MAC.
            let _ = self.read32(REG_STATUS);
            time::delay_ms(10);
            self.mac_initialized = false;
            quiet &= self.reset_mac().is_ok();
        }
        if pci::set_bus_master(self.pci_address, false).is_err() {
            quiet = false;
        }
        self.mask_interrupts();
        barrier::mmio_write();
        quiet
    }

    /// Advance past any leading error or multi-descriptor fragment entries so
    /// the head of the RX ring is either empty or a deliverable frame.
    fn advance_rx_to_valid_frame(&mut self) -> bool {
        let rxq = self.rxq_base();
        let modern = self.info.quirks.contains(IntelQuirks::MODERN_QUEUES);
        let Some(rings) = self.state.running_rings_mut() else {
            return false;
        };

        for _ in 0..NUM_RX_DESC {
            let slot = rings.rx_next;
            let Some((eop, has_err, frame_len)) = rings.poll_rx_desc(slot, modern) else {
                return false;
            };

            let drop_this = if rings.rx_dropping_fragment {
                if eop {
                    rings.rx_dropping_fragment = false;
                }
                true
            } else if !eop {
                rings.rx_dropping_fragment = true;
                true
            } else {
                has_err || !(ETHERNET_HEADER_LEN..=ETHERNET_MAX_FRAME_LEN).contains(&frame_len)
            };

            if !drop_this {
                return true;
            }

            rings.write_rx_desc_arm(slot, modern);
            barrier::mmio_write();
            rings.rx_next = (slot + 1) % NUM_RX_DESC;
            self.mmio.write32((rxq + Q_DT) as u64, slot as u32);
        }
        false
    }

    /// Probe and construct a stopped [`IntelNic`] from a discovered PCI device.
    ///
    /// Enables only PCI memory-space decode (NOT bus mastering), ensures RX/TX
    /// and interrupts are disabled, and reads the permanent MAC address.
    pub fn probe_and_create(device: &PciDevice) -> Result<Self, NetError> {
        let info =
            lookup_device(device.vendor_id, device.device_id).ok_or(NetError::Unsupported)?;

        let bar = &device.bars[0];
        let min_mmio = if info.quirks.contains(IntelQuirks::MODERN_QUEUES) {
            MIN_MMIO_MODERN
        } else {
            MIN_MMIO_LEGACY
        };
        if !matches!(bar.bar_type, BarType::Memory32 | BarType::Memory64)
            || bar.address == 0
            || (bar.size != 0 && (bar.size as usize) < min_mmio)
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
            bar.size as usize
        };

        let dma_domain = pci::dma_domain(device.address).ok_or(NetError::DeviceError)?;
        if dma_domain.coherency == DmaCoherency::NonCoherent {
            log::warn!(
                "IntelNet {}: skipping non-coherent DMA domain (uncached rings not yet supported)",
                device.address
            );
            return Err(NetError::Unsupported);
        }

        // Enable memory decode while explicitly keeping Bus Master Enable clear.
        pci::enable_memory_without_bus_master(device.address).map_err(|e| {
            log::warn!("IntelNet {}: PCI config failed: {:?}", device.address, e);
            NetError::DeviceError
        })?;

        // SAFETY: PCI BAR0 was validated above as a non-null memory BAR at least
        // `min_mmio` bytes wide in the platform's mapped PCI MMIO space.
        let mmio = unsafe { MmioRegion::try_new(bar.address, mmio_size) }
            .map_err(|_| NetError::DeviceError)?;

        let mut nic = Self {
            pci_address: device.address,
            info,
            mmio,
            dma_domain,
            mac: MacAddress::ZERO,
            filters: ReceiveFilters::UNICAST | ReceiveFilters::BROADCAST,
            mac_initialized: false,
            state: NicState::Stopped,
        };

        // Ensure inherited RX/TX engines and interrupts are stopped.
        nic.write32(REG_RCTL, 0);
        nic.write32(REG_TCTL, 0);
        nic.mask_interrupts();

        // Prefer RAL0/RAH0 (pre-loaded by hardware/NVM/QEMU); fall back to EERD.
        let ral_mac = nic.read_mac_from_ral();
        let mac = if ral_mac.is_valid_unicast() {
            ral_mac
        } else if let Some(eep_mac) = nic.read_mac_from_eeprom()
            && eep_mac.is_valid_unicast()
        {
            eep_mac
        } else {
            log::warn!(
                "{} ({}): no valid MAC in RAL0/RAH0 ({}) or EEPROM",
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

        let modern = self.info.quirks.contains(IntelQuirks::MODERN_QUEUES);

        // Allocate DMA rings (or reuse quarantined rings after re-verifying
        // hardware quiescence).
        let mut rings = match mem::replace(&mut self.state, NicState::Stopped) {
            NicState::Running(r) => {
                self.state = NicState::Running(r);
                return Ok(());
            }
            NicState::Quarantined(r) => {
                if !self.stop_hardware() {
                    self.state = NicState::Quarantined(r);
                    return Err(NetError::DeviceError);
                }
                r
            }
            NicState::Stopped => {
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

                // Intel descriptor rings require 128-byte aligned DMA base addresses
                // on I210/igb (bits 6:0 ignored) and 16-byte on legacy parts.
                if (rx_ring.dma_address() & 0x7f) != 0 || (tx_ring.dma_address() & 0x7f) != 0 {
                    return Err(NetError::DeviceError);
                }

                ActiveRings {
                    rx_ring,
                    rx_bufs,
                    tx_ring,
                    tx_bufs,
                    rx_next: 0,
                    rx_dropping_fragment: false,
                    tx_head: 0,
                    tx_tail: 0,
                    tx_in_flight: 0,
                }
            }
        };

        if force_mac_reset || !self.mac_initialized {
            self.reset_mac()?;
            self.mac_initialized = true;

            // Set Link Up + Full Duplex, clear Link Reset, GIO disable, VLAN/force bits.
            let mut ctrl = LocalRegisterCopy::<u32, CTRL::Register>::new(self.read32(REG_CTRL));
            ctrl.modify(
                CTRL::FD::SET
                    + CTRL::GIO_MASTER_DISABLE::CLEAR
                    + CTRL::LRST::CLEAR
                    + CTRL::SLU::SET
                    + CTRL::VME::CLEAR
                    + CTRL::ILOS::CLEAR
                    + CTRL::FRCSPD::CLEAR
                    + CTRL::FRCDPLX::CLEAR,
            );
            if !modern {
                ctrl.modify(CTRL::ASDE::SET);
            }
            self.write32(REG_CTRL, ctrl.get());

            for i in 0..MTA_ENTRIES {
                self.write32(REG_MTA + i * 4, 0);
            }
        } else {
            // Re-enabling after stop() without MAC reset: ensure GIO master is enabled.
            let mut ctrl = LocalRegisterCopy::<u32, CTRL::Register>::new(self.read32(REG_CTRL));
            ctrl.modify(CTRL::GIO_MASTER_DISABLE::CLEAR + CTRL::SLU::SET);
            self.write32(REG_CTRL, ctrl.get());
        }

        // Initialize descriptor rings before touching hardware queue registers.
        rings.rx_next = 0;
        rings.rx_dropping_fragment = false;
        rings.tx_head = 0;
        rings.tx_tail = 0;
        rings.tx_in_flight = 0;

        for i in 0..NUM_RX_DESC {
            rings.write_rx_desc_arm(i, modern);
        }
        let tx_bufs_dma = rings.tx_bufs.dma_address();
        for i in 0..NUM_TX_DESC {
            let desc = LegacyTxDesc {
                buffer_addr: tx_bufs_dma + (i * PACKET_BUF_SIZE) as u64,
                length: 0,
                cso: 0,
                cmd: 0,
                status: TXD_STAT_DD,
                css: 0,
                special: 0,
            };
            // SAFETY: `tx_ring` owns `NUM_TX_DESC` 16-byte aligned slots.
            unsafe { ptr::write_volatile(rings.tx_desc_ptr(i), desc) };
        }
        let (rx_ring_dma, tx_ring_dma) = (rings.rx_ring.dma_address(), rings.tx_ring.dma_address());
        barrier::mmio_write();

        // Program and enable queues with rollback on any error so DMA can never
        // outlive its allocations.
        let rxq = self.rxq_base();
        let txq = self.txq_base();

        let setup_result: Result<(), NetError> = (|| {
            if modern {
                // Disable queues before reprogramming ring base/length/head/tail.
                self.wait_queue_enable(rxq + Q_DCTL, false)?;
                self.wait_queue_enable(txq + Q_DCTL, false)?;
            }

            // Enable PCI bus mastering now that descriptors are safely initialized.
            pci::set_bus_master(self.pci_address, true).map_err(|_| NetError::DeviceError)?;

            // Program RX ring registers.
            self.write32(rxq + Q_DBAL, rx_ring_dma as u32);
            self.write32(rxq + Q_DBAH, (rx_ring_dma >> 32) as u32);
            self.write32(rxq + Q_DLEN, RX_RING_BYTES as u32);
            self.write32(rxq + Q_DH, 0);
            self.write32(rxq + Q_DT, 0);

            if modern {
                self.write32(REG_RLPML, (ETHERNET_MAX_FRAME_LEN + 4) as u32);
                let mut srrctl = LocalRegisterCopy::<u32, SRRCTL::Register>::new(0);
                srrctl.modify(
                    SRRCTL::BSIZEPACKET.val((PACKET_BUF_SIZE / 1024) as u32)
                        + SRRCTL::DESCTYPE::AdvOneBuf
                        + SRRCTL::DROP_EN::SET,
                );
                self.write32(rxq + Q_SRRCTL, srrctl.get());
            }

            // Program TX ring registers before enabling RX/TX.
            self.write32(txq + Q_DBAL, tx_ring_dma as u32);
            self.write32(txq + Q_DBAH, (tx_ring_dma >> 32) as u32);
            self.write32(txq + Q_DLEN, TX_RING_BYTES as u32);
            self.write32(txq + Q_DH, 0);
            self.write32(txq + Q_DT, 0);

            // Enable RX and TX engines.
            self.program_filters(true);
            let mut tctl = LocalRegisterCopy::<u32, TCTL::Register>::new(0);
            tctl.modify(TCTL::EN::SET + TCTL::PSP::SET + TCTL::CT.val(0x0f) + TCTL::COLD.val(0x40));
            self.write32(REG_TCTL, tctl.get());

            if modern {
                self.wait_queue_enable(rxq + Q_DCTL, true)?;
                self.wait_queue_enable(txq + Q_DCTL, true)?;
            }

            // Publish RX descriptors only after both RX and TX queues succeeded.
            barrier::mmio_write();
            self.write32(rxq + Q_DT, (NUM_RX_DESC - 1) as u32);
            Ok(())
        })();

        if let Err(err) = setup_result {
            if !self.stop_hardware() {
                self.state = NicState::Quarantined(rings);
            }
            return Err(err);
        }

        self.state = NicState::Running(rings);

        // Kick PHY autonegotiation non-blockingly if link is currently down.
        self.ensure_phy_autoneg_started();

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
        let status = LocalRegisterCopy::<u32, STATUS::Register>::new(self.read32(REG_STATUS));
        status.is_set(STATUS::LU)
    }

    fn start(&mut self) -> Result<(), NetError> {
        self.start_queues(false)
    }

    fn stop(&mut self) -> Result<(), NetError> {
        match mem::replace(&mut self.state, NicState::Stopped) {
            NicState::Stopped => Ok(()),
            NicState::Running(rings) | NicState::Quarantined(rings) => {
                if self.stop_hardware() {
                    Ok(())
                } else {
                    // Keep rings alive so hardware can never DMA into freed pages.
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
        let txq = self.txq_base();
        let rings = self.state.running_rings_mut().ok_or(NetError::NotStarted)?;
        rings.reap_completed_tx();

        // Reserve one ring slot so `TDT` never wraps onto `TDH` (which hardware
        // interprets as an empty ring).
        if rings.tx_in_flight >= NUM_TX_DESC - 1 {
            return Err(NetError::NotReady);
        }

        let slot = rings.tx_tail;
        if !rings.is_tx_desc_done(slot) {
            return Err(NetError::NotReady);
        }

        let send_len = frame.len().max(ETHERNET_MIN_FRAME_LEN);
        let dst = rings.tx_buf_cpu_ptr(slot);
        // SAFETY: `tx_bufs` owns `PACKET_BUF_SIZE` bytes per slot and `send_len <= PACKET_BUF_SIZE`.
        unsafe {
            ptr::copy_nonoverlapping(frame.as_ptr(), dst, frame.len());
            if send_len > frame.len() {
                ptr::write_bytes(dst.add(frame.len()), 0, send_len - frame.len());
            }
        }

        let desc = LegacyTxDesc {
            buffer_addr: rings.tx_bufs.dma_address() + (slot * PACKET_BUF_SIZE) as u64,
            length: send_len as u16,
            cso: 0,
            cmd: TXD_CMD_EOP | TXD_CMD_IFCS | TXD_CMD_RS,
            status: 0,
            css: 0,
            special: 0,
        };
        // SAFETY: `slot` is exclusively owned by CPU until `TDT` advances below.
        unsafe { ptr::write_volatile(rings.tx_desc_ptr(slot), desc) };

        rings.tx_tail = (slot + 1) % NUM_TX_DESC;
        rings.tx_in_flight += 1;

        barrier::mmio_write();
        self.mmio.write32((txq + Q_DT) as u64, rings.tx_tail as u32);
        Ok(())
    }

    fn receive(&mut self, buf: &mut [MaybeUninit<u8>]) -> Result<usize, NetError> {
        if !matches!(self.state, NicState::Running(_)) {
            return Err(NetError::NotStarted);
        }
        if !self.advance_rx_to_valid_frame() {
            return Err(NetError::NotReady);
        }

        let rxq = self.rxq_base();
        let modern = self.info.quirks.contains(IntelQuirks::MODERN_QUEUES);
        let rings = self.state.running_rings_mut().ok_or(NetError::NotStarted)?;
        let slot = rings.rx_next;
        let (_, _, frame_len) = rings.poll_rx_desc(slot, modern).ok_or(NetError::NotReady)?;

        if frame_len > buf.len() {
            // Leave descriptor intact so the caller can retry with a larger buffer.
            return Err(NetError::BufferTooSmall {
                required: frame_len,
            });
        }

        // SAFETY: `frame_len <= buf.len()` and `frame_len <= PACKET_BUF_SIZE`.
        unsafe {
            ptr::copy_nonoverlapping(
                rings.rx_buf_cpu_ptr(slot),
                buf.as_mut_ptr().cast::<u8>(),
                frame_len,
            );
        }

        rings.write_rx_desc_arm(slot, modern);
        barrier::mmio_write();
        rings.rx_next = (slot + 1) % NUM_RX_DESC;
        self.mmio.write32((rxq + Q_DT) as u64, slot as u32);
        Ok(frame_len)
    }

    fn has_rx_packet(&mut self) -> bool {
        matches!(self.state, NicState::Running(_)) && self.advance_rx_to_valid_frame()
    }
}

/// PCI driver entry point: probe a PCI Ethernet device for Intel support.
pub fn probe_pci(device: &PciDevice) -> bool {
    lookup_device(device.vendor_id, device.device_id).is_some()
}

/// PCI driver entry point: initialize a matched Intel Ethernet controller
/// in its lazy stopped state.
pub(crate) async fn init_controller(device: &PciDevice) -> Result<Box<dyn NetDevice + Send>, ()> {
    IntelNic::probe_and_create(device)
        .map(|nic| Box::new(nic) as Box<dyn NetDevice + Send>)
        .map_err(|e| {
            log::warn!("IntelNet {}: init failed: {:?}", device.address, e);
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_discrete_copper_intel_ids_match_expected_quirks() {
        // QEMU e1000
        let e1000 = lookup_device(INTEL_VENDOR_ID, 0x100e).expect("82540EM");
        assert!(!e1000.quirks.contains(IntelQuirks::MODERN_QUEUES));
        assert!(e1000.quirks.contains(IntelQuirks::EERD_8254X));

        // QEMU e1000e
        let e1000e = lookup_device(INTEL_VENDOR_ID, 0x10d3).expect("82574L");
        assert!(!e1000e.quirks.contains(IntelQuirks::MODERN_QUEUES));
        assert!(e1000e.quirks.contains(IntelQuirks::EERD_MODERN));
        assert!(e1000e.quirks.contains(IntelQuirks::PCIE_GIO));

        // QEMU igb (82576) & MJ11/S8030/S8040 (I210) & I350
        for id in [0x10c9, 0x1533, 0x1521, 0x1539] {
            let dev = lookup_device(INTEL_VENDOR_ID, id).expect("igb copper device");
            assert!(dev.quirks.contains(IntelQuirks::MODERN_QUEUES));
            assert!(dev.quirks.contains(IntelQuirks::PCIE_GIO));
        }

        // Unimplemented families (PCH GbE, igc, fiber/SerDes, non-Intel) must not match yet
        assert!(lookup_device(INTEL_VENDOR_ID, 0x15b7).is_none()); // I219
        assert!(lookup_device(INTEL_VENDOR_ID, 0x125c).is_none()); // I226-V
        assert!(lookup_device(INTEL_VENDOR_ID, 0x1536).is_none()); // I210 Fiber
        assert!(lookup_device(0x10ec, 0x8168).is_none());
        assert!(lookup_device(0x15b3, 0x101d).is_none());
    }
}
