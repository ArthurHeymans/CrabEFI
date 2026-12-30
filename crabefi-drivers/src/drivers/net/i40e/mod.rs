mod aq;
mod hmc;
mod regs;

use alloc::boxed::Box;
use core::cell::{Cell, RefCell};
use core::mem::{self, MaybeUninit};
use core::ptr;

use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::barrier;
use crate::dma::{DmaBuffer, DmaCoherency, DmaDomain, DmaMask};
use crate::drivers::mmio::MmioRegion;
use crate::drivers::net::i40e::aq::AdminQueue;
use crate::drivers::net::i40e::hmc::{LanHmc, RxQueueContext, TxQueueContext};
use crate::drivers::net::{
    ETHERNET_HEADER_LEN, ETHERNET_MAX_FRAME_LEN, ETHERNET_MIN_FRAME_LEN, MacAddress, NetDevice,
    NetDeviceLocation, NetError, ReceiveFilters,
};
use crate::drivers::pci::{self, BarType, PciAddress, PciDevice};
use crate::time;

use regs::{
    GLGEN_RSTAT, GLGEN_RSTCTL, GLLAN_TXPRE_QDIS, GLNVM_ULD, GLPCI_CAPSUP, PFGEN_CTRL,
    PFINT_DYN_CTL0, PFINT_LNKLST0, PFLAN_QALLOC, QENA, QINT_RQCTL, QTX_CTL,
    hlut_entry::Interface as _,
    i40e::{self, Interface as _},
};
use tock_registers::{Read, RegisterArray, Write};

const INTEL_VENDOR_ID: u16 = 0x8086;

// Intel XL710 datasheet minimum ring length is 64 descriptors (multiple of 32).
const NUM_TX_DESC: usize = 64;
const NUM_RX_DESC: usize = 64;
const RX_BUF_SIZE: usize = 2048;
const TX_BUF_SIZE: usize = 2048;

// TX descriptor QW1 fields (i40e_type.h)
const TXD_DTYPE_MASK: u64 = 0xF;
const TXD_DTYPE_DATA: u64 = 0x0;
const TXD_DTYPE_DESC_DONE: u64 = 0xF;
const TXD_CMD_EOP: u64 = 0x0001 << 4;
const TXD_CMD_RS: u64 = 0x0002 << 4;
const TXD_CMD_ICRC: u64 = 0x0004 << 4;
const TXD_TX_BUF_SZ_SHIFT: u32 = 34;

// 16-byte RX descriptor QW1 writeback fields (i40e_type.h)
const RXD_STATUS_DD: u64 = 1 << 0;
const RXD_STATUS_EOF: u64 = 1 << 1;
const RXD_ERROR_RXE: u64 = 1 << 19;
const RXD_LENGTH_PBUF_SHIFT: u32 = 38;
const RXD_LENGTH_PBUF_MASK: u64 = 0x3FFF;

/// 16-byte i40e TX descriptor (`struct i40e_tx_desc`).
#[repr(C, align(16))]
#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
struct TxDesc {
    buffer_addr: u64,
    cmd_type_offset_bsz: u64,
}

const _: () = assert!(mem::size_of::<TxDesc>() == 16);

/// 16-byte i40e RX descriptor (`union i40e_16byte_rx_desc`).
#[repr(C, align(16))]
#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
struct RxDesc16 {
    qw0: u64, // Read: pkt_addr; WB: rss/l2tag1
    qw1: u64, // Read: hdr_addr (0); WB: status_error_len
}

const _: () = assert!(mem::size_of::<RxDesc16>() == 16);

struct DeviceEntry {
    device_id: u16,
    name: &'static str,
}

const SUPPORTED_DEVICES: &[DeviceEntry] = &[
    DeviceEntry {
        device_id: 0x1572,
        name: "Intel X710 SFP+ (i40e)",
    },
    DeviceEntry {
        device_id: 0x1583,
        name: "Intel XL710 QSFP+ (i40e)",
    },
    DeviceEntry {
        device_id: 0x1584,
        name: "Intel XL710 QSFP+ (i40e)",
    },
    DeviceEntry {
        device_id: 0x1585,
        name: "Intel XL710 QSFP+ (i40e)",
    },
    DeviceEntry {
        device_id: 0x1586,
        name: "Intel X710 10GBASE-T (i40e)",
    },
    DeviceEntry {
        device_id: 0x1589,
        name: "Intel X710 10GBASE-T4 (i40e)",
    },
    DeviceEntry {
        device_id: 0x158A,
        name: "Intel XXV710 25GbE (i40e)",
    },
    DeviceEntry {
        device_id: 0x158B,
        name: "Intel XXV710 SFP28 (i40e)",
    },
    DeviceEntry {
        device_id: 0x15FF,
        name: "Intel X710-T2L/T4L (i40e)",
    },
    DeviceEntry {
        device_id: 0x0CF8,
        name: "Intel X710 N3000 (i40e)",
    },
    DeviceEntry {
        device_id: 0x0D58,
        name: "Intel XXV710 N3000 (i40e)",
    },
    DeviceEntry {
        device_id: 0x0DD2,
        name: "Intel X710 1GBASE-T (i40e)",
    },
    DeviceEntry {
        device_id: 0x101F,
        name: "Intel X710 5GBASE-T (i40e)",
    },
    DeviceEntry {
        device_id: 0x104E,
        name: "Intel X710 SFP (i40e)",
    },
    DeviceEntry {
        device_id: 0x104F,
        name: "Intel X710 10G (i40e)",
    },
    DeviceEntry {
        device_id: 0x37CE,
        name: "Intel X722 KX (i40e)",
    },
    DeviceEntry {
        device_id: 0x37CF,
        name: "Intel X722 QSFP+ (i40e)",
    },
    DeviceEntry {
        device_id: 0x37D0,
        name: "Intel X722 SFP+ (i40e)",
    },
    DeviceEntry {
        device_id: 0x37D1,
        name: "Intel X722 1GBASE-T (i40e)",
    },
    DeviceEntry {
        device_id: 0x37D2,
        name: "Intel X722 10GBASE-T (i40e)",
    },
    DeviceEntry {
        device_id: 0x37D3,
        name: "Intel X722 SFP+ (i40e)",
    },
];

fn lookup_device(device_id: u16) -> Option<&'static DeviceEntry> {
    SUPPORTED_DEVICES
        .iter()
        .find(|entry| entry.device_id == device_id)
}

const LINK_CACHE_MS: u64 = 500;

struct ActiveState {
    aq: RefCell<AdminQueue>,
    hmc: LanHmc,
    vsi_seid: u16,
    tx_ring: DmaBuffer,
    tx_bufs: DmaBuffer,
    tx_head: usize,
    tx_tail: usize,
    tx_in_flight: usize,
    rx_ring: DmaBuffer,
    rx_bufs: DmaBuffer,
    rx_cur: usize,
    rx_drop_until_eof: bool,
    link_cache: Cell<(bool, u64)>,
}

pub struct I40eNic {
    pci_addr: PciAddress,
    name: &'static str,
    mmio: MmioRegion,
    dma: DmaDomain,
    pf_id: u8,
    base_queue: u16,
    mac: MacAddress,
    filters: ReceiveFilters,
    active: Option<Box<ActiveState>>,
}

pub fn probe_pci(dev: &PciDevice) -> bool {
    dev.vendor_id == INTEL_VENDOR_ID && lookup_device(dev.device_id).is_some()
}

#[derive(Debug)]
pub enum I40eInitError {
    UnknownDevice { device_id: u16 },
    InvalidBar0 { bar_type: BarType, address: u64 },
    Bar0TooSmall { size: u64, minimum: usize },
    NoDmaDomain,
    NonCoherentDma,
    PciConfig(pci::ConfigAccessError),
    UnusableBar0 { address: u64, size: usize },
    InvalidMac(MacAddress),
}

impl core::fmt::Display for I40eInitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownDevice { device_id } => write!(f, "unknown device {device_id:#06x}"),
            Self::InvalidBar0 { bar_type, address } => {
                write!(f, "invalid BAR0 {bar_type:?} addr={address:#x}")
            }
            Self::Bar0TooSmall { size, minimum } => {
                write!(f, "BAR0 size {size:#x} smaller than minimum {minimum:#x}")
            }
            Self::NoDmaDomain => write!(f, "no DMA domain"),
            Self::NonCoherentDma => write!(f, "non-coherent DMA domain unsupported"),
            Self::PciConfig(e) => write!(f, "PCI config failed: {e:?}"),
            Self::UnusableBar0 { address, size } => {
                write!(f, "unusable BAR0 {address:#x}+{size:#x}")
            }
            Self::InvalidMac(mac) => write!(f, "invalid permanent MAC {mac}"),
        }
    }
}

pub(crate) async fn init_controller(
    dev: &PciDevice,
) -> Result<Box<dyn NetDevice + Send>, I40eInitError> {
    let entry = lookup_device(dev.device_id).ok_or(I40eInitError::UnknownDevice {
        device_id: dev.device_id,
    })?;
    let bar0 = dev.bars[0];
    if !matches!(bar0.bar_type, BarType::Memory32 | BarType::Memory64)
        || bar0.address == 0
        || !bar0.address.is_multiple_of(4)
    {
        return Err(I40eInitError::InvalidBar0 {
            bar_type: bar0.bar_type,
            address: bar0.address,
        });
    }
    let mmio_size = if bar0.size == 0 {
        regs::MIN_MMIO_SIZE
    } else if (bar0.size as usize) < regs::MIN_MMIO_SIZE {
        return Err(I40eInitError::Bar0TooSmall {
            size: bar0.size,
            minimum: regs::MIN_MMIO_SIZE,
        });
    } else {
        bar0.size as usize
    };

    let dma = pci::dma_domain(dev.address).ok_or(I40eInitError::NoDmaDomain)?;
    if dma.coherency != DmaCoherency::Coherent {
        return Err(I40eInitError::NonCoherentDma);
    }

    // Enable memory-space decoding ONLY (keep PCI bus mastering disabled until start()).
    pci::enable_memory_without_bus_master(dev.address).map_err(I40eInitError::PciConfig)?;

    // SAFETY: `bar0` is a verified PCI memory BAR of `mmio_size >= MIN_MMIO_SIZE`.
    let mmio = unsafe { MmioRegion::try_new(bar0.address, mmio_size) }.map_err(|_| {
        I40eInitError::UnusableBar0 {
            address: bar0.address,
            size: mmio_size,
        }
    })?;
    // SAFETY: BAR0 of every supported device has this layout.
    let regs: i40e::Real = unsafe { mmio.registers(0) };

    // Mask interrupts so the card stays silent during normal disk boot.
    regs.pfint_icr0_ena().set(0);
    regs.pfint_dyn_ctl0().set(0);

    let ari_enabled = regs.glpci_capsup().is_set(GLPCI_CAPSUP::ARI_EN);
    let pf_mask = if ari_enabled { 0xff } else { 0x7 };
    let pf_id = (regs.pf_func_rid().get() & pf_mask) as u8;
    let qalloc = regs.pflan_qalloc().extract();
    let base_queue = if qalloc.is_set(PFLAN_QALLOC::VALID) {
        qalloc.read(PFLAN_QALLOC::FIRSTQ) as u16
    } else {
        0
    };

    // Read firmware-programmed port station address without starting DMA/AQ.
    let mac = decode_prtgl_mac(regs.prtgl_sal().get(), regs.prtgl_sah().get());
    if !mac.is_valid_unicast() {
        return Err(I40eInitError::InvalidMac(mac));
    }

    let nic = I40eNic {
        pci_addr: dev.address,
        name: entry.name,
        mmio,
        dma,
        pf_id,
        base_queue,
        mac,
        filters: ReceiveFilters::UNICAST | ReceiveFilters::BROADCAST,
        active: None,
    };

    log::info!(
        "Net: bound {} at PCI {} (PF {}, base_q={}, MAC {}, stopped/lazy)",
        entry.name,
        dev.address,
        pf_id,
        base_queue,
        nic.mac,
    );

    Ok(Box::new(nic))
}

fn decode_prtgl_mac(sal: u32, sah: u32) -> MacAddress {
    let lo = sal.to_le_bytes();
    let hi = (sah as u16).to_le_bytes();
    let mac = MacAddress([lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]]);
    if mac.is_valid_unicast() {
        mac
    } else {
        MacAddress::ZERO
    }
}

impl I40eNic {
    fn regs(&self) -> i40e::Real {
        // SAFETY: as in `init_controller`.
        unsafe { self.mmio.registers(0) }
    }

    /// Perform PF Software Reset (PFR) matching Linux `i40e_pf_reset`.
    fn pf_reset(&self) -> Result<(), NetError> {
        let grst_del = self
            .regs()
            .glgen_rstctl()
            .read(GLGEN_RSTCTL::GRSTDEL)
            .max(1);
        let grst_timeout = time::Timeout::from_ms(u64::from(grst_del) * 200);
        let mut had_grst = false;
        while self.regs().glgen_rstat().read(GLGEN_RSTAT::DEVSTATE) != 0 {
            had_grst = true;
            if grst_timeout.is_expired() {
                log::warn!("i40e ({}): global reset timed out", self.pci_addr);
                return Err(NetError::DeviceError);
            }
            time::delay_ms(20);
        }

        // Wait for NVM core + global modules to report ready.
        let nvm_timeout = time::Timeout::from_ms(1000);
        let ready = GLNVM_ULD::CORE_DONE::SET + GLNVM_ULD::GLOBAL_DONE::SET;
        while !self.regs().glnvm_uld().matches_all(ready) {
            if nvm_timeout.is_expired() {
                log::warn!(
                    "i40e ({}): GLNVM_ULD timed out ({:#x})",
                    self.pci_addr,
                    self.regs().glnvm_uld().get()
                );
                return Err(NetError::DeviceError);
            }
            time::delay_ms(10);
        }

        if !had_grst {
            self.regs().pfgen_ctrl().modify(PFGEN_CTRL::PFSWR::SET);
            let pfr_timeout = time::Timeout::from_ms(1000);
            while self.regs().pfgen_ctrl().is_set(PFGEN_CTRL::PFSWR) {
                if self.regs().glgen_rstat().read(GLGEN_RSTAT::DEVSTATE) != 0 {
                    // Escalated to global reset; wait for it to finish.
                    let t = time::Timeout::from_ms(u64::from(grst_del) * 200);
                    while self.regs().glgen_rstat().read(GLGEN_RSTAT::DEVSTATE) != 0 {
                        if t.is_expired() {
                            return Err(NetError::DeviceError);
                        }
                        time::delay_ms(20);
                    }
                    break;
                }
                if pfr_timeout.is_expired() {
                    log::warn!("i40e ({}): PF reset timed out", self.pci_addr);
                    return Err(NetError::DeviceError);
                }
                time::delay_ms(2);
            }
        }

        // Keep interrupts masked.
        self.regs().pfint_icr0_ena().set(0);
        self.regs().pfint_dyn_ctl0().set(0);
        regs::flush(self.regs());
        Ok(())
    }

    fn pre_tx_queue_cfg(&self, pf_q: u16, enable: bool) -> Result<(), NetError> {
        let queue = u32::from(self.base_queue) + u32::from(pf_q);
        let block = self.regs().gllan_txpre_qdis().get(queue as usize / 128);
        let action = if enable {
            GLLAN_TXPRE_QDIS::CLEAR_QDIS::SET
        } else {
            GLLAN_TXPRE_QDIS::SET_QDIS::SET
        };
        block
            .ok_or(NetError::DeviceError)?
            .modify(GLLAN_TXPRE_QDIS::QINDX.val(queue % 128) + action);
        Ok(())
    }

    fn set_tx_queue_enable(&self, enable: bool) -> Result<(), NetError> {
        self.pre_tx_queue_cfg(0, enable)?;
        if !enable {
            time::delay_us(20);
        }

        // Wait for any in-progress transition to settle.
        let settle = time::Timeout::from_ms(100);
        let ena = self.regs().qtx_ena_0();
        let mut reg = ena.extract();
        while reg.is_set(QENA::REQ) != reg.is_set(QENA::STAT) {
            if settle.is_expired() {
                return Err(NetError::DeviceError);
            }
            time::delay_us(200);
            reg = ena.extract();
        }

        if enable == reg.is_set(QENA::STAT) {
            return Ok(());
        }

        if enable {
            self.regs().qtx_head_0().set(0);
        }
        ena.modify_no_read(reg, QENA::REQ.val(enable.into()));
        regs::flush(self.regs());

        let wait = time::Timeout::from_ms(200);
        while ena.is_set(QENA::STAT) != enable {
            if wait.is_expired() {
                log::warn!(
                    "i40e ({}): TX queue 0 {} timeout",
                    self.pci_addr,
                    if enable { "enable" } else { "disable" }
                );
                return Err(NetError::DeviceError);
            }
            time::delay_us(200);
        }
        Ok(())
    }

    fn set_rx_queue_enable(&self, enable: bool) -> Result<(), NetError> {
        let ena = self.regs().qrx_ena_0();
        let reg = ena.extract();
        if enable == reg.is_set(QENA::STAT) {
            return Ok(());
        }
        ena.modify_no_read(reg, QENA::REQ.val(enable.into()));
        regs::flush(self.regs());

        let wait = time::Timeout::from_ms(200);
        while ena.is_set(QENA::STAT) != enable {
            if wait.is_expired() {
                log::warn!(
                    "i40e ({}): RX queue 0 {} timeout",
                    self.pci_addr,
                    if enable { "enable" } else { "disable" }
                );
                return Err(NetError::DeviceError);
            }
            time::delay_us(200);
        }
        Ok(())
    }

    fn apply_filters_inner(
        regs: i40e::Real,
        aq: &mut AdminQueue,
        vsi_seid: u16,
        filters: ReceiveFilters,
    ) -> Result<(), NetError> {
        let unicast_promisc = filters.contains(ReceiveFilters::PROMISCUOUS);
        let multicast_promisc =
            filters.intersects(ReceiveFilters::PROMISCUOUS_MULTICAST | ReceiveFilters::MULTICAST);
        let broadcast = filters.contains(ReceiveFilters::BROADCAST);
        aq.set_vsi_promiscuous(
            regs,
            vsi_seid,
            unicast_promisc,
            multicast_promisc,
            broadcast,
        )
    }

    /// Disable PCI legacy INTx, MSI, and MSI-X so arming `PFINT_DYN_CTL0.INTENA`
    /// for single-packet RX writeback never delivers a CPU interrupt.
    fn disable_pci_interrupts(&self) {
        const PCI_COMMAND_OFFSET: u16 = 0x04;
        const PCI_STATUS_OFFSET: u16 = 0x06;
        const PCI_CAP_PTR_OFFSET: u16 = 0x34;
        const PCI_COMMAND_INTX_DISABLE: u16 = 1 << 10;
        const PCI_STATUS_CAP_LIST: u16 = 1 << 4;
        const PCI_CAP_ID_MSI: u8 = 0x05;
        const PCI_CAP_ID_MSIX: u8 = 0x11;

        let cmd = pci::read_config16(self.pci_addr, PCI_COMMAND_OFFSET);
        pci::write_config16(
            self.pci_addr,
            PCI_COMMAND_OFFSET,
            cmd | PCI_COMMAND_INTX_DISABLE,
        );

        let status = pci::read_config16(self.pci_addr, PCI_STATUS_OFFSET);
        if (status & PCI_STATUS_CAP_LIST) == 0 {
            return;
        }
        let mut cap = pci::read_config16(self.pci_addr, PCI_CAP_PTR_OFFSET) & 0xFC;
        for _ in 0..48 {
            if cap < 0x40 {
                break;
            }
            let hdr = pci::read_config16(self.pci_addr, cap);
            let id = (hdr & 0xFF) as u8;
            let next = (hdr >> 8) & 0xFC;
            if id == PCI_CAP_ID_MSI {
                let ctrl = pci::read_config16(self.pci_addr, cap + 2);
                if (ctrl & 1) != 0 {
                    pci::write_config16(self.pci_addr, cap + 2, ctrl & !1);
                }
            } else if id == PCI_CAP_ID_MSIX {
                let ctrl = pci::read_config16(self.pci_addr, cap + 2);
                if (ctrl & (1 << 15)) != 0 {
                    pci::write_config16(self.pci_addr, cap + 2, ctrl & !(1 << 15));
                }
            }
            if next == 0 || next == cap {
                break;
            }
            cap = next;
        }
    }

    fn repost_rx_slot(regs: i40e::Real, st: &mut ActiveState, idx: usize) {
        let buf_pa = st.rx_bufs.dma_address() + (idx * RX_BUF_SIZE) as u64;
        let fresh = RxDesc16 {
            qw0: buf_pa,
            qw1: 0,
        };
        st.rx_ring.cells()[idx].set(fresh);
        barrier::mmio_write();
        regs.qrx_tail_0().set(idx as u32);
    }

    /// Rearm interrupt vector 0 so single-packet RX writebacks flush immediately.
    ///
    /// X710 coalesces 16-byte RX descriptor writebacks into 64-byte cachelines
    /// (4 descriptors) unless interrupt vector 0 is armed (`INTENA = 1`). With
    /// PCI INTx and MSI/MSI-X disabled, arming `INTENA` flushes partial RX
    /// cachelines immediately (matching iPXE's `intelxl_poll`) without
    /// delivering any CPU interrupt.
    #[inline]
    fn arm_rx_writeback(regs: i40e::Real) {
        regs.pfint_dyn_ctl0().write(PFINT_DYN_CTL0::INTENA::SET);
    }

    fn peek_deliverable_rx(regs: i40e::Real, st: &mut ActiveState) -> Option<(usize, usize)> {
        for _ in 0..NUM_RX_DESC {
            let idx = st.rx_cur;
            let desc = st.rx_ring.cells::<RxDesc16>()[idx].get();
            if (desc.qw1 & RXD_STATUS_DD) == 0 {
                Self::arm_rx_writeback(regs);
                return None;
            }
            barrier::dma_read();

            let eof = (desc.qw1 & RXD_STATUS_EOF) != 0;
            let err = (desc.qw1 & RXD_ERROR_RXE) != 0;
            let len = ((desc.qw1 >> RXD_LENGTH_PBUF_SHIFT) & RXD_LENGTH_PBUF_MASK) as usize;

            if st.rx_drop_until_eof {
                st.rx_cur = (idx + 1) % NUM_RX_DESC;
                Self::repost_rx_slot(regs, st, idx);
                if eof {
                    st.rx_drop_until_eof = false;
                }
                continue;
            }

            if !eof {
                st.rx_drop_until_eof = true;
                st.rx_cur = (idx + 1) % NUM_RX_DESC;
                Self::repost_rx_slot(regs, st, idx);
                continue;
            }

            if err || !(ETHERNET_HEADER_LEN..=ETHERNET_MAX_FRAME_LEN).contains(&len) {
                st.rx_cur = (idx + 1) % NUM_RX_DESC;
                Self::repost_rx_slot(regs, st, idx);
                continue;
            }

            return Some((idx, len));
        }
        None
    }
}

impl NetDevice for I40eNic {
    fn mac_address(&self) -> MacAddress {
        self.mac
    }

    fn location(&self) -> NetDeviceLocation {
        NetDeviceLocation::Pci(self.pci_addr)
    }

    fn model_name(&self) -> &'static str {
        self.name
    }

    fn is_link_up(&self) -> bool {
        let Some(st) = self.active.as_ref() else {
            return false;
        };
        let now = time::rdtsc();
        let (cached_up, next_refresh) = st.link_cache.get();
        if next_refresh != 0 && now < next_refresh {
            return cached_up;
        }
        let up = st
            .aq
            .borrow_mut()
            .get_link_status(self.regs())
            .map(|l| l.up)
            .unwrap_or(false);
        let ticks = (time::tsc_frequency() / 1000).saturating_mul(LINK_CACHE_MS);
        st.link_cache.set((up, now.saturating_add(ticks)));
        up
    }

    fn start(&mut self) -> Result<(), NetError> {
        if self.active.is_some() {
            return Ok(());
        }

        // Reset the PF FIRST while bus mastering is still disabled so any
        // inherited queues from a warm reboot cannot DMA into CrabEFI memory.
        self.pf_reset()?;
        self.disable_pci_interrupts();
        pci::set_bus_master(self.pci_addr, true).map_err(|_| NetError::DeviceError)?;

        // Keep partially allocated DMA resources owned across rollback so they
        // are NEVER freed before hardware quiescence is verified.
        let mut aq: Option<AdminQueue> = None;
        let mut hmc: Option<LanHmc> = None;
        let mut tx_ring: Option<DmaBuffer> = None;
        let mut tx_bufs: Option<DmaBuffer> = None;
        let mut rx_ring: Option<DmaBuffer> = None;
        let mut rx_bufs: Option<DmaBuffer> = None;
        let mut tx_enabled = false;
        let mut rx_enabled = false;

        let setup_res: Result<(u16, bool), NetError> = (|| {
            // Move each DMA-owning resource into the outer rollback slots
            // immediately upon publication so no error path can drop live DMA
            // memory before hardware quiescence is verified.
            aq = Some(AdminQueue::init(self.regs(), self.dma)?);
            let aq_ref = aq.as_mut().unwrap();
            aq_ref.clear_pxe_mode(self.regs());
            let vsi_seid = aq_ref.get_default_vsi_seid(self.regs())?;
            let qs_handle = aq_ref.configure_vsi_queue0(self.regs(), vsi_seid)?;
            aq_ref.add_macvlan(self.regs(), vsi_seid, self.mac)?;
            Self::apply_filters_inner(self.regs(), aq_ref, vsi_seid, self.filters)?;
            let link_up = aq_ref
                .get_link_status(self.regs())
                .map(|l| l.up)
                .unwrap_or(false);
            if aq_ref.is_faulted() {
                return Err(NetError::DeviceError);
            }

            hmc = Some(LanHmc::init(self.regs(), self.dma, self.pf_id)?);

            tx_ring = Some(DmaBuffer::allocate_in_domain(
                NUM_TX_DESC * mem::size_of::<TxDesc>(),
                DmaMask::bits64(),
                self.dma,
            )?);
            tx_bufs = Some(DmaBuffer::allocate_in_domain(
                NUM_TX_DESC * TX_BUF_SIZE,
                DmaMask::bits64(),
                self.dma,
            )?);
            rx_ring = Some(DmaBuffer::allocate_in_domain(
                NUM_RX_DESC * mem::size_of::<RxDesc16>(),
                DmaMask::bits64(),
                self.dma,
            )?);
            rx_bufs = Some(DmaBuffer::allocate_in_domain(
                NUM_RX_DESC * RX_BUF_SIZE,
                DmaMask::bits64(),
                self.dma,
            )?);

            let rx_base_pa = rx_bufs.as_ref().unwrap().dma_address();
            let rx_ring_cells = rx_ring.as_ref().unwrap().cells::<RxDesc16>();
            for (i, cell) in rx_ring_cells.iter().enumerate() {
                cell.set(RxDesc16 {
                    qw0: rx_base_pa + (i * RX_BUF_SIZE) as u64,
                    qw1: 0,
                });
            }
            barrier::mmio_write();

            let hmc_ref = hmc.as_mut().unwrap();
            hmc_ref.write_tx_context(
                self.regs(),
                &TxQueueContext {
                    ring_phys: tx_ring.as_ref().unwrap().dma_address(),
                    qlen: NUM_TX_DESC as u16,
                    rdylist: qs_handle,
                },
            )?;
            hmc_ref.write_rx_context(
                self.regs(),
                &RxQueueContext {
                    ring_phys: rx_ring.as_ref().unwrap().dma_address(),
                    qlen: NUM_RX_DESC as u16,
                    buf_size: RX_BUF_SIZE as u16,
                    rxmax: (ETHERNET_MAX_FRAME_LEN + 4) as u16,
                },
            )?;

            // Zero RSS lookup table so every hash bucket routes to queue 0.
            let hlut = self.regs().pfqf_hlut();
            for entry in (0..).map_while(|i| hlut.get(i)) {
                entry.queues().set(0);
            }

            // Bind TX queue 0 to this PF
            self.regs()
                .qtx_ctl_0()
                .write(QTX_CTL::PFVF_Q::PhysicalFunction + QTX_CTL::PF_INDX.val(self.pf_id.into()));
            regs::flush(self.regs());

            // Mark queues as touched BEFORE enabling so even a timed-out enable
            // attempt is explicitly disabled during rollback.
            tx_enabled = true;
            self.set_tx_queue_enable(true)?;
            rx_enabled = true;
            self.set_rx_queue_enable(true)?;

            // Link RX queue 0 to vector 0 with ITR0 = 0 and arm `INTENA` (with
            // PCI INTx and MSI/MSI-X disabled) so single-packet RX writebacks
            // flush immediately.
            self.regs().pfint_itr0_0().set(0);
            self.regs().pfint_lnklst0().set(0);
            self.regs()
                .qint_rqctl_0()
                .write(QINT_RQCTL::CAUSE_ENA::SET + QINT_RQCTL::NEXTQ_INDX::EndOfList);
            Self::arm_rx_writeback(self.regs());

            // Publish RX descriptors (leave 1 slot empty so tail != head).
            self.regs().qtx_tail_0().set(0);
            self.regs().qrx_tail_0().set((NUM_RX_DESC - 1) as u32);
            regs::flush(self.regs());

            log::info!(
                "{} ({}): started (MAC {}, VSI seid={}, qs_handle={}, link={})",
                self.name,
                self.pci_addr,
                self.mac,
                vsi_seid,
                qs_handle,
                if link_up { "up" } else { "down" }
            );

            Ok((vsi_seid, link_up))
        })();

        match setup_res {
            Ok((vsi_seid, link_up)) => {
                let ticks = (time::tsc_frequency() / 1000).saturating_mul(LINK_CACHE_MS);
                self.active = Some(Box::new(ActiveState {
                    aq: RefCell::new(aq.unwrap()),
                    hmc: hmc.unwrap(),
                    vsi_seid,
                    tx_ring: tx_ring.unwrap(),
                    tx_bufs: tx_bufs.unwrap(),
                    tx_head: 0,
                    tx_tail: 0,
                    tx_in_flight: 0,
                    rx_ring: rx_ring.unwrap(),
                    rx_bufs: rx_bufs.unwrap(),
                    rx_cur: 0,
                    rx_drop_until_eof: false,
                    link_cache: Cell::new((link_up, time::rdtsc().saturating_add(ticks))),
                }));
                Ok(())
            }
            Err(e) => {
                self.regs().qint_rqctl_0().set(0);
                self.regs()
                    .pfint_lnklst0()
                    .write(PFINT_LNKLST0::FIRSTQ_INDX::EndOfList);
                self.regs().pfint_dyn_ctl0().set(0);
                let rx_ok = !rx_enabled || self.set_rx_queue_enable(false).is_ok();
                let tx_ok = !tx_enabled || self.set_tx_queue_enable(false).is_ok();
                // A still-running queue may fetch its context until PF reset.
                if rx_ok
                    && tx_ok
                    && let Some(ref mut hmc_inst) = hmc
                {
                    hmc_inst.clear_hardware(self.regs());
                }
                if let Some(ref mut aq_inst) = aq {
                    aq_inst.shutdown(self.regs());
                }
                let reset_ok = self.pf_reset().is_ok();
                let bme_ok = pci::set_bus_master(self.pci_addr, false).is_ok();
                if !(reset_ok && bme_ok) {
                    log::error!(
                        "i40e ({}): start rollback could not verify DMA quiesce; retaining buffers",
                        self.pci_addr
                    );
                    mem::forget((aq, hmc, tx_ring, tx_bufs, rx_ring, rx_bufs));
                }
                Err(e)
            }
        }
    }

    fn stop(&mut self) -> Result<(), NetError> {
        let Some(mut st) = self.active.take() else {
            return Ok(());
        };

        self.regs().qint_rqctl_0().set(0);
        self.regs()
            .pfint_lnklst0()
            .write(PFINT_LNKLST0::FIRSTQ_INDX::EndOfList);
        self.regs().pfint_dyn_ctl0().set(0);
        let rx_ok = self.set_rx_queue_enable(false).is_ok();
        let tx_ok = self.set_tx_queue_enable(false).is_ok();
        if rx_ok && tx_ok {
            st.hmc.clear_hardware(self.regs());
        }
        st.aq.borrow_mut().shutdown(self.regs());
        let reset_ok = self.pf_reset().is_ok();
        let bme_ok = pci::set_bus_master(self.pci_addr, false).is_ok();

        if !(reset_ok && bme_ok) {
            // Do not free DMA memory if hardware quiescence could not be verified.
            log::error!(
                "i40e ({}): incomplete DMA quiesce (rx={rx_ok}, tx={tx_ok}, reset={reset_ok}, bme={bme_ok}); retaining DMA buffers",
                self.pci_addr
            );
            mem::forget(st);
            return Err(NetError::DeviceError);
        }

        // A successful PF reset and BME disable make it safe to free the
        // rings, but SNP must still report a failed queue shutdown.
        drop(st);
        if !rx_ok || !tx_ok {
            return Err(NetError::DeviceError);
        }
        Ok(())
    }

    fn reset(&mut self) -> Result<(), NetError> {
        self.stop()?;
        self.start()
    }

    fn set_receive_filters(&mut self, filters: ReceiveFilters) -> Result<(), NetError> {
        // The station MAC filter is installed for the lifetime of the VSI, so
        // disabling UNICAST without enabling PROMISCUOUS cannot be honored.
        if !filters.contains(ReceiveFilters::UNICAST)
            && !filters.contains(ReceiveFilters::PROMISCUOUS)
        {
            return Err(NetError::Unsupported);
        }
        self.filters = filters;
        let regs = self.regs();
        if let Some(st) = self.active.as_mut() {
            Self::apply_filters_inner(regs, &mut st.aq.borrow_mut(), st.vsi_seid, filters)?;
        }
        Ok(())
    }

    fn transmit(&mut self, frame: &[u8]) -> Result<(), NetError> {
        if frame.len() < ETHERNET_HEADER_LEN || frame.len() > ETHERNET_MAX_FRAME_LEN {
            return Err(NetError::InvalidParameter);
        }
        let regs = self.regs();
        let Some(st) = self.active.as_mut() else {
            return Err(NetError::NotStarted);
        };

        // Reap completed TX descriptors before checking ring capacity.
        while st.tx_in_flight > 0 {
            let desc = st.tx_ring.cells::<TxDesc>()[st.tx_head].get();
            if (desc.cmd_type_offset_bsz & TXD_DTYPE_MASK) != TXD_DTYPE_DESC_DONE {
                break;
            }
            barrier::dma_read();
            st.tx_head = (st.tx_head + 1) % NUM_TX_DESC;
            st.tx_in_flight -= 1;
        }

        // Reserve one slot so tx_tail never wraps onto hardware tx_head.
        if st.tx_in_flight >= NUM_TX_DESC - 1 {
            return Err(NetError::NotReady);
        }

        let idx = st.tx_tail;
        let wire_len = frame.len().max(ETHERNET_MIN_FRAME_LEN);
        let off = idx * TX_BUF_SIZE;
        // SAFETY: `off + TX_BUF_SIZE <= tx_bufs.size()` and this slot is not in flight.
        unsafe {
            let dst = (st.tx_bufs.cpu_address() as *mut u8).add(off);
            ptr::copy_nonoverlapping(frame.as_ptr(), dst, frame.len());
            if wire_len > frame.len() {
                ptr::write_bytes(dst.add(frame.len()), 0, wire_len - frame.len());
            }
        }

        let desc = TxDesc {
            buffer_addr: st.tx_bufs.dma_address() + off as u64,
            cmd_type_offset_bsz: TXD_DTYPE_DATA
                | TXD_CMD_EOP
                | TXD_CMD_RS
                | TXD_CMD_ICRC
                | ((wire_len as u64) << TXD_TX_BUF_SZ_SHIFT),
        };
        st.tx_ring.cells()[idx].set(desc);
        barrier::mmio_write();

        st.tx_tail = (idx + 1) % NUM_TX_DESC;
        st.tx_in_flight += 1;
        regs.qtx_tail_0().set(st.tx_tail as u32);
        Ok(())
    }

    fn receive(&mut self, buf: &mut [MaybeUninit<u8>]) -> Result<usize, NetError> {
        let regs = self.regs();
        let Some(st) = self.active.as_mut() else {
            return Err(NetError::NotStarted);
        };

        match Self::peek_deliverable_rx(regs, st) {
            None => Err(NetError::NotReady),
            Some((idx, len)) => {
                if buf.len() < len {
                    Err(NetError::BufferTooSmall { required: len })
                } else {
                    let off = idx * RX_BUF_SIZE;
                    // SAFETY: `off + len <= rx_bufs.size()`, disjoint from `buf[..len]`.
                    unsafe {
                        let src = (st.rx_bufs.cpu_address() as *const u8).add(off);
                        ptr::copy_nonoverlapping(src, buf.as_mut_ptr().cast::<u8>(), len);
                    }
                    st.rx_cur = (idx + 1) % NUM_RX_DESC;
                    Self::repost_rx_slot(regs, st, idx);
                    Ok(len)
                }
            }
        }
    }

    fn has_rx_packet(&mut self) -> bool {
        let regs = self.regs();
        let Some(st) = self.active.as_mut() else {
            return false;
        };
        Self::peek_deliverable_rx(regs, st).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_prtgl_mac_matches_x710_little_endian_order() {
        // Observed on Ethanol-X X710 port 3: MAC 00:e0:ed:dd:e1:54
        let mac = decode_prtgl_mac(0xDDED_E000, 0x0000_54E1);
        assert_eq!(mac, MacAddress([0x00, 0xe0, 0xed, 0xdd, 0xe1, 0x54]));
    }
}
