//! Intel 700-series (X710 / XL710 / XXV710 / X722) polled 10/25/40GbE driver.
//!
//! Architecture follows Linux `drivers/net/ethernet/intel/i40e/`:
//! - Lazy probe (PCI memory decode only, no bus mastering, no DMA allocations).
//! - On [`NetDevice::start`]: runs PF reset with bus mastering still disabled,
//!   masks legacy INTx and MSI/MSI-X, enables PCI bus mastering, brings up the
//!   Admin Queue (`aq.rs`), discovers the PF's default VSI and TC0 queue set
//!   handle, sets up a minimal paged-mode HMC (`hmc.rs`), allocates 64 TX and
//!   64 RX descriptors, and enables queue 0.
//! - On [`NetDevice::stop`] and OS handoff: disables RX/TX queues, verifies
//!   `QENA_STAT == 0`, tears down HMC + AQ, issues PF reset, clears PCI bus
//!   mastering, and retains DMA pages if hardware quiescence cannot be verified.

mod aq;
mod hmc;
mod regs;

use alloc::boxed::Box;
use core::cell::{Cell, RefCell};
use core::mem::{self, MaybeUninit};
use core::ptr;

use tock_registers::{LocalRegisterCopy, register_bitfields};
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

const INTEL_VENDOR_ID: u16 = 0x8086;

register_bitfields![u16,
    PCI_CAP_HEADER [
        ID OFFSET(0) NUMBITS(8) [Msi = 0x05, Msix = 0x11],
        NEXT_DWORD OFFSET(10) NUMBITS(6) []
    ]
];

// Intel XL710 datasheet minimum ring length is 64 descriptors (multiple of 32).
const NUM_TX_DESC: u16 = 64;
const NUM_RX_DESC: u16 = 64;
const RX_BUF_SIZE: u16 = 2048;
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

/// Cache `is_link_up()` for 500 ms so tight SNP `GetStatus` loops don't hammer the AQ.
const LINK_CACHE_MS: u64 = 500;

/// Active DMA and firmware state allocated only while the NIC is started.
struct ActiveState {
    aq: RefCell<AdminQueue>,
    hmc: LanHmc,
    vsi_seid: u16,
    tx_ring: DmaBuffer,
    tx_bufs: DmaBuffer,
    tx_head: u16,
    tx_tail: u16,
    tx_in_flight: u16,
    rx_ring: DmaBuffer,
    rx_bufs: DmaBuffer,
    rx_cur: u16,
    rx_drop_until_eof: bool,
    /// `(cached_link_up, next_refresh_tsc)`
    link_cache: Cell<(bool, u64)>,
}

/// Polled Intel 700-series (X710 / XL710 / XXV710 / X722) NIC driver.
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

/// PCI probe predicate called during PCI driver binding.
pub fn probe_pci(dev: &PciDevice) -> bool {
    dev.vendor_id == INTEL_VENDOR_ID && lookup_device(dev.device_id).is_some()
}

/// Why an Intel 700-series NIC was not bound.
#[derive(Debug)]
pub enum I40eInitError {
    UnknownDevice {
        device_id: u16,
    },
    InvalidBar0 {
        bar_type: BarType,
        address: u64,
    },
    Bar0TooSmall {
        size: u64,
        minimum: usize,
    },
    NoDmaDomain,
    /// The NIC sits in a DMA domain without cache coherency.
    NonCoherentDma,
    PciConfig(pci::ConfigAccessError),
    UnusableBar0 {
        address: u64,
        size: u64,
    },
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

/// Initialize an Intel 700-series NIC in a stopped/lazy state.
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
    let bar_size = if bar0.size == 0 {
        regs::MIN_MMIO_SIZE as u64
    } else {
        bar0.size
    };
    if bar_size < regs::MIN_MMIO_SIZE as u64 {
        return Err(I40eInitError::Bar0TooSmall {
            size: bar_size,
            minimum: regs::MIN_MMIO_SIZE,
        });
    }
    let unusable_bar = || I40eInitError::UnusableBar0 {
        address: bar0.address,
        size: bar_size,
    };
    let mmio_size = usize::try_from(bar_size).map_err(|_| unusable_bar())?;

    let dma = pci::dma_domain(dev.address).ok_or(I40eInitError::NoDmaDomain)?;
    if dma.coherency != DmaCoherency::Coherent {
        return Err(I40eInitError::NonCoherentDma);
    }

    // Enable memory-space decoding ONLY (keep PCI bus mastering disabled until start()).
    pci::enable_memory_without_bus_master(dev.address).map_err(I40eInitError::PciConfig)?;

    // SAFETY: `bar0` is a verified PCI memory BAR of `mmio_size >= MIN_MMIO_SIZE`.
    let mmio =
        unsafe { MmioRegion::try_new(bar0.address, mmio_size) }.map_err(|_| unusable_bar())?;

    // Mask interrupts so the card stays silent during normal disk boot.
    mmio.write32(regs::PFINT_ICR0_ENA, 0);
    mmio.write32(regs::PFINT_DYN_CTL0, 0);

    let ari_enabled = (mmio.read32(regs::GLPCI_CAPSUP) & regs::GLPCI_CAPSUP_ARI_EN) != 0;
    let pf_mask = if ari_enabled { 0xff } else { 0x7 };
    let pf_id = mmio.read32(regs::PF_FUNC_RID).to_le_bytes()[0] & pf_mask;
    let qalloc = mmio.read32(regs::PFLAN_QALLOC);
    let base_queue = if (qalloc & regs::PFLAN_QALLOC_VALID) != 0 {
        (qalloc & regs::PFLAN_QALLOC_FIRSTQ_MASK) as u16
    } else {
        0
    };

    // Read firmware-programmed port station address without starting DMA/AQ.
    let mac = read_prtgl_mac(mmio);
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
    let hi = sah.to_le_bytes();
    let mac = MacAddress([lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]]);
    if mac.is_valid_unicast() {
        mac
    } else {
        MacAddress::ZERO
    }
}

fn read_prtgl_mac(mmio: MmioRegion) -> MacAddress {
    decode_prtgl_mac(mmio.read32(regs::PRTGL_SAL), mmio.read32(regs::PRTGL_SAH))
}

impl I40eNic {
    /// Perform PF Software Reset (PFR) matching Linux `i40e_pf_reset`.
    fn pf_reset(&self) -> Result<(), NetError> {
        let grst_del =
            (self.mmio.read32(regs::GLGEN_RSTCTL) & regs::GLGEN_RSTCTL_GRSTDEL_MASK).max(1);
        let grst_timeout = time::Timeout::from_ms(u64::from(grst_del) * 200);
        let mut had_grst = false;
        while (self.mmio.read32(regs::GLGEN_RSTAT) & regs::GLGEN_RSTAT_DEVSTATE_MASK) != 0 {
            had_grst = true;
            if grst_timeout.is_expired() {
                log::warn!("i40e ({}): global reset timed out", self.pci_addr);
                return Err(NetError::DeviceError);
            }
            time::delay_ms(20);
        }

        // Wait for NVM core + global modules to report ready.
        let nvm_timeout = time::Timeout::from_ms(1000);
        let ready_mask = regs::GLNVM_ULD_CORE_DONE | regs::GLNVM_ULD_GLOBAL_DONE;
        while (self.mmio.read32(regs::GLNVM_ULD) & ready_mask) != ready_mask {
            if nvm_timeout.is_expired() {
                log::warn!(
                    "i40e ({}): GLNVM_ULD timed out ({:#x})",
                    self.pci_addr,
                    self.mmio.read32(regs::GLNVM_ULD)
                );
                return Err(NetError::DeviceError);
            }
            time::delay_ms(10);
        }

        if !had_grst {
            let ctrl = self.mmio.read32(regs::PFGEN_CTRL);
            self.mmio
                .write32(regs::PFGEN_CTRL, ctrl | regs::PFGEN_CTRL_PFSWR);
            let pfr_timeout = time::Timeout::from_ms(1000);
            while (self.mmio.read32(regs::PFGEN_CTRL) & regs::PFGEN_CTRL_PFSWR) != 0 {
                if (self.mmio.read32(regs::GLGEN_RSTAT) & regs::GLGEN_RSTAT_DEVSTATE_MASK) != 0 {
                    // Escalated to global reset; wait for it to finish.
                    let t = time::Timeout::from_ms(u64::from(grst_del) * 200);
                    while (self.mmio.read32(regs::GLGEN_RSTAT) & regs::GLGEN_RSTAT_DEVSTATE_MASK)
                        != 0
                    {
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
        self.mmio.write32(regs::PFINT_ICR0_ENA, 0);
        self.mmio.write32(regs::PFINT_DYN_CTL0, 0);
        regs::flush(self.mmio);
        Ok(())
    }

    fn pre_tx_queue_cfg(&self, pf_q: u16, enable: bool) {
        let abs_q = u32::from(self.base_queue) + u32::from(pf_q);
        let block = abs_q / 128;
        let idx = abs_q % 128;
        let mut val = self.mmio.read32(regs::gllan_txpre_qdis(block));
        val &= !regs::GLLAN_TXPRE_QDIS_QINDX_MASK;
        val |= idx;
        val |= if enable {
            regs::GLLAN_TXPRE_QDIS_CLEAR_QDIS
        } else {
            regs::GLLAN_TXPRE_QDIS_SET_QDIS
        };
        self.mmio.write32(regs::gllan_txpre_qdis(block), val);
    }

    fn set_tx_queue_enable(&self, enable: bool) -> Result<(), NetError> {
        self.pre_tx_queue_cfg(0, enable);
        if !enable {
            time::delay_us(20);
        }

        // Wait for any in-progress transition to settle.
        let settle = time::Timeout::from_ms(100);
        let mut reg = self.mmio.read32(regs::qtx_ena(0));
        while ((reg & regs::QENA_REQ) != 0) != ((reg & regs::QENA_STAT) != 0) {
            if settle.is_expired() {
                return Err(NetError::DeviceError);
            }
            time::delay_us(200);
            reg = self.mmio.read32(regs::qtx_ena(0));
        }

        if enable == ((reg & regs::QENA_STAT) != 0) {
            return Ok(());
        }

        if enable {
            self.mmio.write32(regs::qtx_head(0), 0);
            reg |= regs::QENA_REQ;
        } else {
            reg &= !regs::QENA_REQ;
        }
        self.mmio.write32(regs::qtx_ena(0), reg);
        regs::flush(self.mmio);

        let wait = time::Timeout::from_ms(200);
        while ((self.mmio.read32(regs::qtx_ena(0)) & regs::QENA_STAT) != 0) != enable {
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
        let mut reg = self.mmio.read32(regs::qrx_ena(0));
        if enable == ((reg & regs::QENA_STAT) != 0) {
            return Ok(());
        }
        if enable {
            reg |= regs::QENA_REQ;
        } else {
            reg &= !regs::QENA_REQ;
        }
        self.mmio.write32(regs::qrx_ena(0), reg);
        regs::flush(self.mmio);

        let wait = time::Timeout::from_ms(200);
        while ((self.mmio.read32(regs::qrx_ena(0)) & regs::QENA_STAT) != 0) != enable {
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
        mmio: MmioRegion,
        aq: &mut AdminQueue,
        vsi_seid: u16,
        filters: ReceiveFilters,
    ) -> Result<(), NetError> {
        let unicast_promisc = filters.contains(ReceiveFilters::PROMISCUOUS);
        let multicast_promisc =
            filters.intersects(ReceiveFilters::PROMISCUOUS_MULTICAST | ReceiveFilters::MULTICAST);
        let broadcast = filters.contains(ReceiveFilters::BROADCAST);
        aq.set_vsi_promiscuous(
            mmio,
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
            let hdr = LocalRegisterCopy::new(pci::read_config16(self.pci_addr, cap));
            let next = 4 * hdr.read(PCI_CAP_HEADER::NEXT_DWORD);
            let enable = match hdr.read_as_enum(PCI_CAP_HEADER::ID) {
                Some(PCI_CAP_HEADER::ID::Value::Msi) => 1,
                Some(PCI_CAP_HEADER::ID::Value::Msix) => 1 << 15,
                None => 0,
            };
            if enable != 0 {
                let ctrl = pci::read_config16(self.pci_addr, cap + 2);
                if ctrl & enable != 0 {
                    pci::write_config16(self.pci_addr, cap + 2, ctrl & !enable);
                }
            }
            if next == 0 || next == cap {
                break;
            }
            cap = next;
        }
    }

    fn repost_rx_slot(mmio: MmioRegion, st: &mut ActiveState, idx: u16) {
        let buf_pa = st.rx_bufs.dma_address() + u64::from(idx) * u64::from(RX_BUF_SIZE);
        let fresh = RxDesc16 {
            qw0: buf_pa,
            qw1: 0,
        };
        st.rx_ring.cells()[usize::from(idx)].set(fresh);
        barrier::mmio_write();
        mmio.write32(regs::qrx_tail(0), u32::from(idx));
    }

    /// Rearm interrupt vector 0 so single-packet RX writebacks flush immediately.
    ///
    /// X710 coalesces 16-byte RX descriptor writebacks into 64-byte cachelines
    /// (4 descriptors) unless interrupt vector 0 is armed (`INTENA = 1`). With
    /// PCI INTx and MSI/MSI-X disabled, arming `INTENA` flushes partial RX
    /// cachelines immediately (matching iPXE's `intelxl_poll`) without
    /// delivering any CPU interrupt.
    #[inline]
    fn arm_rx_writeback(mmio: MmioRegion) {
        mmio.write32(regs::PFINT_DYN_CTL0, regs::PFINT_DYN_CTL0_INTENA);
    }

    /// Discard any leading errored or multi-descriptor fragment RX slots; return
    /// `Some((idx, len))` if a valid complete frame is sitting at `rx_cur`.
    fn peek_deliverable_rx(mmio: MmioRegion, st: &mut ActiveState) -> Option<(u16, usize)> {
        for _ in 0..NUM_RX_DESC {
            let idx = st.rx_cur;
            let desc = st.rx_ring.cells::<RxDesc16>()[usize::from(idx)].get();
            if (desc.qw1 & RXD_STATUS_DD) == 0 {
                Self::arm_rx_writeback(mmio);
                return None;
            }
            barrier::dma_read();

            let eof = (desc.qw1 & RXD_STATUS_EOF) != 0;
            let err = (desc.qw1 & RXD_ERROR_RXE) != 0;
            let len = ((desc.qw1 >> RXD_LENGTH_PBUF_SHIFT) & RXD_LENGTH_PBUF_MASK) as usize;

            if st.rx_drop_until_eof {
                st.rx_cur = (idx + 1) % NUM_RX_DESC;
                Self::repost_rx_slot(mmio, st, idx);
                if eof {
                    st.rx_drop_until_eof = false;
                }
                continue;
            }

            if !eof {
                st.rx_drop_until_eof = true;
                st.rx_cur = (idx + 1) % NUM_RX_DESC;
                Self::repost_rx_slot(mmio, st, idx);
                continue;
            }

            if err || !(ETHERNET_HEADER_LEN..=ETHERNET_MAX_FRAME_LEN).contains(&len) {
                st.rx_cur = (idx + 1) % NUM_RX_DESC;
                Self::repost_rx_slot(mmio, st, idx);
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
            .get_link_status(self.mmio)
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
            aq = Some(AdminQueue::init(self.mmio, self.dma)?);
            let aq_ref = aq.as_mut().unwrap();
            aq_ref.clear_pxe_mode(self.mmio);
            let vsi_seid = aq_ref.get_default_vsi_seid(self.mmio)?;
            let qs_handle = aq_ref.configure_vsi_queue0(self.mmio, vsi_seid)?;
            aq_ref.add_macvlan(self.mmio, vsi_seid, self.mac)?;
            Self::apply_filters_inner(self.mmio, aq_ref, vsi_seid, self.filters)?;
            let link_up = aq_ref
                .get_link_status(self.mmio)
                .map(|l| l.up)
                .unwrap_or(false);
            if aq_ref.is_faulted() {
                return Err(NetError::DeviceError);
            }

            hmc = Some(LanHmc::init(self.mmio, self.dma, self.pf_id)?);

            tx_ring = Some(DmaBuffer::allocate_in_domain(
                usize::from(NUM_TX_DESC) * mem::size_of::<TxDesc>(),
                DmaMask::bits64(),
                self.dma,
            )?);
            tx_bufs = Some(DmaBuffer::allocate_in_domain(
                usize::from(NUM_TX_DESC) * TX_BUF_SIZE,
                DmaMask::bits64(),
                self.dma,
            )?);
            rx_ring = Some(DmaBuffer::allocate_in_domain(
                usize::from(NUM_RX_DESC) * mem::size_of::<RxDesc16>(),
                DmaMask::bits64(),
                self.dma,
            )?);
            rx_bufs = Some(DmaBuffer::allocate_in_domain(
                usize::from(NUM_RX_DESC) * usize::from(RX_BUF_SIZE),
                DmaMask::bits64(),
                self.dma,
            )?);

            let rx_base_pa = rx_bufs.as_ref().unwrap().dma_address();
            let rx_ring_cells = rx_ring.as_ref().unwrap().cells::<RxDesc16>();
            for (i, cell) in rx_ring_cells.iter().enumerate() {
                cell.set(RxDesc16 {
                    qw0: rx_base_pa + (i * usize::from(RX_BUF_SIZE)) as u64,
                    qw1: 0,
                });
            }
            barrier::mmio_write();

            let hmc_ref = hmc.as_mut().unwrap();
            hmc_ref.write_tx_context(
                self.mmio,
                &TxQueueContext {
                    ring_phys: tx_ring.as_ref().unwrap().dma_address(),
                    qlen: NUM_TX_DESC,
                    rdylist: qs_handle,
                },
            )?;
            hmc_ref.write_rx_context(
                self.mmio,
                &RxQueueContext {
                    ring_phys: rx_ring.as_ref().unwrap().dma_address(),
                    qlen: NUM_RX_DESC,
                    buf_size: RX_BUF_SIZE,
                    rxmax: u16::try_from(ETHERNET_MAX_FRAME_LEN + 4)
                        .map_err(|_| NetError::DeviceError)?,
                },
            )?;

            // Zero RSS lookup table so every hash bucket routes to queue 0.
            for i in 0..regs::PFQF_HLUT_COUNT {
                self.mmio.write32(regs::pfqf_hlut(i), 0);
            }

            // Bind TX queue 0 to this PF
            let qtx_ctl =
                regs::QTX_CTL_PF_QUEUE | (u32::from(self.pf_id) << regs::QTX_CTL_PF_INDX_SHIFT);
            self.mmio.write32(regs::qtx_ctl(0), qtx_ctl);
            regs::flush(self.mmio);

            // Mark queues as touched BEFORE enabling so even a timed-out enable
            // attempt is explicitly disabled during rollback.
            tx_enabled = true;
            self.set_tx_queue_enable(true)?;
            rx_enabled = true;
            self.set_rx_queue_enable(true)?;

            // Link RX queue 0 to vector 0 with ITR0 = 0 and arm `INTENA` (with
            // PCI INTx and MSI/MSI-X disabled) so single-packet RX writebacks
            // flush immediately.
            self.mmio.write32(regs::PFINT_ITR0_0, 0);
            self.mmio.write32(regs::PFINT_LNKLST0, 0);
            self.mmio.write32(
                regs::qint_rqctl(0),
                regs::QINT_RQCTL_CAUSE_ENA | regs::QINT_RQCTL_NEXTQ_EOL,
            );
            Self::arm_rx_writeback(self.mmio);

            // Publish RX descriptors (leave 1 slot empty so tail != head).
            self.mmio.write32(regs::qtx_tail(0), 0);
            self.mmio
                .write32(regs::qrx_tail(0), u32::from(NUM_RX_DESC - 1));
            regs::flush(self.mmio);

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
                self.mmio.write32(regs::qint_rqctl(0), 0);
                self.mmio
                    .write32(regs::PFINT_LNKLST0, regs::PFINT_LNKLST_EOL);
                self.mmio.write32(regs::PFINT_DYN_CTL0, 0);
                let rx_ok = !rx_enabled || self.set_rx_queue_enable(false).is_ok();
                let tx_ok = !tx_enabled || self.set_tx_queue_enable(false).is_ok();
                // A still-running queue may fetch its context until PF reset.
                if rx_ok
                    && tx_ok
                    && let Some(ref mut hmc_inst) = hmc
                {
                    hmc_inst.clear_hardware(self.mmio);
                }
                if let Some(ref mut aq_inst) = aq {
                    aq_inst.shutdown(self.mmio);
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

        self.mmio.write32(regs::qint_rqctl(0), 0);
        self.mmio
            .write32(regs::PFINT_LNKLST0, regs::PFINT_LNKLST_EOL);
        self.mmio.write32(regs::PFINT_DYN_CTL0, 0);
        let rx_ok = self.set_rx_queue_enable(false).is_ok();
        let tx_ok = self.set_tx_queue_enable(false).is_ok();
        if rx_ok && tx_ok {
            st.hmc.clear_hardware(self.mmio);
        }
        st.aq.borrow_mut().shutdown(self.mmio);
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
        if let Some(st) = self.active.as_mut() {
            Self::apply_filters_inner(self.mmio, &mut st.aq.borrow_mut(), st.vsi_seid, filters)?;
        }
        Ok(())
    }

    fn transmit(&mut self, frame: &[u8]) -> Result<(), NetError> {
        if frame.len() < ETHERNET_HEADER_LEN || frame.len() > ETHERNET_MAX_FRAME_LEN {
            return Err(NetError::InvalidParameter);
        }
        let Some(st) = self.active.as_mut() else {
            return Err(NetError::NotStarted);
        };

        // Reap any completed TX descriptors before checking ring capacity.
        while st.tx_in_flight > 0 {
            let desc = st.tx_ring.cells::<TxDesc>()[usize::from(st.tx_head)].get();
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
        let off = usize::from(idx) * TX_BUF_SIZE;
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
        st.tx_ring.cells()[usize::from(idx)].set(desc);
        barrier::mmio_write();

        st.tx_tail = (idx + 1) % NUM_TX_DESC;
        st.tx_in_flight += 1;
        self.mmio.write32(regs::qtx_tail(0), u32::from(st.tx_tail));
        Ok(())
    }

    fn receive(&mut self, buf: &mut [MaybeUninit<u8>]) -> Result<usize, NetError> {
        let mmio = self.mmio;
        let Some(st) = self.active.as_mut() else {
            return Err(NetError::NotStarted);
        };

        match Self::peek_deliverable_rx(mmio, st) {
            None => Err(NetError::NotReady),
            Some((idx, len)) => {
                if buf.len() < len {
                    Err(NetError::BufferTooSmall { required: len })
                } else {
                    let off = usize::from(idx) * usize::from(RX_BUF_SIZE);
                    // SAFETY: `off + len <= rx_bufs.size()`, disjoint from `buf[..len]`.
                    unsafe {
                        let src = (st.rx_bufs.cpu_address() as *const u8).add(off);
                        ptr::copy_nonoverlapping(src, buf.as_mut_ptr().cast::<u8>(), len);
                    }
                    st.rx_cur = (idx + 1) % NUM_RX_DESC;
                    Self::repost_rx_slot(mmio, st, idx);
                    Ok(len)
                }
            }
        }
    }

    fn has_rx_packet(&mut self) -> bool {
        let mmio = self.mmio;
        let Some(st) = self.active.as_mut() else {
            return false;
        };
        Self::peek_deliverable_rx(mmio, st).is_some()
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
