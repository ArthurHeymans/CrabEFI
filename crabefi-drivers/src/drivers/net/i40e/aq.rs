//! Intel 700-series (i40e) Admin Queue (ATQ/ARQ) and firmware commands.

use core::ptr;

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, little_endian::U16};

use crate::barrier;
use crate::dma::{DmaBuffer, DmaDomain, DmaMask};
use crate::drivers::mmio::MmioRegion;
use crate::drivers::net::i40e::regs;
use crate::drivers::net::{MacAddress, NetError, dma_address_words};
use crate::time;

const AQ_RING_LEN: u16 = 8;
const AQ_DESC_SIZE: usize = 32;
const AQ_BUF_SIZE: usize = 4096;
const AQ_LG_BUF_THRESHOLD: usize = 512;

// Admin Queue descriptor flags (libie_aq_desc.flags)
pub const AQ_FLAG_DD: u16 = 1 << 0;
pub const AQ_FLAG_CMP: u16 = 1 << 1;
pub const AQ_FLAG_ERR: u16 = 1 << 2;
pub const AQ_FLAG_LB: u16 = 1 << 9;
pub const AQ_FLAG_RD: u16 = 1 << 10;
pub const AQ_FLAG_BUF: u16 = 1 << 12;
pub const AQ_FLAG_SI: u16 = 1 << 13;

// Admin Queue opcodes (i40e_adminq_cmd.h)
const OPC_QUEUE_SHUTDOWN: u16 = 0x0003;
const OPC_CLEAR_PXE_MODE: u16 = 0x0110;
const OPC_GET_SWITCH_CONFIG: u16 = 0x0200;
const OPC_UPDATE_VSI_PARAMS: u16 = 0x0211;
const OPC_GET_VSI_PARAMS: u16 = 0x0212;
const OPC_ADD_MACVLAN: u16 = 0x0250;
const OPC_SET_VSI_PROMISCUOUS: u16 = 0x0254;
const OPC_GET_LINK_STATUS: u16 = 0x0607;

const MACVLAN_CMD_SEID_VALID: u16 = 0x8000;
const MACVLAN_ADD_PERFECT_MATCH: u16 = 0x0001;
const MACVLAN_ADD_IGNORE_VLAN: u16 = 0x0004;

const SWITCH_ELEMENT_TYPE_VSI: u8 = 19;
const AQ_LINK_UP: u8 = 0x01;

// VSI property byte offsets (`struct i40e_aqc_vsi_properties_data`, 128 bytes)
const VSI_OFF_VALID_SECTIONS: usize = 0;
const VSI_OFF_PORT_VLAN_FLAGS: usize = 12;
const VSI_OFF_MAPPING_FLAGS: usize = 28;
const VSI_OFF_QUEUE_MAPPING_0: usize = 30;
const VSI_OFF_TC_MAPPING_0: usize = 62;
const VSI_OFF_QS_HANDLE_0: usize = 96;

// VSI property flags
const VSI_PROP_VLAN_VALID: u16 = 0x0004;
const VSI_PROP_QUEUE_MAP_VALID: u16 = 0x0040;
const VSI_PVLAN_MODE_ALL: u8 = 0x03;
const VSI_PVLAN_EMOD_NOTHING: u8 = 0x18;

// VSI promiscuous flags (0x0254)
const PROMISC_UNICAST: u16 = 0x0001;
const PROMISC_MULTICAST: u16 = 0x0002;
const PROMISC_BROADCAST: u16 = 0x0004;

/// `struct i40e_aqc_get_switch_config_header_resp`; the elements follow.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct SwitchConfigHeader {
    reported: U16,
    total: U16,
    reserved: [u8; 12],
}

/// `struct i40e_aqc_switch_config_element_resp`
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct SwitchElement {
    kind: u8,
    revision: u8,
    seid: U16,
    uplink_seid: U16,
    downlink_seid: U16,
    reserved: [u8; 3],
    connection_type: u8,
    scheduler_id: U16,
    element_info: U16,
}

/// 32-byte Intel Admin Queue descriptor (`struct libie_aq_desc`).
#[repr(C, align(16))]
#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
pub struct AqDesc {
    pub flags: u16,
    pub opcode: u16,
    pub datalen: u16,
    pub retval: u16,
    pub cookie_high: u32,
    pub cookie_low: u32,
    pub params: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<AqDesc>() == AQ_DESC_SIZE);

/// Result of querying link status over the Admin Queue (`0x0607`).
#[derive(Clone, Copy, Debug)]
pub struct LinkStatus {
    pub up: bool,
}

/// Polled Admin Transmit Queue with a single reusable 4 KiB indirect buffer.
///
/// ARQ is intentionally kept disabled because this firmware driver only polls
/// synchronous ATQ commands and does not post async receive buffers.
pub struct AdminQueue {
    asq_ring: DmaBuffer,
    cmd_buf: DmaBuffer,
    asq_tail: u16,
    faulted: bool,
}

impl AdminQueue {
    /// Allocate and enable the PF Admin Transmit Queue (keeping ARQ disabled).
    pub fn init(mmio: MmioRegion, dma: DmaDomain) -> Result<Self, NetError> {
        let asq_ring = DmaBuffer::allocate_in_domain(
            usize::from(AQ_RING_LEN) * AQ_DESC_SIZE,
            DmaMask::bits64(),
            dma,
        )?;
        let cmd_buf = DmaBuffer::allocate_in_domain(AQ_BUF_SIZE, DmaMask::bits64(), dma)?;

        let asq_pa = asq_ring.dma_address();
        let cmd_pa = cmd_buf.dma_address();
        if (asq_pa & 0x3F) != 0 || (cmd_pa & 0xFFF) != 0 {
            log::error!("i40e: AQ DMA addresses misaligned (asq={asq_pa:#x}, buf={cmd_pa:#x})");
            return Err(NetError::DeviceError);
        }

        // Disable ARQ cleanly; we do not post async receive buffers.
        mmio.write32(regs::PF_ARQLEN, 0);
        mmio.write32(regs::PF_ARQH, 0);
        mmio.write32(regs::PF_ARQT, 0);
        mmio.write32(regs::PF_ARQBAL, 0);
        mmio.write32(regs::PF_ARQBAH, 0);

        // Configure ATQ: program base registers BEFORE enabling.
        mmio.write32(regs::PF_ATQLEN, 0);
        mmio.write32(regs::PF_ATQH, 0);
        mmio.write32(regs::PF_ATQT, 0);
        let [asq_low, asq_high] = dma_address_words(asq_pa);
        mmio.write32(regs::PF_ATQBAL, asq_low);
        mmio.write32(regs::PF_ATQBAH, asq_high);
        if mmio.read32(regs::PF_ATQBAL) != asq_low {
            mmio.write32(regs::PF_ATQBAL, 0);
            mmio.write32(regs::PF_ATQBAH, 0);
            regs::flush(mmio);
            return Err(NetError::DeviceError);
        }
        barrier::mmio_write();
        mmio.write32(
            regs::PF_ATQLEN,
            u32::from(AQ_RING_LEN) | regs::ATQLEN_ENABLE,
        );
        regs::flush(mmio);

        Ok(Self {
            asq_ring,
            cmd_buf,
            asq_tail: 0,
            faulted: false,
        })
    }

    pub fn is_faulted(&self) -> bool {
        self.faulted
    }

    fn zero_cmd_buf(&mut self, len: usize) {
        debug_assert!(len <= AQ_BUF_SIZE);
        // SAFETY: `cmd_buf` owns `AQ_BUF_SIZE` bytes and is idle before submission.
        unsafe { ptr::write_bytes(self.cmd_buf.cpu_address() as *mut u8, 0, len) };
    }

    fn write_cmd_buf(&mut self, src: &[u8]) {
        debug_assert!(src.len() <= AQ_BUF_SIZE);
        // SAFETY: `cmd_buf` owns `AQ_BUF_SIZE` bytes and is disjoint from `src`.
        unsafe {
            ptr::copy_nonoverlapping(
                src.as_ptr(),
                self.cmd_buf.cpu_address() as *mut u8,
                src.len(),
            )
        };
    }

    fn read_cmd_buf(&self, dst: &mut [u8]) {
        debug_assert!(dst.len() <= AQ_BUF_SIZE);
        // SAFETY: `cmd_buf` owns `AQ_BUF_SIZE` bytes and is disjoint from `dst`.
        unsafe {
            ptr::copy_nonoverlapping(
                self.cmd_buf.cpu_address() as *const u8,
                dst.as_mut_ptr(),
                dst.len(),
            )
        };
    }

    /// Submit one Admin Queue command and wait up to 250 ms for firmware completion.
    fn send_command(
        &mut self,
        mmio: MmioRegion,
        opcode: u16,
        extra_flags: u16,
        params: [u8; 16],
        indirect_len: Option<usize>,
        write_to_fw: bool,
    ) -> Result<AqDesc, NetError> {
        if self.faulted {
            return Err(NetError::DeviceError);
        }

        let mut desc = AqDesc {
            flags: AQ_FLAG_SI | extra_flags,
            opcode,
            datalen: 0,
            retval: 0,
            cookie_high: 0,
            cookie_low: 0,
            params,
        };

        if let Some(len) = indirect_len {
            if len > AQ_BUF_SIZE {
                return Err(NetError::InvalidParameter);
            }
            desc.datalen = u16::try_from(len).map_err(|_| NetError::InvalidParameter)?;
            desc.flags |= AQ_FLAG_BUF;
            if len > AQ_LG_BUF_THRESHOLD {
                desc.flags |= AQ_FLAG_LB;
            }
            if write_to_fw {
                desc.flags |= AQ_FLAG_RD;
            }
            let pa = self.cmd_buf.dma_address().to_le_bytes();
            // Intel AQ layout: addr_high at params[8..12], addr_low at params[12..16].
            desc.params[8..12].copy_from_slice(&pa[4..]);
            desc.params[12..16].copy_from_slice(&pa[..4]);
        }

        let idx = self.asq_tail;
        let slot = &self.asq_ring.cells::<AqDesc>()[usize::from(idx)];
        slot.set(desc);
        barrier::mmio_write();

        self.asq_tail = (idx + 1) % AQ_RING_LEN;
        mmio.write32(regs::PF_ATQT, u32::from(self.asq_tail));

        let timeout = time::Timeout::from_ms(250);
        let mut completed = None;
        while !timeout.is_expired() {
            let atqlen = mmio.read32(regs::PF_ATQLEN);
            if (atqlen & regs::AQLEN_ERR_MASK) != 0 {
                log::warn!("i40e: ATQ error status ATQLEN={atqlen:#x} on opcode {opcode:#x}");
                self.faulted = true;
                return Err(NetError::DeviceError);
            }
            let flags = slot.get().flags;
            if (flags & (AQ_FLAG_DD | AQ_FLAG_CMP)) != 0 {
                barrier::dma_read();
                // Re-read: only this load is ordered after the barrier, so
                // only it may be trusted for `retval` and `params`.
                completed = Some(slot.get());
                break;
            }
            time::delay_us(50);
        }

        let Some(wb) = completed else {
            log::warn!("i40e: AQ command {opcode:#06x} timed out");
            self.faulted = true;
            return Err(NetError::DeviceError);
        };

        if (wb.flags & AQ_FLAG_ERR) != 0 || wb.retval != 0 {
            log::debug!(
                "i40e: AQ command {opcode:#06x} failed: flags={:#x} retval={}",
                wb.flags,
                wb.retval
            );
            return Err(NetError::DeviceError);
        }

        Ok(wb)
    }

    /// Clear any lingering PXE mode firmware state (`0x0110`).
    pub fn clear_pxe_mode(&mut self, mmio: MmioRegion) {
        let mut params = [0u8; 16];
        params[0] = 0x2; // rx_cnt = 2 (matches Linux i40e_aq_clear_pxe_mode)
        let _ = self.send_command(mmio, OPC_CLEAR_PXE_MODE, 0, params, None, false);
    }

    /// Query the default switch configuration (`0x0200`) and return the PF's main VSI SEID.
    pub fn get_default_vsi_seid(&mut self, mmio: MmioRegion) -> Result<u16, NetError> {
        if self.faulted {
            return Err(NetError::DeviceError);
        }
        const RESP_LEN: usize = 512;
        self.zero_cmd_buf(RESP_LEN);
        let _ = self.send_command(
            mmio,
            OPC_GET_SWITCH_CONFIG,
            0,
            [0u8; 16],
            Some(RESP_LEN),
            false,
        )?;
        let mut buf = [0u8; RESP_LEN];
        self.read_cmd_buf(&mut buf);
        let (header, elements) =
            SwitchConfigHeader::ref_from_prefix(&buf).map_err(|_| NetError::DeviceError)?;
        let count = elements.len() / size_of::<SwitchElement>();
        let (elements, _) = <[SwitchElement]>::ref_from_prefix_with_elems(elements, count)
            .map_err(|_| NetError::DeviceError)?;
        for element in elements.iter().take(header.reported.get().into()) {
            if element.kind == SWITCH_ELEMENT_TYPE_VSI {
                return Ok(element.seid.get());
            }
        }
        Err(NetError::DeviceError)
    }

    /// Read VSI parameters (`0x0212`), configure queue 0 mapping (`0x0211`), and return `qs_handle[0]`.
    pub fn configure_vsi_queue0(&mut self, mmio: MmioRegion, seid: u16) -> Result<u16, NetError> {
        if self.faulted {
            return Err(NetError::DeviceError);
        }
        const VSI_DATA_LEN: usize = 128;
        self.zero_cmd_buf(VSI_DATA_LEN);
        let mut params = [0u8; 16];
        params[0..2].copy_from_slice(&seid.to_le_bytes());

        // 1. Get current VSI properties
        let _ = self.send_command(
            mmio,
            OPC_GET_VSI_PARAMS,
            0,
            params,
            Some(VSI_DATA_LEN),
            false,
        )?;
        let mut props = [0u8; VSI_DATA_LEN];
        self.read_cmd_buf(&mut props);

        // 2. Update VSI to map TC0 -> queue 0 (contiguous, 2^0 = 1 queue) and pass VLANs
        let valid_sections = VSI_PROP_QUEUE_MAP_VALID | VSI_PROP_VLAN_VALID;
        props[VSI_OFF_VALID_SECTIONS..VSI_OFF_VALID_SECTIONS + 2]
            .copy_from_slice(&valid_sections.to_le_bytes());
        props[VSI_OFF_PORT_VLAN_FLAGS] = VSI_PVLAN_MODE_ALL | VSI_PVLAN_EMOD_NOTHING;
        props[VSI_OFF_MAPPING_FLAGS..VSI_OFF_MAPPING_FLAGS + 2]
            .copy_from_slice(&0u16.to_le_bytes()); // mapping_flags = CONTIG
        props[VSI_OFF_QUEUE_MAPPING_0..VSI_OFF_QUEUE_MAPPING_0 + 2]
            .copy_from_slice(&0u16.to_le_bytes()); // queue_mapping[0] = 0
        // Zero all 8 TC mappings so TC0 maps offset=0, count=2^0=1 queue (no RSS spread).
        props[VSI_OFF_TC_MAPPING_0..VSI_OFF_TC_MAPPING_0 + 16].fill(0);

        self.write_cmd_buf(&props);
        self.send_command(
            mmio,
            OPC_UPDATE_VSI_PARAMS,
            0,
            params,
            Some(VSI_DATA_LEN),
            true,
        )?;
        // The scheduler may replace the queue set on update. Never reuse the
        // previous handle or silently truncate it to the 10-bit HMC field.
        self.zero_cmd_buf(VSI_DATA_LEN);
        self.send_command(
            mmio,
            OPC_GET_VSI_PARAMS,
            0,
            params,
            Some(VSI_DATA_LEN),
            false,
        )?;
        self.read_cmd_buf(&mut props);
        let handle =
            u16::from_le_bytes([props[VSI_OFF_QS_HANDLE_0], props[VSI_OFF_QS_HANDLE_0 + 1]]);
        if handle >= 1 << 10 {
            return Err(NetError::DeviceError);
        }
        Ok(handle)
    }

    /// Add a unicast MAC filter on `seid` (`0x0250`) so the hardware switch
    /// delivers frames addressed to `mac` (ignoring VLAN tag) to queue 0.
    pub fn add_macvlan(
        &mut self,
        mmio: MmioRegion,
        seid: u16,
        mac: MacAddress,
    ) -> Result<(), NetError> {
        if self.faulted {
            return Err(NetError::DeviceError);
        }
        let mut params = [0u8; 16];
        params[0..2].copy_from_slice(&1u16.to_le_bytes()); // num_addresses = 1
        params[2..4].copy_from_slice(&(MACVLAN_CMD_SEID_VALID | seid).to_le_bytes());

        let mut elem = [0u8; 16];
        elem[0..6].copy_from_slice(mac.as_bytes());
        let flags = MACVLAN_ADD_PERFECT_MATCH | MACVLAN_ADD_IGNORE_VLAN;
        elem[8..10].copy_from_slice(&flags.to_le_bytes());
        elem[12] = 0xFF; // I40E_AQC_MM_ERR_NO_RES sentinel
        self.write_cmd_buf(&elem);

        self.send_command(mmio, OPC_ADD_MACVLAN, 0, params, Some(16), true)?;
        // AQ completion does not guarantee that each filter was installed.
        self.read_cmd_buf(&mut elem);
        if elem[12] == 0xff {
            return Err(NetError::DeviceError);
        }
        Ok(())
    }

    /// Update VSI unicast/multicast/broadcast promiscuous flags (`0x0254`).
    pub fn set_vsi_promiscuous(
        &mut self,
        mmio: MmioRegion,
        seid: u16,
        unicast: bool,
        multicast: bool,
        broadcast: bool,
    ) -> Result<(), NetError> {
        let mut flags = 0u16;
        if unicast {
            flags |= PROMISC_UNICAST;
        }
        if multicast {
            flags |= PROMISC_MULTICAST;
        }
        if broadcast {
            flags |= PROMISC_BROADCAST;
        }
        let valid = PROMISC_UNICAST | PROMISC_MULTICAST | PROMISC_BROADCAST;
        let mut params = [0u8; 16];
        params[0..2].copy_from_slice(&flags.to_le_bytes());
        params[2..4].copy_from_slice(&valid.to_le_bytes());
        params[4..6].copy_from_slice(&seid.to_le_bytes());
        let _ = self.send_command(mmio, OPC_SET_VSI_PROMISCUOUS, 0, params, None, false)?;
        Ok(())
    }

    /// Query PHY/link state (`0x0607`).
    pub fn get_link_status(&mut self, mmio: MmioRegion) -> Result<LinkStatus, NetError> {
        let mut params = [0u8; 16];
        // LSE disable (0x2) — we poll rather than using link-status interrupts.
        params[0..2].copy_from_slice(&0x0002u16.to_le_bytes());
        let wb = self.send_command(mmio, OPC_GET_LINK_STATUS, 0, params, None, false)?;
        Ok(LinkStatus {
            up: (wb.params[4] & AQ_LINK_UP) != 0,
        })
    }

    /// Inform firmware of driver unload (`0x0003`) and disable ATQ/ARQ registers.
    pub fn shutdown(&mut self, mmio: MmioRegion) {
        let mut params = [0u8; 16];
        params[0..4].copy_from_slice(&1u32.to_le_bytes()); // I40E_AQ_DRIVER_UNLOADING
        let _ = self.send_command(mmio, OPC_QUEUE_SHUTDOWN, 0, params, None, false);

        mmio.write32(regs::PF_ATQLEN, 0);
        mmio.write32(regs::PF_ATQBAL, 0);
        mmio.write32(regs::PF_ATQBAH, 0);
        mmio.write32(regs::PF_ATQH, 0);
        mmio.write32(regs::PF_ATQT, 0);

        mmio.write32(regs::PF_ARQLEN, 0);
        mmio.write32(regs::PF_ARQBAL, 0);
        mmio.write32(regs::PF_ARQBAH, 0);
        mmio.write32(regs::PF_ARQH, 0);
        mmio.write32(regs::PF_ARQT, 0);
        regs::flush(mmio);
    }
}
