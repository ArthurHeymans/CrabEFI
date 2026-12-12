//! Minimal paged-mode Host Memory Cache (HMC) for 1 TX + 1 RX LAN queue.
//!
//! Uses a single paged Segment Descriptor (SD 0) pointing to one 4 KiB Page
//! Descriptor table and one 4 KiB backing page, which comfortably holds both
//! the TX queue context (offset 0) and RX queue context (aligned to 512 B).
//! Context bit offsets match Linux `i40e_lan_hmc.c`.

use core::ptr;

use crate::barrier;
use crate::dma::{DmaBuffer, DmaDomain, DmaMask};
use crate::drivers::net::NetError;
use crate::drivers::net::i40e::regs::{self, Mmio};

const HMC_PAGE_SIZE: usize = 4096;
const HMC_L2OBJ_ALIGN: usize = 512;
const HMC_MAX_BP_COUNT: u32 = 512;

/// Write `width` bits (1..=64) of `val` into `dst` starting at bit offset `lsb`
/// in little-endian bit order (matching `i40e_set_hmc_context`).
pub fn pack_bits(dst: &mut [u8], lsb: usize, width: usize, val: u64) {
    debug_assert!((1..=64).contains(&width));
    let masked = if width == 64 {
        val
    } else {
        val & ((1u64 << width) - 1)
    };
    for bit in 0..width {
        if ((masked >> bit) & 1) != 0 {
            let pos = lsb + bit;
            dst[pos / 8] |= 1u8 << (pos % 8);
        }
    }
}

/// Parameters for LAN TX Queue 0 HMC context (`i40e_hmc_txq_ce_info`).
pub struct TxQueueContext {
    /// Physical address of the TX descriptor ring (must be 128-byte aligned).
    pub ring_phys: u64,
    /// Number of TX descriptors in the ring.
    pub qlen: u16,
    /// Queue-set handle for TC0 from `GetVsiParams` / `UpdateVsiParams`.
    pub rdylist: u16,
}

/// Pack a LAN TX queue context into `dst` (must be zeroed and >= 128 bytes).
pub fn pack_tx_context(dst: &mut [u8], ctx: &TxQueueContext) {
    debug_assert!(dst.len() >= 128);
    debug_assert_eq!(ctx.ring_phys % 128, 0);
    // new_context = 1 (bit 30, width 1)
    pack_bits(dst, 30, 1, 1);
    // base = ring_phys / 128 (bit 32, width 57)
    pack_bits(dst, 32, 57, ctx.ring_phys >> 7);
    // line 1: head_wb_ena = 0 (bit 160), qlen (bit 161, width 13)
    pack_bits(dst, 33 + 128, 13, u64::from(ctx.qlen));
    // line 7: rdylist (bit 84 + 7*128, width 10), rdylist_act = 0
    pack_bits(dst, 84 + 7 * 128, 10, u64::from(ctx.rdylist));
}

/// Parameters for LAN RX Queue 0 HMC context (`i40e_hmc_rxq_ce_info`).
pub struct RxQueueContext {
    /// Physical address of the RX descriptor ring (must be 128-byte aligned).
    pub ring_phys: u64,
    /// Number of RX descriptors in the ring.
    pub qlen: u16,
    /// Per-descriptor RX buffer size in bytes (multiple of 128, e.g. 2048).
    pub buf_size: u16,
    /// Maximum frame size in bytes (e.g. 1522).
    pub rxmax: u16,
}

/// Pack a LAN RX queue context into `dst` (must be zeroed and >= 32 bytes).
pub fn pack_rx_context(dst: &mut [u8], ctx: &RxQueueContext) {
    debug_assert!(dst.len() >= 32);
    debug_assert_eq!(ctx.ring_phys % 128, 0);
    debug_assert_eq!(ctx.buf_size % 128, 0);
    // base = ring_phys / 128 (bit 32, width 57)
    pack_bits(dst, 32, 57, ctx.ring_phys >> 7);
    // qlen (bit 89, width 13)
    pack_bits(dst, 89, 13, u64::from(ctx.qlen));
    // dbuff = buf_size / 128 (bit 102, width 7)
    pack_bits(dst, 102, 7, u64::from(ctx.buf_size >> 7));
    // dtype = 0 (no header split), dsize = 0 (16-byte RX descriptors)
    // crcstrip = 1 (bit 117, width 1)
    pack_bits(dst, 117, 1, 1);
    // l2tsel = 0 (bit 119): keep VLAN tags in the packet buffer (matches 1G driver)
    // rxmax (bit 174, width 14)
    pack_bits(dst, 174, 14, u64::from(ctx.rxmax));
    // lrxqthresh = 1 (bit 198, width 3)
    pack_bits(dst, 198, 3, 1);
    // prefena = 1 (bit 201, width 1)
    pack_bits(dst, 201, 1, 1);
}

/// Paged-mode HMC backing store for 1 TX queue and 1 RX queue.
pub struct LanHmc {
    pd_table: DmaBuffer,
    backing_page: DmaBuffer,
    tx_obj_sz: usize,
    rx_base: usize,
    rx_obj_sz: usize,
    pf_id: u8,
}

impl LanHmc {
    /// Allocate and program SD 0 / PD 0 and FPM base/count registers for 1 TX + 1 RX queue.
    pub fn init(mmio: Mmio, dma: DmaDomain, pf_id: u8) -> Result<Self, NetError> {
        let tx_exp = mmio.read32(regs::GLHMC_LANTXOBJSZ) & 0xF;
        let rx_exp = mmio.read32(regs::GLHMC_LANRXOBJSZ) & 0xF;
        let tx_obj_sz = 1usize.checked_shl(tx_exp).ok_or(NetError::DeviceError)?;
        let rx_obj_sz = 1usize.checked_shl(rx_exp).ok_or(NetError::DeviceError)?;
        if tx_obj_sz < 128 || rx_obj_sz < 32 {
            return Err(NetError::DeviceError);
        }

        let rx_base = tx_obj_sz.next_multiple_of(HMC_L2OBJ_ALIGN);
        if rx_base.saturating_add(rx_obj_sz) > HMC_PAGE_SIZE {
            return Err(NetError::DeviceError);
        }

        let pd_table = DmaBuffer::allocate_in_domain(HMC_PAGE_SIZE, DmaMask::bits64(), dma)?;
        let backing_page = DmaBuffer::allocate_in_domain(HMC_PAGE_SIZE, DmaMask::bits64(), dma)?;

        let pd_phys = pd_table.dma_address();
        let backing_phys = backing_page.dma_address();
        if (pd_phys & 0xFFF) != 0 || (backing_phys & 0xFFF) != 0 {
            log::error!(
                "i40e: HMC DMA addresses not 4 KiB aligned (pd={pd_phys:#x}, bp={backing_phys:#x})"
            );
            return Err(NetError::DeviceError);
        }

        // PD entry 0: 4 KiB-aligned backing page physical address | valid bit 0.
        let pd0 = backing_phys | 1;
        // SAFETY: `pd_table` is 4 KiB aligned and owns `HMC_PAGE_SIZE` bytes.
        unsafe { ptr::write_volatile(pd_table.cpu_address() as *mut u64, pd0.to_le()) };
        barrier::mmio_write();

        // Program SD 0 in paged mode (PMSDTYPE = 0, PMSDVALID = 1, PMSDBPCOUNT = 512).
        let sd_high = (pd_phys >> 32) as u32;
        let sd_low = (pd_phys as u32)
            | (HMC_MAX_BP_COUNT << regs::PFHMC_SDDATALOW_BPCOUNT_SHIFT)
            | regs::PFHMC_SDDATALOW_VALID;
        mmio.write32(regs::PFHMC_SDDATAHIGH, sd_high);
        mmio.write32(regs::PFHMC_SDDATALOW, sd_low);
        mmio.write32(regs::PFHMC_SDCMD, regs::PFHMC_SDCMD_PMSDWR); // sd_index = 0
        mmio.write32(regs::PFHMC_PDINV, 0); // sd_idx = 0, pd_idx = 0

        // Program FPM object bases (in 512-byte units) and counts for this PF.
        mmio.write32(regs::glhmc_lantxbase(pf_id), 0);
        mmio.write32(regs::glhmc_lantxcnt(pf_id), 1);
        mmio.write32(
            regs::glhmc_lanrxbase(pf_id),
            (rx_base / HMC_L2OBJ_ALIGN) as u32,
        );
        mmio.write32(regs::glhmc_lanrxcnt(pf_id), 1);
        mmio.write32(regs::glhmc_fcoeddpbase(pf_id), 0);
        mmio.write32(regs::glhmc_fcoeddpcnt(pf_id), 0);
        mmio.write32(regs::glhmc_fcoefbase(pf_id), 0);
        mmio.write32(regs::glhmc_fcoefcnt(pf_id), 0);
        mmio.flush();

        Ok(Self {
            pd_table,
            backing_page,
            tx_obj_sz,
            rx_base,
            rx_obj_sz,
            pf_id,
        })
    }

    /// Write TX queue 0 context into the HMC backing page and invalidate PD 0.
    pub fn write_tx_context(&mut self, mmio: Mmio, ctx: &TxQueueContext) -> Result<(), NetError> {
        if !ctx.ring_phys.is_multiple_of(128) {
            return Err(NetError::DeviceError);
        }
        let mut staged = [0u8; 256];
        let len = self.tx_obj_sz.min(staged.len());
        pack_tx_context(&mut staged[..len], ctx);
        // SAFETY: `backing_page` is `HMC_PAGE_SIZE` bytes and `tx_obj_sz <= HMC_PAGE_SIZE`.
        unsafe {
            let dst = self.backing_page.cpu_address() as *mut u8;
            ptr::write_bytes(dst, 0, self.tx_obj_sz);
            ptr::copy_nonoverlapping(staged.as_ptr(), dst, len);
        }
        barrier::mmio_write();
        mmio.write32(regs::PFHMC_PDINV, 0);
        mmio.flush();
        Ok(())
    }

    /// Write RX queue 0 context into the HMC backing page and invalidate PD 0.
    pub fn write_rx_context(&mut self, mmio: Mmio, ctx: &RxQueueContext) -> Result<(), NetError> {
        if !ctx.ring_phys.is_multiple_of(128) || !ctx.buf_size.is_multiple_of(128) {
            return Err(NetError::DeviceError);
        }
        let mut staged = [0u8; 64];
        let len = self.rx_obj_sz.min(staged.len());
        pack_rx_context(&mut staged[..len], ctx);
        // SAFETY: `rx_base + rx_obj_sz <= HMC_PAGE_SIZE` was verified in `init`.
        unsafe {
            let dst = (self.backing_page.cpu_address() as *mut u8).add(self.rx_base);
            ptr::write_bytes(dst, 0, self.rx_obj_sz);
            ptr::copy_nonoverlapping(staged.as_ptr(), dst, len);
        }
        barrier::mmio_write();
        mmio.write32(regs::PFHMC_PDINV, 0);
        mmio.flush();
        Ok(())
    }

    /// Clear SD 0 and FPM counts in hardware before freeing HMC pages.
    pub fn clear_hardware(&mut self, mmio: Mmio) {
        // SAFETY: `pd_table` is 4 KiB aligned and owns `HMC_PAGE_SIZE` bytes.
        unsafe { ptr::write_volatile(self.pd_table.cpu_address() as *mut u64, 0) };
        barrier::mmio_write();
        mmio.write32(regs::PFHMC_PDINV, 0);
        mmio.write32(regs::PFHMC_SDDATAHIGH, 0);
        mmio.write32(
            regs::PFHMC_SDDATALOW,
            HMC_MAX_BP_COUNT << regs::PFHMC_SDDATALOW_BPCOUNT_SHIFT,
        );
        mmio.write32(regs::PFHMC_SDCMD, regs::PFHMC_SDCMD_PMSDWR);
        mmio.write32(regs::glhmc_lantxcnt(self.pf_id), 0);
        mmio.write32(regs::glhmc_lanrxcnt(self.pf_id), 0);
        mmio.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_tx_context_matches_linux_bit_offsets() {
        let mut buf = [0u8; 128];
        pack_tx_context(
            &mut buf,
            &TxQueueContext {
                ring_phys: 0x0012_3400, // >> 7 = 0x2468
                qlen: 32,
                rdylist: 0x15A,
            },
        );
        // new_context at bit 30 => byte 3 bit 6
        assert_eq!(buf[3] & (1 << 6), 1 << 6);
        // base at bit 32 => bytes 4..11
        let base_lo = u64::from_le_bytes(buf[4..12].try_into().unwrap()) & ((1u64 << 57) - 1);
        assert_eq!(base_lo, 0x0012_3400 >> 7);
        // qlen at bit 161 (byte 20 bit 1)
        let line1_w1 = u32::from_le_bytes(buf[20..24].try_into().unwrap());
        assert_eq!((line1_w1 >> 1) & 0x1FFF, 32);
        // rdylist at bit 84 + 7*128 = 980 (byte 122 bit 4)
        let tail_w = u16::from_le_bytes([buf[122], buf[123]]);
        assert_eq!((tail_w >> 4) & 0x3FF, 0x15A);
    }

    #[test]
    fn pack_rx_context_matches_linux_bit_offsets() {
        let mut buf = [0u8; 32];
        pack_rx_context(
            &mut buf,
            &RxQueueContext {
                ring_phys: 0x00AB_C000, // >> 7 = 0x15780
                qlen: 32,
                buf_size: 2048, // >> 7 = 16
                rxmax: 1522,
            },
        );
        // base at bit 32..88
        let base_lo = u64::from_le_bytes(buf[4..12].try_into().unwrap()) & ((1u64 << 57) - 1);
        assert_eq!(base_lo, 0x00AB_C000 >> 7);
        // qlen at bit 89..101 (byte 11 bit 1)
        let w = u32::from_le_bytes(buf[11..15].try_into().unwrap());
        assert_eq!((w >> 1) & 0x1FFF, 32);
        // dbuff at bit 102..108 (byte 12 bit 6)
        assert_eq!((w >> 14) & 0x7F, 16);
        // crcstrip = 1 at bit 117 (byte 14 bit 5), l2tsel = 0 at bit 119 (byte 14 bit 7)
        assert_eq!(buf[14] & (1 << 5), 1 << 5);
        assert_eq!(buf[14] & (1 << 7), 0);
        // rxmax at bit 174 (byte 21 bit 6)
        let rxmax_w = u32::from_le_bytes([buf[21], buf[22], buf[23], 0]);
        assert_eq!((rxmax_w >> 6) & 0x3FFF, 1522);
        // lrxqthresh = 1 at bit 198 (byte 24 bit 6), prefena = 1 at bit 201 (byte 25 bit 1)
        assert_eq!((buf[24] >> 6) & 0x3, 1);
        assert_eq!(buf[25] & (1 << 1), 1 << 1);
    }
}
