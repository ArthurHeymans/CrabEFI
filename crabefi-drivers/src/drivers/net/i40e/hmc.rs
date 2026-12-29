//! Context bit offsets match Linux `i40e_lan_hmc.c`.

use core::ptr;

use crate::barrier;
use crate::dma::{DmaBuffer, DmaDomain, DmaMask};
use crate::drivers::mmio::MmioRegion;
use crate::drivers::net::NetError;
use crate::drivers::net::i40e::regs;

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

pub struct TxQueueContext {
    /// Must be 128-byte aligned.
    pub ring_phys: u64,
    pub qlen: u16,
    /// Queue-set handle for TC0 from `GetVsiParams` / `UpdateVsiParams`.
    pub rdylist: u16,
}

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

pub struct RxQueueContext {
    /// Must be 128-byte aligned.
    pub ring_phys: u64,
    pub qlen: u16,
    /// Multiple of 128 bytes.
    pub buf_size: u16,
    pub rxmax: u16,
}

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

pub struct LanHmc {
    pd_table: DmaBuffer,
    backing_page: DmaBuffer,
    tx_obj_sz: usize,
    rx_base: usize,
    rx_obj_sz: usize,
    pf_id: u8,
}

impl LanHmc {
    pub fn init(mmio: MmioRegion, dma: DmaDomain, pf_id: u8) -> Result<Self, NetError> {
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
        pd_table.cells::<u64>()[0].set(pd0.to_le());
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
        regs::flush(mmio);

        Ok(Self {
            pd_table,
            backing_page,
            tx_obj_sz,
            rx_base,
            rx_obj_sz,
            pf_id,
        })
    }

    pub fn write_tx_context(
        &mut self,
        mmio: MmioRegion,
        ctx: &TxQueueContext,
    ) -> Result<(), NetError> {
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
        regs::flush(mmio);
        Ok(())
    }

    pub fn write_rx_context(
        &mut self,
        mmio: MmioRegion,
        ctx: &RxQueueContext,
    ) -> Result<(), NetError> {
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
        regs::flush(mmio);
        Ok(())
    }

    pub fn clear_hardware(&mut self, mmio: MmioRegion) {
        self.pd_table.cells::<u64>()[0].set(0);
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
        regs::flush(mmio);
    }
}
