//! Context bit offsets match Linux `i40e_lan_hmc.c`.

use core::ptr;

use crate::barrier;
use crate::dma::{DmaBuffer, DmaDomain, DmaMask};
use crate::drivers::net::NetError;
use crate::drivers::net::i40e::regs::{
    GLHMC_OBJSZ, PFHMC_SDCMD, PFHMC_SDDATALOW, flush,
    i40e::{self, Interface as _},
};
use tock_registers::{Read, RegisterArray, Write};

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
    pub fn init(regs: i40e::Real, dma: DmaDomain, pf_id: u8) -> Result<Self, NetError> {
        let tx_exp = regs.glhmc_lantxobjsz().read(GLHMC_OBJSZ::EXPONENT);
        let rx_exp = regs.glhmc_lanrxobjsz().read(GLHMC_OBJSZ::EXPONENT);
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

        // Bases (in 512-byte units) and counts of this function's objects. Look
        // them up before the device can use the buffers.
        let pf = usize::from(pf_id);
        let object_space = (|| {
            Some([
                (regs.glhmc_lantxbase().get(pf)?, 0),
                (regs.glhmc_lantxcnt().get(pf)?, 1),
                (
                    regs.glhmc_lanrxbase().get(pf)?,
                    (rx_base / HMC_L2OBJ_ALIGN) as u32,
                ),
                (regs.glhmc_lanrxcnt().get(pf)?, 1),
                (regs.glhmc_fcoeddpbase().get(pf)?, 0),
                (regs.glhmc_fcoeddpcnt().get(pf)?, 0),
                (regs.glhmc_fcoefbase().get(pf)?, 0),
                (regs.glhmc_fcoefcnt().get(pf)?, 0),
            ])
        })()
        .ok_or(NetError::DeviceError)?;

        // PD entry 0: 4 KiB-aligned backing page physical address | valid bit 0.
        let pd0 = backing_phys | 1;
        pd_table.cells::<u64>()[0].set(pd0.to_le());
        barrier::mmio_write();

        // Program SD 0 in paged mode (PMSDTYPE = 0, PMSDVALID = 1, PMSDBPCOUNT = 512).
        regs.pfhmc_sddatahigh().set((pd_phys >> 32) as u32);
        regs.pfhmc_sddatalow().write(
            PFHMC_SDDATALOW::ADDRESS.val(pd_phys as u32 >> 12)
                + PFHMC_SDDATALOW::BPCOUNT.val(HMC_MAX_BP_COUNT)
                + PFHMC_SDDATALOW::TYPE::Paged
                + PFHMC_SDDATALOW::VALID::SET,
        );
        regs.pfhmc_sdcmd().write(PFHMC_SDCMD::PMSDWR::SET);
        regs.pfhmc_pdinv().set(0); // sd_idx = 0, pd_idx = 0

        for (register, value) in object_space {
            register.set(value);
        }
        flush(regs);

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
        regs: i40e::Real,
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
        regs.pfhmc_pdinv().set(0);
        flush(regs);
        Ok(())
    }

    pub fn write_rx_context(
        &mut self,
        regs: i40e::Real,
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
        regs.pfhmc_pdinv().set(0);
        flush(regs);
        Ok(())
    }

    pub fn clear_hardware(&mut self, regs: i40e::Real) {
        self.pd_table.cells::<u64>()[0].set(0);
        barrier::mmio_write();
        regs.pfhmc_pdinv().set(0);
        regs.pfhmc_sddatahigh().set(0);
        regs.pfhmc_sddatalow()
            .write(PFHMC_SDDATALOW::BPCOUNT.val(HMC_MAX_BP_COUNT));
        regs.pfhmc_sdcmd().write(PFHMC_SDCMD::PMSDWR::SET);
        let pf = usize::from(self.pf_id);
        for count in [regs.glhmc_lantxcnt().get(pf), regs.glhmc_lanrxcnt().get(pf)]
            .into_iter()
            .flatten()
        {
            count.set(0);
        }
        flush(regs);
    }
}
