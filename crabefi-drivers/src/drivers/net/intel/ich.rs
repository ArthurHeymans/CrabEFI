use crate::barrier;
use crate::drivers::net::NetError;
use crate::drivers::pci::{self, PciAddress};
use crate::time;
use tock_registers::{Read, Write};

use super::phy::SwFlagGuard;
use super::regs::{
    CTRL_EXT, FEXTNVM3, FEXTNVM7, FEXTNVM11, FWSM, H2ME, IOSFPC, KABGTXD, QDCTL, RCTL, TARC0, TCTL,
    TXD_CMD_IFCS,
    e1000::{self, Interface as _},
    poll_until,
    queue::Interface as _,
};
use super::{ActiveRings, IntelFamily, LegacyTxDesc, NUM_TX_DESC, PACKET_BUF_SIZE};

// HV / I217 paged PHY registers used for SPT ULP exit (all on pages >= 768, MDIO addr 1).
const HV_CV_SMB_CTRL: (u16, u32) = (769, 23);
const HV_PM_CTRL: (u16, u32) = (770, 17);
const HV_I218_ULP_CONFIG1: (u16, u32) = (779, 16);

const CV_SMB_CTRL_FORCE_SMBUS: u16 = 1 << 0;
const HV_PM_CTRL_K1_ENABLE: u16 = 1 << 14;
const I218_ULP_CONFIG1_START: u16 = 1 << 0;
const I218_ULP_CONFIG1_CLEAR_MASK: u16 =
    (1 << 2) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 8) | (1 << 10) | (1 << 11) | (1 << 12);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PchGen {
    /// ICH8-M (82566MM — ThinkPad X61/T61): BAR1 flash, IGP3 PHY @ addr 1.
    Ich8,
    /// ICH9-M: BAR1 flash, IGP or integrated BM PHY depending on PCI ID.
    Ich9,
    /// 5-series PCH (82577LM — ThinkPad X201): BAR1 flash, HV PHY @ addr 2.
    Pch,
    /// 6-series PCH2 (82579LM — ThinkPad X220): BAR1 flash, HV PHY @ addr 2.
    Pch2,
    /// 8-series LPT (I217-LM/V): BAR1 flash, I217 HV PHY @ addr 2.
    Lpt,
    /// Sunrise Point+ (I219-LM/V — M900 Tiny, ThinkPad T480): in-BAR0 flash
    /// at `0xE000`, I217 HV PHY @ addr 2, ULP exit protocol.
    Spt,
}

impl PchGen {
    /// PCH and newer poll `STATUS.LAN_INIT_DONE` after MAC reset instead of
    /// `EECD.AUTO_RD` (offset `0x10` is `FEXTNVM6` on PCH+).
    pub const fn uses_lan_init_done(self) -> bool {
        matches!(self, Self::Pch | Self::Pch2 | Self::Lpt | Self::Spt)
    }

    /// Whether the GbE flash window lives at BAR0 offset `0xE000` (SPT+)
    /// rather than PCI BAR1 (ICH8–LPT).
    pub const fn flash_in_bar0(self) -> bool {
        matches!(self, Self::Spt)
    }
}

pub fn pre_reset_workarounds(regs: e1000::Real, pch: PchGen) {
    if pch == PchGen::Ich8 {
        // ICH8 FIFO corruption workaround: set 8K/8K PBA and 16K PBS before reset.
        regs.pba().set(0x0008);
        regs.pbs().set(0x0010);
    }
}

pub fn post_reset_workarounds(regs: e1000::Real, pch: PchGen) {
    if pch == PchGen::Spt {
        // SPT/KBL: prevent TX data corruption and limit outstanding reads to two.
        regs.iosfpc().modify(IOSFPC::TX_FIX::SET);
        regs.tarc0().modify(TARC0::REQUESTS::Two);
    }
    if pch == PchGen::Pch2 {
        // Set 6-series PCH PHY Config Counter to 50 ms.
        regs.fextnvm3().modify(FEXTNVM3::PHY_CFG_COUNTER::Ms50);
    }
    // Set bandgap SQL bias (`0x0005_0000`) on ICH/PCH.
    regs.kabgtxd().modify(KABGTXD::BGSQLBIAS::DefaultBias);
}

/// Never reset an I219 with cached descriptors. A hung unit needs a PCI reset.
pub(super) fn flush_required(regs: e1000::Real, addr: PciAddress) -> Result<bool, NetError> {
    const DESC_RING_STATUS: u16 = 0xe4;
    const FLUSH_REQUIRED: u16 = 1 << 8;
    if regs.txq().dlen().get() == 0 {
        return Ok(false);
    }
    let status =
        pci::try_read_config_u16(addr, DESC_RING_STATUS).map_err(|_| NetError::DeviceError)?;
    if status == u16::MAX {
        return Err(NetError::DeviceError);
    }
    Ok(status & FLUSH_REQUIRED != 0)
}

/// Drain while the queues still own live DMA mappings. The non-EOP descriptor
/// leaves an unfinished packet, so the next start must reset the MAC.
pub(super) fn flush_spt(
    regs: e1000::Real,
    addr: PciAddress,
    rings: &ActiveRings,
) -> Result<(), NetError> {
    let (head, tail) = (regs.txq().dh(), regs.txq().dt());
    let slot = rings.tx_tail;
    if tail.get() != slot as u32
        || poll_until(10, 10, || (head.get() == slot as u32).then_some(())).is_none()
    {
        return Err(NetError::DeviceError);
    }
    regs.fextnvm11().modify(FEXTNVM11::DISABLE_MULR_FIX::SET);
    regs.tctl().modify(TCTL::EN::SET);
    let desc = LegacyTxDesc {
        buffer_addr: rings.tx_bufs.dma_address() + (slot * PACKET_BUF_SIZE) as u64,
        length: 512,
        cmd: TXD_CMD_IFCS,
        ..Default::default()
    };
    // TDH caught TDT; the reserved tail slot belongs to software.
    rings.tx_ring.cells()[slot].set(desc);
    barrier::mmio_write();
    let next = ((slot + 1) % NUM_TX_DESC) as u32;
    tail.set(next);
    let _ = regs.status().get();
    time::delay_us(250);
    if head.get() != next {
        return Err(NetError::DeviceError);
    }
    if flush_required(regs, addr)? {
        // RX is disabled. Latch the drain thresholds on a short enable pulse.
        let _ = regs.status().get();
        time::delay_us(150);
        regs.rxq()
            .dctl()
            .modify(QDCTL::PTHRESH.val(31) + QDCTL::HTHRESH.val(1) + QDCTL::GRAN::SET);
        regs.rctl().modify(RCTL::EN::SET);
        let _ = regs.status().get();
        time::delay_us(150);
        regs.rctl().modify(RCTL::EN::CLEAR);
        let _ = regs.status().get();
        if flush_required(regs, addr)? {
            return Err(NetError::DeviceError);
        }
    }
    Ok(())
}

pub fn phy_reset_allowed(regs: e1000::Real) -> bool {
    regs.fwsm().is_set(FWSM::RSPCIPHY)
}

pub fn disable_ulp_spt(regs: e1000::Real, name: &str) -> Result<(), NetError> {
    let fwsm = regs.fwsm().extract();
    if fwsm.is_set(FWSM::FW_VALID) {
        if !fwsm.is_set(FWSM::ULP_CFG_DONE) {
            return Ok(());
        }
        regs.h2me()
            .modify(H2ME::ULP::CLEAR + H2ME::ENFORCE_SETTINGS::SET);

        let done = poll_until(2500, 1000, || {
            (!regs.fwsm().is_set(FWSM::ULP_CFG_DONE)).then_some(())
        });
        if done.is_some() {
            regs.h2me().modify(H2ME::ENFORCE_SETTINGS::CLEAR);
            return Ok(());
        }
        log::warn!("{name}: ME ULP exit timed out");
        return Err(NetError::DeviceError);
    }

    let guard = SwFlagGuard::acquire(regs, IntelFamily::IchPch(PchGen::Spt), name)
        .ok_or(NetError::DeviceError)?;

    // Try reading CV_SMB_CTRL directly; if the PHY is in SMBus ULP mode,
    // temporarily force SMBus mode in the MAC to reach it.
    let smb_ctrl = match guard.hv_read(HV_CV_SMB_CTRL) {
        Some(v) => v,
        None => {
            regs.ctrl_ext().modify(CTRL_EXT::FORCE_SMBUS::SET);
            barrier::mmio_write();
            time::delay_ms(50);
            let Some(v) = guard.hv_read(HV_CV_SMB_CTRL) else {
                regs.ctrl_ext().modify(CTRL_EXT::FORCE_SMBUS::CLEAR);
                return Err(NetError::DeviceError);
            };
            v
        }
    };

    // Switching the PHY interface out of SMBus mode always raises MDIC.E on
    // real hardware; ignore that expected error and verify subsequent writes.
    let _ = guard.hv_write(HV_CV_SMB_CTRL, smb_ctrl & !CV_SMB_CTRL_FORCE_SMBUS);

    // Unforce SMBus mode in MAC so subsequent PHY accesses use PCIe MDIO.
    regs.ctrl_ext().modify(CTRL_EXT::FORCE_SMBUS::CLEAR);

    // Re-enable K1 in PHY and clear sticky ULP configuration.
    let pm_ctrl = guard.hv_read(HV_PM_CTRL).ok_or(NetError::DeviceError)?;
    if !guard.hv_write(HV_PM_CTRL, pm_ctrl | HV_PM_CTRL_K1_ENABLE) {
        return Err(NetError::DeviceError);
    }

    let ulp_cfg = guard
        .hv_read(HV_I218_ULP_CONFIG1)
        .ok_or(NetError::DeviceError)?;
    let cleared = ulp_cfg & !I218_ULP_CONFIG1_CLEAR_MASK;
    if !guard.hv_write(HV_I218_ULP_CONFIG1, cleared)
        || !guard.hv_write(HV_I218_ULP_CONFIG1, cleared | I218_ULP_CONFIG1_START)
    {
        return Err(NetError::DeviceError);
    }

    regs.fextnvm7().modify(FEXTNVM7::DISABLE_SMB_PERST::CLEAR);
    Ok(())
}
