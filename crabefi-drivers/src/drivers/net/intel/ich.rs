//! ICH/PCH/SPT integrated Intel GbE generation parameters, ULP exit, and workarounds.

use crate::barrier;
use crate::drivers::mmio::MmioRegion;
use crate::drivers::net::NetError;
use crate::drivers::pci::{self, PciAddress};
use crate::time;

use super::phy::SwFlagGuard;
use super::regs::{
    CTRL_EXT, FEXTNVM3, FEXTNVM7, FWSM, H2ME, KABGTXD, REG_CTRL_EXT, REG_FEXTNVM3, REG_FEXTNVM7,
    REG_FWSM, REG_H2ME, REG_KABGTXD, REG_PBA, REG_PBS, modify_reg, poll_until, read_reg,
};
use super::regs::{
    FEXTNVM11, IOSFPC, Q_DCTL, Q_DH, Q_DLEN, Q_DT, RCTL, REG_FEXTNVM11, REG_IOSFPC, REG_RCTL,
    REG_STATUS, REG_TARC0, REG_TCTL, RXQ_BASE_LEGACY, SPT_RXDCTL, TARC0, TCTL, TXD_CMD_IFCS,
    TXQ_BASE_LEGACY,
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

/// ICH/PCH integrated GbE silicon generation.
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

/// Apply pre-reset silicon workarounds for ICH8.
pub fn pre_reset_workarounds(mmio: &MmioRegion, pch: PchGen) {
    if pch == PchGen::Ich8 {
        // ICH8 FIFO corruption workaround: set 8K/8K PBA and 16K PBS before reset.
        mmio.write32(REG_PBA as u64, 0x0008);
        mmio.write32(REG_PBS as u64, 0x0010);
    }
}

/// Apply post-reset silicon workarounds for ICH/PCH/SPT.
pub fn post_reset_workarounds(mmio: &MmioRegion, pch: PchGen) {
    if pch == PchGen::Spt {
        // SPT/KBL: prevent TX data corruption and limit outstanding reads to two.
        modify_reg(mmio, REG_IOSFPC, IOSFPC::TX_FIX::SET);
        modify_reg(mmio, REG_TARC0, TARC0::REQUESTS::Two);
    }
    if pch == PchGen::Pch2 {
        // Set 6-series PCH PHY Config Counter to 50 ms.
        modify_reg(mmio, REG_FEXTNVM3, FEXTNVM3::PHY_CFG_COUNTER::Ms50);
    }
    // Set bandgap SQL bias (`0x0005_0000`) on ICH/PCH.
    modify_reg(mmio, REG_KABGTXD, KABGTXD::BGSQLBIAS::DefaultBias);
}

/// Never reset an I219 with cached descriptors. A hung unit needs a PCI reset.
pub(super) fn flush_required(mmio: &MmioRegion, addr: PciAddress) -> Result<bool, NetError> {
    const DESC_RING_STATUS: u16 = 0xe4;
    const FLUSH_REQUIRED: u16 = 1 << 8;
    if mmio.read32((TXQ_BASE_LEGACY + Q_DLEN) as u64) == 0 {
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
    mmio: &MmioRegion,
    addr: PciAddress,
    rings: &ActiveRings,
) -> Result<(), NetError> {
    let head = (TXQ_BASE_LEGACY + Q_DH) as u64;
    let tail = (TXQ_BASE_LEGACY + Q_DT) as u64;
    let slot = rings.tx_tail;
    let tail_idx = u32::from(slot);
    if mmio.read32(tail) != tail_idx
        || poll_until(10, 10, || (mmio.read32(head) == tail_idx).then_some(())).is_none()
    {
        return Err(NetError::DeviceError);
    }
    modify_reg(mmio, REG_FEXTNVM11, FEXTNVM11::DISABLE_MULR_FIX::SET);
    modify_reg(mmio, REG_TCTL, TCTL::EN::SET);
    let desc = LegacyTxDesc {
        buffer_addr: rings.tx_bufs.dma_address() + u64::from(slot) * u64::from(PACKET_BUF_SIZE),
        length: 512,
        cmd: TXD_CMD_IFCS,
        ..Default::default()
    };
    // TDH caught TDT; the reserved tail slot belongs to software.
    rings.tx_ring.cells()[usize::from(slot)].set(desc);
    barrier::mmio_write();
    let next = u32::from((slot + 1) % NUM_TX_DESC);
    mmio.write32(tail, next);
    let _ = mmio.read32(REG_STATUS as u64);
    time::delay_us(250);
    if mmio.read32(head) != next {
        return Err(NetError::DeviceError);
    }
    if flush_required(mmio, addr)? {
        // RX is disabled. Latch the drain thresholds on a short enable pulse.
        let _ = mmio.read32(REG_STATUS as u64);
        time::delay_us(150);
        modify_reg(
            mmio,
            RXQ_BASE_LEGACY + Q_DCTL,
            SPT_RXDCTL::PTHRESH.val(31) + SPT_RXDCTL::HTHRESH.val(1) + SPT_RXDCTL::GRAN::SET,
        );
        modify_reg(mmio, REG_RCTL, RCTL::EN::SET);
        let _ = mmio.read32(REG_STATUS as u64);
        time::delay_us(150);
        modify_reg(mmio, REG_RCTL, RCTL::EN::CLEAR);
        let _ = mmio.read32(REG_STATUS as u64);
        if flush_required(mmio, addr)? {
            return Err(NetError::DeviceError);
        }
    }
    Ok(())
}

/// Returns `true` if management firmware allows `CTRL.PHY_RST` (`FWSM.RSPCIPHY == 1`).
pub fn phy_reset_allowed(mmio: &MmioRegion) -> bool {
    read_reg::<FWSM::Register>(mmio, REG_FWSM).is_set(FWSM::RSPCIPHY)
}

/// Exit Ultra Low Power (ULP) mode on Sunrise Point+ (I219-LM/V) controllers.
pub fn disable_ulp_spt(mmio: &MmioRegion, name: &str) -> Result<(), NetError> {
    let fwsm = read_reg::<FWSM::Register>(mmio, REG_FWSM);
    if fwsm.is_set(FWSM::FW_VALID) {
        if !fwsm.is_set(FWSM::ULP_CFG_DONE) {
            return Ok(());
        }
        modify_reg(
            mmio,
            REG_H2ME,
            H2ME::ULP::CLEAR + H2ME::ENFORCE_SETTINGS::SET,
        );

        let done = poll_until(2500, 1000, || {
            (!read_reg::<FWSM::Register>(mmio, REG_FWSM).is_set(FWSM::ULP_CFG_DONE)).then_some(())
        });
        if done.is_some() {
            modify_reg(mmio, REG_H2ME, H2ME::ENFORCE_SETTINGS::CLEAR);
            return Ok(());
        }
        log::warn!("{name}: ME ULP exit timed out");
        return Err(NetError::DeviceError);
    }

    let guard = SwFlagGuard::acquire(mmio, IntelFamily::IchPch(PchGen::Spt), name)
        .ok_or(NetError::DeviceError)?;

    // Try reading CV_SMB_CTRL directly; if the PHY is in SMBus ULP mode,
    // temporarily force SMBus mode in the MAC to reach it.
    let smb_ctrl = match guard.hv_read(HV_CV_SMB_CTRL) {
        Some(v) => v,
        None => {
            modify_reg(mmio, REG_CTRL_EXT, CTRL_EXT::FORCE_SMBUS::SET);
            barrier::mmio_write();
            time::delay_ms(50);
            let Some(v) = guard.hv_read(HV_CV_SMB_CTRL) else {
                modify_reg(mmio, REG_CTRL_EXT, CTRL_EXT::FORCE_SMBUS::CLEAR);
                return Err(NetError::DeviceError);
            };
            v
        }
    };

    // Switching the PHY interface out of SMBus mode always raises MDIC.E on
    // real hardware; ignore that expected error and verify subsequent writes.
    let _ = guard.hv_write(HV_CV_SMB_CTRL, smb_ctrl & !CV_SMB_CTRL_FORCE_SMBUS);

    // Unforce SMBus mode in MAC so subsequent PHY accesses use PCIe MDIO.
    modify_reg(mmio, REG_CTRL_EXT, CTRL_EXT::FORCE_SMBUS::CLEAR);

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

    modify_reg(mmio, REG_FEXTNVM7, FEXTNVM7::DISABLE_SMB_PERST::CLEAR);
    Ok(())
}
