use tock_registers::{LocalRegisterCopy, Read, Write, register_bitfields};

use crate::barrier;

use super::IntelFamily;
use super::regs::{
    EXTCNF_CTRL, MDIC,
    e1000::{self, Interface as _},
    poll_until,
};

const MII_BMCR: u32 = 0;
const MII_BMSR: u32 = 1;
/// IGP / HV PHY page select register (`page << 5`), addressed at MDIO address 1.
const IGP_PAGE_SELECT: u32 = 31;

register_bitfields![u16,
    BMCR [
        FULL_DUPLEX OFFSET(8) NUMBITS(1) [],
        RESTART_AUTONEG OFFSET(9) NUMBITS(1) [],
        ISOLATE OFFSET(10) NUMBITS(1) [],
        POWER_DOWN OFFSET(11) NUMBITS(1) [],
        AUTONEG_ENABLE OFFSET(12) NUMBITS(1) []
    ]
];
const BMSR_LINK_STATUS: u16 = 1 << 2;

/// PHY access, holding `SWFLAG` where firmware shares the PHY.
pub struct SwFlagGuard {
    regs: e1000::Real,
    held: bool,
}

impl SwFlagGuard {
    pub fn acquire(regs: e1000::Real, family: IntelFamily, name: &str) -> Option<Self> {
        if !family.is_ich_pch() {
            return Some(Self { regs, held: false });
        }

        // Wait for any existing owner (firmware/ME) to release SWFLAG.
        let free = poll_until(100, 100, || {
            (!regs.extcnf_ctrl().is_set(EXTCNF_CTRL::SWFLAG)).then_some(())
        });
        if free.is_none() {
            log::warn!("{name}: EXTCNF_CTRL.SWFLAG held by another owner");
            return None;
        }

        // Request ownership and confirm hardware granted it.
        regs.extcnf_ctrl().modify(EXTCNF_CTRL::SWFLAG::SET);
        barrier::mmio_write();

        let granted = poll_until(100, 100, || {
            regs.extcnf_ctrl().is_set(EXTCNF_CTRL::SWFLAG).then_some(())
        });
        if granted.is_some() {
            return Some(Self { regs, held: true });
        }

        regs.extcnf_ctrl().modify(EXTCNF_CTRL::SWFLAG::CLEAR);
        log::warn!("{name}: timed out confirming EXTCNF_CTRL.SWFLAG");
        None
    }

    /// Consume the guard immediately before `CTRL.RST` (hardware auto-clears `SWFLAG`).
    pub fn consume_for_reset(self) {
        core::mem::forget(self);
    }

    pub fn mdic_read(&self, phy_addr: u32, reg: u32) -> Option<u16> {
        let regs = self.regs;
        regs.mdic()
            .write(MDIC::REGADD.val(reg) + MDIC::PHYADD.val(phy_addr) + MDIC::OP::Read);
        poll_until(10, 50, || {
            let cur = regs.mdic().extract();
            if cur.is_set(MDIC::E) {
                Some(None)
            } else if cur.is_set(MDIC::R) {
                Some(Some(cur.read(MDIC::DATA) as u16))
            } else {
                None
            }
        })
        .flatten()
    }

    pub fn mdic_write(&self, phy_addr: u32, reg: u32, data: u16) -> bool {
        let regs = self.regs;
        regs.mdic().write(
            MDIC::DATA.val(u32::from(data))
                + MDIC::REGADD.val(reg)
                + MDIC::PHYADD.val(phy_addr)
                + MDIC::OP::Write,
        );
        poll_until(10, 50, || {
            let cur = regs.mdic().extract();
            if cur.is_set(MDIC::E) {
                Some(false)
            } else if cur.is_set(MDIC::R) {
                Some(true)
            } else {
                None
            }
        })
        .unwrap_or(false)
    }

    /// Read a paged HV/I217 PHY register (`page >= 768` uses MDIO address 1 for
    /// both page select and register access).
    pub fn hv_read(&self, (page, reg): (u16, u32)) -> Option<u16> {
        let addr = if page >= 768 { 1 } else { 2 };
        if !self.mdic_write(1, IGP_PAGE_SELECT, page << 5) {
            return None;
        }
        self.mdic_read(addr, reg)
    }

    /// Write a paged HV/I217 PHY register (`page >= 768` uses MDIO address 1 for
    /// both page select and register access).
    pub fn hv_write(&self, (page, reg): (u16, u32), val: u16) -> bool {
        let addr = if page >= 768 { 1 } else { 2 };
        if !self.mdic_write(1, IGP_PAGE_SELECT, page << 5) {
            return false;
        }
        self.mdic_write(addr, reg, val)
    }

    /// Restart once on queue start. AN_ENABLE alone does not mean the PHY
    /// is awake or that negotiation is progressing.
    pub fn ensure_autoneg_started(&self, phy_addr: u32) {
        let (Some(bmcr), Some(bmsr)) = (
            self.mdic_read(phy_addr, MII_BMCR),
            self.mdic_read(phy_addr, MII_BMSR),
        ) else {
            return;
        };
        if bmcr == u16::MAX || bmsr == u16::MAX || bmsr & BMSR_LINK_STATUS != 0 {
            return;
        }
        let mut wake = LocalRegisterCopy::new(bmcr);
        wake.modify(
            BMCR::POWER_DOWN::CLEAR
                + BMCR::ISOLATE::CLEAR
                + BMCR::FULL_DUPLEX::SET
                + BMCR::RESTART_AUTONEG::SET
                + BMCR::AUTONEG_ENABLE::SET,
        );
        let _ = self.mdic_write(phy_addr, MII_BMCR, wake.get());
    }
}

impl Drop for SwFlagGuard {
    fn drop(&mut self) {
        if self.held {
            self.regs.extcnf_ctrl().modify(EXTCNF_CTRL::SWFLAG::CLEAR);
        }
    }
}
