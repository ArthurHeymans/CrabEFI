//! Intel GbE PHY access and `EXTCNF_CTRL.SWFLAG` ownership guard.

use crate::barrier;
use crate::drivers::mmio::MmioRegion;

use super::IntelFamily;
use super::regs::{
    EXTCNF_CTRL, MDIC, REG_EXTCNF_CTRL, REG_MDIC, modify_reg, poll_until, read_reg, write_reg,
};

/// IEEE 802.3 Clause 22 MII register addresses.
const MII_BMCR: u32 = 0;
const MII_BMSR: u32 = 1;
/// IGP / HV PHY page select register (`page << 5`), addressed at MDIO address 1.
const IGP_PAGE_SELECT: u32 = 31;

/// BMCR: Full Duplex (0x0100) | Restart AN (0x0200) | Enable AN (0x1000).
const BMCR_AN_RESTART: u16 = 0x1300;
/// BMCR: Autonegotiation Enable (0x1000).
const BMCR_AN_ENABLE: u16 = 0x1000;
/// BMSR: Link Status (bit 2).
const BMSR_LINK_STATUS: u16 = 1 << 2;
/// BMSR: Autonegotiation Complete (bit 5).
const BMSR_AN_COMPLETE: u16 = 1 << 5;

/// Opaque RAII ownership token for `EXTCNF_CTRL.SWFLAG` on ICH/PCH controllers.
///
/// All PHY MDIC methods live on this guard and its inner state is private, so
/// callers cannot forge a no-semaphore token for an ICH/PCH controller.
pub struct SwFlagGuard<'a> {
    inner: GuardKind<'a>,
}

enum GuardKind<'a> {
    /// Semaphore acquired on an ICH/PCH/SPT controller; released on drop unless
    /// consumed by [`SwFlagGuard::consume_for_reset`].
    Held(&'a MmioRegion),
    /// Discrete controller with no `EXTCNF_CTRL.SWFLAG` semaphore.
    NotNeeded(&'a MmioRegion),
}

impl<'a> SwFlagGuard<'a> {
    /// Acquire `EXTCNF_CTRL.SWFLAG` when required by `family`, or return an
    /// unforgeable no-semaphore token on discrete controllers.
    ///
    /// Returns `None` without touching `SWFLAG` if another owner holds the flag
    /// for the entire wait window.
    pub fn acquire(mmio: &'a MmioRegion, family: IntelFamily, name: &str) -> Option<Self> {
        if !family.is_ich_pch() {
            return Some(Self {
                inner: GuardKind::NotNeeded(mmio),
            });
        }

        // Wait for any existing owner (firmware/ME) to release SWFLAG.
        let free = poll_until(100, 100, || {
            (!read_reg::<EXTCNF_CTRL::Register>(mmio, REG_EXTCNF_CTRL).is_set(EXTCNF_CTRL::SWFLAG))
                .then_some(())
        });
        if free.is_none() {
            log::warn!("{name}: EXTCNF_CTRL.SWFLAG held by another owner");
            return None;
        }

        // Request ownership and confirm hardware granted it.
        modify_reg(mmio, REG_EXTCNF_CTRL, EXTCNF_CTRL::SWFLAG::SET);
        barrier::mmio_write();

        let granted = poll_until(100, 100, || {
            read_reg::<EXTCNF_CTRL::Register>(mmio, REG_EXTCNF_CTRL)
                .is_set(EXTCNF_CTRL::SWFLAG)
                .then_some(())
        });
        if granted.is_some() {
            return Some(Self {
                inner: GuardKind::Held(mmio),
            });
        }

        modify_reg(mmio, REG_EXTCNF_CTRL, EXTCNF_CTRL::SWFLAG::CLEAR);
        log::warn!("{name}: timed out confirming EXTCNF_CTRL.SWFLAG");
        None
    }

    /// Consume the guard immediately before `CTRL.RST` (hardware auto-clears `SWFLAG`).
    pub fn consume_for_reset(self) {
        core::mem::forget(self);
    }

    fn mmio(&self) -> &'a MmioRegion {
        match self.inner {
            GuardKind::Held(m) | GuardKind::NotNeeded(m) => m,
        }
    }

    /// Perform a Clause 22 MDIO read at `phy_addr`.
    pub fn mdic_read(&self, phy_addr: u32, reg: u32) -> Option<u16> {
        let mmio = self.mmio();
        write_reg(
            mmio,
            REG_MDIC,
            MDIC::REGADD.val(reg) + MDIC::PHYADD.val(phy_addr) + MDIC::OP::Read,
        );
        poll_until(10, 50, || {
            let cur = read_reg::<MDIC::Register>(mmio, REG_MDIC);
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

    /// Perform a Clause 22 MDIO write at `phy_addr`.
    pub fn mdic_write(&self, phy_addr: u32, reg: u32, data: u16) -> bool {
        let mmio = self.mmio();
        write_reg(
            mmio,
            REG_MDIC,
            MDIC::DATA.val(u32::from(data))
                + MDIC::REGADD.val(reg)
                + MDIC::PHYADD.val(phy_addr)
                + MDIC::OP::Write,
        );
        poll_until(10, 50, || {
            let cur = read_reg::<MDIC::Register>(mmio, REG_MDIC);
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

    /// Kick Clause 22 PHY autonegotiation once if link is down and autoneg is
    /// not already in progress.
    pub fn ensure_autoneg_started(&self, phy_addr: u32) {
        let (Some(bmcr), Some(bmsr)) = (
            self.mdic_read(phy_addr, MII_BMCR),
            self.mdic_read(phy_addr, MII_BMSR),
        ) else {
            return;
        };
        let an_enabled = (bmcr & BMCR_AN_ENABLE) != 0;
        let an_done = (bmsr & BMSR_AN_COMPLETE) != 0;
        let link_up = (bmsr & BMSR_LINK_STATUS) != 0;
        if an_enabled && !an_done && !link_up {
            return;
        }
        let _ = self.mdic_write(phy_addr, MII_BMCR, BMCR_AN_RESTART);
    }
}

impl Drop for SwFlagGuard<'_> {
    fn drop(&mut self) {
        if let GuardKind::Held(mmio) = self.inner {
            modify_reg(mmio, REG_EXTCNF_CTRL, EXTCNF_CTRL::SWFLAG::CLEAR);
        }
    }
}
