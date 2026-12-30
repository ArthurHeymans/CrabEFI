use tock_registers::{Read, Write};

use crate::drivers::mmio::MmioRegion;
use crate::drivers::net::MacAddress;

use super::regs::{
    EERD_8254X, EERD_MODERN, GFPREG, HSFCTL, HSFSTS, SPT_HSFSTS_CTL, STRAP,
    e1000::{self, Interface as _},
    ich_flash::{self, Interface as _},
    poll_until,
    spt_flash::{self, Interface as _},
};

/// Active-bank signature word offset inside each 4 KiB GbE flash bank.
const ICH_NVM_SIG_WORD: u32 = 0x13;
/// FADDR holds a 24-bit byte address.
const FADDR_MASK: u32 = 0x00FF_FFFF;

pub enum Nvm {
    Eerd8254x,
    /// Modern discrete EERD layout (82573/82574/82576/I350).
    EerdModern,
    /// Hardware-sequencing GbE flash window in BAR1 (ICH8 to LPT).
    IchFlash(MmioRegion),
    /// Hardware-sequencing GbE flash window in BAR0 (SPT and later).
    SptFlash(MmioRegion),
    None,
}

impl Nvm {
    pub fn read_mac(&self, regs: e1000::Real) -> Option<MacAddress> {
        match self {
            Self::Eerd8254x => read_mac_at(0, |word| read_eerd_8254x(regs, word)),
            Self::EerdModern => read_mac_at(0, |word| read_eerd_modern(regs, word)),
            Self::IchFlash(window) => {
                // SAFETY: BAR1 of an ICH8 to LPT controller is this window.
                let flash: ich_flash::Real = unsafe { window.registers(0) };
                let gfpreg = flash.gfpreg().extract();
                let base = gfpreg.read(GFPREG::BASE);
                let end = gfpreg.read(GFPREG::LIMIT) + 1;
                if end <= base {
                    return None;
                }
                read_mac_from_banks(base << 12, ((end - base) << 12) / 2, |word| {
                    read_ich_flash(flash, word)
                })
            }
            Self::SptFlash(window) => {
                // SAFETY: the caller of `probe_and_create` found an SPT
                // controller, which has this window in BAR0.
                let flash: spt_flash::Real = unsafe { window.registers(0) };
                let size = (regs.strap().read(STRAP::NVM_SIZE) + 1) * 4096;
                read_mac_from_banks(0, size / 2, |word| read_spt_flash(flash, word))
            }
            Self::None => None,
        }
    }
}

/// The MAC address is the first three words of the NVM at word `base`.
fn read_mac_at(base: u32, read_word: impl Fn(u32) -> Option<u16>) -> Option<MacAddress> {
    let [b0, b1] = read_word(base)?.to_le_bytes();
    let [b2, b3] = read_word(base + 1)?.to_le_bytes();
    let [b4, b5] = read_word(base + 2)?.to_le_bytes();
    Some(MacAddress([b0, b1, b2, b3, b4, b5]))
}

/// Read from the bank whose word 0x13 has the valid signature (bits 15:14 are
/// 10b). `base` and `bank_size` are in bytes.
fn read_mac_from_banks(
    base: u32,
    bank_size: u32,
    read_word: impl Fn(u32) -> Option<u16>,
) -> Option<MacAddress> {
    let bank = [base / 2, (base + bank_size) / 2]
        .into_iter()
        .find(|bank| read_word(bank + ICH_NVM_SIG_WORD).is_some_and(|word| word >> 14 == 0b10))?;
    read_mac_at(bank, read_word)
}

fn read_eerd_8254x(regs: e1000::Real, word: u32) -> Option<u16> {
    let eerd = regs.eerd_8254x();
    eerd.write(EERD_8254X::ADDR.val(word) + EERD_8254X::START::SET);
    poll_until(10, 1, || {
        let value = eerd.extract();
        value
            .is_set(EERD_8254X::DONE)
            .then(|| value.read(EERD_8254X::DATA) as u16)
    })
}

fn read_eerd_modern(regs: e1000::Real, word: u32) -> Option<u16> {
    let eerd = regs.eerd();
    eerd.write(EERD_MODERN::ADDR.val(word) + EERD_MODERN::START::SET);
    poll_until(10, 1, || {
        let value = eerd.extract();
        value
            .is_set(EERD_MODERN::DONE)
            .then(|| value.read(EERD_MODERN::DATA) as u16)
    })
}

fn read_ich_flash(flash: ich_flash::Real, word: u32) -> Option<u16> {
    let status = flash.hsfsts();
    // Wait for any previous cycle.
    let ready = poll_until(50, 10, || {
        let status = status.extract();
        (!status.is_set(HSFSTS::FLCIP)).then_some(status)
    })?;
    if !ready.is_set(HSFSTS::FLDESVALID) {
        return None;
    }
    // Clear stale results, which are write-1-to-clear.
    status.write(HSFSTS::FLCDONE::SET + HSFSTS::FLCERR::SET + HSFSTS::DAEL::SET);
    flash.faddr().set((word * 2) & FADDR_MASK);
    // Two bytes: the count is zero-based.
    flash
        .hsfctl()
        .write(HSFCTL::FLDBCOUNT.val(1) + HSFCTL::FLCYCLE::Read + HSFCTL::FLCGO::SET);
    let done = poll_until(50, 10, || {
        let status = status.extract();
        status.is_set(HSFSTS::FLCDONE).then_some(status)
    })?;
    if done.is_set(HSFSTS::FLCERR) || done.is_set(HSFSTS::DAEL) {
        return None;
    }
    Some(flash.fdata0().get() as u16)
}

fn read_spt_flash(flash: spt_flash::Real, word: u32) -> Option<u16> {
    let status = flash.hsfsts_ctl();
    // Wait for any previous cycle.
    let ready = poll_until(50, 10, || {
        let status = status.extract();
        (!status.is_set(SPT_HSFSTS_CTL::FLCIP)).then_some(status)
    })?;
    if !ready.is_set(SPT_HSFSTS_CTL::FLDESVALID) {
        return None;
    }
    // Clear stale results, which are write-1-to-clear.
    status.write(
        SPT_HSFSTS_CTL::FLCDONE::SET + SPT_HSFSTS_CTL::FLCERR::SET + SPT_HSFSTS_CTL::DAEL::SET,
    );
    let address = word * 2;
    flash.faddr().set(address & !3 & FADDR_MASK);
    // SPT reads whole dwords: the count is zero-based.
    status.write(
        SPT_HSFSTS_CTL::FLDBCOUNT.val(3)
            + SPT_HSFSTS_CTL::FLCYCLE::Read
            + SPT_HSFSTS_CTL::FLCGO::SET,
    );
    let done = poll_until(50, 10, || {
        let status = status.extract();
        status.is_set(SPT_HSFSTS_CTL::FLCDONE).then_some(status)
    })?;
    if done.is_set(SPT_HSFSTS_CTL::FLCERR) || done.is_set(SPT_HSFSTS_CTL::DAEL) {
        return None;
    }
    Some((flash.fdata0().get() >> ((address & 2) * 8)) as u16)
}
