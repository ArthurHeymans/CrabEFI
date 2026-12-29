//! Intel GbE non-volatile memory readers (discrete EERD and ICH/PCH/SPT GbE flash).

use tock_registers::{LocalRegisterCopy, register_bitfields};

use crate::drivers::mmio::MmioRegion;
use crate::drivers::net::MacAddress;

use super::regs::{
    EERD_8254X, EERD_MODERN, FLASH_FADDR, FLASH_FDATA0, FLASH_GFPREG, FLASH_HSFCTL, FLASH_HSFSTS,
    GFPREG, HSFCTL, HSFSTS, REG_EERD, REG_STRAP, STRAP, poll_until, read_reg, write_reg,
};

/// Active-bank signature word offset inside each 4 KiB GbE flash bank.
const ICH_NVM_SIG_WORD: u32 = 0x13;

register_bitfields![u16,
    ICH_NVM_SIGNATURE [
        BANK_VALIDITY OFFSET(14) NUMBITS(2) [Valid = 2]
    ]
];

/// Non-volatile memory transport for MAC address fallback reads.
pub enum Nvm {
    /// Legacy 8254x EERD register layout.
    Eerd8254x,
    /// Modern discrete EERD register layout (82573/82574/82576/I350).
    EerdModern,
    /// Hardware-sequencing GbE flash window (BAR1 on ICH8–LPT, BAR0+0xE000 on SPT+).
    Flash { regs: MmioRegion, is_spt: bool },
    /// No software-readable NVM fallback (e.g. I210/I211 iNVM).
    None,
}

impl Nvm {
    /// Read the permanent 6-byte MAC address from NVM if supported.
    pub fn read_mac(&self, bar0: &MmioRegion) -> Option<MacAddress> {
        match self {
            Self::Eerd8254x => self.read_mac_eerd(bar0, true),
            Self::EerdModern => self.read_mac_eerd(bar0, false),
            Self::Flash { regs, is_spt } => read_mac_from_flash(bar0, regs, *is_spt),
            Self::None => None,
        }
    }

    fn read_mac_eerd(&self, bar0: &MmioRegion, legacy_8254x: bool) -> Option<MacAddress> {
        let read_word = |addr: u16| -> Option<u16> {
            let data = if legacy_8254x {
                write_reg(
                    bar0,
                    REG_EERD,
                    EERD_8254X::ADDR.val(u32::from(addr)) + EERD_8254X::START::SET,
                );
                poll_until(10, 1, || {
                    let v = read_reg::<EERD_8254X::Register>(bar0, REG_EERD);
                    v.is_set(EERD_8254X::DONE).then(|| v.read(EERD_8254X::DATA))
                })
            } else {
                write_reg(
                    bar0,
                    REG_EERD,
                    EERD_MODERN::ADDR.val(u32::from(addr)) + EERD_MODERN::START::SET,
                );
                poll_until(10, 1, || {
                    let v = read_reg::<EERD_MODERN::Register>(bar0, REG_EERD);
                    v.is_set(EERD_MODERN::DONE)
                        .then(|| v.read(EERD_MODERN::DATA))
                })
            }?;
            u16::try_from(data).ok()
        };

        let w0 = read_word(0)?;
        let w1 = read_word(1)?;
        let w2 = read_word(2)?;
        let b0 = w0.to_le_bytes();
        let b1 = w1.to_le_bytes();
        let b2 = w2.to_le_bytes();
        Some(MacAddress([b0[0], b0[1], b1[0], b1[1], b2[0], b2[1]]))
    }
}

/// Read a 16-bit word from the ICH/PCH/SPT GbE flash controller.
fn read_flash_word(flash: &MmioRegion, is_spt: bool, byte_addr: u32) -> Option<u16> {
    // Wait for any previous flash cycle to finish and verify flash descriptor is valid.
    let ready = poll_until(50, 10, || {
        let sts = LocalRegisterCopy::<u32, HSFSTS::Register>::new(u32::from(
            flash.read16(FLASH_HSFSTS as u64),
        ));
        (!sts.is_set(HSFSTS::FLCIP)).then_some(sts)
    })?;
    if !ready.is_set(HSFSTS::FLDESVALID) {
        return None;
    }

    // Clear any stale FLCDONE / FLCERR / DAEL status bits before launching the cycle.
    let mut clear_sts = LocalRegisterCopy::<u32, HSFSTS::Register>::new(0);
    clear_sts.write(HSFSTS::FLCDONE::SET + HSFSTS::FLCERR::SET + HSFSTS::DAEL::SET);

    let mut ctl = LocalRegisterCopy::<u32, HSFCTL::Register>::new(0);
    if is_spt {
        let aligned = byte_addr & !3;
        flash.write32(FLASH_HSFSTS as u64, clear_sts.get());
        flash.write32(FLASH_FADDR as u64, aligned & 0x00FF_FFFF);
        // SPT uses a combined 32-bit HSFSTS+HSFCTL register; read 4 bytes (FLDBCOUNT=3).
        ctl.write(HSFCTL::FLDBCOUNT.val(3) + HSFCTL::FLCYCLE::Read + HSFCTL::FLCGO::SET);
        flash.write32(FLASH_HSFSTS as u64, ctl.get() << 16);
    } else {
        flash.write16(FLASH_HSFSTS as u64, u16::try_from(clear_sts.get()).ok()?);
        flash.write32(FLASH_FADDR as u64, byte_addr & 0x00FF_FFFF);
        // BAR1 uses 16-bit HSFCTL; read 2 bytes (FLDBCOUNT=1).
        ctl.write(HSFCTL::FLDBCOUNT.val(1) + HSFCTL::FLCYCLE::Read + HSFCTL::FLCGO::SET);
        flash.write16(FLASH_HSFCTL as u64, u16::try_from(ctl.get()).ok()?);
    }

    let ok = poll_until(50, 10, || {
        let raw = if is_spt {
            flash.read32(FLASH_HSFSTS as u64) & 0xFFFF
        } else {
            u32::from(flash.read16(FLASH_HSFSTS as u64))
        };
        let sts = LocalRegisterCopy::<u32, HSFSTS::Register>::new(raw);
        if sts.is_set(HSFSTS::FLCDONE) {
            Some(!sts.is_set(HSFSTS::FLCERR) && !sts.is_set(HSFSTS::DAEL))
        } else {
            None
        }
    })?;
    if !ok {
        return None;
    }

    let [a, b, c, d] = flash.read32(FLASH_FDATA0 as u64).to_le_bytes();
    let word = if is_spt && (byte_addr & 2) != 0 {
        [c, d]
    } else {
        [a, b]
    };
    Some(u16::from_le_bytes(word))
}

/// Fallback MAC read from the active 4 KiB GbE flash bank on ICH/PCH/SPT.
fn read_mac_from_flash(bar0: &MmioRegion, flash: &MmioRegion, is_spt: bool) -> Option<MacAddress> {
    let (base_bytes, bank_bytes) = if is_spt {
        let strap = read_reg::<STRAP::Register>(bar0, REG_STRAP);
        let total = (strap.read(STRAP::NVM_SIZE) + 1) * 4096;
        (0u32, total / 2)
    } else {
        let gfpreg = read_reg::<GFPREG::Register>(flash, FLASH_GFPREG);
        let base_sec = gfpreg.read(GFPREG::BASE);
        let end_sec = gfpreg.read(GFPREG::LIMIT) + 1;
        if end_sec <= base_sec {
            return None;
        }
        (base_sec << 12, ((end_sec - base_sec) << 12) / 2)
    };

    // Detect active bank via word 0x13 high-byte signature (bits 7:6 == 10b).
    let sig_off = ICH_NVM_SIG_WORD * 2;
    let valid_bank = |base| {
        read_flash_word(flash, is_spt, base + sig_off).is_some_and(|word| {
            LocalRegisterCopy::new(word).matches_all(ICH_NVM_SIGNATURE::BANK_VALIDITY::Valid)
        })
    };
    let active_base = if valid_bank(base_bytes) {
        base_bytes
    } else if valid_bank(base_bytes + bank_bytes) {
        base_bytes + bank_bytes
    } else {
        return None;
    };

    let w0 = read_flash_word(flash, is_spt, active_base)?;
    let w1 = read_flash_word(flash, is_spt, active_base + 2)?;
    let w2 = read_flash_word(flash, is_spt, active_base + 4)?;
    let b0 = w0.to_le_bytes();
    let b1 = w1.to_le_bytes();
    let b2 = w2.to_le_bytes();
    Some(MacAddress([b0[0], b0[1], b1[0], b1[1], b2[0], b2[1]]))
}
