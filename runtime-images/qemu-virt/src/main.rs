//! The runtime image of QEMU's Arm `virt` machine. It keeps the variables in
//! the machine's second flash bank, also for an OS.
//!
//! This is also the example for the image of a platform: a type that moves
//! bytes to and from flash, and [`platform_flash!`].

#![no_std]
#![no_main]

use crabefi_runtime_image::flash::{FlashError, Geometry, Media, PlatformFlash, Range};
use crabefi_runtime_image::{mmio, platform_flash};

platform_flash!(Pflash, Pflash { base: 0 });

/// The bank is two 16-bit chips side by side, which speak the Intel command set.
/// Every command goes to both.
const fn both(chip: u16) -> u32 {
    (chip as u32) << 16 | chip as u32
}

const READ_ARRAY: u32 = both(0xff);
const PROGRAM: u32 = both(0x40);
const ERASE: u32 = both(0x20);
const ERASE_CONFIRM: u32 = both(0xd0);
const CLEAR_STATUS: u32 = both(0x50);
const READY: u32 = both(0x80);
/// Voltage, program, erase and lock errors.
const FAILED: u32 = both(0x3a);

const ERASE_BLOCK: u32 = 256 * 1024;
const STORE_SIZE: u32 = 4 * ERASE_BLOCK;
const WORD: u32 = 4;
/// How often to look whether a command is done. QEMU is done at once.
const POLLS: usize = 1_000_000;

struct Pflash {
    /// Where the bank is mapped now.
    base: u64,
}

impl Pflash {
    fn load(&self, word: u32) -> u32 {
        // SAFETY: the callers pass aligned offsets in the store, which `open`
        // found in the range the platform described.
        unsafe { mmio::read32(self.base + u64::from(word)) }
    }

    fn store(&self, word: u32, value: u32) {
        // SAFETY: as in `load`; writes to the bank are commands to the flash.
        unsafe { mmio::write32(self.base + u64::from(word), value) }
    }

    /// Wait for a command, and go back to reading data.
    fn finish(&self, word: u32) -> Result<(), FlashError> {
        let status = (0..POLLS)
            .map(|_| self.load(word))
            .find(|status| status & READY == READY);
        self.store(word, CLEAR_STATUS);
        self.store(word, READ_ARRAY);
        match status {
            Some(status) if status & FAILED == 0 => Ok(()),
            _ => Err(FlashError),
        }
    }

    /// Clear the bits of the word around `offset` that are clear in `value`,
    /// and leave its other bytes alone.
    fn clear(&self, offset: u32, value: u8) -> Result<(), FlashError> {
        let (word, shift) = position(offset);
        let old = self.load(word);
        let new = old & (u32::from(value) << shift | !(0xff << shift));
        if new == old {
            return Ok(());
        }
        self.store(word, PROGRAM);
        self.store(word, new);
        self.finish(word)?;
        if self.load(word) == new {
            Ok(())
        } else {
            Err(FlashError)
        }
    }

    fn byte(&self, offset: u32) -> u8 {
        let (word, shift) = position(offset);
        (self.load(word) >> shift) as u8
    }
}

/// The word that holds the byte at `offset`, and how far up in it.
fn position(offset: u32) -> (u32, u32) {
    (offset / WORD * WORD, offset % WORD * u8::BITS)
}

/// The offsets of `len` bytes from `offset`, if the store has them.
fn offsets(offset: u32, len: usize) -> Result<core::ops::Range<u32>, FlashError> {
    u32::try_from(len)
        .ok()
        .and_then(|len| offset.checked_add(len))
        .filter(|end| *end <= STORE_SIZE)
        .map(|end| offset..end)
        .ok_or(FlashError)
}

impl Media for Pflash {
    type Error = FlashError;

    fn read(&mut self, offset: u32, buffer: &mut [u8]) -> Result<(), FlashError> {
        for (offset, byte) in offsets(offset, buffer.len())?.zip(buffer) {
            *byte = self.byte(offset);
        }
        Ok(())
    }

    fn program(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        for (offset, &byte) in offsets(offset, data.len())?.zip(data) {
            self.clear(offset, byte)?;
            // Programming only clears bits: this was not erased.
            if self.byte(offset) != byte {
                return Err(FlashError);
            }
        }
        Ok(())
    }

    fn clear_bits(&mut self, offset: u32, value: u8) -> Result<(), FlashError> {
        offsets(offset, 1)?;
        self.clear(offset, value)
    }

    fn erase(&mut self, offset: u32, len: u32) -> Result<(), FlashError> {
        for block in offsets(offset, len as usize)?.step_by(ERASE_BLOCK as usize) {
            self.store(block, ERASE);
            self.store(block, ERASE_CONFIRM);
            self.finish(block)?;
        }
        Ok(())
    }
}

impl PlatformFlash for Pflash {
    fn open(&mut self, ranges: &[Range]) -> Result<Geometry, FlashError> {
        let [bank] = ranges else {
            return Err(FlashError);
        };
        if bank.len < STORE_SIZE.into() {
            return Err(FlashError);
        }
        self.base = bank.address;
        Ok(Geometry {
            size: STORE_SIZE,
            erase_block: ERASE_BLOCK,
        })
    }

    fn relocate(&mut self, ranges: &[Range]) {
        if let [bank] = ranges {
            self.base = bank.address;
        }
    }
}
