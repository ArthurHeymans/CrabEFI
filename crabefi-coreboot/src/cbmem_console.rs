//! Coreboot CBMEM console output
//!
//! This module exposes coreboot's in-memory CBMEM console as a CrabEFI
//! [`DebugOutput`](crabefi::DebugOutput) sink. The coreboot payload injects this
//! sink into CrabEFI's serial subsystem so log output and EFI console bytes are
//! mirrored into CBMEM while the physical buffer is valid.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, Ordering};

/// The low 28 bits hold the offset. The high four hold flags.
#[derive(Clone, Copy)]
struct Cursor(u32);

impl Cursor {
    const MAX_OFFSET: u32 = (1 << 28) - 1;
    const OVERFLOW: u32 = 1 << 31;

    fn offset(self) -> u32 {
        self.0 & Self::MAX_OFFSET
    }

    fn with_offset(self, offset: u32) -> Self {
        debug_assert!(offset <= Self::MAX_OFFSET);
        let flags = self.0 & !Self::MAX_OFFSET;
        Self(flags | offset)
    }

    fn wrapped(self) -> Self {
        Self(self.with_offset(0).0 | Self::OVERFLOW)
    }
}

/// CBMEM console structure header.
///
/// The actual console buffer follows immediately after this header.
#[repr(C, packed)]
struct CbmemConsoleHeader {
    /// Size of the console buffer, not including this header.
    size: u32,
    /// Current cursor position, with overflow flag in bit 31.
    cursor: u32,
}

static CBMEM_CONSOLE_ADDR: AtomicU64 = AtomicU64::new(0);

/// Debug output sink for the coreboot CBMEM console.
pub struct CbmemConsole;

impl CbmemConsole {
    /// Create a CBMEM console debug-output sink.
    pub const fn new() -> Self {
        Self
    }

    fn write_raw_byte(&mut self, byte: u8) {
        write_bytes(&[byte]);
    }
}

impl Write for CbmemConsole {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            if byte == b'\n' {
                self.write_raw_byte(b'\r');
            }
            self.write_raw_byte(byte);
        }
        Ok(())
    }
}

impl crabefi::DebugOutput for CbmemConsole {
    fn write_byte(&mut self, byte: u8) {
        self.write_raw_byte(byte);
    }
}

/// Initialize the CBMEM console with the given physical address.
///
/// # Arguments
/// * `addr` - Physical address of the CBMEM console structure
///
/// # Returns
/// `true` when the console header is valid and output was enabled.
pub fn init(addr: u64) -> bool {
    if addr == 0 {
        return false;
    }

    match read_size(addr) {
        Some(size) if (1024..=Cursor::MAX_OFFSET).contains(&size) => {
            CBMEM_CONSOLE_ADDR.store(addr, Ordering::Release);
            log::debug!(
                "CBMEM console initialized: addr={:#x}, size={} bytes",
                addr,
                size
            );
            true
        }
        Some(size) => {
            log::warn!(
                "CBMEM console has invalid size: {} bytes at {:#x}",
                size,
                addr
            );
            false
        }
        None => false,
    }
}

/// Disable the CBMEM console.
///
/// Called at ExitBootServices and SetVirtualAddressMap to prevent runtime code
/// from accessing the physical-only CBMEM buffer.
pub fn disable() {
    CBMEM_CONSOLE_ADDR.store(0, Ordering::Release);
}

fn console_addr() -> Option<u64> {
    let addr = CBMEM_CONSOLE_ADDR.load(Ordering::Acquire);
    (addr != 0).then_some(addr)
}

fn read_size(addr: u64) -> Option<u32> {
    let header = addr as *const CbmemConsoleHeader;
    if header.is_null() {
        return None;
    }

    // SAFETY: `addr` comes from the validated coreboot table. The structure is
    // packed, so use unaligned raw-field access instead of taking references to
    // fields.
    Some(unsafe { core::ptr::addr_of!((*header).size).read_unaligned() })
}

fn read_cursor(addr: u64) -> Cursor {
    let header = addr as *const CbmemConsoleHeader;
    // SAFETY: `addr` is the enabled CBMEM console address. The header is packed.
    Cursor(unsafe { core::ptr::addr_of!((*header).cursor).read_unaligned() })
}

fn write_cursor(addr: u64, cursor: Cursor) {
    let header = addr as *mut CbmemConsoleHeader;
    // SAFETY: `addr` is the enabled CBMEM console address. The header is packed.
    unsafe { core::ptr::addr_of_mut!((*header).cursor).write_unaligned(cursor.0) };
}

fn body_ptr(addr: u64) -> *mut u8 {
    // SAFETY: Pointer arithmetic only constructs the body pointer immediately
    // after the fixed-size header.
    unsafe { (addr as *mut u8).add(core::mem::size_of::<CbmemConsoleHeader>()) }
}

fn write_chunk(addr: u64, offset: usize, bytes: &[u8]) {
    // SAFETY: Callers ensure `offset + bytes.len()` is within the console
    // body, which is ordinary RAM in CBMEM. coreboot's SMM handler may append
    // to the same ring, so copy through a raw pointer rather than hold a
    // `&mut` borrow over it.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), body_ptr(addr).add(offset), bytes.len())
    };
}

fn write_bytes(mut bytes: &[u8]) {
    let Some(addr) = console_addr() else {
        return;
    };
    let Some(size) = read_size(addr) else {
        disable();
        return;
    };
    if !(1024..=Cursor::MAX_OFFSET).contains(&size) {
        disable();
        return;
    }

    while !bytes.is_empty() {
        let cursor = read_cursor(addr);
        let offset = cursor.offset();
        if offset >= size {
            write_cursor(addr, cursor.wrapped());
            continue;
        }

        let remaining = size - offset;
        if let Ok(len) = u32::try_from(bytes.len())
            && len < remaining
        {
            write_chunk(addr, offset as usize, bytes);
            write_cursor(addr, cursor.with_offset(offset + len));
            break;
        }

        let (chunk, rest) = bytes.split_at(remaining as usize);
        write_chunk(addr, offset as usize, chunk);
        write_cursor(addr, cursor.wrapped());
        bytes = rest;
    }
}
