//! x86 port I/O as a `tock-registers` bus.

use tock_registers::{Address, Bus, BusRead, BusWrite};

use super::io;

/// An I/O port, for `register_map!`.
#[derive(Clone, Copy)]
pub struct PortIo(u16);

impl PortIo {
    pub const fn new(port: u16) -> Self {
        Self(port)
    }
}

impl Address for PortIo {
    unsafe fn byte_add(self, offset: usize) -> Self {
        // The caller keeps the result in the 16-bit port space.
        Self(self.0 + offset as u16)
    }
}

macro_rules! port_bus {
    ($($value:ty: $read:ident, $write:ident;)*) => {$(
        // SAFETY: a register takes as many ports as it has bytes.
        unsafe impl Bus<$value> for PortIo {
            const PADDED_SIZE: usize = size_of::<$value>();
        }

        impl BusRead<$value> for PortIo {
            #[inline]
            unsafe fn read(self) -> $value {
                // SAFETY: the caller guarantees a readable register here.
                unsafe { io::$read(self.0) }
            }
        }

        impl BusWrite<$value> for PortIo {
            #[inline]
            unsafe fn write(self, value: $value) {
                // SAFETY: the caller guarantees a writable register here.
                unsafe { io::$write(self.0, value) }
            }
        }
    )*};
}

port_bus! {
    u8: inb, outb;
    u16: inw, outw;
    u32: inl, outl;
}
