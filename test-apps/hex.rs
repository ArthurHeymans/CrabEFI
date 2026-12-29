//! Format hexadecimal console output without allocating.

use core::fmt::{self, Write};

/// Encode formatted hex as an EFI console string. The buffer fits a u64,
/// an optional `0x` prefix, and the required NUL terminator.
pub fn hex(args: fmt::Arguments<'_>) -> [u16; 19] {
    struct Buffer<'a>(&'a mut [u16]);

    impl Write for Buffer<'_> {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            let (out, rest) = core::mem::take(&mut self.0)
                .split_at_mut_checked(text.len())
                .ok_or(fmt::Error)?;
            for (unit, byte) in out.iter_mut().zip(text.bytes()) {
                *unit = u16::from(byte);
            }
            self.0 = rest;
            Ok(())
        }
    }

    let mut buffer = [0; 19];
    Buffer(&mut buffer[..18])
        .write_fmt(args)
        .expect("hex for a u64 fits in 18 characters");
    buffer
}
