//! The first and only process of a Linux on arm64. It counts its boots in a
//! UEFI variable, through efivarfs, and turns the machine off.
//!
//! `COUNT OK n` on the console says that the variable had n - 1 before, and
//! `WRITE FAILED e` that Linux refused the new value with error e.

#![no_std]
#![no_main]

use core::arch::asm;
use core::ffi::CStr;

/// arm64 system calls (`asm-generic/unistd.h`).
#[derive(Clone, Copy)]
#[repr(usize)]
enum Call {
    Ioctl = 29,
    Mkdirat = 34,
    Mount = 40,
    Openat = 56,
    Close = 57,
    Read = 63,
    Write = 64,
    Reboot = 142,
}

/// An error number.
struct Errno(usize);

enum Failure {
    /// Anything that should always work.
    Test(Errno),
    /// The variable did not take the new value.
    Write(Errno),
}

impl From<Errno> for Failure {
    fn from(error: Errno) -> Self {
        Self::Test(error)
    }
}

/// A read or write of less than everything.
const SHORT: Errno = Errno(0);

fn call(call: Call, arguments: [usize; 5]) -> Result<usize, Errno> {
    let [a, b, c, d, e] = arguments;
    let result: isize;
    // SAFETY: the wrappers below pass pointers that are valid for the call.
    unsafe {
        asm!(
            "svc #0",
            in("x8") call as usize,
            inlateout("x0") a => result,
            in("x1") b,
            in("x2") c,
            in("x3") d,
            in("x4") e,
            options(nostack),
        );
    }
    usize::try_from(result).map_err(|_| Errno(result.unsigned_abs()))
}

struct File(usize);

const AT_FDCWD: usize = -100isize as usize;
const O_WRONLY_CREAT: usize = 0o101;
const CONSOLE: File = File(1);

impl File {
    fn open(path: &CStr, flags: usize) -> Result<Self, Errno> {
        call(
            Call::Openat,
            [AT_FDCWD, path.as_ptr() as usize, flags, 0o644, 0],
        )
        .map(Self)
    }

    fn read(&self, buffer: &mut [u8]) -> Result<usize, Errno> {
        let length = buffer.len();
        call(
            Call::Read,
            [self.0, buffer.as_mut_ptr() as usize, length, 0, 0],
        )
    }

    fn write(&self, data: &[u8]) -> Result<usize, Errno> {
        call(
            Call::Write,
            [self.0, data.as_ptr() as usize, data.len(), 0, 0],
        )
    }

    /// efivarfs protects variables it does not know from being changed.
    fn make_mutable(&self) -> Result<(), Errno> {
        const FS_IOC_SETFLAGS: usize = 0x4008_6602;
        let flags = 0u64;
        call(
            Call::Ioctl,
            [self.0, FS_IOC_SETFLAGS, &raw const flags as usize, 0, 0],
        )
        .map(|_| ())
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let _ = call(Call::Close, [self.0, 0, 0, 0, 0]);
    }
}

const VARIABLE: &CStr = c"/efivars/BootCount-6f0f1f6c-3b5e-4c57-9d1a-6f0d5a3b2c11";
/// Non-volatile, for boot services and for the OS.
const ATTRIBUTES: u32 = 7;
/// efivarfs puts the attributes before the value.
const FILE_SIZE: usize = 5;

/// Read the count, zero without a variable, and store the next one.
fn count() -> Result<u8, Failure> {
    call(
        Call::Mkdirat,
        [AT_FDCWD, c"/efivars".as_ptr() as usize, 0o755, 0, 0],
    )?;
    call(
        Call::Mount,
        [
            c"efivarfs".as_ptr() as usize,
            c"/efivars".as_ptr() as usize,
            c"efivarfs".as_ptr() as usize,
            0,
            0,
        ],
    )?;
    let mut contents = [0; FILE_SIZE];
    if let Ok(file) = File::open(VARIABLE, 0) {
        if file.read(&mut contents)? != FILE_SIZE {
            return Err(SHORT.into());
        }
        file.make_mutable()?;
    }
    let next = contents[4] + 1;
    let [a, b, c, d] = ATTRIBUTES.to_le_bytes();
    let file = File::open(VARIABLE, O_WRONLY_CREAT)?;
    match file.write(&[a, b, c, d, next]) {
        Ok(FILE_SIZE) => Ok(next),
        Ok(_) => Err(Failure::Write(SHORT)),
        Err(error) => Err(Failure::Write(error)),
    }
}

fn report(prefix: &[u8], number: usize) {
    let digit = |place: usize| b'0' + (number / place % 10) as u8;
    let mut line = [b' '; 32];
    let end = prefix.len() + 3;
    line[..prefix.len()].copy_from_slice(prefix);
    line[prefix.len()..end].copy_from_slice(&[digit(100), digit(10), digit(1)]);
    line[end] = b'\n';
    let _ = CONSOLE.write(&line[..=end]);
}

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    match count() {
        Ok(count) => report(b"\nCOUNT OK ", count.into()),
        Err(Failure::Test(Errno(error))) => report(b"\nTEST FAILED ", error),
        Err(Failure::Write(Errno(error))) => report(b"\nWRITE FAILED ", error),
    }
    const MAGIC: [usize; 2] = [0xfee1_dead, 0x2812_1969];
    const POWER_OFF: usize = 0x4321_fedc;
    let _ = call(Call::Reboot, [MAGIC[0], MAGIC[1], POWER_OFF, 0, 0]);
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    let _ = CONSOLE.write(b"\nTEST FAILED panic\n");
    loop {
        core::hint::spin_loop();
    }
}
