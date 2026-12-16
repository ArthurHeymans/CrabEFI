//! Application for CrabEFI's memory-only boot profile, staged in RAM by the
//! caller instead of loaded from a disk.
//!
//! Prints its load options, checks that its device handle carries the memory
//! mapped device path of the staged buffer and that its file path is relative
//! to that device, exits Boot Services and reports on COM1. It then spins: the
//! caller ends the run on the COM1 marker.

#![no_std]
#![no_main]

use core::{panic::PanicInfo, ptr};

use r_efi::efi::{self, BootServices, Handle, Status, SystemTable};
use r_efi::protocols::{device_path, loaded_image};

const PASSED: &str = "memory-boot-test: passed after ExitBootServices\r\n";

fn print(st: *mut SystemTable, text: &[u16]) {
    let mut message = [0u16; 160];
    let len = text.len().min(message.len() - 1);
    message[..len].copy_from_slice(&text[..len]);
    // SAFETY: firmware supplies the system table; this terminated stack buffer
    // remains live for the synchronous console call.
    unsafe {
        let console = (*st).con_out;
        if !console.is_null() {
            ((*console).output_string)(console, message.as_mut_ptr());
        }
    }
}

fn print_str(st: *mut SystemTable, text: &str) {
    let mut message = [0u16; 160];
    for (out, byte) in message.iter_mut().zip(text.bytes()) {
        *out = u16::from(byte);
    }
    print(st, &message);
}

fn fail(st: *mut SystemTable, reason: &str) -> Status {
    print_str(st, "memory-boot-test: FAIL: ");
    print_str(st, reason);
    print_str(st, "\r\n");
    Status::ABORTED
}

fn protocol<T>(bs: &BootServices, handle: Handle, mut guid: efi::Guid) -> Option<*mut T> {
    let mut interface = ptr::null_mut();
    // SAFETY: the firmware validates the handle and GUID.
    let status = unsafe { (bs.handle_protocol)(handle, &mut guid, &mut interface) };
    (status == Status::SUCCESS && !interface.is_null()).then_some(interface.cast())
}

/// The handle's device path must begin with a memory-mapped node describing a
/// nonempty range.
fn memory_mapped_device(bs: &BootServices, device: Handle) -> bool {
    const SUBTYPE_MEMORY_MAPPED: u8 = 0x03;
    // Header, memory type, first and last address.
    const NODE_LENGTH: u16 = 4 + 4 + 8 + 8;
    let Some(path) = protocol::<device_path::Protocol>(bs, device, device_path::PROTOCOL_GUID)
    else {
        return false;
    };
    // SAFETY: the protocol interface is a firmware-owned device path.
    let node = unsafe { &*path };
    if node.r#type != device_path::TYPE_HARDWARE
        || node.sub_type != SUBTYPE_MEMORY_MAPPED
        || u16::from_le_bytes(node.length) != NODE_LENGTH
    {
        return false;
    }
    // SAFETY: the node is NODE_LENGTH bytes long.
    let (first, last) = unsafe {
        let base = path.cast::<u8>();
        (
            ptr::read_unaligned(base.add(8).cast::<u64>()),
            ptr::read_unaligned(base.add(16).cast::<u64>()),
        )
    };
    first != 0 && last > first
}

/// UEFI defines FilePath relative to DeviceHandle. The memory node is the
/// whole device path, so nothing but the end node remains.
fn relative_file_path(image: &loaded_image::Protocol) -> bool {
    let path = image.file_path;
    if path.is_null() {
        return false;
    }
    // SAFETY: the firmware owns this path for the life of the image.
    let node = unsafe { &*path };
    node.r#type == device_path::TYPE_END
        && node.sub_type == device_path::End::SUBTYPE_ENTIRE
        && u16::from_le_bytes(node.length) == 4
}

/// Write to COM1 directly; ConOut is gone after ExitBootServices.
fn serial(text: &str) {
    const DATA: u16 = 0x3f8;
    const LINE_STATUS: u16 = DATA + 5;
    const HOLDING_EMPTY: u8 = 1 << 5;
    for byte in text.bytes() {
        loop {
            let status: u8;
            // SAFETY: reading the 16550 line status register has no side effects.
            unsafe {
                core::arch::asm!("in al, dx", out("al") status, in("dx") LINE_STATUS, options(nomem, nostack, preserves_flags));
            }
            if status & HOLDING_EMPTY != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        // SAFETY: the firmware's 16550 at 0x3f8 stays configured.
        unsafe {
            core::arch::asm!("out dx, al", in("dx") DATA, in("al") byte, options(nomem, nostack, preserves_flags));
        }
    }
}

fn exit_boot_services(handle: Handle, bs: &BootServices) -> Result<(), &'static str> {
    #[repr(C, align(8))]
    struct MapBuffer([u8; 64 * 1024]);
    static mut MAP: MapBuffer = MapBuffer([0; 64 * 1024]);
    let mut size = size_of::<MapBuffer>();
    let (mut key, mut descriptor_size, mut version) = (0, 0, 0);
    // SAFETY: MAP is only used by this single-threaded call.
    let status = unsafe {
        (bs.get_memory_map)(
            &mut size,
            (&raw mut MAP).cast(),
            &mut key,
            &mut descriptor_size,
            &mut version,
        )
    };
    if status != Status::SUCCESS {
        return Err("GetMemoryMap failed");
    }
    // SAFETY: the key comes from the GetMemoryMap call just above.
    match unsafe { (bs.exit_boot_services)(handle, key) } {
        Status::SUCCESS => Ok(()),
        _ => Err("ExitBootServices failed"),
    }
}

/// EFI entry point.
///
/// # Safety
/// The firmware must provide a valid system table and installed image handle.
#[unsafe(no_mangle)]
pub unsafe extern "efiapi" fn efi_main(handle: Handle, st: *mut SystemTable) -> Status {
    let bs = unsafe { &*(*st).boot_services };
    let Some(image) = protocol::<loaded_image::Protocol>(bs, handle, loaded_image::PROTOCOL_GUID)
    else {
        return fail(st, "LoadedImage missing");
    };
    let (options, options_size, device) = unsafe {
        (
            (*image).load_options.cast::<u16>(),
            (*image).load_options_size as usize,
            (*image).device_handle,
        )
    };
    if options.is_null() || options_size < 2 || options_size % 2 != 0 {
        return fail(st, "no load options");
    }
    print_str(st, "memory-boot-test: load options: ");
    // SAFETY: the firmware owns options_size bytes of UTF-16 load options.
    print(st, unsafe {
        core::slice::from_raw_parts(options, options_size / 2)
    });
    print_str(st, "\r\n");
    if !memory_mapped_device(bs, device) {
        return fail(st, "device handle has no memory-mapped device path");
    }
    // SAFETY: LoadedImage is installed for this image.
    if !relative_file_path(unsafe { &*image }) {
        return fail(st, "file path is not relative to the device handle");
    }
    match exit_boot_services(handle, bs) {
        Ok(()) => serial(PASSED),
        Err(reason) => return fail(st, reason),
    }
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
