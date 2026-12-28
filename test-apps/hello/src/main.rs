//! Minimal EFI test application
//!
//! This application prints a message to the console and returns.
//! Used to test CrabEFI's ability to load and execute EFI applications.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use r_efi::efi::{Char16, Handle, Status, SystemTable};
use r_efi::protocols::simple_text_output;

#[cfg(feature = "hotplug-input")]
mod usb_boot_order;

#[cfg(feature = "hotplug-input")]
fn print_line(system_table: *mut SystemTable, line: &str) {
    let output = unsafe { (*system_table).con_out };
    let mut chars = [0; 64];
    for (out, unit) in chars.iter_mut().zip(line.encode_utf16()) {
        *out = unit;
    }
    unsafe { ((*output).output_string)(output, chars.as_mut_ptr()) };
}

/// EFI entry point
#[no_mangle]
pub extern "efiapi" fn efi_main(_image_handle: Handle, system_table: *mut SystemTable) -> Status {
    // Get console output protocol
    let con_out = unsafe { (*system_table).con_out };
    if con_out.is_null() {
        return Status::UNSUPPORTED;
    }

    #[cfg(feature = "hotplug-input")]
    if let Err(status) = usb_boot_order::seed_if_nvme(system_table, _image_handle) {
        return status;
    }

    // Print hello message
    let msg: &[Char16] = &[
        'H' as Char16,
        'e' as Char16,
        'l' as Char16,
        'l' as Char16,
        'o' as Char16,
        ' ' as Char16,
        'f' as Char16,
        'r' as Char16,
        'o' as Char16,
        'm' as Char16,
        ' ' as Char16,
        'C' as Char16,
        'r' as Char16,
        'a' as Char16,
        'b' as Char16,
        'E' as Char16,
        'F' as Char16,
        'I' as Char16,
        '!' as Char16,
        '\r' as Char16,
        '\n' as Char16,
        0, // Null terminator
    ];

    unsafe {
        let output_string = (*con_out).output_string;
        output_string(con_out, msg.as_ptr() as *mut Char16);
    }

    #[cfg(feature = "hotplug-input")]
    if let Err(status) = wait_for_hotplug_key(system_table, true)
        .and_then(|()| wait_for_hotplug_key(system_table, false))
    {
        return status;
    }

    if !cursor_stays_on_screen(con_out) {
        return Status::DEVICE_ERROR;
    }

    // Print success message
    let success_msg: &[Char16] = &[
        'E' as Char16,
        'F' as Char16,
        'I' as Char16,
        ' ' as Char16,
        'a' as Char16,
        'p' as Char16,
        'p' as Char16,
        ' ' as Char16,
        'e' as Char16,
        'x' as Char16,
        'e' as Char16,
        'c' as Char16,
        'u' as Char16,
        't' as Char16,
        'e' as Char16,
        'd' as Char16,
        ' ' as Char16,
        's' as Char16,
        'u' as Char16,
        'c' as Char16,
        'c' as Char16,
        'e' as Char16,
        's' as Char16,
        's' as Char16,
        'f' as Char16,
        'u' as Char16,
        'l' as Char16,
        'l' as Char16,
        'y' as Char16,
        '!' as Char16,
        '\r' as Char16,
        '\n' as Char16,
        0,
    ];

    unsafe {
        let output_string = (*con_out).output_string;
        output_string(con_out, success_msg.as_ptr() as *mut Char16);
    }

    Status::SUCCESS
}

/// The cursor can move to the last cell of the screen, but not past it, and
/// text that scrolls leaves it where it can be set again.
fn cursor_stays_on_screen(con_out: *mut simple_text_output::Protocol) -> bool {
    let (mut columns, mut rows) = (0, 0);
    let status = unsafe { ((*con_out).query_mode)(con_out, 0, &mut columns, &mut rows) };
    let move_to = |column, row| unsafe { ((*con_out).set_cursor_position)(con_out, column, row) };
    let bounded = status == Status::SUCCESS
        && move_to(columns - 1, rows - 1) == Status::SUCCESS
        && move_to(columns, 0) == Status::UNSUPPORTED
        && move_to(0, rows) == Status::UNSUPPORTED;

    let mut text: [Char16; 4] = ['.' as Char16, '\r' as Char16, '\n' as Char16, 0];
    for _ in 0..=rows {
        unsafe { ((*con_out).output_string)(con_out, text.as_mut_ptr()) };
    }
    let mode = unsafe { &*(*con_out).mode };
    bounded && move_to(mode.cursor_column as usize, mode.cursor_row as usize) == Status::SUCCESS
}

#[cfg(feature = "hotplug-input")]
fn wait_for_hotplug_key(system_table: *mut SystemTable, use_events: bool) -> Result<(), Status> {
    use r_efi::protocols::simple_text_input::InputKey;

    let (input, boot_services) = unsafe { ((*system_table).con_in, (*system_table).boot_services) };
    if input.is_null() || boot_services.is_null() {
        return Err(Status::UNSUPPORTED);
    }
    let print = |line: &str| print_line(system_table, line);
    let (expected, done) = if use_events {
        print("USB HOTPLUG: waiting for keyboard\r\n");
        (b'h', "USB HOTPLUG: received h\r\n")
    } else {
        print("USB HOTPLUG: polling ReadKeyStroke\r\n");
        (b'p', "USB HOTPLUG: received p by direct poll\r\n")
    };
    let (mut event, mut index) = (unsafe { (*input).wait_for_key }, 0);
    loop {
        if use_events {
            let status = unsafe { ((*boot_services).wait_for_event)(1, &mut event, &mut index) };
            if status != Status::SUCCESS {
                return Err(status);
            }
        }
        let mut key = InputKey::default();
        if unsafe { ((*input).read_key_stroke)(input, &mut key) } == Status::SUCCESS
            && key.unicode_char == u16::from(expected)
        {
            print(done);
            return Ok(());
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}
