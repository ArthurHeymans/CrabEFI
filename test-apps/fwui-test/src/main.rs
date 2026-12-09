//! GRUB fwsetup/systemd-boot equivalent: persistent OsIndications + ResetSystem.
//! Driven by `./crabefi test --app fwui-test --disable-kvm` on x86-64 QEMU.
#![no_std]
#![no_main]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use core::panic::PanicInfo;
use r_efi::efi::{self, Guid, Handle, RuntimeServices, Status, SystemTable};

const GLOBAL: Guid = Guid::from_fields(
    0x8be4df61,
    0x93ca,
    0x11d2,
    0xaa,
    0x0d,
    &[0, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
);
const SETTINGS: Guid = Guid::from_fields(
    0x9e80634c,
    0xcdc7,
    0x41d5,
    0xa3,
    0x45,
    &[0x4a, 0x29, 0x7f, 0x9c, 0x7d, 0x1a],
);
const TEST: Guid = Guid::from_fields(0x54dbdb16, 0x1970, 0x40e2, 0x93, 0xf0, &[1, 2, 3, 4, 5, 6]);
const OTHER_BIT: u64 = 1 << 63;

/// Encode the short test variable names as NUL-terminated UTF-16.
fn name(text: &str) -> [u16; 32] {
    let mut out = [0; 32];
    for (dest, ch) in out.iter_mut().zip(text.encode_utf16()) {
        *dest = ch;
    }
    out
}

/// Read a test variable of at most eight bytes, retaining attributes and size.
fn get(rt: *mut RuntimeServices, guid: &Guid, key: &str) -> Option<(u32, [u8; 8], usize)> {
    let mut data = [0; 8];
    let mut len = data.len();
    let mut attrs = 0;
    let status = unsafe {
        ((*rt).get_variable)(
            name(key).as_ptr().cast_mut(),
            (guid as *const Guid).cast_mut(),
            &mut attrs,
            &mut len,
            data.as_mut_ptr().cast(),
        )
    };
    (status == Status::SUCCESS).then_some((attrs, data, len))
}

/// Write an NV/BS/RT variable and fail the test on any service error.
fn set(rt: *mut RuntimeServices, guid: &Guid, key: &str, data: &[u8]) {
    let status = unsafe {
        ((*rt).set_variable)(
            name(key).as_ptr().cast_mut(),
            (guid as *const Guid).cast_mut(),
            7,
            data.len(),
            data.as_ptr().cast_mut().cast(),
        )
    };
    check(status == Status::SUCCESS, "SetVariable");
}

/// Compare a global variable's attributes, size, and payload exactly.
fn value(rt: *mut RuntimeServices, key: &str, expected: &[u8]) -> bool {
    get(rt, &GLOBAL, key).is_some_and(|(attrs, bytes, len)| {
        attrs == 7 && len == expected.len() && bytes[..len] == *expected
    })
}

/// Report an assertion failure to the host and terminate the guest.
fn check(ok: bool, message: &str) {
    if !ok {
        serial("FWUI TEST FAILED: ");
        serial(message);
        serial("\r\n");
        exit();
    }
}

/// Seal boot services so the next request exercises runtime-only persistence.
fn exit_boot_services(image: Handle, system: *mut SystemTable) {
    #[repr(align(16))]
    struct Map([u8; 32 * 1024]);
    let mut map = Map([0; 32 * 1024]);
    let mut size = map.0.len();
    let mut key = 0;
    let mut desc_size = 0;
    let mut version = 0;
    let bs = unsafe { &*(*system).boot_services };
    let status = unsafe {
        (bs.get_memory_map)(
            &mut size,
            map.0.as_mut_ptr().cast(),
            &mut key,
            &mut desc_size,
            &mut version,
        )
    };
    check(status == Status::SUCCESS, "GetMemoryMap");
    let status = unsafe { (bs.exit_boot_services)(image, key) };
    check(status == Status::SUCCESS, "ExitBootServices");
}

/// Reset through firmware and fail if ResetSystem unexpectedly returns.
fn reset(rt: *mut RuntimeServices) -> ! {
    unsafe { ((*rt).reset_system)(efi::RESET_COLD, Status::SUCCESS, 0, core::ptr::null_mut()) };
    check(false, "ResetSystem returned");
    exit()
}

/// Advance the persisted test phase across manual and automatic boots.
#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image: Handle, system: *mut SystemTable) -> Status {
    let rt = unsafe { (*system).runtime_services };
    let (attrs, supported, len) = get(rt, &GLOBAL, "OsIndicationsSupported").unwrap_or_else(|| {
        check(false, "missing support");
        exit()
    });
    check(
        attrs == 6 && len == 8 && u64::from_le_bytes(supported) & 1 != 0,
        "support bit/attributes",
    );
    serial("FWUI SUPPORTED PASSED\r\n");
    let phase = get(rt, &TEST, "FwUiTestPhase").map_or(0, |(_, data, _)| data[0]);
    match phase {
        0 => {
            // Distinct BootNext/BootOrder numbers target the same test app.
            // BootCurrent must prove which automatic dispatch path was used.
            let mut option = [0u8; 256];
            option[..4].copy_from_slice(&1u32.to_le_bytes()); // LOAD_OPTION_ACTIVE
            let mut pos = 6;
            for ch in "Firmware UI regression\0".encode_utf16() {
                option[pos..pos + 2].copy_from_slice(&ch.to_le_bytes());
                pos += 2;
            }
            let start = pos;
            let path = "\\EFI\\BOOT\\BOOTX64.EFI\0";
            let node_len = 4 + path.encode_utf16().count() * 2;
            option[pos..pos + 4].copy_from_slice(&[4, 4, node_len as u8, 0]);
            pos += 4;
            for ch in path.encode_utf16() {
                option[pos..pos + 2].copy_from_slice(&ch.to_le_bytes());
                pos += 2;
            }
            option[pos..pos + 4].copy_from_slice(&[0x7f, 0xff, 4, 0]);
            pos += 4;
            option[4..6].copy_from_slice(&((pos - start) as u16).to_le_bytes());
            set(rt, &GLOBAL, "BootFFFF", &option[..pos]);
            set(rt, &GLOBAL, "BootFFFE", &option[..pos]);
            set(rt, &GLOBAL, "BootNext", &0xffffu16.to_le_bytes());
            set(rt, &GLOBAL, "BootOrder", &0xfffeu16.to_le_bytes());
            set(rt, &GLOBAL, "Timeout", &2u16.to_le_bytes());
            // The host matches the firmware's Info-level boot menu messages.
            set(rt, &SETTINGS, "CrabEFILogLevel", &[3]);
            set(rt, &TEST, "FwUiTestPhase", &[1]);
            let previous = get(rt, &GLOBAL, "OsIndications")
                .map_or(0, |(_, data, _)| u64::from_le_bytes(data));
            set(
                rt,
                &GLOBAL,
                "OsIndications",
                &(previous | OTHER_BIT | 1).to_le_bytes(),
            );
            serial("FWUI REQUEST WRITTEN; RESETTING\r\n");
            reset(rt);
        }
        1 => {
            check(
                value(rt, "OsIndications", &OTHER_BIT.to_le_bytes()),
                "clear preserved unrelated bit/attributes",
            );
            check(
                value(rt, "BootNext", &0xffffu16.to_le_bytes()),
                "setup consumed BootNext",
            );
            serial("FWUI MANUAL BOOT: REQUEST CLEARED AND BOOTNEXT PRESERVED\r\n");
            set(rt, &TEST, "FwUiTestPhase", &[2]);
            reset(rt);
        }
        2 | 3 | 5 => {
            check(
                value(rt, "OsIndications", &OTHER_BIT.to_le_bytes()),
                "clear did not persist across reset",
            );
            check(
                get(rt, &GLOBAL, "BootNext").is_none(),
                "normal boot failed to consume BootNext",
            );
            let current = get(rt, &GLOBAL, "BootCurrent");
            let expected = if phase == 2 { 0xffffu16 } else { 0xfffeu16 }.to_le_bytes();
            check(
                current.is_some_and(|(_, bytes, len)| len == 2 && bytes[..2] == expected),
                "normal boot used the wrong BootNext/BootOrder option",
            );
            if phase == 2 {
                serial("FWUI NORMAL BOOTNEXT PASSED\r\n");
                set(rt, &TEST, "FwUiTestPhase", &[3]);
                reset(rt);
            }
            if phase == 3 {
                serial("FWUI NORMAL BOOTORDER PASSED\r\n");
                set(rt, &TEST, "FwUiTestPhase", &[4]);
                exit_boot_services(image, system);
                verify_coreboot_table();
                serial("FWUI COREBOOT TABLE CHECKSUM PASSED\r\n");
                // OS-equivalent request: only runtime services remain. This
                // goes through the retained journal, then replays on reboot.
                set(rt, &GLOBAL, "OsIndications", &(OTHER_BIT | 1).to_le_bytes());
                serial("FWUI RUNTIME REQUEST WRITTEN; RESETTING\r\n");
                unsafe {
                    ((*rt).reset_system)(efi::RESET_WARM, Status::SUCCESS, 0, core::ptr::null_mut())
                };
                check(false, "runtime ResetSystem returned");
            }
            serial("FWUI RUNTIME SUBSEQUENT BOOT PASSED\r\nFWUI TEST PASSED\r\n");
            exit();
        }
        4 => {
            check(
                value(rt, "OsIndications", &OTHER_BIT.to_le_bytes()),
                "runtime request clear",
            );
            check(
                get(rt, &GLOBAL, "BootNext").is_none(),
                "unexpected BootNext after runtime setup",
            );
            serial("FWUI RUNTIME MANUAL BOOT: REQUEST CLEARED\r\n");
            set(rt, &TEST, "FwUiTestPhase", &[5]);
            reset(rt);
        }
        _ => check(false, "unexpected phase"),
    }
    Status::SUCCESS
}

/// RFC 1071 16-bit ones'-complement checksum matching coreboot's `ipchksum`.
fn ip_checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        sum += u32::from(u16::from_le_bytes([pair[0], pair[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(*last);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Read and validate a coreboot `lb_header` at `addr`, returning `(body_ptr, table_bytes)`.
unsafe fn validate_cb_header(addr: u64, available: usize) -> Option<(*const u8, usize)> {
    const HEADER_BYTES: usize = 24;
    const MAX_TABLE_BYTES: usize = 256 * 1024;
    if addr == 0 || available < HEADER_BYTES {
        return None;
    }
    let base = addr as *const u8;
    let hdr = unsafe { core::slice::from_raw_parts(base, HEADER_BYTES) };
    if &hdr[0..4] != b"LBIO" {
        return None;
    }
    let header_bytes = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    let table_bytes = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    let table_checksum = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    if header_bytes != HEADER_BYTES
        || table_bytes > MAX_TABLE_BYTES
        || header_bytes + table_bytes > available
        || ip_checksum(hdr) != 0
    {
        return None;
    }
    let body_ptr = unsafe { base.add(header_bytes) };
    let body = unsafe { core::slice::from_raw_parts(body_ptr, table_bytes) };
    (u32::from(ip_checksum(body)) == table_checksum).then_some((body_ptr, table_bytes))
}

/// Scan standard x86 low-memory locations for the coreboot table, follow any
/// `CB_TAG_FORWARD` entry, and verify that both header and body checksums
/// remain valid after `ExitBootServices` (matching `cbmem`'s `lbtable_scan`)
/// and that `CB_TAG_FRAMEBUFFER` has been invalidated.
fn verify_coreboot_table() {
    const CB_TAG_MEMORY: u32 = 0x0001;
    const CB_TAG_FORWARD: u32 = 0x0011;
    const CB_TAG_FRAMEBUFFER: u32 = 0x0012;

    let mut found = None;
    for &(start, len) in &[(0x0000u64, 0x1000usize), (0x000f_0000u64, 0x1_0000usize)] {
        let mut offset = 0usize;
        while offset < len {
            let addr = start + offset as u64;
            if let Some(table) = unsafe { validate_cb_header(addr, len - offset) } {
                found = Some(table);
                break;
            }
            offset += 16;
        }
        if found.is_some() {
            break;
        }
    }
    let Some((mut body_ptr, mut table_bytes)) = found else {
        check(false, "coreboot table not found after ExitBootServices");
        exit();
    };

    // Follow CB_TAG_FORWARD (if present) and validate the forwarded table's checksums.
    for _ in 0..4 {
        let body = unsafe { core::slice::from_raw_parts(body_ptr, table_bytes) };
        let mut offset = 0usize;
        let mut forwarded = None;
        while offset + 8 <= body.len() {
            let tag = u32::from_le_bytes([
                body[offset],
                body[offset + 1],
                body[offset + 2],
                body[offset + 3],
            ]);
            let size = u32::from_le_bytes([
                body[offset + 4],
                body[offset + 5],
                body[offset + 6],
                body[offset + 7],
            ]) as usize;
            if size < 8 || offset + size > body.len() {
                break;
            }
            if tag == CB_TAG_FORWARD && size >= 16 {
                let target = u64::from_le_bytes([
                    body[offset + 8],
                    body[offset + 9],
                    body[offset + 10],
                    body[offset + 11],
                    body[offset + 12],
                    body[offset + 13],
                    body[offset + 14],
                    body[offset + 15],
                ]);
                forwarded = Some(target);
                break;
            }
            offset += size;
        }
        let Some(target) = forwarded else {
            break;
        };
        match unsafe { validate_cb_header(target, 24 + 256 * 1024) } {
            Some((next_body, next_bytes)) => {
                body_ptr = next_body;
                table_bytes = next_bytes;
            }
            None => {
                check(
                    false,
                    "forwarded coreboot table checksum invalid after ExitBootServices",
                );
                exit();
            }
        }
    }

    let body = unsafe { core::slice::from_raw_parts(body_ptr, table_bytes) };
    let mut offset = 0usize;
    let mut saw_memory = false;
    while offset + 8 <= body.len() {
        let tag = u32::from_le_bytes([
            body[offset],
            body[offset + 1],
            body[offset + 2],
            body[offset + 3],
        ]);
        let size = u32::from_le_bytes([
            body[offset + 4],
            body[offset + 5],
            body[offset + 6],
            body[offset + 7],
        ]) as usize;
        if size < 8 || offset + size > body.len() {
            break;
        }
        if tag == CB_TAG_FRAMEBUFFER {
            check(
                false,
                "CB_TAG_FRAMEBUFFER still active after ExitBootServices",
            );
        }
        if tag == CB_TAG_MEMORY {
            saw_memory = true;
        }
        offset += size;
    }
    check(saw_memory, "coreboot table missing CB_TAG_MEMORY");
}

/// Log directly to QEMU's UART, including after ExitBootServices.
fn serial(text: &str) {
    for byte in text.bytes() {
        unsafe {
            let mut ready: u8;
            loop {
                core::arch::asm!("in al, dx", in("dx") 0x3fdu16, out("al") ready, options(nomem, nostack));
                if ready & 0x20 != 0 {
                    break;
                }
            }
            core::arch::asm!("out dx, al", in("dx") 0x3f8u16, in("al") byte, options(nomem, nostack));
        }
    }
}

/// Terminate QEMU through its debug-exit device; markers determine success.
fn exit() -> ! {
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") 0xf4u16, in("eax") 0x10u32, options(nomem, nostack));
    }
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    serial("FWUI TEST FAILED: panic\r\n");
    exit()
}
