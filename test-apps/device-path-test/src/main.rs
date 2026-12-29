//! Device Path Protocol Test Application
//!
//! Tests CrabEFI's Device Path Utilities, Device Path To Text, Device Path
//! From Text protocol implementations.
//!
//! Each test prints [PASS] or [FAIL] markers that the xtask test runner checks.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::panic::PanicInfo;
use r_efi::efi::{self, Boolean, Char16, Guid, Handle, Status, SystemTable};
use r_efi::protocols::{
    block_io, device_path, device_path_from_text, device_path_to_text, device_path_utilities,
};

static mut BOOT_SERVICES: *mut efi::BootServices = core::ptr::null_mut();
static mut CON_OUT: *mut r_efi::protocols::simple_text_output::Protocol = core::ptr::null_mut();

// ============================================================================
// Output helpers
// ============================================================================

fn print(s: &str) {
    let con_out = unsafe { CON_OUT };
    if con_out.is_null() {
        return;
    }
    // Print in chunks that fit our small buffer
    let mut buf: [Char16; 128] = [0; 128];
    let mut idx = 0;
    for c in s.chars() {
        if c == '\n' {
            if idx >= buf.len() - 3 {
                buf[idx] = 0;
                unsafe { ((*con_out).output_string)(con_out, buf.as_ptr() as *mut Char16) };
                idx = 0;
            }
            buf[idx] = '\r' as Char16;
            idx += 1;
        }
        if idx >= buf.len() - 2 {
            buf[idx] = 0;
            unsafe { ((*con_out).output_string)(con_out, buf.as_ptr() as *mut Char16) };
            idx = 0;
        }
        buf[idx] = c as Char16;
        idx += 1;
    }
    if idx > 0 {
        buf[idx] = 0;
        unsafe { ((*con_out).output_string)(con_out, buf.as_ptr() as *mut Char16) };
    }
}

fn println(s: &str) {
    print(s);
    print("\n");
}

fn print_dec(mut val: usize) {
    let mut buf = [0u8; 20];
    if val == 0 {
        print("0");
        return;
    }
    let mut idx = 20;
    while val > 0 {
        idx -= 1;
        buf[idx] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    let s = unsafe { core::str::from_utf8_unchecked(&buf[idx..20]) };
    print(s);
}

// ============================================================================
// Protocol location helpers
// ============================================================================

fn locate_protocol(guid: &mut Guid) -> *mut c_void {
    let bs = unsafe { BOOT_SERVICES };
    let mut interface: *mut c_void = core::ptr::null_mut();
    let status = unsafe { ((*bs).locate_protocol)(guid, core::ptr::null_mut(), &mut interface) };
    if status != Status::SUCCESS {
        return core::ptr::null_mut();
    }
    interface
}

/// Read node type at offset 0
unsafe fn node_type(node: *const u8) -> u8 {
    unsafe { *node }
}

/// Read node length at offset 2-3
unsafe fn node_len(node: *const u8) -> u16 {
    unsafe { u16::from_le_bytes([*node.add(2), *node.add(3)]) }
}

/// Convert a null-terminated UCS-2 string to ASCII for printing
fn ucs2_to_ascii_print(text: *const Char16) {
    if text.is_null() {
        print("(null)");
        return;
    }
    let mut i = 0;
    loop {
        let ch = unsafe { *(text as *const u16).add(i) };
        if ch == 0 {
            break;
        }
        if (0x20..0x7F).contains(&ch) {
            let byte = [ch as u8];
            let s = unsafe { core::str::from_utf8_unchecked(&byte) };
            print(s);
        } else {
            print("?");
        }
        i += 1;
        if i > 512 {
            break; // safety limit
        }
    }
}

// Independent UEFI wire fixtures: ACPI PNP0A03/UID 0, PCI device 1/function
// 0, and USB port 1/interface 0, each followed by End Entire where appropriate.
const PCI_ROOT_PATH: [u8; 16] = [
    2, 1, 12, 0, 0xd0, 0x41, 3, 0x0a, 0, 0, 0, 0, 0x7f, 0xff, 4, 0,
];
const PCI_PATH: [u8; 10] = [1, 1, 6, 0, 0, 1, 0x7f, 0xff, 4, 0];
const USB_PATH: [u8; 10] = [3, 5, 6, 0, 1, 0, 0x7f, 0xff, 4, 0];
const PCI_ROOT_PCI_PATH: [u8; 22] = [
    2, 1, 12, 0, 0xd0, 0x41, 3, 0x0a, 0, 0, 0, 0, 1, 1, 6, 0, 0, 1, 0x7f, 0xff, 4, 0,
];

/// # Safety
/// `node` must name at least `expected.len()` readable bytes from the protocol.
unsafe fn bytes_match(node: *const device_path::Protocol, expected: &[u8]) -> bool {
    unsafe { core::slice::from_raw_parts(node.cast::<u8>(), expected.len()) == expected }
}

fn ucs2_equals_ascii(text: *const Char16, expected: &str) -> bool {
    if text.is_null() {
        return false;
    }
    let expected = expected.as_bytes();
    for (i, &byte) in expected.iter().enumerate() {
        let ch = unsafe { *(text as *const u16).add(i) };
        if ch != byte as u16 {
            return false;
        }
    }
    unsafe { *(text as *const u16).add(expected.len()) == 0 }
}

/// Free a pool allocation
fn free_pool(ptr: *mut c_void) {
    if !ptr.is_null() {
        let bs = unsafe { BOOT_SERVICES };
        unsafe { ((*bs).free_pool)(ptr) };
    }
}

// ============================================================================
// Device Path Utilities Tests
// ============================================================================

fn test_device_path_utilities(dpu: &device_path_utilities::Protocol) -> (usize, usize) {
    let mut passed = 0usize;
    let mut failed = 0usize;

    println("--- Device Path Utilities Protocol ---");

    // Test 1: CreateDeviceNode
    {
        let node = unsafe { (dpu.create_device_node)(0x01, 0x01, 6) }; // PCI node: type=HW, sub=PCI, len=6
        if !node.is_null() {
            let ntype = unsafe { node_type(node as *const u8) };
            let nlen = unsafe { node_len(node as *const u8) };
            if ntype == 0x01 && nlen == 6 {
                println("[PASS] create_device_node: Created PCI node (type=0x01, len=6)");
                passed += 1;
            } else {
                print("[FAIL] create_device_node: Wrong type/len: ");
                print_dec(ntype as usize);
                print("/");
                print_dec(nlen as usize);
                println("");
                failed += 1;
            }
            free_pool(node as *mut c_void);
        } else {
            println("[FAIL] create_device_node: Returned NULL");
            failed += 1;
        }
    }

    // Test 2: CreateDeviceNode with too-small length should fail
    {
        let node = unsafe { (dpu.create_device_node)(0x01, 0x01, 2) }; // len < 4 = invalid
        if node.is_null() {
            println("[PASS] create_device_node_invalid: Rejected length < 4");
            passed += 1;
        } else {
            println("[FAIL] create_device_node_invalid: Should have returned NULL for length < 4");
            free_pool(node as *mut c_void);
            failed += 1;
        }
    }

    // Test 3: GetDevicePathSize on NULL
    {
        let size = unsafe { (dpu.get_device_path_size)(core::ptr::null()) };
        if size == 0 {
            println("[PASS] get_size_null: Returns 0 for NULL input");
            passed += 1;
        } else {
            print("[FAIL] get_size_null: Expected 0, got ");
            print_dec(size);
            println("");
            failed += 1;
        }
    }

    // Test 4: Build a device path and check its size
    // Create ACPI node (12 bytes) -> we need a full path with End node
    {
        let acpi = unsafe { (dpu.create_device_node)(0x02, 0x01, 12) }; // ACPI node
        if !acpi.is_null() {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    PCI_ROOT_PATH.as_ptr().add(4),
                    (acpi as *mut u8).add(4),
                    8,
                );
            }
            // AppendDeviceNode(NULL, acpi) should create a path: acpi + end(4) = 16 bytes
            let path = unsafe { (dpu.append_device_node)(core::ptr::null(), acpi) };
            if !path.is_null() {
                let size = unsafe { (dpu.get_device_path_size)(path) };
                if size == 16 && unsafe { bytes_match(path, &PCI_ROOT_PATH) } {
                    // Check node contents and the terminal End Entire node too.
                    println("[PASS] get_size: ACPI+End path is 16 bytes");
                    passed += 1;
                } else {
                    print("[FAIL] get_size: Expected 16, got ");
                    print_dec(size);
                    println("");
                    failed += 1;
                }

                // Test 5: DuplicateDevicePath
                let dup = unsafe { (dpu.duplicate_device_path)(path) };
                if !dup.is_null() {
                    let dup_size = unsafe { (dpu.get_device_path_size)(dup) };
                    if dup_size == PCI_ROOT_PATH.len()
                        && dup != path
                        && unsafe { bytes_match(dup, &PCI_ROOT_PATH) }
                    {
                        println(
                            "[PASS] duplicate: Independent allocation preserves exact path bytes",
                        );
                        passed += 1;
                    } else {
                        println("[FAIL] duplicate: Size mismatch after duplication");
                        failed += 1;
                    }
                    free_pool(dup as *mut c_void);
                } else {
                    println("[FAIL] duplicate: Returned NULL");
                    failed += 1;
                }

                free_pool(path as *mut c_void);
            } else {
                println("[FAIL] append_device_node_null_path: Returned NULL");
                failed += 1;
            }
            free_pool(acpi as *mut c_void);
        } else {
            println("[FAIL] create_acpi_node: Returned NULL");
            failed += 1;
        }
    }

    // Test 6: AppendDevicePath with two paths
    {
        // Create path1: PCI(dev=1,func=0) + End
        let pci = unsafe { (dpu.create_device_node)(0x01, 0x01, 6) };
        if !pci.is_null() {
            unsafe {
                *(pci as *mut u8).add(5) = 1;
            }
        }
        let path1 = unsafe { (dpu.append_device_node)(core::ptr::null(), pci) };
        free_pool(pci as *mut c_void);

        // Create path2: USB(port=1,iface=0) + End
        let usb = unsafe { (dpu.create_device_node)(0x03, 0x05, 6) };
        if !usb.is_null() {
            unsafe {
                *(usb as *mut u8).add(4) = 1;
            }
        }
        let path2 = unsafe { (dpu.append_device_node)(core::ptr::null(), usb) };
        free_pool(usb as *mut c_void);

        if !path1.is_null() && !path2.is_null() {
            let combined = unsafe { (dpu.append_device_path)(path1, path2) };
            if !combined.is_null() {
                // Expected: PCI(6) + USB(6) + End(4) = 16
                let size = unsafe { (dpu.get_device_path_size)(combined) };
                if size == 16
                    && unsafe {
                        bytes_match(
                            combined,
                            &[1, 1, 6, 0, 0, 1, 3, 5, 6, 0, 1, 0, 0x7f, 0xff, 4, 0],
                        )
                    }
                {
                    println("[PASS] append_device_path: Exact PCI+USB node order and payloads");
                    passed += 1;
                } else {
                    print("[FAIL] append_device_path: Expected 16, got ");
                    print_dec(size);
                    println("");
                    failed += 1;
                }
                free_pool(combined as *mut c_void);
            } else {
                println("[FAIL] append_device_path: Returned NULL");
                failed += 1;
            }
        } else {
            println("[FAIL] append_device_path: Failed to create test paths");
            failed += 1;
        }
        free_pool(path1 as *mut c_void);
        free_pool(path2 as *mut c_void);
    }

    // Test 7: AppendDevicePath with both NULL
    {
        let result = unsafe { (dpu.append_device_path)(core::ptr::null(), core::ptr::null()) };
        if !result.is_null() {
            let size = unsafe { (dpu.get_device_path_size)(result) };
            if size == 4 && unsafe { bytes_match(result, &[0x7f, 0xff, 4, 0]) } {
                // Exactly one End Entire node.
                println("[PASS] append_both_null: Returns end-only path (4 bytes)");
                passed += 1;
            } else {
                print("[FAIL] append_both_null: Expected 4, got ");
                print_dec(size);
                println("");
                failed += 1;
            }
            free_pool(result as *mut c_void);
        } else {
            println("[FAIL] append_both_null: Returned NULL");
            failed += 1;
        }
    }

    // Test 8: IsDevicePathMultiInstance (single instance)
    {
        let node = unsafe { (dpu.create_device_node)(0x01, 0x01, 6) };
        let path = unsafe { (dpu.append_device_node)(core::ptr::null(), node) };
        free_pool(node as *mut c_void);

        if !path.is_null() {
            let multi = unsafe { (dpu.is_device_path_multi_instance)(path) };
            if multi == Boolean::FALSE {
                println("[PASS] is_multi_instance_single: Single instance returns FALSE");
                passed += 1;
            } else {
                println("[FAIL] is_multi_instance_single: Should return FALSE for single instance");
                failed += 1;
            }
            free_pool(path as *mut c_void);
        }
    }

    // Test 9: AppendDevicePathInstance + IsDevicePathMultiInstance
    {
        let node1 = unsafe { (dpu.create_device_node)(0x01, 0x01, 6) };
        if !node1.is_null() {
            unsafe {
                *(node1 as *mut u8).add(5) = 1;
            }
        }
        let path1 = unsafe { (dpu.append_device_node)(core::ptr::null(), node1) };
        free_pool(node1 as *mut c_void);

        let node2 = unsafe { (dpu.create_device_node)(0x03, 0x05, 6) };
        if !node2.is_null() {
            unsafe {
                *(node2 as *mut u8).add(4) = 1;
            }
        }
        let path2 = unsafe { (dpu.append_device_node)(core::ptr::null(), node2) };
        free_pool(node2 as *mut c_void);

        if !path1.is_null() && !path2.is_null() {
            let multi_path = unsafe { (dpu.append_device_path_instance)(path1, path2) };
            if !multi_path.is_null() {
                let is_multi = unsafe { (dpu.is_device_path_multi_instance)(multi_path) };
                if is_multi != Boolean::FALSE {
                    println("[PASS] is_multi_instance_multi: Multi-instance returns TRUE");
                    passed += 1;
                } else {
                    println("[FAIL] is_multi_instance_multi: Should return TRUE");
                    failed += 1;
                }

                // Test 10: GetNextDevicePathInstance
                let mut iter = multi_path as *mut device_path::Protocol;
                let mut inst_size: usize = 0;
                let inst1 =
                    unsafe { (dpu.get_next_device_path_instance)(&mut iter, &mut inst_size) };
                if !inst1.is_null() && inst_size == 10 && unsafe { bytes_match(inst1, &PCI_PATH) } {
                    // First instance: PCI(6) + End(4) = 10
                    println("[PASS] get_next_instance_1: First instance is 10 bytes");
                    passed += 1;
                    free_pool(inst1 as *mut c_void);
                } else {
                    print("[FAIL] get_next_instance_1: Expected size 10, got ");
                    print_dec(inst_size);
                    println("");
                    failed += 1;
                }

                if !iter.is_null() {
                    let inst2 =
                        unsafe { (dpu.get_next_device_path_instance)(&mut iter, &mut inst_size) };
                    if !inst2.is_null()
                        && inst_size == 10
                        && unsafe { bytes_match(inst2, &USB_PATH) }
                    {
                        println("[PASS] get_next_instance_2: Second instance is 10 bytes");
                        passed += 1;
                    } else {
                        print("[FAIL] get_next_instance_2: Expected size 10, got ");
                        print_dec(inst_size);
                        println("");
                        failed += 1;
                    }
                    if !inst2.is_null() {
                        free_pool(inst2 as *mut c_void);
                    }

                    // After second instance, iter should be NULL
                    if iter.is_null() {
                        println(
                            "[PASS] get_next_instance_end: Iterator is NULL after last instance",
                        );
                        passed += 1;
                    } else {
                        println("[FAIL] get_next_instance_end: Iterator should be NULL after last");
                        failed += 1;
                    }
                } else {
                    println("[FAIL] get_next_instance_iter: Iterator NULL after first instance");
                    failed += 1;
                }

                free_pool(multi_path as *mut c_void);
            } else {
                println("[FAIL] append_instance: Returned NULL");
                failed += 1;
            }
        }
        free_pool(path1 as *mut c_void);
        free_pool(path2 as *mut c_void);
    }

    (passed, failed)
}

// ============================================================================
// Device Path To Text Tests
// ============================================================================

fn test_device_path_to_text(
    dpu: &device_path_utilities::Protocol,
    dpt: &device_path_to_text::Protocol,
) -> (usize, usize) {
    let mut passed = 0usize;
    let mut failed = 0usize;

    println("");
    println("--- Device Path To Text Protocol ---");

    // Test 1: Convert a PCI node to text
    {
        let pci = unsafe { (dpu.create_device_node)(0x01, 0x01, 6) };
        if !pci.is_null() {
            // Set function=0, device=0x1F at offsets 4,5
            unsafe {
                *(pci as *mut u8).add(4) = 0; // function
                *(pci as *mut u8).add(5) = 0x1F; // device
            }
            let text = unsafe {
                (dpt.convert_device_node_to_text)(
                    pci,
                    Boolean::FALSE, // not display_only
                    Boolean::FALSE,
                )
            };
            if !text.is_null() {
                // Should be "Pci(0x1F,0x0)"
                print("[    ] node_to_text_pci: \"");
                ucs2_to_ascii_print(text);
                println("\"");
                if ucs2_equals_ascii(text, "Pci(0x1F,0x0)") {
                    println("[PASS] node_to_text_pci: Exact PCI device/function text");
                    passed += 1;
                } else {
                    println("[FAIL] node_to_text_pci: Unexpected PCI device/function text");
                    failed += 1;
                }
                free_pool(text as *mut c_void);
            } else {
                println("[FAIL] node_to_text_pci: Returned NULL");
                failed += 1;
            }
            free_pool(pci as *mut c_void);
        }
    }

    // Test 2: Convert a full device path (ACPI/PCI) to text
    {
        // Build ACPI(PNP0A03,0)/PCI(1,0)/End
        let acpi = unsafe { (dpu.create_device_node)(0x02, 0x01, 12) };
        if !acpi.is_null() {
            // HID = 0x0a0341d0 (PNP0A03) at offset 4, UID = 0 at offset 8
            unsafe {
                let hid_bytes = 0x0a0341d0u32.to_le_bytes();
                core::ptr::copy_nonoverlapping(hid_bytes.as_ptr(), (acpi as *mut u8).add(4), 4);
                let uid_bytes = 0u32.to_le_bytes();
                core::ptr::copy_nonoverlapping(uid_bytes.as_ptr(), (acpi as *mut u8).add(8), 4);
            }
            let path = unsafe { (dpu.append_device_node)(core::ptr::null(), acpi) };
            free_pool(acpi as *mut c_void);

            let pci = unsafe { (dpu.create_device_node)(0x01, 0x01, 6) };
            if !pci.is_null() {
                unsafe {
                    *(pci as *mut u8).add(4) = 0; // function
                    *(pci as *mut u8).add(5) = 1; // device
                }
                let full_path = unsafe { (dpu.append_device_node)(path, pci) };
                free_pool(pci as *mut c_void);
                free_pool(path as *mut c_void);

                if !full_path.is_null() {
                    let text = unsafe {
                        (dpt.convert_device_path_to_text)(full_path, Boolean::FALSE, Boolean::FALSE)
                    };
                    if !text.is_null() {
                        // Should be "PciRoot(0x0)/Pci(0x1,0x0)"
                        print("[    ] path_to_text_pci_root: \"");
                        ucs2_to_ascii_print(text);
                        println("\"");
                        if ucs2_equals_ascii(text, "PciRoot(0x0)/Pci(0x1,0x0)") {
                            println("[PASS] path_to_text_pci_root: Exact ACPI/PCI path text");
                            passed += 1;
                        } else {
                            println("[FAIL] path_to_text_pci_root: Unexpected ACPI/PCI path text");
                            failed += 1;
                        }
                        free_pool(text as *mut c_void);
                    } else {
                        println("[FAIL] path_to_text_pci_root: Returned NULL");
                        failed += 1;
                    }
                    free_pool(full_path as *mut c_void);
                }
            } else {
                free_pool(path as *mut c_void);
            }
        }
    }

    // Test 3: Convert a generic EISA ACPI node using EDK2-compatible PNPxxxx text
    {
        let acpi = unsafe { (dpu.create_device_node)(0x02, 0x01, 12) };
        if !acpi.is_null() {
            unsafe {
                let hid_bytes = 0xb0c041d0u32.to_le_bytes(); // PNPB0C0
                core::ptr::copy_nonoverlapping(hid_bytes.as_ptr(), (acpi as *mut u8).add(4), 4);
                let uid_bytes = 1u32.to_le_bytes();
                core::ptr::copy_nonoverlapping(uid_bytes.as_ptr(), (acpi as *mut u8).add(8), 4);
            }
            let text =
                unsafe { (dpt.convert_device_node_to_text)(acpi, Boolean::FALSE, Boolean::FALSE) };
            if !text.is_null() {
                if ucs2_equals_ascii(text, "Acpi(PNPB0C0,0x1)") {
                    println("[PASS] node_to_text_acpi_pnp: ACPI PNP node converted to text");
                    passed += 1;
                } else {
                    print("[FAIL] node_to_text_acpi_pnp: Got \"");
                    ucs2_to_ascii_print(text);
                    println("\"");
                    failed += 1;
                }
                free_pool(text as *mut c_void);
            } else {
                println("[FAIL] node_to_text_acpi_pnp: Returned NULL");
                failed += 1;
            }
            free_pool(acpi as *mut c_void);
        }
    }

    // Test 4: Convert NULL should return NULL
    {
        let text = unsafe {
            (dpt.convert_device_path_to_text)(core::ptr::null_mut(), Boolean::FALSE, Boolean::FALSE)
        };
        if text.is_null() {
            println("[PASS] path_to_text_null: NULL input returns NULL");
            passed += 1;
        } else {
            println("[FAIL] path_to_text_null: Should return NULL for NULL input");
            free_pool(text as *mut c_void);
            failed += 1;
        }
    }

    (passed, failed)
}

// ============================================================================
// Device Path From Text Tests
// ============================================================================

fn test_device_path_from_text(
    dpu: &device_path_utilities::Protocol,
    dpft: &device_path_from_text::Protocol,
    dpt: &device_path_to_text::Protocol,
) -> (usize, usize) {
    let mut passed = 0usize;
    let mut failed = 0usize;

    println("");
    println("--- Device Path From Text Protocol ---");

    // Test 1: ConvertTextToDeviceNode for PciRoot(0x0)
    {
        let text: [u16; 13] = [
            b'P' as u16,
            b'c' as u16,
            b'i' as u16,
            b'R' as u16,
            b'o' as u16,
            b'o' as u16,
            b't' as u16,
            b'(' as u16,
            b'0' as u16,
            b'x' as u16,
            b'0' as u16,
            b')' as u16,
            0,
        ];
        let node = unsafe { (dpft.convert_text_to_device_node)(text.as_ptr() as *const Char16) };
        if !node.is_null() {
            let ntype = unsafe { node_type(node as *const u8) };
            let nlen = unsafe { node_len(node as *const u8) };
            if ntype == 0x02 && nlen == 12 && unsafe { bytes_match(node, &PCI_ROOT_PATH[..12]) } {
                println("[PASS] text_to_node_pci_root: PciRoot(0x0) parsed as ACPI node");
                passed += 1;
            } else {
                print("[FAIL] text_to_node_pci_root: Wrong type/len: ");
                print_dec(ntype as usize);
                print("/");
                print_dec(nlen as usize);
                println("");
                failed += 1;
            }
            free_pool(node as *mut c_void);
        } else {
            println("[FAIL] text_to_node_pci_root: Returned NULL");
            failed += 1;
        }
    }

    // Test 2: ConvertTextToDeviceNode for EDK2-style Acpi(PNPxxxx,UID)
    {
        let text: [u16; 18] = [
            b'A' as u16,
            b'c' as u16,
            b'p' as u16,
            b'i' as u16,
            b'(' as u16,
            b'P' as u16,
            b'N' as u16,
            b'P' as u16,
            b'B' as u16,
            b'0' as u16,
            b'C' as u16,
            b'0' as u16,
            b',' as u16,
            b'0' as u16,
            b'x' as u16,
            b'1' as u16,
            b')' as u16,
            0,
        ];
        let node = unsafe { (dpft.convert_text_to_device_node)(text.as_ptr() as *const Char16) };
        if !node.is_null() {
            let hid = unsafe {
                u32::from_le_bytes([
                    *(node as *const u8).add(4),
                    *(node as *const u8).add(5),
                    *(node as *const u8).add(6),
                    *(node as *const u8).add(7),
                ])
            };
            if hid == 0xb0c041d0
                && unsafe { node_len(node.cast()) } == 12
                && unsafe { bytes_match(node, &[2, 1, 12, 0, 0xd0, 0x41, 0xc0, 0xb0, 1, 0, 0, 0]) }
            {
                println("[PASS] text_to_node_acpi_pnp: Acpi(PNPB0C0,0x1) parsed correctly");
                passed += 1;
            } else {
                println("[FAIL] text_to_node_acpi_pnp: Wrong HID");
                failed += 1;
            }
            free_pool(node as *mut c_void);
        } else {
            println("[FAIL] text_to_node_acpi_pnp: Returned NULL");
            failed += 1;
        }
    }

    // Test 3: ConvertTextToDevicePath for "PciRoot(0x0)/Pci(0x1,0x0)"
    {
        let text: [u16; 27] = [
            b'P' as u16,
            b'c' as u16,
            b'i' as u16,
            b'R' as u16,
            b'o' as u16,
            b'o' as u16,
            b't' as u16,
            b'(' as u16,
            b'0' as u16,
            b'x' as u16,
            b'0' as u16,
            b')' as u16,
            b'/' as u16,
            b'P' as u16,
            b'c' as u16,
            b'i' as u16,
            b'(' as u16,
            b'0' as u16,
            b'x' as u16,
            b'1' as u16,
            b',' as u16,
            b'0' as u16,
            b'x' as u16,
            b'0' as u16,
            b')' as u16,
            0,
            0, // Extra null for safety
        ];
        let path = unsafe { (dpft.convert_text_to_device_path)(text.as_ptr() as *const Char16) };
        if !path.is_null() {
            let size = unsafe { (dpu.get_device_path_size)(path) };
            // ACPI(12) + PCI(6) + End(4) = 22
            if size == 22 && unsafe { bytes_match(path, &PCI_ROOT_PCI_PATH) } {
                println("[PASS] text_to_path_pci: Path is 22 bytes (ACPI+PCI+End)");
                passed += 1;
            } else {
                print("[FAIL] text_to_path_pci: Expected 22, got ");
                print_dec(size);
                println("");
                failed += 1;
            }

            // Test 3: Round-trip: text->path->text should produce equivalent text
            let text_out =
                unsafe { (dpt.convert_device_path_to_text)(path, Boolean::FALSE, Boolean::FALSE) };
            if !text_out.is_null() {
                print("[    ] round_trip: \"");
                ucs2_to_ascii_print(text_out);
                println("\"");
                if ucs2_equals_ascii(text_out, "PciRoot(0x0)/Pci(0x1,0x0)") {
                    println("[PASS] round_trip: Exact canonical text preserved");
                    passed += 1;
                } else {
                    println("[FAIL] round_trip: Canonical path text changed");
                    failed += 1;
                }
                free_pool(text_out as *mut c_void);
            } else {
                println("[FAIL] round_trip: ToText returned NULL");
                failed += 1;
            }

            free_pool(path as *mut c_void);
        } else {
            println("[FAIL] text_to_path_pci: Returned NULL");
            failed += 1;
        }
    }

    // Test 4: ConvertTextToDeviceNode for a file path (unrecognized keyword -> file path node)
    {
        let text: [u16; 14] = [
            b'\\' as u16,
            b'E' as u16,
            b'F' as u16,
            b'I' as u16,
            b'\\' as u16,
            b'B' as u16,
            b'O' as u16,
            b'O' as u16,
            b'T' as u16,
            b'\\' as u16,
            b't' as u16,
            b'.' as u16,
            b'e' as u16,
            0,
        ];
        let node = unsafe { (dpft.convert_text_to_device_node)(text.as_ptr() as *const Char16) };
        if !node.is_null() {
            let ntype = unsafe { node_type(node as *const u8) };
            let nsub = unsafe { *(node as *const u8).add(1) };
            if ntype == 0x04
                && nsub == 0x04
                && unsafe { node_len(node.cast()) } == 32
                && ucs2_equals_ascii(
                    unsafe { (node as *const u8).add(4).cast() },
                    "\\EFI\\BOOT\\t.e",
                )
            {
                // Media type, File Path subtype
                println("[PASS] text_to_node_filepath: File path parsed as Media/FilePath node");
                passed += 1;
            } else {
                print("[FAIL] text_to_node_filepath: Wrong type/sub: ");
                print_dec(ntype as usize);
                print("/");
                print_dec(nsub as usize);
                println("");
                failed += 1;
            }
            free_pool(node as *mut c_void);
        } else {
            println("[FAIL] text_to_node_filepath: Returned NULL");
            failed += 1;
        }
    }

    // The canonical text of a path made from text. The input differs from it, or
    // a file path node with the same text would pass.
    for (name, text, canonical) in [
        ("round_trip_scsi", "scsi(1,2)", "Scsi(0x1,0x2)"),
        (
            "round_trip_hd_unsigned",
            "hd(1,0,0,2048,4096)",
            "HD(1,0,0,0x800,0x1000)",
        ),
        (
            "round_trip_sata_direct",
            "Sata(0x1)",
            "Sata(0x1,0xFFFF,0x0)",
        ),
    ] {
        let mut wide = [0u16; 64];
        for (unit, c) in wide.iter_mut().zip(text.encode_utf16()) {
            *unit = c;
        }
        let path = unsafe { (dpft.convert_text_to_device_path)(wide.as_ptr()) };
        let back =
            unsafe { (dpt.convert_device_path_to_text)(path, Boolean::FALSE, Boolean::FALSE) };
        let same = !back.is_null() && ucs2_equals_ascii(back, canonical);
        print(if same { "[PASS] " } else { "[FAIL] " });
        print(name);
        println(": Text to path to text");
        passed += usize::from(same);
        failed += usize::from(!same);
        free_pool(back.cast());
        free_pool(path.cast());
    }

    // A file name outside ASCII
    {
        let name = [b'\\' as u16, 0xe9, 0x4e2d, 0];
        let expected_len = 4 + name.len() * 2;
        let node = unsafe { (dpft.convert_text_to_device_node)(name.as_ptr()) };
        let same = !node.is_null()
            && unsafe {
                node_type(node.cast()) == 0x04
                    && *(node as *const u8).add(1) == 0x04
                    && usize::from(node_len(node.cast())) == expected_len
                    && name.iter().enumerate().all(|(i, &unit)| {
                        core::ptr::read_unaligned((node as *const u8).add(4 + i * 2).cast::<u16>())
                            == unit
                    })
            };
        if same {
            println("[PASS] text_to_node_unicode: File name kept its characters");
            passed += 1;
        } else {
            println("[FAIL] text_to_node_unicode: File name lost its characters");
            failed += 1;
        }
        free_pool(node.cast());
    }

    // Recognized keyword with an out-of-range argument returns NULL (not a file path).
    {
        let text = "Pci(256,0)";
        let mut wide = [0u16; 16];
        for (unit, c) in wide.iter_mut().zip(text.encode_utf16()) {
            *unit = c;
        }
        let node = unsafe { (dpft.convert_text_to_device_node)(wide.as_ptr()) };
        if node.is_null() {
            println("[PASS] text_to_node_invalid_pci: Out-of-range Pci returned NULL");
            passed += 1;
        } else {
            println("[FAIL] text_to_node_invalid_pci: Should return NULL for Pci(256,0)");
            free_pool(node.cast());
            failed += 1;
        }
    }

    // Test 5: NULL input returns NULL
    {
        let node = unsafe { (dpft.convert_text_to_device_node)(core::ptr::null()) };
        if node.is_null() {
            println("[PASS] text_to_node_null: NULL input returns NULL");
            passed += 1;
        } else {
            println("[FAIL] text_to_node_null: Should return NULL for NULL input");
            free_pool(node as *mut c_void);
            failed += 1;
        }
    }

    (passed, failed)
}

/// The device path on a handle, or `None` if it has none or an empty one.
fn handle_path(dpu: &device_path_utilities::Protocol, handle: Handle) -> Option<&'static [u8]> {
    let bs = unsafe { &*BOOT_SERVICES };
    let mut guid = device_path::PROTOCOL_GUID;
    let mut path: *mut c_void = core::ptr::null_mut();
    let status = unsafe { (bs.handle_protocol)(handle, &mut guid, &mut path) };
    if status != Status::SUCCESS || path.is_null() {
        return None;
    }
    // SAFETY: a device path interface is a complete path. The firmware keeps
    // it, and nothing changes it while this application runs.
    let bytes = unsafe {
        let size = (dpu.get_device_path_size)(path.cast());
        core::slice::from_raw_parts(path.cast::<u8>(), size)
    };
    (!bytes.is_empty()).then_some(bytes)
}

/// The handles that carry a protocol, in a pool buffer the caller frees.
fn locate_handles(mut guid: Guid) -> Option<&'static [Handle]> {
    let bs = unsafe { &*BOOT_SERVICES };
    let mut count = 0usize;
    let mut buffer: *mut Handle = core::ptr::null_mut();
    let status = unsafe {
        (bs.locate_handle_buffer)(
            efi::BY_PROTOCOL,
            &mut guid,
            core::ptr::null_mut(),
            &mut count,
            &mut buffer,
        )
    };
    if status != Status::SUCCESS || buffer.is_null() {
        return None;
    }
    // SAFETY: LocateHandleBuffer returned `count` handles.
    Some(unsafe { core::slice::from_raw_parts(buffer, count) })
}

/// A device path names one disk or partition handle: boot loaders that match
/// on a path could otherwise find the wrong one.
///
/// Compares block devices with every handle that has a path, such as those for
/// Storage Security.
fn test_block_device_paths_are_unique(
    dpu: &device_path_utilities::Protocol,
    dpt: &device_path_to_text::Protocol,
) -> bool {
    let (Some(devices), Some(all)) = (
        locate_handles(block_io::PROTOCOL_GUID),
        locate_handles(device_path::PROTOCOL_GUID),
    ) else {
        println("  no block devices found");
        return false;
    };
    let mut unique = true;
    for &handle in devices {
        let Some(path) = handle_path(dpu, handle) else {
            println("  a block device has no device path");
            unique = false;
            continue;
        };
        if all
            .iter()
            .any(|&other| other != handle && handle_path(dpu, other) == Some(path))
        {
            let text = unsafe {
                (dpt.convert_device_path_to_text)(
                    path.as_ptr() as *mut _,
                    Boolean::FALSE,
                    Boolean::FALSE,
                )
            };
            print("  shared path: ");
            ucs2_to_ascii_print(text);
            println("");
            free_pool(text.cast());
            unique = false;
        }
    }
    free_pool(devices.as_ptr().cast_mut().cast());
    free_pool(all.as_ptr().cast_mut().cast());
    unique
}

// ============================================================================
// Entry point
// ============================================================================

/// # Safety
/// UEFI must supply its live system table and boot services.
#[no_mangle]
pub unsafe extern "efiapi" fn efi_main(
    image_handle: Handle,
    system_table: *mut SystemTable,
) -> Status {
    unsafe {
        CON_OUT = (*system_table).con_out;
        BOOT_SERVICES = (*system_table).boot_services;
    }
    let _ = image_handle; // unused

    println("==============================================");
    println("  CrabEFI Device Path Protocol Test Suite");
    println("==============================================");
    println("");

    let mut total_passed = 0usize;
    let mut total_failed = 0usize;

    // Locate Device Path Utilities
    let mut dpu_guid = device_path_utilities::PROTOCOL_GUID;
    let dpu_ptr = locate_protocol(&mut dpu_guid);
    // SAFETY: this GUID selects the Device Path Utilities protocol table.
    if let Some(dpu) = unsafe { dpu_ptr.cast::<device_path_utilities::Protocol>().as_ref() } {
        println("[PASS] locate_utilities: Device Path Utilities protocol found");
        total_passed += 1;
        let (p, f) = test_device_path_utilities(dpu);
        total_passed += p;
        total_failed += f;

        // Locate Device Path To Text
        let mut dpt_guid = device_path_to_text::PROTOCOL_GUID;
        let dpt_ptr = locate_protocol(&mut dpt_guid);
        // SAFETY: this GUID selects the Device Path To Text protocol table.
        if let Some(dpt) = unsafe { dpt_ptr.cast::<device_path_to_text::Protocol>().as_ref() } {
            println("[PASS] locate_to_text: Device Path To Text protocol found");
            total_passed += 1;
            let (p, f) = test_device_path_to_text(dpu, dpt);
            total_passed += p;
            total_failed += f;

            if test_block_device_paths_are_unique(dpu, dpt) {
                println("[PASS] unique_paths: every block device has its own path");
                total_passed += 1;
            } else {
                println("[FAIL] unique_paths: a block device has no path of its own");
                total_failed += 1;
            }

            // Locate Device Path From Text
            let mut dpft_guid = device_path_from_text::PROTOCOL_GUID;
            let dpft_ptr = locate_protocol(&mut dpft_guid);
            // SAFETY: this GUID selects the Device Path From Text protocol table.
            if let Some(dpft) =
                unsafe { dpft_ptr.cast::<device_path_from_text::Protocol>().as_ref() }
            {
                println("[PASS] locate_from_text: Device Path From Text protocol found");
                total_passed += 1;
                let (p, f) = test_device_path_from_text(dpu, dpft, dpt);
                total_passed += p;
                total_failed += f;
            } else {
                println("[FAIL] locate_from_text: Device Path From Text protocol not found");
                total_failed += 1;
            }
        } else {
            println("[FAIL] locate_to_text: Device Path To Text protocol not found");
            total_failed += 1;
        }
    } else {
        println("[FAIL] locate_utilities: Device Path Utilities protocol not found");
        total_failed += 1;
    }

    // Summary
    println("");
    println("==============================================");
    print("  Results: ");
    print_dec(total_passed);
    print(" passed, ");
    print_dec(total_failed);
    println(" failed");
    println("==============================================");

    if total_failed == 0 {
        println("All device path tests passed!");
    } else {
        println("Some device path tests FAILED!");
    }

    Status::SUCCESS
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}
