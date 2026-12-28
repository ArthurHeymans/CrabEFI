//! TCG Protocol test application
//!
//! Tests both EFI_TCG_PROTOCOL (TPM 1.2) and EFI_TCG2_PROTOCOL (TPM 2.0)
//! by querying capabilities, reading the event log, and performing a
//! HashLogExtendEvent operation.
//!
//! Expected output markers (checked by xtask test harness):
//! - "TCG Protocol Test" -- test started
//! - "[PASS] tcg2_locate" -- TCG2 protocol found
//! - "[PASS] tcg2_get_capability" -- GetCapability succeeded, TPM present
//! - "[PASS] tcg2_get_event_log" -- GetEventLog succeeded
//! - "[PASS] tcg2_hash_log_extend" -- HashLogExtendEvent succeeded
//! - "[PASS] tcg2_hardware_tpm" -- hardware TPM/swtpm path is active
//! - "[PASS] tcg2_submit_command" -- SubmitCommand reaches the TPM
//! - "[PASS] tcg2_log_replay" -- the event log replays TPM PCRs 0-7
//! - "[PASS] tcg2_boot_measurements" -- firmware measured its boot events
//! - "[PASS] tcg2_acpi_log" -- the ACPI TPM2 table points at the event log
//! - "[PASS] unmeasurable_image" -- LoadImage refuses what it cannot measure
//! - "[PASS] tcg1_locate" -- TCG (1.2) protocol found
//! - "All TCG tests passed!" -- all tests passed

#![no_std]
#![no_main]

mod tpm;

use core::panic::PanicInfo;
use r_efi::efi::{self, Char16, Guid, Handle, Status, SystemTable};
use sha2::{Digest, Sha256};
use zerocopy::{
    little_endian::{U32, U64},
    FromBytes, Immutable, KnownLayout, Unaligned,
};

// ============================================================================
// Protocol GUIDs
// ============================================================================

const TCG2_PROTOCOL_GUID: Guid = Guid::from_fields(
    0x607f766c,
    0x7455,
    0x42be,
    0x93,
    0x0b,
    &[0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f],
);

const TCG_PROTOCOL_GUID: Guid = Guid::from_fields(
    0xf541796d,
    0xa62e,
    0x4954,
    0xa7,
    0x75,
    &[0x95, 0x84, 0xf6, 0x1b, 0x9c, 0xdd],
);

// ============================================================================
// TCG2 Protocol types
// ============================================================================

#[repr(C)]
struct Tcg2Version {
    major: u8,
    minor: u8,
}

#[repr(C)]
struct Tcg2BootServiceCapability {
    size: u8,
    structure_version: Tcg2Version,
    protocol_version: Tcg2Version,
    hash_algorithm_bitmap: u32,
    supported_event_logs: u32,
    tpm_present_flag: u8,
    max_command_size: u16,
    max_response_size: u16,
    manufacturer_id: u32,
    number_of_pcr_banks: u32,
    active_pcr_banks: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Tcg2EventHeader {
    header_size: u32,
    header_version: u16,
    pcr_index: u32,
    event_type: u32,
}

#[repr(C, packed)]
struct Tcg2Event {
    size: u32,
    header: Tcg2EventHeader,
}

#[repr(C)]
struct Tcg2Protocol {
    get_capability: unsafe extern "efiapi" fn(*mut Self, *mut Tcg2BootServiceCapability) -> Status,
    get_event_log: unsafe extern "efiapi" fn(*mut Self, u32, *mut u64, *mut u64, *mut u8) -> Status,
    hash_log_extend_event:
        unsafe extern "efiapi" fn(*mut Self, u64, u64, u64, *const core::ffi::c_void) -> Status,
    submit_command: unsafe extern "efiapi" fn(*mut Self, u32, *const u8, u32, *mut u8) -> Status,
    get_active_pcr_banks: unsafe extern "efiapi" fn(*mut Self, *mut u32) -> Status,
    set_active_pcr_banks: unsafe extern "efiapi" fn(*mut Self, u32) -> Status,
    get_result_of_set_active_pcr_banks:
        unsafe extern "efiapi" fn(*mut Self, *mut u32, *mut u32) -> Status,
}

// ============================================================================
// Helpers
// ============================================================================

unsafe fn print(con_out: *mut efi::protocols::simple_text_output::Protocol, s: &[u8]) {
    let mut buf = [0u16; 256];
    let len = s.len().min(buf.len() - 1);
    for (i, &b) in s[..len].iter().enumerate() {
        buf[i] = b as u16;
    }
    buf[len] = 0;
    unsafe {
        ((*con_out).output_string)(con_out, buf.as_ptr() as *mut Char16);
    }
}

fn be_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_pcr_sha256(protocol: *mut Tcg2Protocol, index: u8) -> Option<[u8; 32]> {
    let command = tpm::read_pcr_sha256(index);
    let mut response = [0u8; 128];
    let status = unsafe {
        ((*protocol).submit_command)(
            protocol,
            command.len() as u32,
            command.as_ptr(),
            response.len() as u32,
            response.as_mut_ptr(),
        )
    };
    (status == Status::SUCCESS)
        .then(|| tpm::pcr_sha256(&response, index))
        .flatten()
}

const ACPI_20_TABLE_GUID: Guid = Guid::from_fields(
    0x8868e871,
    0xe4f1,
    0x11d3,
    0xbc,
    0x22,
    &[0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
);

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct Acpi20Rsdp {
    signature: [u8; 8],
    checksum: u8,
    oem_id: [u8; 6],
    revision: u8,
    rsdt_address: U32,
    length: U32,
    xsdt_address: U64,
    extended_checksum: u8,
    reserved: [u8; 3],
}

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct SdtHeader {
    signature: [u8; 4],
    length: U32,
    revision_and_oem_fields: [u8; 28],
}

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct Tpm2LogArea {
    header: SdtHeader,
    // Platform class, reserved, control area, start method and its parameters.
    interface_fields: [u8; 28],
    minimum_length: U32,
    start_address: U64,
}

/// The log area (LASA) of the ACPI TPM2 table, where Linux reads the log.
///
/// # Safety
/// `system_table` must point to the live UEFI system table. Its configuration
/// table and the referenced ACPI tables must be readable and remain mapped,
/// including the XSDT's advertised extent.
unsafe fn acpi_tpm2_log_area(system_table: *mut SystemTable) -> Option<u64> {
    use core::{mem::size_of, slice::from_raw_parts};

    let configuration_table = unsafe { (*system_table).configuration_table };
    if configuration_table.is_null() {
        return None;
    }
    let tables =
        unsafe { from_raw_parts(configuration_table, (*system_table).number_of_table_entries) };
    let rsdp = tables
        .iter()
        .find(|table| table.vendor_guid == ACPI_20_TABLE_GUID)?
        .vendor_table
        .cast::<u8>();
    if rsdp.is_null() {
        return None;
    }
    let rsdp = Acpi20Rsdp::ref_from_bytes(unsafe { from_raw_parts(rsdp, size_of::<Acpi20Rsdp>()) })
        .ok()?;
    let xsdt = rsdp.xsdt_address.get() as *const u8;
    if &rsdp.signature != b"RSD PTR " || rsdp.revision < 2 || xsdt.is_null() {
        return None;
    }
    let header =
        SdtHeader::ref_from_bytes(unsafe { from_raw_parts(xsdt, size_of::<SdtHeader>()) }).ok()?;
    if &header.signature != b"XSDT" {
        return None;
    }
    let entry_bytes = (header.length.get() as usize).checked_sub(size_of::<SdtHeader>())?;
    let entries = unsafe { from_raw_parts(xsdt.add(size_of::<SdtHeader>()), entry_bytes) };
    let (entries, _) = entries.as_chunks::<8>();
    entries.iter().find_map(|&entry| {
        let table = U64::from_bytes(entry).get() as *const u8;
        if table.is_null() {
            return None;
        }
        let header =
            SdtHeader::ref_from_bytes(unsafe { from_raw_parts(table, size_of::<SdtHeader>()) })
                .ok()?;
        if &header.signature != b"TPM2" || (header.length.get() as usize) < size_of::<Tpm2LogArea>()
        {
            return None;
        }
        let log =
            Tpm2LogArea::ref_from_bytes(unsafe { from_raw_parts(table, size_of::<Tpm2LogArea>()) })
                .ok()?;
        Some(log.start_address.get())
    })
}

const EV_SEPARATOR: u32 = 0x4;
const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;

/// The firmware's measurements found in the event log.
#[derive(Default)]
struct LogReplay {
    /// SHA-256 PCRs 0-7 the log replays to.
    pcrs: [[u8; 32]; 8],
    separators: u8,
    secure_boot_variables: bool,
    boot_application: bool,
}

/// Replay the event log's SHA-256 digests of PCRs 0-7; `image_base` identifies
/// this application's own measurement.
fn replay_event_log(protocol: *mut Tcg2Protocol, image_base: u64) -> Option<LogReplay> {
    let (mut first, mut last, mut truncated) = (0, 0, 0);
    let status =
        unsafe { ((*protocol).get_event_log)(protocol, 2, &mut first, &mut last, &mut truncated) };
    if status != Status::SUCCESS || first == 0 || last < first || truncated != 0 {
        return None;
    }
    let last = usize::try_from(last - first).ok()?;
    let mut replay = LogReplay::default();
    let mut complete = true;
    let walked = tpm::walk_log(
        |offset, output| {
            // The last event starts at `last` and holds at most 64 KiB of data.
            if offset.saturating_add(output.len()) > last.saturating_add(0x10000) {
                return false;
            }
            // SAFETY: GetEventLog supplies the readable log through `last`; the
            // walker reads only declared fields.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (first + offset as u64) as *const u8,
                    output.as_mut_ptr(),
                    output.len(),
                );
            }
            true
        },
        last,
        |pcr, event_type, sha256, data| {
            if pcr >= 8 || event_type == tpm::EV_NO_ACTION {
                return;
            }
            let Some(digest) = sha256 else {
                complete = false;
                return;
            };
            let pcr_value = &mut replay.pcrs[pcr as usize];
            let mut hash = Sha256::new();
            hash.update(*pcr_value);
            hash.update(digest);
            *pcr_value = hash.finalize().into();
            match (pcr, event_type) {
                (_, EV_SEPARATOR) => replay.separators |= 1 << pcr,
                (7, EV_EFI_VARIABLE_DRIVER_CONFIG) => replay.secure_boot_variables = true,
                // UEFI_IMAGE_LOAD_EVENT starts with ImageLocationInMemory.
                (4, EV_EFI_BOOT_SERVICES_APPLICATION)
                    // SAFETY: the walker read this event's data within the log.
                    if unsafe { core::ptr::read_unaligned((first + data as u64) as *const u64) }
                        == image_base =>
                {
                    replay.boot_application = true
                }
                _ => {}
            }
        },
    );
    (walked && complete).then_some(replay)
}

fn measurement_was_logged(protocol: *mut Tcg2Protocol, digest: &[u8; 32], event: &[u8]) -> bool {
    let (mut first, mut last, mut truncated) = (0, 0, 0);
    let status =
        unsafe { ((*protocol).get_event_log)(protocol, 2, &mut first, &mut last, &mut truncated) };
    if status != Status::SUCCESS || first == 0 || last < first || truncated != 0 {
        return false;
    }
    tpm::measurement_event_matches(
        |offset, output| {
            // At most eight supported digests plus this test's 16-byte event.
            if offset.checked_add(output.len()).is_none_or(|end| end > 560) {
                return false;
            }
            let Some(address) = last.checked_add(offset as u64) else {
                return false;
            };
            if address.checked_add(output.len() as u64).is_none() {
                return false;
            }
            // SAFETY: GetEventLog supplies a readable TCG_PCR_EVENT2. The parser
            // reads only its declared fields and never padding beyond this event.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    address as *const u8,
                    output.as_mut_ptr(),
                    output.len(),
                );
            }
            true
        },
        digest,
        event,
    )
}

// ============================================================================
// Entry point
// ============================================================================

/// LoadImage takes a small image, but not the same one with a section that
/// overlaps the headers, which has no Authenticode hash.
fn refuses_unmeasurable_image(boot_services: &efi::BootServices, parent: Handle) -> bool {
    let mut image =
        *include_bytes!("../../../crabefi-core/src/efi/auth/testdata/authenticode-dual.efi");
    let load = |image: &mut [u8]| {
        let mut handle = core::ptr::null_mut();
        // SAFETY: Boot Services are active, and the buffer outlives the call.
        let status = unsafe {
            (boot_services.load_image)(
                efi::Boolean::FALSE,
                parent,
                core::ptr::null_mut(),
                image.as_mut_ptr().cast(),
                image.len(),
                &mut handle,
            )
        };
        if status == Status::SUCCESS {
            // SAFETY: the image was loaded here and did not start.
            unsafe { (boot_services.unload_image)(handle) };
        }
        status
    };
    let genuine = load(&mut image);

    let pe = u32::from_le_bytes([image[0x3c], image[0x3d], image[0x3e], image[0x3f]]) as usize;
    let optional_header_size = u16::from_le_bytes([image[pe + 20], image[pe + 21]]);
    let first_section = pe + 24 + usize::from(optional_header_size);
    // PointerToRawData, from 0x200 to 0x100.
    image[first_section + 21] = 1;
    (genuine, load(&mut image)) == (Status::SUCCESS, Status::LOAD_ERROR)
}

/// # Safety
/// The firmware loader must supply a live System Table and protocol services.
#[no_mangle]
pub unsafe extern "efiapi" fn efi_main(
    image_handle: Handle,
    system_table: *mut SystemTable,
) -> Status {
    let con_out = unsafe { (*system_table).con_out };
    let boot_services = unsafe { (*system_table).boot_services };
    let mut _pass_count: u32 = 0;
    let mut fail_count: u32 = 0;

    unsafe { print(con_out, b"\r\n=== TCG Protocol Test ===\r\n\r\n") };

    if refuses_unmeasurable_image(unsafe { &*boot_services }, image_handle) {
        unsafe { print(con_out, b"[PASS] unmeasurable_image\r\n") };
        _pass_count += 1;
    } else {
        unsafe { print(con_out, b"[FAIL] unmeasurable_image\r\n") };
        fail_count += 1;
    }

    // ================================================================
    // TCG2 Protocol (TPM 2.0)
    // ================================================================

    unsafe { print(con_out, b"--- EFI_TCG2_PROTOCOL (TPM 2.0) ---\r\n") };

    let mut tcg2_interface: *mut core::ffi::c_void = core::ptr::null_mut();
    let status = unsafe {
        ((*boot_services).locate_protocol)(
            &TCG2_PROTOCOL_GUID as *const _ as *mut Guid,
            core::ptr::null_mut(),
            &mut tcg2_interface,
        )
    };

    if status != Status::SUCCESS {
        unsafe { print(con_out, b"[FAIL] tcg2_locate: protocol not found\r\n") };
        fail_count += 1;
    } else {
        unsafe { print(con_out, b"[PASS] tcg2_locate: protocol found\r\n") };
        _pass_count += 1;

        let tcg2 = tcg2_interface as *mut Tcg2Protocol;

        // -- GetCapability --
        let mut cap = Tcg2BootServiceCapability {
            size: core::mem::size_of::<Tcg2BootServiceCapability>() as u8,
            structure_version: Tcg2Version { major: 0, minor: 0 },
            protocol_version: Tcg2Version { major: 0, minor: 0 },
            hash_algorithm_bitmap: 0,
            supported_event_logs: 0,
            tpm_present_flag: 0,
            max_command_size: 0,
            max_response_size: 0,
            manufacturer_id: 0,
            number_of_pcr_banks: 0,
            active_pcr_banks: 0,
        };

        let status = unsafe { ((*tcg2).get_capability)(tcg2, &mut cap) };
        if status == Status::SUCCESS && cap.tpm_present_flag != 0 {
            unsafe { print(con_out, b"[PASS] tcg2_get_capability: TPM present\r\n") };
            _pass_count += 1;
        } else {
            unsafe {
                print(
                    con_out,
                    b"[FAIL] tcg2_get_capability: failed or TPM not present\r\n",
                )
            };
            fail_count += 1;
        }

        const SOFTWARE_MANUFACTURER_CRAB: u32 = 0x4352_4142;
        if cap.max_command_size > 0
            && cap.max_response_size > 0
            && cap.manufacturer_id != SOFTWARE_MANUFACTURER_CRAB
        {
            unsafe {
                print(
                    con_out,
                    b"[PASS] tcg2_hardware_tpm: hardware TPM active\r\n",
                )
            };
            _pass_count += 1;
        } else {
            unsafe {
                print(
                    con_out,
                    b"[FAIL] tcg2_hardware_tpm: expected swtpm-backed hardware TPM\r\n",
                )
            };
            fail_count += 1;
        }

        // -- GetEventLog --
        let mut log_loc: u64 = 0;
        let mut log_last: u64 = 0;
        let mut log_trunc: u8 = 0;
        let status = unsafe {
            ((*tcg2).get_event_log)(tcg2, 0x02, &mut log_loc, &mut log_last, &mut log_trunc)
        };
        if status == Status::SUCCESS && log_loc != 0 {
            unsafe { print(con_out, b"[PASS] tcg2_get_event_log: log available\r\n") };
            _pass_count += 1;
        } else {
            unsafe { print(con_out, b"[FAIL] tcg2_get_event_log: failed\r\n") };
            fail_count += 1;
        }

        // -- HashLogExtendEvent --
        let test_data = b"CrabEFI TCG test measurement";
        const EVENT_DATA: &[u8; 16] = b"CrabEFI TCG test";

        #[repr(C)]
        struct TestEvent {
            event: Tcg2Event,
            data: [u8; 16],
        }

        let hdr_size = core::mem::size_of::<Tcg2EventHeader>() as u32;
        let test_event = TestEvent {
            event: Tcg2Event {
                size: (core::mem::size_of::<Tcg2Event>() + 16) as u32,
                header: Tcg2EventHeader {
                    header_size: hdr_size,
                    header_version: 1,
                    pcr_index: 4,
                    event_type: 0x0000_000D, // EV_IPL
                },
            },
            data: *EVENT_DATA,
        };

        let before = read_pcr_sha256(tcg2, 4);
        let status = unsafe {
            ((*tcg2).hash_log_extend_event)(
                tcg2,
                0,
                test_data.as_ptr() as u64,
                test_data.len() as u64,
                &test_event as *const _ as *const core::ffi::c_void,
            )
        };
        let after = read_pcr_sha256(tcg2, 4);
        let measurement: [u8; 32] = Sha256::digest(test_data).into();
        let extended = before.is_some_and(|before| {
            let mut hash = Sha256::new();
            hash.update(before);
            hash.update(measurement);
            after == Some(hash.finalize().into())
        });
        if status == Status::SUCCESS
            && extended
            && measurement_was_logged(tcg2, &measurement, EVENT_DATA)
        {
            unsafe {
                print(
                    con_out,
                    b"[PASS] tcg2_hash_log_extend: PCR 4 digest and event log verified\r\n",
                )
            };
            _pass_count += 1;
        } else {
            unsafe {
                print(
                    con_out,
                    b"[FAIL] tcg2_hash_log_extend: PCR or event log mismatch\r\n",
                )
            };
            fail_count += 1;
        }

        // -- PCR bank management --
        let mut active_banks: u32 = 0;
        let status = unsafe { ((*tcg2).get_active_pcr_banks)(tcg2, &mut active_banks) };
        if status == Status::SUCCESS && active_banks == cap.active_pcr_banks {
            unsafe {
                print(
                    con_out,
                    b"[PASS] tcg2_get_active_pcr_banks: banks match\r\n",
                )
            };
            _pass_count += 1;
        } else {
            unsafe { print(con_out, b"[FAIL] tcg2_get_active_pcr_banks: mismatch\r\n") };
            fail_count += 1;
        }

        let status = unsafe { ((*tcg2).set_active_pcr_banks)(tcg2, active_banks) };
        if status == Status::SUCCESS {
            unsafe {
                print(
                    con_out,
                    b"[PASS] tcg2_set_active_pcr_banks: current set accepted\r\n",
                )
            };
            _pass_count += 1;
        } else {
            unsafe {
                print(
                    con_out,
                    b"[FAIL] tcg2_set_active_pcr_banks: current set rejected\r\n",
                )
            };
            fail_count += 1;
        }

        let mut operation_present: u32 = 1;
        let mut set_response: u32 = 1;
        let status = unsafe {
            ((*tcg2).get_result_of_set_active_pcr_banks)(
                tcg2,
                &mut operation_present,
                &mut set_response,
            )
        };
        if status == Status::SUCCESS && operation_present == 0 && set_response == 0 {
            unsafe {
                print(
                    con_out,
                    b"[PASS] tcg2_get_result_of_set_active_pcr_banks: no pending op\r\n",
                )
            };
            _pass_count += 1;
        } else {
            unsafe {
                print(
                    con_out,
                    b"[FAIL] tcg2_get_result_of_set_active_pcr_banks: unexpected result\r\n",
                )
            };
            fail_count += 1;
        }

        // -- SubmitCommand --
        // TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES, TPM_PT_MANUFACTURER, 1)
        let cmd: [u8; 22] = [
            0x80, 0x01, // TPM_ST_NO_SESSIONS
            0x00, 0x00, 0x00, 0x16, // commandSize
            0x00, 0x00, 0x01, 0x7A, // TPM2_CC_GetCapability
            0x00, 0x00, 0x00, 0x06, // TPM_CAP_TPM_PROPERTIES
            0x00, 0x00, 0x01, 0x05, // TPM_PT_MANUFACTURER
            0x00, 0x00, 0x00, 0x01, // propertyCount
        ];
        let mut resp = [0u8; 64];
        let status = unsafe {
            ((*tcg2).submit_command)(
                tcg2,
                cmd.len() as u32,
                cmd.as_ptr(),
                resp.len() as u32,
                resp.as_mut_ptr(),
            )
        };
        let resp_size = be_u32(&resp, 2) as usize;
        let resp_code = be_u32(&resp, 6);
        let prop = be_u32(&resp, 19);
        let manufacturer = be_u32(&resp, 23);
        if status == Status::SUCCESS
            && resp_size >= 27
            && resp_size <= resp.len()
            && resp_code == 0
            && prop == 0x0000_0105
            && manufacturer == cap.manufacturer_id
        {
            unsafe {
                print(
                    con_out,
                    b"[PASS] tcg2_submit_command: hardware command succeeded\r\n",
                )
            };
            _pass_count += 1;
        } else {
            unsafe {
                print(
                    con_out,
                    b"[FAIL] tcg2_submit_command: hardware command failed\r\n",
                )
            };
            fail_count += 1;
        }

        // -- Event log against the TPM --
        // This application's image base, as its PCR 4 measurement records it.
        let mut loaded_image: *mut core::ffi::c_void = core::ptr::null_mut();
        let image_base = if unsafe {
            ((*boot_services).handle_protocol)(
                image_handle,
                &efi::protocols::loaded_image::PROTOCOL_GUID as *const _ as *mut Guid,
                &mut loaded_image,
            )
        } == Status::SUCCESS
        {
            let loaded_image = loaded_image as *const efi::protocols::loaded_image::Protocol;
            unsafe { (*loaded_image).image_base as u64 }
        } else {
            0
        };
        let replay = replay_event_log(tcg2, image_base);
        let replayed = replay.as_ref().is_some_and(|replay| {
            (0..8u8).all(|pcr| read_pcr_sha256(tcg2, pcr) == Some(replay.pcrs[usize::from(pcr)]))
        });
        if replayed {
            unsafe {
                print(
                    con_out,
                    b"[PASS] tcg2_log_replay: event log replays TPM PCRs 0-7\r\n",
                )
            };
            _pass_count += 1;
        } else {
            unsafe {
                print(
                    con_out,
                    b"[FAIL] tcg2_log_replay: event log does not match TPM PCRs 0-7\r\n",
                )
            };
            fail_count += 1;
        }
        let (mut first, mut last, mut truncated) = (0, 0, 0);
        let status =
            unsafe { ((*tcg2).get_event_log)(tcg2, 2, &mut first, &mut last, &mut truncated) };
        // SAFETY: still in boot services with the live firmware system table.
        if status == Status::SUCCESS && unsafe { acpi_tpm2_log_area(system_table) } == Some(first) {
            unsafe {
                print(
                    con_out,
                    b"[PASS] tcg2_acpi_log: the ACPI TPM2 log area holds the event log\r\n",
                )
            };
            _pass_count += 1;
        } else {
            unsafe {
                print(
                    con_out,
                    b"[FAIL] tcg2_acpi_log: the ACPI TPM2 log area is not the event log\r\n",
                )
            };
            fail_count += 1;
        }
        if replay.is_some_and(|replay| {
            replay.separators == 0xff && replay.secure_boot_variables && replay.boot_application
        }) {
            unsafe {
                print(
                    con_out,
                    b"[PASS] tcg2_boot_measurements: separators, Secure Boot variables, this image\r\n",
                )
            };
            _pass_count += 1;
        } else {
            unsafe {
                print(
                    con_out,
                    b"[FAIL] tcg2_boot_measurements: firmware measurements missing\r\n",
                )
            };
            fail_count += 1;
        }
    }

    // ================================================================
    // TCG Protocol (TPM 1.2)
    // ================================================================

    unsafe { print(con_out, b"\r\n--- EFI_TCG_PROTOCOL (TPM 1.2) ---\r\n") };

    let mut tcg_interface: *mut core::ffi::c_void = core::ptr::null_mut();
    let status = unsafe {
        ((*boot_services).locate_protocol)(
            &TCG_PROTOCOL_GUID as *const _ as *mut Guid,
            core::ptr::null_mut(),
            &mut tcg_interface,
        )
    };

    if status != Status::SUCCESS {
        unsafe { print(con_out, b"[FAIL] tcg1_locate: protocol not found\r\n") };
        fail_count += 1;
    } else {
        unsafe { print(con_out, b"[PASS] tcg1_locate: protocol found\r\n") };
        _pass_count += 1;
    }

    // ================================================================
    // Summary
    // ================================================================

    unsafe { print(con_out, b"\r\n--- Results ---\r\n") };

    if fail_count == 0 {
        unsafe { print(con_out, b"All TCG tests passed!\r\n") };
    } else {
        unsafe { print(con_out, b"Some TCG tests failed!\r\n") };
    }

    unsafe { print(con_out, b"\r\n=== TCG Test Complete ===\r\n") };

    if fail_count == 0 {
        Status::SUCCESS
    } else {
        Status::ABORTED
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}
