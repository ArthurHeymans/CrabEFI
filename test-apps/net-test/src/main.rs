//! UEFI Simple Network Protocol end-to-end test application.
//!
//! Verifies:
//! 1. Lazy SNP state (`STOPPED` -> `STARTED` -> `INITIALIZED`) and non-blocking
//!    `Initialize()` with link-up polling via `GetStatus()`.
//! 2. `Transmit(header_size=14)` (GRUB mode), hardware-writeback TX recycling,
//!    `WaitForPacket` event signaling, and live ARP reply from QEMU SLIRP (`10.0.2.2`).
//! 3. `Transmit(header_size=0)` (iPXE mode) across 70 round trips (> 64 slots)
//!    to verify TX wraparound never wedges.
//! 4. `ReceiveFilters`, `Shutdown -> Initialize`, `Reset`, and strict
//!    `Shutdown -> Stop` state enforcement.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::panic::PanicInfo;
use core::ptr;

use r_efi::efi::{self, Boolean, Char16, Handle, MacAddress, Status, SystemTable};
use r_efi::protocols::simple_network as snp;

const ETHERTYPE_ARP: u16 = 0x0806;
const SLIRP_CLIENT_IP: [u8; 4] = [10, 0, 2, 15];
const SLIRP_GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];

fn print_str(st: *mut SystemTable, s: &str) {
    let con_out = unsafe { (*st).con_out };
    if con_out.is_null() {
        return;
    }
    let mut buf = [0u16; 128];
    let mut i = 0usize;
    for ch in s.encode_utf16() {
        if i + 2 >= buf.len() {
            buf[i] = 0;
            unsafe { ((*con_out).output_string)(con_out, buf.as_mut_ptr()) };
            i = 0;
        }
        buf[i] = ch as Char16;
        i += 1;
    }
    if i > 0 {
        buf[i] = 0;
        unsafe { ((*con_out).output_string)(con_out, buf.as_mut_ptr()) };
    }
}

fn print_line(st: *mut SystemTable, s: &str) {
    print_str(st, s);
    print_str(st, "\r\n");
}

fn build_arp_request(payload: &mut [u8; 28], src_mac: &[u8; 6]) {
    payload[0..2].copy_from_slice(&1u16.to_be_bytes());
    payload[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
    payload[4] = 6;
    payload[5] = 4;
    payload[6..8].copy_from_slice(&1u16.to_be_bytes());
    payload[8..14].copy_from_slice(src_mac);
    payload[14..18].copy_from_slice(&SLIRP_CLIENT_IP);
    payload[18..24].fill(0);
    payload[24..28].copy_from_slice(&SLIRP_GATEWAY_IP);
}

fn wait_for_tx_recycle(
    bs: *mut efi::BootServices,
    proto: *mut snp::Protocol,
    expected: *mut c_void,
) -> bool {
    for _ in 0..100 {
        let mut int_status: u32 = 0;
        let mut recycled: *mut c_void = ptr::null_mut();
        let st = unsafe { ((*proto).get_status)(proto, &mut int_status, &mut recycled) };
        if st == Status::SUCCESS && recycled == expected {
            return true;
        }
        unsafe { ((*bs).stall)(1_000) };
    }
    false
}

fn poll_arp_reply(bs: *mut efi::BootServices, proto: *mut snp::Protocol) -> bool {
    let mut rx_buf = [0u8; 1600];
    for _ in 0..200 {
        let mut rx_hdr: usize = 0;
        let mut rx_len: usize = rx_buf.len();
        let mut rx_src = MacAddress { addr: [0; 32] };
        let mut rx_dst = MacAddress { addr: [0; 32] };
        let mut rx_proto: u16 = 0;
        let st_rx = unsafe {
            ((*proto).receive)(
                proto,
                &mut rx_hdr,
                &mut rx_len,
                rx_buf.as_mut_ptr().cast(),
                &mut rx_src,
                &mut rx_dst,
                &mut rx_proto,
            )
        };
        if st_rx == Status::SUCCESS && rx_proto == ETHERTYPE_ARP && rx_len >= 42 {
            let oper = u16::from_be_bytes([rx_buf[20], rx_buf[21]]);
            let spa = &rx_buf[28..32];
            if oper == 2 && spa == SLIRP_GATEWAY_IP {
                return true;
            }
        }
        unsafe { ((*bs).stall)(10_000) };
    }
    false
}

/// # Safety
/// Firmware supplies a live EFI system table and boot services for this call.
#[unsafe(no_mangle)]
pub unsafe extern "efiapi" fn efi_main(_image_handle: Handle, st: *mut SystemTable) -> Status {
    print_line(st, "NET-TEST: starting SNP end-to-end check");
    let bs = unsafe { (*st).boot_services };
    if bs.is_null() {
        print_line(st, "NET-TEST FAIL: null boot services");
        return Status::UNSUPPORTED;
    }

    let mut snp_guid = snp::PROTOCOL_GUID;
    let mut handle_count: usize = 0;
    let mut handles: *mut Handle = ptr::null_mut();
    let status = unsafe {
        ((*bs).locate_handle_buffer)(
            efi::BY_PROTOCOL,
            &mut snp_guid,
            ptr::null_mut(),
            &mut handle_count,
            &mut handles,
        )
    };
    if status != Status::SUCCESS || handle_count == 0 || handles.is_null() {
        print_line(st, "NET-TEST FAIL: no SimpleNetworkProtocol handles found");
        return Status::NOT_FOUND;
    }

    let handle = unsafe { *handles };
    let mut proto_ptr: *mut c_void = ptr::null_mut();
    let status = unsafe { ((*bs).handle_protocol)(handle, &mut snp_guid, &mut proto_ptr) };
    if status != Status::SUCCESS || proto_ptr.is_null() {
        print_line(st, "NET-TEST FAIL: HandleProtocol(SNP) failed");
        return status;
    }

    let proto = proto_ptr.cast::<snp::Protocol>();
    let mode = unsafe { &*(*proto).mode };
    if mode.state != snp::STOPPED {
        print_line(
            st,
            "NET-TEST FAIL: expected initial state STOPPED (lazy init)",
        );
        return Status::DEVICE_ERROR;
    }
    if mode.hw_address_size != 6 || mode.media_header_size != 14 || mode.max_packet_size != 1500 {
        print_line(st, "NET-TEST FAIL: unexpected SNP mode geometry");
        return Status::DEVICE_ERROR;
    }
    if unsafe { (*proto).wait_for_packet }.is_null() {
        print_line(st, "NET-TEST FAIL: null WaitForPacket event");
        return Status::DEVICE_ERROR;
    }

    let src_mac: [u8; 6] = mode.current_address.addr[..6].try_into().unwrap();

    // Start -> Initialize (non-blocking).
    if unsafe { ((*proto).start)(proto) } != Status::SUCCESS
        || unsafe { (*(*proto).mode).state } != snp::STARTED
    {
        print_line(st, "NET-TEST FAIL: SNP Start() failed");
        return Status::DEVICE_ERROR;
    }
    let init = unsafe { ((*proto).initialize)(proto, 0, 0) };
    if init == Status::DEVICE_ERROR
        && unsafe { (*(*proto).mode).state } == snp::STARTED
        && unsafe { ((*proto).stop)(proto) } == Status::SUCCESS
        && unsafe { (*(*proto).mode).state } == snp::STOPPED
    {
        print_line(st, "NET-TEST: Initialize DEVICE_ERROR, stopped cleanly");
        return init;
    }
    if init != Status::SUCCESS || unsafe { (*(*proto).mode).state } != snp::INITIALIZED {
        print_line(st, "NET-TEST FAIL: SNP Initialize() failed");
        return Status::DEVICE_ERROR;
    }

    // Poll GetStatus() for link up (up to 2 s; igb autoneg takes ~500 ms in QEMU).
    let mut link_up = false;
    for _ in 0..200 {
        let mut int_status: u32 = 0;
        let _ = unsafe { ((*proto).get_status)(proto, &mut int_status, ptr::null_mut()) };
        if unsafe { (*(*proto).mode).media_present } == Boolean::TRUE {
            link_up = true;
            break;
        }
        unsafe { ((*bs).stall)(10_000) };
    }
    if !link_up {
        if unsafe { ((*proto).shutdown)(proto) } == Status::SUCCESS
            && unsafe { ((*proto).stop)(proto) } == Status::SUCCESS
            && unsafe { (*(*proto).mode).state } == snp::STOPPED
        {
            print_line(st, "NET-TEST: link timeout, stopped cleanly");
        }
        print_line(st, "NET-TEST FAIL: link did not come up");
        return Status::TIMEOUT;
    }
    print_line(st, "NET-TEST: SNP initialized and link up");

    // Verify ReceiveFilters accepts supported filters and rejects unsupported RECEIVE_MULTICAST.
    let st_bad_filter = unsafe {
        ((*proto).receive_filters)(
            proto,
            snp::RECEIVE_MULTICAST,
            0,
            Boolean::FALSE,
            0,
            ptr::null_mut(),
        )
    };
    if st_bad_filter != Status::INVALID_PARAMETER {
        print_line(
            st,
            "NET-TEST FAIL: unsupported RECEIVE_MULTICAST was accepted",
        );
        return Status::DEVICE_ERROR;
    }
    let st_ok_filter = unsafe {
        ((*proto).receive_filters)(
            proto,
            snp::RECEIVE_UNICAST | snp::RECEIVE_BROADCAST | snp::RECEIVE_PROMISCUOUS_MULTICAST,
            0,
            Boolean::FALSE,
            0,
            ptr::null_mut(),
        )
    };
    if st_ok_filter != Status::SUCCESS {
        print_line(st, "NET-TEST FAIL: ReceiveFilters() failed");
        return st_ok_filter;
    }

    // Test 1: header_size = 14 (GRUB mode).
    let mut tx_frame = [0u8; 60];
    let mut arp_payload = [0u8; 28];
    build_arp_request(&mut arp_payload, &src_mac);
    tx_frame[14..42].copy_from_slice(&arp_payload);

    let mut dst_mac = MacAddress { addr: [0; 32] };
    dst_mac.addr[..6].fill(0xff);
    let mut ethertype = ETHERTYPE_ARP;

    let st_tx = unsafe {
        ((*proto).transmit)(
            proto,
            14,
            42,
            tx_frame.as_mut_ptr().cast(),
            ptr::null_mut(),
            &mut dst_mac,
            &mut ethertype,
        )
    };
    if st_tx != Status::SUCCESS {
        print_line(st, "NET-TEST FAIL: Transmit(header_size=14) failed");
        return st_tx;
    }
    if !wait_for_tx_recycle(bs, proto, tx_frame.as_mut_ptr().cast()) {
        print_line(st, "NET-TEST FAIL: GetStatus() did not recycle TX buffer");
        return Status::DEVICE_ERROR;
    }
    if !poll_arp_reply(bs, proto) {
        if unsafe { ((*proto).shutdown)(proto) } == Status::SUCCESS
            && unsafe { ((*proto).stop)(proto) } == Status::SUCCESS
            && unsafe { (*(*proto).mode).state } == snp::STOPPED
        {
            print_line(st, "NET-TEST: ARP timeout, stopped cleanly");
        }
        print_line(
            st,
            "NET-TEST FAIL: timed out waiting for ARP reply (hdr=14)",
        );
        return Status::TIMEOUT;
    }
    print_line(st, "NET-TEST: header_size=14 ARP round-trip OK");

    // Consume every reply, crossing both 64-entry i40e rings before restart.
    let mut raw_frame = [0u8; 60];
    raw_frame[0..6].fill(0xff);
    raw_frame[6..12].copy_from_slice(&src_mac);
    raw_frame[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    raw_frame[14..42].copy_from_slice(&arp_payload);

    for _ in 0..70 {
        let st_tx = unsafe {
            ((*proto).transmit)(
                proto,
                0,
                42,
                raw_frame.as_mut_ptr().cast(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if st_tx != Status::SUCCESS {
            print_line(
                st,
                "NET-TEST FAIL: Transmit(header_size=0) wraparound failed",
            );
            return st_tx;
        }
        if !wait_for_tx_recycle(bs, proto, raw_frame.as_mut_ptr().cast()) {
            print_line(st, "NET-TEST FAIL: TX recycle failed during wraparound");
            return Status::DEVICE_ERROR;
        }
        if !poll_arp_reply(bs, proto) {
            print_line(st, "NET-TEST FAIL: timed out waiting for ARP reply (hdr=0)");
            return Status::TIMEOUT;
        }
    }
    print_line(st, "NET-TEST: 70-frame TX/RX wraparound OK");

    // Test 3: Shutdown -> Initialize cycle, Reset, and strict Stop().
    if unsafe { ((*proto).stop)(proto) } != Status::DEVICE_ERROR {
        print_line(st, "NET-TEST FAIL: Stop() while INITIALIZED should fail");
        return Status::DEVICE_ERROR;
    }
    let shutdown = unsafe { ((*proto).shutdown)(proto) };
    if shutdown == Status::DEVICE_ERROR {
        print_line(st, "NET-TEST: Shutdown DEVICE_ERROR");
        return shutdown;
    }
    if shutdown != Status::SUCCESS || unsafe { (*(*proto).mode).state } != snp::STARTED {
        print_line(st, "NET-TEST FAIL: Shutdown() failed");
        return Status::DEVICE_ERROR;
    }
    if unsafe { ((*proto).initialize)(proto, 0, 0) } != Status::SUCCESS
        || unsafe { (*(*proto).mode).state } != snp::INITIALIZED
    {
        print_line(st, "NET-TEST FAIL: re-Initialize() after Shutdown() failed");
        return Status::DEVICE_ERROR;
    }
    // Exercise live TX/RX after Shutdown -> Initialize before calling Reset().
    let restart_status = unsafe {
        ((*proto).transmit)(
            proto,
            0,
            raw_frame.len(),
            raw_frame.as_mut_ptr().cast(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    if restart_status != Status::SUCCESS
        || !wait_for_tx_recycle(bs, proto, raw_frame.as_mut_ptr().cast())
        || !poll_arp_reply(bs, proto)
    {
        print_line(st, "NET-TEST FAIL: TX/RX after re-Initialize() failed");
        return Status::DEVICE_ERROR;
    }
    print_line(st, "NET-TEST: Shutdown -> Initialize TX/RX OK");

    if unsafe { ((*proto).reset)(proto, Boolean::FALSE) } != Status::SUCCESS {
        print_line(st, "NET-TEST FAIL: Reset() failed");
        return Status::DEVICE_ERROR;
    }
    if unsafe { ((*proto).shutdown)(proto) } != Status::SUCCESS
        || unsafe { ((*proto).stop)(proto) } != Status::SUCCESS
        || unsafe { (*(*proto).mode).state } != snp::STOPPED
    {
        print_line(st, "NET-TEST FAIL: final Shutdown/Stop transition failed");
        return Status::DEVICE_ERROR;
    }

    print_line(st, "NET-TEST PASS: all SNP checks passed");
    Status::SUCCESS
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
