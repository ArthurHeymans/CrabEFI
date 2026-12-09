//! UEFI Simple Network Protocol (`EFI_SIMPLE_NETWORK_PROTOCOL`)
//!
//! Exposes registered polled [`NetDevice`](crate::drivers::net::NetDevice)
//! controllers to UEFI consumers such as iPXE (`snp.efi`) and GRUB (`efinet`).
//!
//! # Lifecycle
//!
//! Each NIC handle is published in the [`snp::STOPPED`] state after a cheap
//! MAC address read during PCI discovery (with PCI bus mastering disabled).
//! Hardware DMA rings are only allocated and enabled when a consumer calls
//! `Start()` followed by `Initialize()`.

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr;

use r_efi::efi::{Boolean, Event, Guid, IpAddress, MacAddress as EfiMacAddress, Status};
use r_efi::protocols::simple_network as snp;

use crate::drivers::net::{
    self, ETHERNET_HEADER_LEN, ETHERNET_MAX_FRAME_LEN, ETHERNET_MTU, MacAddress, NetError,
    ReceiveFilters,
};
use crate::efi::allocator;
use crate::efi::boot_services;
use crate::efi::protocols::device_path;
use crate::efi::protocols::instance::Registry;
use crate::efi::utils::allocate_protocol_value_with_log;

/// Re-exported `EFI_SIMPLE_NETWORK_PROTOCOL_GUID`.
pub const SIMPLE_NETWORK_PROTOCOL_GUID: Guid = snp::PROTOCOL_GUID;

/// RFC 3232 interface type for Ethernet.
const IF_TYPE_ETHERNET: u8 = 0x01;

/// Maximum number of completed TX buffer pointers queued for `SNP.GetStatus`.
const MAX_RECYCLED_TX: usize = 64;

/// Heap-allocated per-NIC state backing one published SNP instance.
///
/// `mode` lives inside this stable allocation so `Protocol::mode` remains valid
/// for the lifetime of boot services.
struct SnpState {
    controller_index: usize,
    handle: r_efi::efi::Handle,
    mode: snp::Mode,
    stats: snp::Statistics,
    /// Caller buffer pointers copied into driver-owned DMA buffers and ready
    /// to be returned via `SNP.GetStatus(tx_buf)`.
    recycled_tx: heapless::Deque<usize, MAX_RECYCLED_TX>,
}

static INSTANCES: Registry<snp::Protocol, *mut SnpState> = Registry::new();

fn to_efi_mac(mac: MacAddress) -> EfiMacAddress {
    let mut addr = [0u8; 32];
    addr[..6].copy_from_slice(mac.as_bytes());
    EfiMacAddress { addr }
}

fn zero_stats() -> snp::Statistics {
    snp::Statistics {
        rx_total_frames: 0,
        rx_good_frames: 0,
        rx_undersize_frames: 0,
        rx_oversize_frames: 0,
        rx_dropped_frames: 0,
        rx_unicast_frames: 0,
        rx_broadcast_frames: 0,
        rx_multicast_frames: 0,
        rx_crc_error_frames: 0,
        rx_total_bytes: 0,
        tx_total_frames: 0,
        tx_good_frames: 0,
        tx_undersize_frames: 0,
        tx_oversize_frames: 0,
        tx_dropped_frames: 0,
        tx_unicast_frames: 0,
        tx_broadcast_frames: 0,
        tx_multicast_frames: 0,
        tx_crc_error_frames: 0,
        tx_total_bytes: 0,
        collisions: 0,
        unsupported_protocol: 0,
        rx_duplicated_frames: 0,
        rx_decrypt_error_frames: 0,
        tx_error_frames: 0,
        tx_retry_frames: 0,
    }
}

fn initial_mode(mac: MacAddress) -> snp::Mode {
    let efi_mac = to_efi_mac(mac);
    // Only advertise filters that the driver genuinely implements. Selective
    // multicast (`RECEIVE_MULTICAST`) is omitted because `max_mcast_filter_count`
    // is 0; consumers like iPXE and GRUB fall back to `PROMISCUOUS_MULTICAST`.
    let supported_filters = snp::RECEIVE_UNICAST
        | snp::RECEIVE_BROADCAST
        | snp::RECEIVE_PROMISCUOUS
        | snp::RECEIVE_PROMISCUOUS_MULTICAST;
    snp::Mode {
        state: snp::STOPPED,
        hw_address_size: 6,
        media_header_size: ETHERNET_HEADER_LEN as u32,
        max_packet_size: ETHERNET_MTU as u32,
        nvram_size: 0,
        nvram_access_size: 0,
        receive_filter_mask: supported_filters,
        receive_filter_setting: snp::RECEIVE_UNICAST | snp::RECEIVE_BROADCAST,
        max_mcast_filter_count: 0,
        mcast_filter_count: 0,
        mcast_filter: [EfiMacAddress { addr: [0; 32] }; snp::MAX_MCAST_FILTER_CNT],
        current_address: efi_mac,
        broadcast_address: to_efi_mac(MacAddress::BROADCAST),
        permanent_address: efi_mac,
        if_type: IF_TYPE_ETHERNET,
        mac_address_changeable: Boolean::FALSE,
        multiple_tx_supported: Boolean::TRUE,
        media_present_supported: Boolean::TRUE,
        media_present: Boolean::FALSE,
    }
}

fn net_error_to_status(err: NetError) -> Status {
    match err {
        NetError::Unsupported => Status::UNSUPPORTED,
        NetError::InvalidParameter => Status::INVALID_PARAMETER,
        NetError::NotStarted => Status::NOT_STARTED,
        NetError::Busy => Status::ACCESS_DENIED,
        NetError::NotReady => Status::NOT_READY,
        NetError::BufferTooSmall { .. } => Status::BUFFER_TOO_SMALL,
        NetError::DeviceError | NetError::Dma(_) => Status::DEVICE_ERROR,
        NetError::OutOfResources => Status::OUT_OF_RESOURCES,
    }
}

/// Convert a multicast IPv4 (RFC 1112) or IPv6 (RFC 2464) address to its
/// Ethernet multicast MAC address.
fn mcast_ip_to_mac_impl(ipv6: bool, ip: &IpAddress) -> EfiMacAddress {
    let mut mac = [0u8; 32];
    if ipv6 {
        // SAFETY: `ipv6 == true` selects the `v6` union variant.
        let v6 = unsafe { ip.v6.addr };
        mac[0] = 0x33;
        mac[1] = 0x33;
        mac[2] = v6[12];
        mac[3] = v6[13];
        mac[4] = v6[14];
        mac[5] = v6[15];
    } else {
        // SAFETY: `ipv6 == false` selects the `v4` union variant.
        let v4 = unsafe { ip.v4.addr };
        mac[0] = 0x01;
        mac[1] = 0x00;
        mac[2] = 0x5e;
        mac[3] = v4[1] & 0x7f;
        mac[4] = v4[2];
        mac[5] = v4[3];
    }
    EfiMacAddress { addr: mac }
}

/// Populate a 14-byte Ethernet header in `buf[..14]` when `header_size == 14`.
fn write_ethernet_header(
    buf: &mut [u8],
    dest: &[u8; 6],
    src: &[u8; 6],
    ethertype: u16,
) -> Result<(), Status> {
    if buf.len() < ETHERNET_HEADER_LEN {
        return Err(Status::BUFFER_TOO_SMALL);
    }
    buf[0..6].copy_from_slice(dest);
    buf[6..12].copy_from_slice(src);
    buf[12..14].copy_from_slice(&ethertype.to_be_bytes());
    Ok(())
}

/// Run `f` with a scoped mutable reference to the validated `SnpState` for `this`.
fn with_state<R>(
    this: *mut snp::Protocol,
    f: impl FnOnce(&mut SnpState) -> R,
) -> Result<R, Status> {
    let ptr = INSTANCES.get(this).ok_or(Status::INVALID_PARAMETER)?;
    // SAFETY: `ptr` was allocated during protocol creation, stays live for the
    // firmware lifetime while registered in `INSTANCES`, and CrabEFI is
    // single-threaded with no foreign callbacks invoked inside `f`.
    Ok(f(unsafe { &mut *ptr }))
}

extern "efiapi" fn wait_for_packet_notify(event: Event, context: *mut c_void) {
    if context.is_null() {
        return;
    }
    // Snapshot state before polling/signaling so no borrow spans `signal_event_internal`.
    let (controller_index, initialized) = {
        // SAFETY: `context` is the stable `SnpState` pointer registered for this event
        // and closed before `SnpState` is ever freed.
        let state = unsafe { &*context.cast::<SnpState>() };
        (state.controller_index, state.mode.state == snp::INITIALIZED)
    };
    if !initialized {
        return;
    }
    let has_packet = net::with_device(controller_index, |dev| dev.has_rx_packet()).unwrap_or(false);
    if has_packet {
        boot_services::signal_event_internal(event);
    }
}

// ============================================================================
// EFI_SIMPLE_NETWORK_PROTOCOL Callbacks
// ============================================================================

unsafe extern "efiapi" fn snp_start(this: *mut snp::Protocol) -> Status {
    match with_state(this, |state| match state.mode.state {
        snp::STOPPED => {
            state.mode.state = snp::STARTED;
            Status::SUCCESS
        }
        snp::STARTED | snp::INITIALIZED => Status::ALREADY_STARTED,
        _ => Status::DEVICE_ERROR,
    }) {
        Ok(status) => status,
        Err(status) => status,
    }
}

unsafe extern "efiapi" fn snp_stop(this: *mut snp::Protocol) -> Status {
    match with_state(this, |state| match state.mode.state {
        snp::STOPPED => Status::NOT_STARTED,
        snp::STARTED => {
            state.mode.state = snp::STOPPED;
            Status::SUCCESS
        }
        // UEFI Spec: callers must call Shutdown() before Stop().
        snp::INITIALIZED => Status::DEVICE_ERROR,
        _ => Status::DEVICE_ERROR,
    }) {
        Ok(status) => status,
        Err(status) => status,
    }
}

unsafe extern "efiapi" fn snp_initialize(
    this: *mut snp::Protocol,
    _extra_rx_buffer_size: usize,
    _extra_tx_buffer_size: usize,
) -> Status {
    match with_state(this, |state| {
        match state.mode.state {
            snp::STOPPED => return Status::NOT_STARTED,
            snp::INITIALIZED => return Status::DEVICE_ERROR,
            snp::STARTED => {}
            _ => return Status::DEVICE_ERROR,
        }

        if !net::try_claim_raw(state.controller_index) {
            return Status::ACCESS_DENIED;
        }

        let filters = ReceiveFilters::from_bits_truncate(state.mode.receive_filter_setting);
        let result = net::with_device(state.controller_index, |dev| {
            dev.start()?;
            if let Err(e) = dev.set_receive_filters(filters) {
                let _ = dev.stop();
                return Err(e);
            }
            Ok::<bool, NetError>(dev.is_link_up())
        });

        match result {
            Some(Ok(link_up)) => {
                state.recycled_tx.clear();
                state.mode.media_present = Boolean::from(link_up);
                state.mode.state = snp::INITIALIZED;
                Status::SUCCESS
            }
            Some(Err(e)) => {
                net::release_claim(state.controller_index);
                net_error_to_status(e)
            }
            None => {
                net::release_claim(state.controller_index);
                Status::DEVICE_ERROR
            }
        }
    }) {
        Ok(status) => status,
        Err(status) => status,
    }
}

unsafe extern "efiapi" fn snp_reset(
    this: *mut snp::Protocol,
    _extended_verification: Boolean,
) -> Status {
    match with_state(this, |state| {
        match state.mode.state {
            snp::STOPPED => return Status::NOT_STARTED,
            snp::STARTED => return Status::DEVICE_ERROR,
            snp::INITIALIZED => {}
            _ => return Status::DEVICE_ERROR,
        }

        let filters = ReceiveFilters::from_bits_truncate(state.mode.receive_filter_setting);
        let result = net::with_device(state.controller_index, |dev| {
            dev.reset()?;
            if let Err(e) = dev.set_receive_filters(filters) {
                let _ = dev.stop();
                return Err(e);
            }
            Ok::<bool, NetError>(dev.is_link_up())
        });

        state.recycled_tx.clear();
        match result {
            Some(Ok(link_up)) => {
                state.mode.media_present = Boolean::from(link_up);
                Status::SUCCESS
            }
            Some(Err(e)) => {
                let _ = net::with_device(state.controller_index, |dev| dev.stop());
                net::release_claim(state.controller_index);
                state.mode.media_present = Boolean::FALSE;
                state.mode.state = snp::STARTED;
                net_error_to_status(e)
            }
            None => {
                net::release_claim(state.controller_index);
                state.mode.media_present = Boolean::FALSE;
                state.mode.state = snp::STARTED;
                Status::DEVICE_ERROR
            }
        }
    }) {
        Ok(status) => status,
        Err(status) => status,
    }
}

unsafe extern "efiapi" fn snp_shutdown(this: *mut snp::Protocol) -> Status {
    match with_state(this, |state| {
        match state.mode.state {
            snp::STOPPED => return Status::NOT_STARTED,
            snp::STARTED => return Status::DEVICE_ERROR,
            snp::INITIALIZED => {}
            _ => return Status::DEVICE_ERROR,
        }

        let stop_res = net::with_device(state.controller_index, |dev| dev.stop());
        state.recycled_tx.clear();
        state.mode.media_present = Boolean::FALSE;
        match stop_res {
            Some(Ok(())) => {
                net::release_claim(state.controller_index);
                state.mode.state = snp::STARTED;
                Status::SUCCESS
            }
            Some(Err(e)) => net_error_to_status(e),
            None => Status::DEVICE_ERROR,
        }
    }) {
        Ok(status) => status,
        Err(status) => status,
    }
}

unsafe extern "efiapi" fn snp_receive_filters(
    this: *mut snp::Protocol,
    enable: u32,
    disable: u32,
    _reset_mcast_filter: Boolean,
    mcast_filter_cnt: usize,
    mcast_filter: *mut EfiMacAddress,
) -> Status {
    match with_state(this, |state| {
        match state.mode.state {
            snp::STOPPED => return Status::NOT_STARTED,
            snp::STARTED => return Status::DEVICE_ERROR,
            snp::INITIALIZED => {}
            _ => return Status::DEVICE_ERROR,
        }

        let supported = state.mode.receive_filter_mask;
        if (enable & !supported) != 0 || (disable & !supported) != 0 {
            return Status::INVALID_PARAMETER;
        }
        // `max_mcast_filter_count == 0`, so any non-empty filter list is invalid.
        if mcast_filter_cnt > state.mode.max_mcast_filter_count as usize
            || (mcast_filter_cnt > 0 && mcast_filter.is_null())
        {
            return Status::INVALID_PARAMETER;
        }

        // Disable requested bits first, then enable requested bits.
        let next_setting = (state.mode.receive_filter_setting & !disable) | enable;
        let filters = ReceiveFilters::from_bits_truncate(next_setting);
        match net::with_device(state.controller_index, |dev| {
            dev.set_receive_filters(filters)
        }) {
            Some(Ok(())) => {
                state.mode.receive_filter_setting = next_setting;
                Status::SUCCESS
            }
            Some(Err(e)) => net_error_to_status(e),
            None => Status::DEVICE_ERROR,
        }
    }) {
        Ok(status) => status,
        Err(status) => status,
    }
}

unsafe extern "efiapi" fn snp_station_address(
    this: *mut snp::Protocol,
    reset: Boolean,
    new: *mut EfiMacAddress,
) -> Status {
    match with_state(this, |state| match state.mode.state {
        snp::STOPPED => Status::NOT_STARTED,
        snp::STARTED => Status::DEVICE_ERROR,
        snp::INITIALIZED => {
            if reset == Boolean::TRUE {
                state.mode.current_address = state.mode.permanent_address;
                Status::SUCCESS
            } else if new.is_null() {
                Status::INVALID_PARAMETER
            } else {
                Status::UNSUPPORTED
            }
        }
        _ => Status::DEVICE_ERROR,
    }) {
        Ok(status) => status,
        Err(status) => status,
    }
}

unsafe extern "efiapi" fn snp_statistics(
    this: *mut snp::Protocol,
    reset: Boolean,
    statistics_size: *mut usize,
    statistics_table: *mut snp::Statistics,
) -> Status {
    match with_state(this, |state| {
        match state.mode.state {
            snp::STOPPED => return Status::NOT_STARTED,
            snp::STARTED => return Status::DEVICE_ERROR,
            snp::INITIALIZED => {}
            _ => return Status::DEVICE_ERROR,
        }

        if reset == Boolean::TRUE {
            state.stats = zero_stats();
        }
        if statistics_size.is_null() && statistics_table.is_null() {
            return Status::SUCCESS;
        }
        if statistics_size.is_null() {
            return Status::INVALID_PARAMETER;
        }

        let needed = core::mem::size_of::<snp::Statistics>();
        // SAFETY: `statistics_size` was checked non-null.
        let provided = unsafe { *statistics_size };
        unsafe { *statistics_size = needed };

        if statistics_table.is_null() {
            return Status::BUFFER_TOO_SMALL;
        }
        if provided < needed {
            if provided > 0 {
                // UEFI Spec: copy as much of the statistics table as fits.
                // SAFETY: `statistics_table` holds at least `provided` bytes.
                unsafe {
                    ptr::copy_nonoverlapping(
                        ptr::addr_of!(state.stats).cast::<u8>(),
                        statistics_table.cast::<u8>(),
                        provided,
                    );
                }
            }
            return Status::BUFFER_TOO_SMALL;
        }
        // SAFETY: caller provided a buffer at least `size_of::<Statistics>()` bytes.
        unsafe { ptr::write(statistics_table, state.stats) };
        Status::SUCCESS
    }) {
        Ok(status) => status,
        Err(status) => status,
    }
}

unsafe extern "efiapi" fn snp_mcast_ip_to_mac(
    this: *mut snp::Protocol,
    ipv6: Boolean,
    ip: *mut IpAddress,
    mac: *mut EfiMacAddress,
) -> Status {
    match with_state(this, |state| {
        match state.mode.state {
            snp::STOPPED => return Status::NOT_STARTED,
            snp::STARTED => return Status::DEVICE_ERROR,
            snp::INITIALIZED => {}
            _ => return Status::DEVICE_ERROR,
        }
        if ip.is_null() || mac.is_null() {
            return Status::INVALID_PARAMETER;
        }
        // SAFETY: `ip` and `mac` were checked non-null.
        let converted = mcast_ip_to_mac_impl(ipv6 == Boolean::TRUE, unsafe { &*ip });
        unsafe { ptr::write(mac, converted) };
        Status::SUCCESS
    }) {
        Ok(status) => status,
        Err(status) => status,
    }
}

unsafe extern "efiapi" fn snp_nv_data(
    this: *mut snp::Protocol,
    _read_write: Boolean,
    _offset: usize,
    _buffer_size: usize,
    _buffer: *mut c_void,
) -> Status {
    match with_state(this, |state| match state.mode.state {
        snp::STOPPED => Status::NOT_STARTED,
        snp::STARTED => Status::DEVICE_ERROR,
        snp::INITIALIZED => Status::UNSUPPORTED,
        _ => Status::DEVICE_ERROR,
    }) {
        Ok(status) => status,
        Err(status) => status,
    }
}

unsafe extern "efiapi" fn snp_get_status(
    this: *mut snp::Protocol,
    interrupt_status: *mut u32,
    tx_buf: *mut *mut c_void,
) -> Status {
    if interrupt_status.is_null() && tx_buf.is_null() {
        return Status::INVALID_PARAMETER;
    }

    match with_state(this, |state| {
        match state.mode.state {
            snp::STOPPED => return Status::NOT_STARTED,
            snp::STARTED => return Status::DEVICE_ERROR,
            snp::INITIALIZED => {}
            _ => return Status::DEVICE_ERROR,
        }

        let (link_up, rx_ready) = net::with_device(state.controller_index, |dev| {
            (dev.is_link_up(), dev.has_rx_packet())
        })
        .unwrap_or((false, false));

        let reaped_tx = if !tx_buf.is_null() {
            state.recycled_tx.pop_front()
        } else {
            None
        };
        let more_tx_done = !state.recycled_tx.is_empty();

        state.mode.media_present = Boolean::from(link_up);
        if reaped_tx.is_some() {
            state.stats.tx_good_frames += 1;
        }

        let mut flags = 0u32;
        if rx_ready {
            flags |= snp::RECEIVE_INTERRUPT;
        }
        if reaped_tx.is_some() || more_tx_done {
            flags |= snp::TRANSMIT_INTERRUPT;
        }

        if !interrupt_status.is_null() {
            // SAFETY: `interrupt_status` was checked non-null.
            unsafe { *interrupt_status = flags };
        }
        if !tx_buf.is_null() {
            let recycled = reaped_tx
                .map(|tag| tag as *mut c_void)
                .unwrap_or(ptr::null_mut());
            // SAFETY: `tx_buf` was checked non-null.
            unsafe { *tx_buf = recycled };
        }

        Status::SUCCESS
    }) {
        Ok(status) => status,
        Err(status) => status,
    }
}

unsafe extern "efiapi" fn snp_transmit(
    this: *mut snp::Protocol,
    header_size: usize,
    buffer_size: usize,
    buffer: *mut c_void,
    src_addr: *mut EfiMacAddress,
    dest_addr: *mut EfiMacAddress,
    protocol: *mut u16,
) -> Status {
    match with_state(this, |state| {
        match state.mode.state {
            snp::STOPPED => return Status::NOT_STARTED,
            snp::STARTED => return Status::DEVICE_ERROR,
            snp::INITIALIZED => {}
            _ => return Status::DEVICE_ERROR,
        }

        if buffer.is_null() || buffer_size > ETHERNET_MAX_FRAME_LEN {
            return Status::INVALID_PARAMETER;
        }
        if buffer_size < ETHERNET_HEADER_LEN {
            return Status::BUFFER_TOO_SMALL;
        }
        if header_size != 0 && header_size != ETHERNET_HEADER_LEN {
            return Status::INVALID_PARAMETER;
        }

        // Snapshot header inputs BEFORE mutating `buffer` in case any pointer aliases it.
        let header_to_write = if header_size == ETHERNET_HEADER_LEN {
            if dest_addr.is_null() || protocol.is_null() {
                return Status::INVALID_PARAMETER;
            }
            // SAFETY: `dest_addr` and `protocol` were checked non-null.
            let dst_mac = unsafe { ptr::read(dest_addr) };
            let dst: [u8; 6] = dst_mac.addr[..6].try_into().unwrap();
            let src: [u8; 6] = if !src_addr.is_null() {
                // SAFETY: `src_addr` was checked non-null.
                let src_mac = unsafe { ptr::read(src_addr) };
                src_mac.addr[..6].try_into().unwrap()
            } else {
                state.mode.current_address.addr[..6].try_into().unwrap()
            };
            let ethertype = unsafe { ptr::read(protocol) };
            Some((dst, src, ethertype))
        } else {
            None
        };

        // SAFETY: caller supplied `buffer` of `buffer_size` bytes.
        let frame = unsafe { core::slice::from_raw_parts_mut(buffer.cast::<u8>(), buffer_size) };
        if let Some((dst, src, ethertype)) = header_to_write
            && let Err(status) = write_ethernet_header(frame, &dst, &src, ethertype)
        {
            return status;
        }

        if state.recycled_tx.is_full() {
            return Status::NOT_READY;
        }

        match net::with_device(state.controller_index, |dev| dev.transmit(frame)) {
            Some(Ok(())) => {
                let _ = state.recycled_tx.push_back(buffer as usize);
                state.stats.tx_total_frames += 1;
                state.stats.tx_total_bytes += buffer_size as u64;
                Status::SUCCESS
            }
            Some(Err(e)) => {
                state.stats.tx_dropped_frames += 1;
                net_error_to_status(e)
            }
            None => Status::DEVICE_ERROR,
        }
    }) {
        Ok(status) => status,
        Err(status) => status,
    }
}

unsafe extern "efiapi" fn snp_receive(
    this: *mut snp::Protocol,
    header_size: *mut usize,
    buffer_size: *mut usize,
    buffer: *mut c_void,
    src_addr: *mut EfiMacAddress,
    dest_addr: *mut EfiMacAddress,
    protocol: *mut u16,
) -> Status {
    match with_state(this, |state| {
        match state.mode.state {
            snp::STOPPED => return Status::NOT_STARTED,
            snp::STARTED => return Status::DEVICE_ERROR,
            snp::INITIALIZED => {}
            _ => return Status::DEVICE_ERROR,
        }
        if buffer_size.is_null() || buffer.is_null() {
            return Status::INVALID_PARAMETER;
        }

        // SAFETY: `buffer_size` and `buffer` were checked non-null; EFI callers may
        // pass uninitialized output buffers, so represent the slice as `MaybeUninit<u8>`.
        let cap = unsafe { *buffer_size };
        let out = unsafe { core::slice::from_raw_parts_mut(buffer.cast::<MaybeUninit<u8>>(), cap) };

        match net::with_device(state.controller_index, |dev| dev.receive(out)) {
            Some(Ok(len)) => {
                unsafe { *buffer_size = len };
                if !header_size.is_null() {
                    unsafe { *header_size = ETHERNET_HEADER_LEN };
                }
                if len >= ETHERNET_HEADER_LEN {
                    // SAFETY: `dev.receive` initialized `out[..len]`.
                    let frame = unsafe { core::slice::from_raw_parts(buffer.cast::<u8>(), len) };
                    if !dest_addr.is_null() {
                        let mut dst = [0u8; 32];
                        dst[..6].copy_from_slice(&frame[0..6]);
                        unsafe { ptr::write(dest_addr, EfiMacAddress { addr: dst }) };
                    }
                    if !src_addr.is_null() {
                        let mut src = [0u8; 32];
                        src[..6].copy_from_slice(&frame[6..12]);
                        unsafe { ptr::write(src_addr, EfiMacAddress { addr: src }) };
                    }
                    if !protocol.is_null() {
                        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
                        unsafe { *protocol = ethertype };
                    }
                }
                state.stats.rx_total_frames += 1;
                state.stats.rx_good_frames += 1;
                state.stats.rx_total_bytes += len as u64;
                Status::SUCCESS
            }
            Some(Err(NetError::BufferTooSmall { required })) => {
                unsafe { *buffer_size = required };
                Status::BUFFER_TOO_SMALL
            }
            Some(Err(e)) => net_error_to_status(e),
            None => Status::DEVICE_ERROR,
        }
    }) {
        Ok(status) => status,
        Err(status) => status,
    }
}

// ============================================================================
// Protocol Installation
// ============================================================================

/// Allocate and register a new `EFI_SIMPLE_NETWORK_PROTOCOL` instance for
/// `controller_index`. Requires a valid `WaitForPacket` event and cleans up
/// the event and state on any allocation failure.
fn create_protocol(
    controller_index: usize,
    handle: r_efi::efi::Handle,
    mac: MacAddress,
) -> *mut snp::Protocol {
    let state_ptr = allocate_protocol_value_with_log(
        "SimpleNetworkState",
        SnpState {
            controller_index,
            handle,
            mode: initial_mode(mac),
            stats: zero_stats(),
            recycled_tx: heapless::Deque::new(),
        },
    );
    if state_ptr.is_null() {
        return ptr::null_mut();
    }

    let Some(wait_event) =
        boot_services::create_wait_event(wait_for_packet_notify, state_ptr.cast())
    else {
        log::error!(
            "SNP: failed to allocate WaitForPacket event for NIC {}",
            controller_index
        );
        let _ = allocator::free_pool(state_ptr.cast::<u8>());
        return ptr::null_mut();
    };

    // SAFETY: `state_ptr` is a freshly allocated, non-null `SnpState`.
    let mode_ptr = unsafe { ptr::addr_of_mut!((*state_ptr).mode) };

    let protocol = snp::Protocol {
        revision: snp::REVISION,
        start: snp_start,
        stop: snp_stop,
        initialize: snp_initialize,
        reset: snp_reset,
        shutdown: snp_shutdown,
        receive_filters: snp_receive_filters,
        station_address: snp_station_address,
        statistics: snp_statistics,
        mcast_ip_to_mac: snp_mcast_ip_to_mac,
        nv_data: snp_nv_data,
        get_status: snp_get_status,
        transmit: snp_transmit,
        receive: snp_receive,
        wait_for_packet: wait_event,
        mode: mode_ptr,
    };

    let proto_ptr = INSTANCES.allocate("SimpleNetworkProtocol", state_ptr, protocol);
    if proto_ptr.is_null() {
        // Close event BEFORE freeing `state_ptr` so its notify context never dangles.
        boot_services::close_event_internal(wait_event);
        let _ = allocator::free_pool(state_ptr.cast::<u8>());
    }
    proto_ptr
}

fn discard_unpublished(proto: *mut snp::Protocol) {
    INSTANCES.remove_with(proto, |protocol, state_ptr| {
        if !protocol.wait_for_packet.is_null() {
            boot_services::close_event_internal(protocol.wait_for_packet);
        }
        let _ = allocator::free_pool(state_ptr.cast::<u8>());
    });
}

/// Return the EFI handle on which `EFI_SIMPLE_NETWORK_PROTOCOL` was published
/// for `controller_index`, if any.
pub fn handle_for_controller(controller_index: usize) -> Option<r_efi::efi::Handle> {
    let mut found = None;
    INSTANCES.for_each(|_, state_ptr| {
        if found.is_none() && !state_ptr.is_null() {
            // SAFETY: registered `SnpState` allocations remain live for boot services.
            let state = unsafe { &**state_ptr };
            if state.controller_index == controller_index {
                found = Some(state.handle);
            }
        }
    });
    found
}

/// Install `EFI_SIMPLE_NETWORK_PROTOCOL` and `EFI_DEVICE_PATH_PROTOCOL` handles
/// for every registered network controller.
pub fn init() {
    let count = net::device_count();
    if count == 0 {
        return;
    }

    log::info!(
        "Installing Simple Network Protocol for {} network controller(s)...",
        count
    );

    for index in 0..count {
        let Some((location, mac, model)) = net::with_device(index, |dev| {
            (dev.location(), dev.mac_address(), dev.model_name())
        }) else {
            continue;
        };

        let Some(handle) = boot_services::create_handle() else {
            log::error!("SNP: failed to create handle for NIC {}", index);
            continue;
        };

        let proto = create_protocol(index, handle, mac);
        if proto.is_null() {
            continue;
        }

        let status =
            boot_services::install_protocol(handle, &SIMPLE_NETWORK_PROTOCOL_GUID, proto.cast());
        if status != Status::SUCCESS {
            discard_unpublished(proto);
            log::warn!(
                "SNP: failed to install protocol on {:?}: {:?}",
                handle,
                status
            );
            continue;
        }

        let (pci_dev, pci_func) = location
            .pci_address()
            .map_or((0, 0), |addr| (addr.device(), addr.function()));
        let dp = device_path::create_mac_device_path(pci_dev, pci_func, *mac.as_bytes());
        if !dp.is_null() {
            let _ = boot_services::install_protocol(
                handle,
                &device_path::DEVICE_PATH_PROTOCOL_GUID,
                dp.cast(),
            );
        }

        log::info!(
            "SNP: installed on handle {:?} for {} ({}, MAC {})",
            handle,
            model,
            location,
            mac
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_device_path_node_matches_uefi_spec_length() {
        assert_eq!(
            core::mem::size_of::<device_path::MacAddressDevicePathNode>(),
            37
        );
        let node = device_path::MacAddressDevicePathNode::new_ethernet([
            0x52, 0x54, 0x00, 0x12, 0x34, 0x56,
        ]);
        assert_eq!(node.r#type, 0x03);
        assert_eq!(node.sub_type, 0x0b);
        assert_eq!(u16::from_le_bytes(node.length), 37);
        assert_eq!(node.if_type, 0x01);
        assert_eq!(
            &node.mac_address[..6],
            &[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]
        );
    }

    #[test]
    fn initial_mode_does_not_advertise_unimplemented_selective_multicast() {
        let mode = initial_mode(MacAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]));
        assert_eq!(mode.max_mcast_filter_count, 0);
        assert_eq!(mode.receive_filter_mask & snp::RECEIVE_MULTICAST, 0);
        assert_ne!(
            mode.receive_filter_mask & snp::RECEIVE_PROMISCUOUS_MULTICAST,
            0
        );
    }

    #[test]
    fn mcast_ip_to_mac_ipv4_and_ipv6() {
        let v4 = IpAddress {
            v4: r_efi::efi::Ipv4Address {
                addr: [224, 0, 0, 251],
            },
        };
        let mac4 = mcast_ip_to_mac_impl(false, &v4);
        assert_eq!(&mac4.addr[..6], &[0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);

        // High bit of second octet must be masked off per RFC 1112
        let v4_hi = IpAddress {
            v4: r_efi::efi::Ipv4Address {
                addr: [239, 0x81, 0x02, 0x03],
            },
        };
        let mac4_hi = mcast_ip_to_mac_impl(false, &v4_hi);
        assert_eq!(&mac4_hi.addr[..6], &[0x01, 0x00, 0x5e, 0x01, 0x02, 0x03]);

        let v6 = IpAddress {
            v6: r_efi::efi::Ipv6Address {
                addr: [
                    0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02, 0x03, 0x04,
                ],
            },
        };
        let mac6 = mcast_ip_to_mac_impl(true, &v6);
        assert_eq!(&mac6.addr[..6], &[0x33, 0x33, 0x01, 0x02, 0x03, 0x04]);
    }

    #[test]
    fn ethernet_header_builder_sets_dst_src_and_big_endian_ethertype() {
        let mut frame = [0u8; 64];
        let dst = [0xff; 6];
        let src = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        write_ethernet_header(&mut frame, &dst, &src, 0x0806).unwrap();
        assert_eq!(&frame[0..6], &dst);
        assert_eq!(&frame[6..12], &src);
        assert_eq!(&frame[12..14], &[0x08, 0x06]);

        let mut short = [0u8; 10];
        assert_eq!(
            write_ethernet_header(&mut short, &dst, &src, 0x0800),
            Err(Status::BUFFER_TOO_SMALL)
        );
    }
}
