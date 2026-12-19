//! Dependency-free PCI configuration and ECAM bounds arithmetic.

/// Validate an aligned config-space access against an inclusive maximum offset.
pub const fn valid_config_access(max_offset: u16, offset: u16, width: u16) -> bool {
    if width == 0 || !width.is_power_of_two() || !offset.is_multiple_of(width) {
        return false;
    }
    matches!(offset.checked_add(width - 1), Some(last) if last <= max_offset)
}

/// PCIe Configuration Request Retry Status (CRS) Software Visibility vendor ID.
///
/// Returned in the Vendor ID field (typically with `0xffff` in Device ID,
/// though some Root Complexes return `0x0001` paired with the real Device ID)
/// while a PCIe function is still completing initialization (e.g. after reset).
pub const PCI_VENDOR_ID_CRS: u16 = 0x0001;

/// Check whether a Vendor/Device ID pair is a PCIe CRS Software Visibility
/// response (`vendor_id == 0x0001`, regardless of device ID).
pub const fn is_crs_id(vendor_id: u16, _device_id: u16) -> bool {
    vendor_id == PCI_VENDOR_ID_CRS
}

/// Reject standard absent/error/CRS PCI vendor/device ID responses.
pub const fn valid_device_id(id: u32) -> bool {
    let vendor = (id & 0xffff) as u16;
    let device = (id >> 16) as u16;
    vendor != 0xffff && vendor != 0x0000 && !is_crs_id(vendor, device)
}

/// Whether `bar_index` can start a 64-bit BAR in a Type 0 header.
///
/// Type 0 headers have 6 BAR slots (`0..=5`); BAR5 (`0x24`) is followed by the
/// CardBus CIS pointer (`0x28`), so only slots `0..=4` can hold a 64-bit BAR.
pub const fn valid_bar64_index(bar_index: usize) -> bool {
    bar_index < 5
}

/// Decode a 64-bit memory BAR address from its low and high dwords.
///
/// Rejects BAR5 (where `0x28` is CardBus CIS, not a BAR upper half) and
/// all-ones address fields (`0xffff_ffff_ffff_fff0`).
pub const fn decode_bar64_address(bar_index: usize, lo: u32, hi: u32) -> Option<u64> {
    if !valid_bar64_index(bar_index) {
        return None;
    }
    let lo_addr = lo & 0xffff_fff0;
    if hi == u32::MAX && lo_addr == 0xffff_fff0 {
        return None;
    }
    Some(((hi as u64) << 32) | (lo_addr as u64))
}

/// Calculate an ECAM byte offset relative to a region's physical base.
// Parameters mirror the ECAM address components; grouping them would hide the
// 1:1 mapping with the PCI address layout validated here.
#[expect(
    clippy::too_many_arguments,
    reason = "existing signature; bundle into a struct if touched further"
)]
pub const fn ecam_offset(
    region_segment: u16,
    bus_start: u8,
    bus_end: u8,
    segment: u16,
    bus: u8,
    device: u8,
    function: u8,
    offset: u16,
    width: u16,
) -> Option<u64> {
    if segment != region_segment
        || bus < bus_start
        || bus > bus_end
        || device >= 32
        || function >= 8
        || !valid_config_access(4095, offset, width)
    {
        return None;
    }
    Some(
        ((bus - bus_start) as u64) << 20
            | (device as u64) << 15
            | (function as u64) << 12
            | offset as u64,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_bounds_cover_cam_and_ecam_edges() {
        assert!(valid_config_access(255, 252, 4));
        assert!(!valid_config_access(255, 254, 4));
        assert!(!valid_config_access(255, 256, 4));
        assert!(!valid_config_access(4095, 4094, 4));
        assert!(valid_config_access(4095, 4092, 4));
        assert!(!valid_config_access(4095, 3, 4));
    }

    #[test]
    fn rejects_absent_and_half_invalid_device_ids() {
        assert!(!valid_device_id(0xffff_ffff));
        assert!(!valid_device_id(0x0000_0000));
        assert!(!valid_device_id(0x0000_ffff));
        assert!(!valid_device_id(0xffff_0000));
        assert!(!valid_device_id(0x1234_ffff));
        assert!(!valid_device_id(0x1234_0000));
        assert!(!valid_device_id(0xffff_0001));
        assert!(!valid_device_id(0x1234_0001));
        assert!(!valid_device_id(0x0000_0001));
        assert!(is_crs_id(PCI_VENDOR_ID_CRS, 0xffff));
        assert!(is_crs_id(PCI_VENDOR_ID_CRS, 0x1234));
        assert!(is_crs_id(PCI_VENDOR_ID_CRS, 0x0000));
        assert!(!is_crs_id(0x8086, 0x1234));
        assert!(valid_device_id(0x1234_8086));
    }

    #[test]
    fn ecam_preserves_nonzero_bus_start_and_segment() {
        assert_eq!(
            ecam_offset(7, 0x40, 0x4f, 7, 0x40, 2, 1, 0x100, 4),
            Some((2 << 15) | (1 << 12) | 0x100)
        );
        assert_eq!(
            ecam_offset(7, 0x40, 0x4f, 7, 0x41, 0, 0, 0, 4),
            Some(1 << 20)
        );
        assert_eq!(ecam_offset(7, 0x40, 0x4f, 0, 0x40, 0, 0, 0, 4), None);
        assert_eq!(ecam_offset(7, 0x40, 0x4f, 7, 0x3f, 0, 0, 0, 4), None);
        assert_eq!(ecam_offset(7, 0x40, 0x4f, 7, 0x50, 0, 0, 0, 4), None);
    }

    #[test]
    fn bar64_rejects_bar5_and_all_ones() {
        assert!(valid_bar64_index(0));
        assert!(valid_bar64_index(4));
        assert!(!valid_bar64_index(5));
        assert!(!valid_bar64_index(6));

        assert_eq!(
            decode_bar64_address(4, 0xd000_0004, 0x0000_0001),
            Some(0x0000_0001_d000_0000)
        );
        assert_eq!(decode_bar64_address(5, 0xd000_0004, 0x0000_0001), None);
        assert_eq!(decode_bar64_address(0, 0xffff_fff4, 0xffff_ffff), None);
        assert_eq!(
            decode_bar64_address(0, 0xffff_fff4, 0x0000_0000),
            Some(0xffff_fff0)
        );
    }
}
