//! Pure SD/MMC response and card-geometry helpers.

/// Normalize SDHCI's stripped 136-bit response registers into canonical
/// `[MSW, ..., LSW]` words containing CSD/CID bits 127:0.
pub fn normalize_r2(raw: [u32; 4]) -> [u32; 4] {
    [
        (raw[3] << 8) | (raw[2] >> 24),
        (raw[2] << 8) | (raw[1] >> 24),
        (raw[1] << 8) | (raw[0] >> 24),
        raw[0] << 8,
    ]
}

/// Extract up to 32 bits from a canonical 128-bit response.
///
/// `start` is numbered from the least-significant response bit, matching the
/// SD/MMC specifications and Linux's `UNSTUFF_BITS` convention.
pub fn extract_bits(response: &[u32; 4], start: u32, size: u32) -> Option<u32> {
    if size == 0 || size > 32 || start.checked_add(size)? > 128 {
        return None;
    }

    let word = 3usize.checked_sub((start / 32) as usize)?;
    let shift = start & 31;
    let mask = if size == 32 {
        u32::MAX
    } else {
        (1u32 << size) - 1
    };
    let mut value = response[word] >> shift;
    if shift + size > 32 {
        value |= response.get(word.checked_sub(1)?)? << (32 - shift);
    }
    Some(value & mask)
}

/// Parse an SD CSD and return the capacity in 512-byte logical blocks.
pub fn parse_sd_csd(csd: &[u32; 4]) -> Option<u64> {
    match extract_bits(csd, 126, 2)? {
        0 => parse_legacy_capacity(csd),
        1 => u64::from(extract_bits(csd, 48, 22)?)
            .checked_add(1)?
            .checked_mul(1024),
        _ => None,
    }
}

/// Parse a legacy MMC CSD and return the capacity in 512-byte logical blocks.
pub fn parse_mmc_csd(csd: &[u32; 4]) -> Option<u64> {
    parse_legacy_capacity(csd)
}

fn parse_legacy_capacity(csd: &[u32; 4]) -> Option<u64> {
    let c_size = u64::from(extract_bits(csd, 62, 12)?);
    let c_size_mult = extract_bits(csd, 47, 3)?;
    let read_bl_len = extract_bits(csd, 80, 4)?;
    if read_bl_len > 31 {
        return None;
    }

    let block_count = c_size
        .checked_add(1)?
        .checked_mul(1u64 << (c_size_mult + 2))?;
    let block_len = 1u64 << read_bl_len;
    block_count.checked_mul(block_len)?.checked_div(512)
}

/// Whether CMD6 check-mode status advertises high-speed function 1.
pub fn cmd6_supports_high_speed(status: &[u8; 64]) -> bool {
    status[13] & (1 << 1) != 0
}

/// Return the selected access-mode function from CMD6 switch-mode status.
pub fn cmd6_selected_function(status: &[u8; 64]) -> u8 {
    status[16] & 0x0f
}

/// Encode `CLOCK_CONTROL` divider fields `(freq_select_lo, freq_select_hi, actual_clock_hz)`
/// for SDHCI 2.0 (`spec_version < 2`) and SDHCI 3.0+ (`spec_version >= 2`).
///
/// In both versions, a non-zero register value `n` divides `max_clock` by `2 * n`
/// (`n = 0` selects divide-by-1). SDHCI 2.0 restricts `n` to powers of two in
/// `0..=128`; SDHCI 3.0+ supports any 10-bit `n` in `0..=1023`.
///
/// Returns `None` if `max_clock` or `target_clock` is zero, or if `target_clock`
/// is below the controller's minimum achievable clock (`max_clock / max_div`).
pub fn clock_divider_fields(
    spec_version: u8,
    max_clock: u32,
    target_clock: u32,
) -> Option<(u16, u16, u32)> {
    if max_clock == 0 || target_clock == 0 {
        return None;
    }
    if target_clock >= max_clock {
        return Some((0, 0, max_clock));
    }

    let needed = max_clock.div_ceil(target_clock);
    let half = needed.div_ceil(2);

    let n: u16 = if spec_version >= 2 {
        // 10-bit divider: actual = max_clock / (2 * n), n in 1..=1023.
        if half > 1023 {
            return None;
        }
        half as u16
    } else {
        // 8-bit power-of-two divider: actual = max_clock / (2 * n), n in {1,2,4,...,128}.
        if half > 128 {
            return None;
        }
        half.next_power_of_two() as u16
    };

    let actual_clock = max_clock / (2 * u32::from(n));
    let div_lo = n & 0xff;
    let div_hi = (n >> 8) & 0x03;
    Some((div_lo, div_hi, actual_clock))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_bits(response: &mut [u32; 4], start: u32, size: u32, value: u32) {
        for bit in 0..size {
            if value & (1 << bit) != 0 {
                let position = start + bit;
                let word = 3 - (position / 32) as usize;
                response[word] |= 1 << (position & 31);
            }
        }
    }

    #[test]
    fn normalizes_sdhci_r2_registers() {
        // SDHCI response registers 0..3 omit the trailing CRC/end byte.
        // Hand-authored register bytes, not the inverse of normalize_r2:
        // RSP3 = 00 01 23 45, RSP2 = 67 89 ab cd,
        // RSP1 = ef 10 20 30, RSP0 = 40 50 60 70.
        assert_eq!(
            normalize_r2([0x4050_6070, 0xef10_2030, 0x6789_abcd, 0x0001_2345]),
            [0x0123_4567, 0x89ab_cdef, 0x1020_3040, 0x5060_7000]
        );
    }

    #[test]
    fn extracts_cross_word_fields() {
        let response = [0x0123_4567, 0x89ab_cdef, 0x1020_3040, 0x5060_7080];
        assert_eq!(extract_bits(&response, 0, 8), Some(0x80));
        assert_eq!(extract_bits(&response, 28, 12), Some(0x405));
        assert_eq!(extract_bits(&response, 126, 2), Some(0));
        assert_eq!(extract_bits(&response, 120, 16), None);
    }

    #[test]
    fn parses_sdsc_sdhc_and_legacy_mmc_capacity() {
        let mut legacy = [0u32; 4];
        set_bits(&mut legacy, 126, 2, 0);
        set_bits(&mut legacy, 62, 12, 1023);
        set_bits(&mut legacy, 47, 3, 3);
        set_bits(&mut legacy, 80, 4, 9);
        assert_eq!(parse_sd_csd(&legacy), Some(32_768));
        assert_eq!(parse_mmc_csd(&legacy), Some(32_768));

        let mut high_capacity = [0u32; 4];
        set_bits(&mut high_capacity, 126, 2, 1);
        set_bits(&mut high_capacity, 48, 22, 0x12345);
        assert_eq!(parse_sd_csd(&high_capacity), Some((0x12345 + 1) * 1024));

        set_bits(&mut high_capacity, 126, 2, 2);
        assert_eq!(parse_sd_csd(&high_capacity), None);
    }

    #[test]
    fn cmd6_support_and_selection_are_distinct() {
        let mut status = [0u8; 64];
        status[13] = 1 << 1;
        assert!(cmd6_supports_high_speed(&status));
        assert_eq!(cmd6_selected_function(&status), 0);
        status[16] = 1;
        assert_eq!(cmd6_selected_function(&status), 1);
    }

    #[test]
    fn encodes_sdhci_v2_and_v3_clock_dividers() {
        // SDHCI 3.0: 200 MHz -> 400 kHz needs 2*N = 500 -> N = 250 (0x0fa)
        assert_eq!(
            clock_divider_fields(2, 200_000_000, 400_000),
            Some((0xfa, 0, 400_000))
        );
        // SDHCI 3.0: 200 MHz -> 25 MHz needs 2*N = 8 -> N = 4
        assert_eq!(
            clock_divider_fields(2, 200_000_000, 25_000_000),
            Some((4, 0, 25_000_000))
        );
        // SDHCI 3.0: 200 MHz -> 50 MHz needs 2*N = 4 -> N = 2
        assert_eq!(
            clock_divider_fields(2, 200_000_000, 50_000_000),
            Some((2, 0, 50_000_000))
        );
        // SDHCI 3.0: high bits used when N >= 256 (200 MHz -> 200 kHz -> N = 500 = 0x1f4)
        assert_eq!(
            clock_divider_fields(2, 200_000_000, 200_000),
            Some((0xf4, 1, 200_000))
        );
        // SDHCI 3.0: exact boundary at max divider N = 1023 (200 MHz / 2046 = 97_751.71 Hz)
        assert_eq!(
            clock_divider_fields(2, 200_000_000, 97_752),
            Some((0xff, 3, 200_000_000 / 2046))
        );
        // SDHCI 3.0: non-divisible base rounds divider up so actual clock does not exceed target
        assert_eq!(
            clock_divider_fields(2, 200_000_001, 400_000),
            Some((0xfb, 0, 200_000_001 / 502))
        );

        // SDHCI 2.0: 50 MHz -> 400 kHz needs 2*N >= 125 -> N = 64 (power of two, 390.625 kHz)
        assert_eq!(
            clock_divider_fields(1, 50_000_000, 400_000),
            Some((64, 0, 390_625))
        );
        // SDHCI 2.0: 50 MHz -> 25 MHz needs 2*N = 2 -> N = 1
        assert_eq!(
            clock_divider_fields(1, 50_000_000, 25_000_000),
            Some((1, 0, 25_000_000))
        );
        // SDHCI 2.0: 50 MHz -> 50 MHz -> N = 0 (divide by 1)
        assert_eq!(
            clock_divider_fields(1, 50_000_000, 50_000_000),
            Some((0, 0, 50_000_000))
        );
        // SDHCI 2.0: max divider N = 128 (100 MHz / 256 = 390.625 kHz <= 400 kHz)
        assert_eq!(
            clock_divider_fields(1, 100_000_000, 400_000),
            Some((128, 0, 390_625))
        );
    }

    #[test]
    fn rejects_unachievable_clock_rates() {
        // SDHCI 3.0: 200 MHz / 2046 = 97_751.71 Hz > 50 kHz and > 97_751 Hz
        assert_eq!(clock_divider_fields(2, 200_000_000, 50_000), None);
        assert_eq!(clock_divider_fields(2, 200_000_000, 97_751), None);

        // SDHCI 2.0: 200 MHz / 256 = 781.25 kHz > 400 kHz (would overclock card init)
        assert_eq!(clock_divider_fields(1, 200_000_000, 400_000), None);
        // SDHCI 2.0: 102.5 MHz / 256 = 400_390.625 Hz > 400 kHz
        assert_eq!(clock_divider_fields(1, 102_500_000, 400_000), None);

        // Zero base or target clock cannot be encoded
        assert_eq!(clock_divider_fields(2, 0, 400_000), None);
        assert_eq!(clock_divider_fields(2, 200_000_000, 0), None);
    }
}
