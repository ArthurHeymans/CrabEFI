//! Time and delay functions
//!
//! This module provides timing primitives using a high-resolution monotonic counter:
//! - **x86_64**: TSC (Time Stamp Counter) calibrated against the ACPI PM timer
//! - **aarch64**: ARM Generic Timer (`CNTPCT_EL0` / `CNTFRQ_EL0`)

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use crate::arch::x86::io;
use crate::cell::LocalCell;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};

/// Timing calibration state.
///
/// On x86, the TSC is calibrated against the ACPI PM timer.
/// On aarch64, the ARM Generic Timer frequency register is read directly.
#[derive(Clone, Copy)]
struct TimingState {
    /// Counter frequency in Hz (set during calibration)
    counter_freq_hz: u64,
    platform: Option<&'static dyn crate::platform::Timer>,
    /// Initial counter value at boot (for relative timestamps in log output)
    boot_counter: u64,
    /// Whether `counter_freq_hz` was set by calibration or the platform rather
    /// than being the pre-calibration placeholder.
    calibrated: bool,
}

/// Calibration data. A plain `Copy` cell so the log path can read it from any
/// context without a borrow.
///
/// The placeholder frequency keeps early log timestamps and delays sane until
/// the architecture calibration runs; it is not a valid final value on any
/// architecture.
static TIMING: LocalCell<TimingState> = LocalCell::new(TimingState {
    counter_freq_hz: 2_000_000_000,
    platform: None,
    boot_counter: 0,
    calibrated: false,
});

/// Record the calibrated counter frequency.
pub fn set_counter_frequency(freq_hz: u64) {
    assert_ne!(freq_hz, 0);
    TIMING.update(|t| {
        t.counter_freq_hz = freq_hz;
        t.platform = None;
        t.calibrated = true;
    });
}

/// Counter value recorded at boot, for relative timestamps.
pub fn boot_counter() -> u64 {
    TIMING.get().boot_counter
}

/// Record the boot counter value.
pub fn set_boot_counter(counter: u64) {
    TIMING.update(|t| t.boot_counter = counter);
}

// ============================================================================
// Architecture-agnostic counter interface
// ============================================================================

/// Read the monotonic counter value
///
/// Returns a raw counter value whose frequency is reported by `counter_frequency()`.
#[inline]
pub fn read_counter() -> u64 {
    TIMING
        .get()
        .platform
        .map_or_else(native_counter, |timer| timer.current_ticks())
}

/// Read the CPU counter directly, including in platform timer implementations.
#[inline]
pub fn native_counter() -> u64 {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        crate::arch::x86::rdtsc()
    }
    #[cfg(target_arch = "aarch64")]
    {
        crate::arch::aarch64::read_counter()
    }
    #[cfg(target_arch = "riscv64")]
    {
        crate::arch::riscv64::read_counter()
    }
}

/// Get the counter frequency in Hz
pub fn counter_frequency() -> u64 {
    TIMING.get().counter_freq_hz
}

// Re-export read_counter as rdtsc on x86 for backwards compat with existing callers
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub use crate::arch::x86::rdtsc;

// On aarch64, provide rdtsc as an alias for read_counter for source compat
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn rdtsc() -> u64 {
    read_counter()
}

// On riscv64, provide rdtsc as an alias for read_counter for source compat
#[cfg(target_arch = "riscv64")]
#[inline]
pub fn rdtsc() -> u64 {
    read_counter()
}

// Re-export counter_frequency as tsc_frequency for backwards compat
pub fn tsc_frequency() -> u64 {
    counter_frequency()
}

// ============================================================================
// x86_64: ACPI PM Timer calibration
// ============================================================================

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod x86_calibration {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

    /// ACPI PM timer frequency: 3.579545 MHz
    const PM_TIMER_FREQ: u64 = 3_579_545;

    /// PM timer I/O port (set during calibration)
    static PM_TIMER_PORT: AtomicU16 = AtomicU16::new(0);

    /// PM timer is 32-bit (vs 24-bit)
    static PM_TIMER_32BIT: AtomicBool = AtomicBool::new(false);

    /// Read the ACPI PM timer value
    #[inline]
    fn read_pm_timer() -> u32 {
        let port = PM_TIMER_PORT.load(Ordering::Relaxed);
        if port == 0 {
            return 0;
        }
        unsafe { io::inl(port) }
    }

    /// ACPI RSDP structure (Root System Description Pointer)
    #[repr(C, packed)]
    #[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
    struct AcpiRsdp {
        signature: [u8; 8], // "RSD PTR "
        checksum: u8,
        oem_id: [u8; 6],
        revision: u8,
        rsdt_address: u32,
        // ACPI 2.0+ fields
        length: u32,
        xsdt_address: u64,
        extended_checksum: u8,
        reserved: [u8; 3],
    }

    /// ACPI SDT header (common to all tables)
    #[repr(C, packed)]
    #[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
    struct AcpiSdtHeader {
        signature: [u8; 4],
        length: u32,
        revision: u8,
        checksum: u8,
        oem_id: [u8; 6],
        oem_table_id: [u8; 8],
        oem_revision: u32,
        creator_id: u32,
        creator_revision: u32,
    }

    /// ACPI FADT (Fixed ACPI Description Table)
    #[repr(C, packed)]
    #[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
    struct AcpiFadt {
        header: AcpiSdtHeader,
        firmware_ctrl: u32,
        dsdt: u32,
        reserved1: u8,
        preferred_pm_profile: u8,
        sci_int: u16,
        smi_cmd: u32,
        acpi_enable: u8,
        acpi_disable: u8,
        s4bios_req: u8,
        pstate_cnt: u8,
        pm1a_evt_blk: u32,
        pm1b_evt_blk: u32,
        pm1a_cnt_blk: u32,
        pm1b_cnt_blk: u32,
        pm2_cnt_blk: u32,
        pm_tmr_blk: u32, // PM Timer I/O port address
        gpe0_blk: u32,
        gpe1_blk: u32,
        pm1_evt_len: u8,
        pm1_cnt_len: u8,
        pm2_cnt_len: u8,
        pm_tmr_len: u8, // PM Timer length (4 bytes)
        gpe0_blk_len: u8,
        gpe1_blk_len: u8,
        gpe1_base: u8,
        cst_cnt: u8,
        p_lvl2_lat: u16,
        p_lvl3_lat: u16,
        flush_size: u16,
        flush_stride: u16,
        duty_offset: u8,
        duty_width: u8,
        day_alrm: u8,
        mon_alrm: u8,
        century: u8,
        iapc_boot_arch: u16,
        reserved2: u8,
        flags: u32, // Bit 8: TMR_VAL_EXT (1 = 32-bit timer)
    }

    #[cfg(target_arch = "x86")]
    fn fits_address_space<T>(address: u64) -> bool {
        (1..=(1u64 << 32) - core::mem::size_of::<T>() as u64).contains(&address)
    }

    /// Find FADT in ACPI tables and extract PM timer port
    unsafe fn find_pm_timer_port(rsdp_addr: u64) -> Option<(u16, bool)> {
        #[cfg(target_arch = "x86")]
        if !fits_address_space::<AcpiRsdp>(rsdp_addr) {
            return None;
        }
        // Safety: caller guarantees rsdp_addr points to a valid ACPI RSDP structure
        // and all ACPI table pointers within are valid mapped memory.
        unsafe {
            let rsdp = &*(rsdp_addr as *const AcpiRsdp);

            // Verify RSDP signature
            if &rsdp.signature != b"RSD PTR " {
                log::warn!("Invalid RSDP signature");
                return None;
            }

            // Get RSDT or XSDT address
            let use_xsdt = rsdp.revision >= 2 && rsdp.xsdt_address != 0;
            #[cfg(target_arch = "x86")]
            let use_xsdt = use_xsdt && fits_address_space::<AcpiSdtHeader>(rsdp.xsdt_address);
            let (table_addr, is_xsdt) = if use_xsdt {
                (rsdp.xsdt_address, true)
            } else {
                (rsdp.rsdt_address as u64, false)
            };

            if table_addr == 0 {
                log::warn!("No RSDT/XSDT address in RSDP");
                return None;
            }

            #[cfg(target_arch = "x86")]
            if !fits_address_space::<AcpiSdtHeader>(table_addr) {
                return None;
            }
            let header = &*(table_addr as *const AcpiSdtHeader);
            let table_len = header.length as usize;
            #[cfg(target_arch = "x86")]
            if table_addr + table_len as u64 > 1u64 << 32 {
                return None;
            }
            let header_size = core::mem::size_of::<AcpiSdtHeader>();

            // Calculate number of entries; the length comes from the table
            // itself, so never let it underflow past the header.
            let entry_size = if is_xsdt { 8 } else { 4 };
            let Some(entries_len) = table_len.checked_sub(header_size) else {
                log::warn!("ACPI SDT length {table_len} smaller than its header");
                return None;
            };
            let num_entries = entries_len / entry_size;

            log::debug!(
                "ACPI: {} at {:#x}, {} entries",
                if is_xsdt { "XSDT" } else { "RSDT" },
                table_addr,
                num_entries
            );

            // Search for FADT (signature "FACP")
            let entries_base = table_addr + header_size as u64;
            for i in 0..num_entries {
                let entry_addr = if is_xsdt {
                    ((entries_base + (i * 8) as u64) as *const u64).read_unaligned()
                } else {
                    ((entries_base + (i * 4) as u64) as *const u32).read_unaligned() as u64
                };

                if entry_addr == 0 {
                    continue;
                }

                #[cfg(target_arch = "x86")]
                if !fits_address_space::<AcpiFadt>(entry_addr) {
                    continue;
                }
                let entry_header = &*(entry_addr as *const AcpiSdtHeader);
                if &entry_header.signature == b"FACP" {
                    let fadt = &*(entry_addr as *const AcpiFadt);
                    let pm_tmr_blk = fadt.pm_tmr_blk;
                    let flags = fadt.flags;
                    let is_32bit = (flags & (1 << 8)) != 0; // TMR_VAL_EXT bit

                    if pm_tmr_blk != 0 {
                        log::debug!(
                            "ACPI FADT: PM timer at I/O port {:#x} ({})",
                            pm_tmr_blk,
                            if is_32bit { "32-bit" } else { "24-bit" }
                        );
                        return Some((pm_tmr_blk as u16, is_32bit));
                    }
                }
            }

            log::warn!("FADT not found or PM timer not available");
            None
        }
    }

    /// Calibrate TSC using ACPI PM timer
    fn calibrate_tsc_with_pm_timer() -> Option<u64> {
        let port = PM_TIMER_PORT.load(Ordering::Relaxed);
        if port == 0 {
            return None;
        }

        let is_32bit = PM_TIMER_32BIT.load(Ordering::Relaxed);
        let timer_mask: u32 = if is_32bit { 0xFFFFFFFF } else { 0x00FFFFFF };

        // Wait for PM timer to tick (synchronize)
        let mut last = read_pm_timer() & timer_mask;
        loop {
            let current = read_pm_timer() & timer_mask;
            if current != last {
                break;
            }
            last = current;
        }

        // Measure TSC ticks over ~50ms worth of PM timer ticks
        const CALIBRATION_TICKS: u32 = 178_977;

        let pm_start = read_pm_timer() & timer_mask;
        let tsc_start = rdtsc();

        loop {
            let pm_current = read_pm_timer() & timer_mask;
            let pm_elapsed = pm_current.wrapping_sub(pm_start) & timer_mask;
            if pm_elapsed >= CALIBRATION_TICKS {
                break;
            }
            core::hint::spin_loop();
        }

        let tsc_end = rdtsc();
        let pm_end = read_pm_timer() & timer_mask;

        let pm_elapsed = pm_end.wrapping_sub(pm_start) & timer_mask;
        let tsc_elapsed = tsc_end.wrapping_sub(tsc_start);
        let tsc_freq = (tsc_elapsed as u128 * PM_TIMER_FREQ as u128 / pm_elapsed as u128) as u64;

        Some(tsc_freq)
    }

    /// Initialize x86 timing (calibrate TSC via ACPI PM timer)
    pub fn init(acpi_rsdp: Option<u64>) {
        log::debug!("Initializing timing subsystem (x86 TSC)...");

        if let Some(rsdp_addr) = acpi_rsdp
            && let Some((port, is_32bit)) = unsafe { find_pm_timer_port(rsdp_addr) }
        {
            PM_TIMER_PORT.store(port, Ordering::Relaxed);
            PM_TIMER_32BIT.store(is_32bit, Ordering::Relaxed);

            if let Some(freq) = calibrate_tsc_with_pm_timer() {
                let cycles_per_us = freq / 1_000_000;
                super::set_counter_frequency(freq);

                log::info!(
                    "TSC calibrated: {} MHz ({} cycles/us)",
                    freq / 1_000_000,
                    cycles_per_us
                );
                return;
            }
        }

        log::warn!("TSC calibration failed, using default 2 GHz estimate");
    }
}

// ============================================================================
// aarch64: ARM Generic Timer
// ============================================================================

#[cfg(target_arch = "aarch64")]
mod aarch64_timer {
    /// Initialize aarch64 timing from the Generic Timer frequency register
    pub fn init(_acpi_rsdp: Option<u64>) {
        let freq = crate::arch::aarch64::read_counter_freq();

        if freq == 0 {
            log::warn!("ARM Generic Timer frequency is 0, using 62.5 MHz fallback");
            super::set_counter_frequency(62_500_000);
            return;
        }

        let cycles_per_us = freq / 1_000_000;
        super::set_counter_frequency(freq);

        log::info!(
            "ARM Generic Timer: {} MHz ({} cycles/us)",
            freq / 1_000_000,
            cycles_per_us
        );
    }
}

// ============================================================================
// Public API (arch-agnostic)
// ============================================================================

// ============================================================================
// riscv64: RISC-V rdtime counter
// ============================================================================

#[cfg(target_arch = "riscv64")]
mod riscv64_timer {
    /// Initialize riscv64 timing.
    ///
    /// The timer frequency comes from the FDT (`/cpus/timebase-frequency`) and
    /// must be recorded with [`super::set_counter_frequency`] before this runs.
    /// If it was not, fall back to 10 MHz, the QEMU virt default.
    pub fn init(_acpi_rsdp: Option<u64>) {
        if !super::TIMING.get().calibrated {
            log::warn!("RISC-V timer: no timebase frequency from FDT, using 10 MHz fallback");
            super::set_counter_frequency(10_000_000);
        }

        let freq = super::counter_frequency();
        let cycles_per_us = (freq / 1_000_000).max(1);

        log::info!(
            "RISC-V timer: {} MHz ({} cycles/us)",
            freq / 1_000_000,
            cycles_per_us
        );
    }
}

/// Initialize timing subsystem
///
/// # Arguments
///
/// * `acpi_rsdp` - Optional ACPI RSDP physical address from coreboot
pub fn init(acpi_rsdp: Option<u64>) {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    x86_calibration::init(acpi_rsdp);
    #[cfg(target_arch = "aarch64")]
    aarch64_timer::init(acpi_rsdp);
    #[cfg(target_arch = "riscv64")]
    riscv64_timer::init(acpi_rsdp);
}

/// Install the counter and its calibration together.
pub fn init_from_platform(timer: &'static dyn crate::platform::Timer) {
    let freq = timer.ticks_per_second();
    if freq == 0 {
        log::warn!("Platform timer reports 0 Hz, retaining native clock");
        return;
    }
    TIMING.set(TimingState {
        platform: Some(timer),
        counter_freq_hz: freq,
        boot_counter: timer.current_ticks(),
        calibrated: true,
    });
}

/// Round once, after scaling. Signed wrapping comparisons require intervals
/// shorter than half the counter range.
pub(crate) fn ticks(duration: u64, hz: u64, units_per_second: u64) -> u64 {
    (u128::from(duration) * u128::from(hz))
        .div_ceil(u128::from(units_per_second))
        .min(i64::MAX as u128) as u64
}

#[test]
fn fractional_mhz_and_sub_microsecond_delays_round_up() {
    assert_eq!(ticks(1000, 62_500_000, 1_000_000), 62_500);
    assert_eq!(ticks(9, 62_500_000, 10_000_000), 57);
    assert_eq!(ticks(1, 32_768, 1_000_000), 1);
    assert_eq!(ticks(u64::MAX, 2_000_000_000, 1_000_000), i64::MAX as u64);
}

/// Spin-wait for approximately `us` microseconds
#[inline]
pub fn delay_us(us: u64) {
    let deadline = Timeout::from_us(us);
    while !deadline.is_expired() {
        core::hint::spin_loop();
    }
}

/// Spin-wait for approximately `ms` milliseconds
#[inline]
pub fn delay_ms(ms: u64) {
    delay_us(ms.saturating_mul(1000));
}

/// [`delay_us`] as an embedded-hal delay, for drivers written against it.
pub struct Delay;

impl embedded_hal::delay::DelayNs for Delay {
    fn delay_ns(&mut self, ns: u32) {
        delay_us(u64::from(ns).div_ceil(1000));
    }
}

/// A deadline-based timeout for polling loops
///
/// # Example
///
/// ```ignore
/// let timeout = Timeout::from_ms(1000);  // 1 second timeout
/// while !timeout.is_expired() {
///     if check_condition() {
///         return Ok(());
///     }
///     core::hint::spin_loop();
/// }
/// return Err(TimeoutError);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeout {
    deadline: u64,
}

impl Timeout {
    /// Create a timeout that expires after `us` microseconds
    #[inline]
    pub fn from_us(us: u64) -> Self {
        Self::after(us, 1_000_000)
    }

    /// EFI timer intervals use units of 100 ns.
    pub fn from_100ns(interval: u64) -> Self {
        Self::after(interval, 10_000_000)
    }

    fn after(duration: u64, scale: u64) -> Self {
        let cycles = ticks(duration, counter_frequency(), scale);
        Self {
            deadline: read_counter().wrapping_add(cycles),
        }
    }

    /// Create a timeout that expires after `ms` milliseconds
    #[inline]
    pub fn from_ms(ms: u64) -> Self {
        Self::after(ms, 1000)
    }

    /// Reconstruct a `Timeout` from a raw deadline value previously
    /// obtained via [`raw_deadline()`](Self::raw_deadline).
    ///
    /// This is useful for storing a deadline in a state machine that
    /// cannot hold a `Timeout` directly (e.g. inside an enum stored
    /// in a `Mutex`).
    #[inline]
    pub fn from_raw(deadline: u64) -> Self {
        Self { deadline }
    }

    /// Return the raw counter deadline for later reconstruction via
    /// [`from_raw()`](Self::from_raw).
    #[inline]
    pub fn raw_deadline(&self) -> u64 {
        self.deadline
    }

    /// Check if the timeout has expired
    #[inline]
    pub fn is_expired(&self) -> bool {
        let now = read_counter();
        let diff = self.deadline.wrapping_sub(now) as i64;
        diff <= 0
    }
}

/// Wait for a condition to become true, with timeout
///
/// Spins until `condition()` returns `true` or the timeout expires.
/// Returns `true` if the condition was met, `false` if timeout expired.
#[inline]
pub fn wait_for<F>(timeout_ms: u64, condition: F) -> bool
where
    F: Fn() -> bool,
{
    let timeout = Timeout::from_ms(timeout_ms);
    while !timeout.is_expired() {
        if condition() {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Wait for a condition with a custom action on each iteration
#[inline]
pub fn wait_for_with<A, C>(timeout_ms: u64, mut action: A, condition: C) -> bool
where
    A: FnMut(),
    C: Fn() -> bool,
{
    let timeout = Timeout::from_ms(timeout_ms);
    while !timeout.is_expired() {
        action();
        if condition() {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}
