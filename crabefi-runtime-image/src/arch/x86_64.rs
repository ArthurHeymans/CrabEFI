//! x86-64 CMOS time and legacy reset mechanisms.

use crabefi_runtime_abi::{ResetMechanism, TimeMechanism};

use crate::{
    efi,
    state::{ResetConfig, TimeConfig},
};

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: the caller supplies a validated, architecture-defined I/O port.
    unsafe {
        core::arch::asm!("in al, dx", out("al") value, in("dx") port, options(nomem, nostack))
    };
    value
}

#[inline]
unsafe fn outb(port: u16, value: u8) {
    // SAFETY: the caller supplies a validated, architecture-defined I/O port.
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack))
    };
}

fn rtc_register(index: u8) -> u8 {
    // SAFETY: ports 0x70/0x71 are the architectural CMOS index/data pair.
    unsafe {
        outb(0x70, index);
        inb(0x71)
    }
}

fn from_bcd(value: u8) -> Option<u8> {
    let low = value & 0x0f;
    let high = value >> 4;
    (low < 10 && high < 10).then_some(high * 10 + low)
}

fn wait_for_rtc_update() -> Result<(), efi::Status> {
    for _ in 0..1_000_000 {
        if rtc_register(0x0a) & 0x80 == 0 {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(efi::Status::DEVICE_ERROR)
}

pub fn read_time(config: TimeConfig, out: &mut efi::Time) -> Result<(), efi::Status> {
    if config.mechanism != TimeMechanism::X86Cmos {
        return Err(efi::Status::UNSUPPORTED);
    }
    for _ in 0..3 {
        wait_for_rtc_update()?;
        let status_b = rtc_register(0x0b);
        let binary = status_b & 0x04 != 0;
        let decode = |value| {
            if binary { Some(value) } else { from_bcd(value) }
        };
        let second_before = rtc_register(0x00);
        let minute = rtc_register(0x02);
        let hour = rtc_register(0x04);
        let pm = hour & 0x80 != 0;
        let day = rtc_register(0x07);
        let month = rtc_register(0x08);
        let year = rtc_register(0x09);
        let second_after = rtc_register(0x00);
        if second_before != second_after || rtc_register(0x0a) & 0x80 != 0 {
            continue;
        }
        let mut hour = decode(hour & 0x7f).ok_or(efi::Status::DEVICE_ERROR)?;
        if status_b & 0x02 == 0 {
            if hour == 0 || hour > 12 {
                return Err(efi::Status::DEVICE_ERROR);
            }
            hour %= 12;
            if pm {
                hour += 12;
            }
        }
        let (second, minute, day, month, year) = (
            decode(second_after).ok_or(efi::Status::DEVICE_ERROR)?,
            decode(minute).ok_or(efi::Status::DEVICE_ERROR)?,
            decode(day).ok_or(efi::Status::DEVICE_ERROR)?,
            decode(month).ok_or(efi::Status::DEVICE_ERROR)?,
            decode(year).ok_or(efi::Status::DEVICE_ERROR)?,
        );
        if second > 59
            || minute > 59
            || hour > 23
            || !(1..=31).contains(&day)
            || !(1..=12).contains(&month)
        {
            return Err(efi::Status::DEVICE_ERROR);
        }
        // CMOS century register assignments are platform-specific. CrabEFI
        // uses the conventional 2000..=2099 window rather than trusting 0x32.
        out.year = 2000 + u16::from(year);
        out.month = month;
        out.day = day;
        out.hour = hour;
        out.minute = minute;
        out.second = second;
        out.pad1 = 0;
        out.nanosecond = 0;
        out.timezone = 0x07ff;
        out.daylight = 0;
        out.pad2 = 0;
        return Ok(());
    }
    Err(efi::Status::DEVICE_ERROR)
}

fn reset_port(configured: u64) -> u16 {
    match u16::try_from(configured) {
        Ok(0) | Err(_) => 0xcf9,
        Ok(port) => port,
    }
}

fn apic_base_is_bsp(apic_base: u32) -> bool {
    const BSP: u32 = 1 << 8;
    apic_base & BSP != 0
}

/// Keep the host partition running and assert only CPU INIT#. Unlike a
/// hard reset, INIT# can preserve the MTRRs. Clear their enable bits on the
/// BSP so a CAR bootblock does not interpret them as a failed reset and
/// issue a hard reset instead. Cache writeback must precede the reset edge.
fn reset_cpu_only(port: u16) {
    const IA32_APIC_BASE: u32 = 0x1b;
    let apic_base_low: u32;
    // SAFETY: the platform selects this mechanism only on CPUs with the
    // IA32_APIC_BASE MSR. Reading it does not need a LAPIC MMIO mapping.
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") IA32_APIC_BASE,
            out("eax") apic_base_low,
            out("edx") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    if !apic_base_is_bsp(apic_base_low) {
        // An AP cannot clear the BSP's MTRRs. Do not trigger a reset that
        // could make the bootblock discard the deferred journal.
        return;
    }

    const MTRR_DEF_TYPE: u32 = 0x2ff;
    const MTRR_ENABLE_MASK: u32 = (1 << 10) | (1 << 11);
    const RST_CPU: u8 = 1 << 2;
    // SAFETY: this runs on the BSP. The platform must ensure INIT# takes
    // that CPU to the reset vector, that MTRRs are supported, and that the
    // caller has quiesced the APs. Drain dirty lines before asserting reset.
    unsafe {
        core::arch::asm!(
            "cli",
            "mov {cr0}, cr0",
            "bts {cr0}, 30", // CD = 1
            "btr {cr0}, 29", // NW = 0
            "mov cr0, {cr0}",
            "wbinvd",
            "rdmsr",
            "and eax, {mtrr_disable}",
            "wrmsr",
            cr0 = out(reg) _,
            mtrr_disable = const !MTRR_ENABLE_MASK,
            in("ecx") MTRR_DEF_TYPE,
            out("eax") _,
            out("edx") _,
            options(nostack),
        );
        outb(port, 0);
        outb(port, RST_CPU);
    }
}

pub fn reset(config: Option<ResetConfig>, reset_type: efi::ResetType) -> ! {
    if let Some(ResetConfig {
        mechanism: ResetMechanism::X86Cf9Init,
        base,
    }) = config
        && reset_type == efi::RESET_WARM
    {
        reset_cpu_only(reset_port(base));
        // Halt on an AP call or an unsuccessful reset; never fall back to
        // a reset that would discard the journal.
    } else if let Some(ResetConfig {
        mechanism: ResetMechanism::X86Legacy | ResetMechanism::X86Cf9Init,
        base,
    }) = config
    {
        let port = reset_port(base);
        // QEMU and most modern chipsets implement reset control at the
        // platform-provided CF9-compatible reset port.
        // SAFETY: initialization supplies the selected x86 reset mechanism.
        unsafe {
            outb(
                port,
                if reset_type == efi::RESET_SHUTDOWN {
                    0x04
                } else {
                    0x06
                },
            )
        };
        for _ in 0..100_000 {
            core::hint::spin_loop();
        }
        // Fall back to the keyboard-controller pulse.
        // SAFETY: 0x64 is the architectural i8042 command port.
        unsafe { outb(0x64, 0xfe) };
    }
    loop {
        // SAFETY: halting is the terminal fallback after ResetSystem.
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)) };
    }
}

#[cfg(test)]
mod tests {
    use super::{apic_base_is_bsp, reset_port};

    #[test]
    fn bsp_selection_uses_the_apic_base_bsp_bit() {
        // xAPIC and x2APIC enable bits do not identify the BSP.
        for mode in [0, 0x800, 0xc00] {
            let apic_base = 0xfee0_0000 | mode;
            assert!(!apic_base_is_bsp(apic_base));
            assert!(apic_base_is_bsp(apic_base | 0x100));
        }
    }

    #[test]
    fn reset_port_uses_cf9_for_missing_or_invalid_configuration() {
        assert_eq!(reset_port(0), 0xcf9);
        assert_eq!(reset_port(0xcf9), 0xcf9);
        assert_eq!(reset_port(0x1234), 0x1234);
        assert_eq!(reset_port(u64::from(u16::MAX) + 1), 0xcf9);
    }
}
