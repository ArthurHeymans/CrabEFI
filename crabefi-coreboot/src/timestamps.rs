//! Coreboot timestamp table support.
//!
//! Coreboot stores boot timestamps in a CBMEM table and exposes its address via
//! `CB_TAG_TIMESTAMPS`. Payloads may append their own entries so `cbmem -t`
//! shows a combined firmware-to-payload timeline.
//!
//! The table layout matches coreboot's serialized timestamp table:
//!
//! ```text
//! +0x00: base_time     u64
//! +0x08: max_entries   u16
//! +0x0a: tick_freq_mhz u16
//! +0x0c: num_entries   u32
//! +0x10: entries[]     { u32 entry_id, i64 entry_stamp }
//! ```
//!
//! Entry stamps are relative to `base_time`.

/// Coreboot timestamp table header.
#[repr(C, packed)]
struct TimestampTable {
    base_time: u64,
    max_entries: u16,
    tick_freq_mhz: u16,
    num_entries: u32,
}

/// Coreboot timestamp table entry.
#[repr(C, packed)]
struct TimestampEntry {
    entry_id: u32,
    entry_stamp: i64,
}

/// Recorder that appends CrabEFI milestones to coreboot's timestamp table.
#[derive(Clone, Copy)]
pub(crate) struct CorebootTimestampRecorder {
    table_addr: u64,
    /// ACPI Firmware Basic Boot Performance Table to fill (coreboot ACPI_FPDT).
    fbpt: Option<u64>,
    /// Counter frequency in Hz when the timestamp table gives none.
    counter_hz: fn() -> u64,
}

/// FBPT field (byte offset) for a CrabEFI milestone: OS loader LoadImage
/// (1509), StartImage (1511), ExitBootServices entry (1510) and exit (1508).
/// Literal IDs: `./crabefi verify feature-tests` compiles this file alone.
fn fbpt_field(id: u32) -> Option<usize> {
    match id {
        1509 => Some(24),
        1511 => Some(32),
        1510 => Some(40),
        1508 => Some(48),
        _ => None,
    }
}

impl CorebootTimestampRecorder {
    /// Create a recorder from a coreboot timestamp table address.
    pub(crate) fn new(table_addr: u64) -> Option<Self> {
        if table_addr == 0 {
            return None;
        }

        // SAFETY: The address comes from coreboot's CB_TAG_TIMESTAMPS record.
        // We only perform unaligned reads from the fixed-size table header and
        // validate the entry capacity before accepting the table.
        let (max_entries, num_entries) = unsafe {
            let table = table_addr as *const TimestampTable;
            let max_entries = core::ptr::addr_of!((*table).max_entries).read_unaligned();
            let num_entries = core::ptr::addr_of!((*table).num_entries).read_unaligned();
            (max_entries, num_entries)
        };

        if !(16..=1024).contains(&max_entries) || num_entries > max_entries as u32 {
            log::warn!(
                "Ignoring suspicious coreboot timestamp table at {:#x}: entries={}/{}",
                table_addr,
                num_entries,
                max_entries
            );
            return None;
        }

        Some(Self {
            table_addr,
            fbpt: None,
            counter_hz: || 0,
        })
    }

    /// Also fill the FBPT basic boot record at `fbpt` (checked by
    /// `acpi::find_fbpt`), converting counter values with the timestamp
    /// table's rate or, without one, `counter_hz`.
    pub(crate) fn with_fbpt(self, fbpt: Option<u64>, counter_hz: fn() -> u64) -> Self {
        Self {
            fbpt,
            counter_hz,
            ..self
        }
    }

    /// Store milestone `id` in the FBPT in ns since reset (the counter is the
    /// TSC, which starts at reset like coreboot's timestamp base).
    fn record_fbpt(&self, id: u32, counter: u64) {
        let (Some(fbpt), Some(field)) = (self.fbpt, fbpt_field(id)) else {
            return;
        };
        // SAFETY: `table_addr` was accepted by `new()`; the FBPT was found
        // through the FPDT and lives in reserved coreboot memory.
        let table = self.table_addr as *const TimestampTable;
        // SAFETY: `table_addr` was accepted by `new()`.
        let mhz =
            u64::from(unsafe { core::ptr::addr_of!((*table).tick_freq_mhz).read_unaligned() });
        let hz = if mhz != 0 {
            mhz * 1_000_000
        } else {
            (self.counter_hz)()
        };
        if hz == 0 {
            return;
        }
        let ns = u128::from(counter) * 1_000_000_000 / u128::from(hz);
        let ns = u64::try_from(ns).unwrap_or(u64::MAX);
        // SAFETY: `acpi::find_fbpt` checked the basic boot record, and the
        // caller checked the table lies in reserved memory.
        unsafe { ((fbpt + field as u64) as *mut u64).write_unaligned(ns) };
    }

    /// Append a milestone using the current architecture counter.
    pub(crate) fn record_now(&self, id: u32) {
        let counter = crabefi::time::read_counter();
        self.record_counter(id, counter);
        self.record_fbpt(id, counter);
    }

    /// Append a milestone using an explicit architecture counter value.
    pub(crate) fn record_counter(&self, id: u32, counter: u64) {
        // SAFETY: `table_addr` was accepted by `new()`. CrabEFI is
        // single-threaded during boot, so the non-atomic num_entries update
        // cannot race with another CrabEFI writer.
        unsafe {
            let table = self.table_addr as *mut TimestampTable;

            let max_entries = core::ptr::addr_of!((*table).max_entries).read_unaligned();
            let num_ptr = core::ptr::addr_of_mut!((*table).num_entries);
            let num_entries = num_ptr.read_unaligned();

            if num_entries >= max_entries as u32 {
                log::warn!(
                    "Coreboot timestamp table full ({}/{}), dropping id={}",
                    num_entries,
                    max_entries,
                    id
                );
                return;
            }

            let base_time = core::ptr::addr_of!((*table).base_time).read_unaligned();
            let entry_stamp = counter.wrapping_sub(base_time) as i64;
            let entries_base = (table as *mut u8).add(core::mem::size_of::<TimestampTable>())
                as *mut TimestampEntry;
            let entry = entries_base.add(num_entries as usize);

            core::ptr::addr_of_mut!((*entry).entry_id).write_unaligned(id);
            core::ptr::addr_of_mut!((*entry).entry_stamp).write_unaligned(entry_stamp);
            num_ptr.write_unaligned(num_entries + 1);
        }
    }
}

impl crabefi::TimestampRecorder for CorebootTimestampRecorder {
    fn record(&self, id: u32) {
        self.record_now(id);
    }
}
