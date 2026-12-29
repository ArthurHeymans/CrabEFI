pub const TS_CRABEFI_START: u32 = 1500;
pub const TS_CRABEFI_TABLES_PARSED: u32 = 1501;
pub const TS_CRABEFI_COUNTER_CALIBRATED: u32 = 1502;
pub const TS_CRABEFI_EFI_INIT: u32 = 1503;
pub const TS_CRABEFI_PCI_INIT: u32 = 1504;
pub const TS_CRABEFI_VARSTORE_INIT: u32 = 1505;
pub const TS_CRABEFI_STORAGE_INIT_START: u32 = 1506;
pub const TS_CRABEFI_STORAGE_INIT_DONE: u32 = 1507;
pub const TS_CRABEFI_EXIT_BOOT_SERVICES: u32 = 1508;
pub const TS_CRABEFI_OS_LOADER_LOAD: u32 = 1509;
pub const TS_CRABEFI_EXIT_BOOT_SERVICES_ENTRY: u32 = 1510;
pub const TS_CRABEFI_OS_LOADER_START: u32 = 1511;

pub fn record(id: u32) {
    if let Some(recorder) = crate::handoff::callbacks().timestamp_recorder {
        recorder.record(id);
    }
}
