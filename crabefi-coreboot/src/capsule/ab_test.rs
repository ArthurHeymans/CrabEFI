use super::CorebootCapsuleBackend;

const SLOT_A: (&str, u32) = ("AB_TEST_A", 0x10_0000);
const SLOT_B: (&str, u32) = ("AB_TEST_B", 0x20_0000);
const SLOT_SIZE: u32 = 0x10_0000;
const SELECTOR: u32 = 0x30_0000;
const SELECTOR_SIZE: u64 = 0x1000;
const FILE_TRIGGER: u32 = 0x30_1000;

fn region((name, offset): (&str, u32)) -> crabefi::FmapRegion {
    let mut region_name = heapless::String::new();
    let _ = region_name.push_str(name);
    crabefi::FmapRegion {
        name: region_name,
        offset,
        size: SLOT_SIZE,
    }
}

pub fn file_trigger(
    boot_media: Option<super::tables::BootMediaInfo>,
) -> crabefi::CapsuleFileTrigger {
    let mut byte = [0u8; 1];
    let read = boot_media
        .is_some_and(|media| super::payload_mm::read_flash(media, FILE_TRIGGER, &mut byte));
    if read && byte[0] == 0x01 {
        crabefi::CapsuleFileTrigger::FilePresent
    } else {
        crabefi::CapsuleFileTrigger::OsIndications
    }
}

pub fn regions() -> [crabefi::FmapRegion; 2] {
    [region(SLOT_A), region(SLOT_B)]
}

pub fn firmware_slots(backend: &mut CorebootCapsuleBackend) -> Option<crabefi::FirmwareSlots> {
    let boot_media = backend.boot_media?;
    let mut selector = [0u8; 1];
    if !super::payload_mm::read_flash(boot_media, SELECTOR, &mut selector) {
        return None;
    }
    let (running, inactive) = if selector[0] == 1 {
        (SLOT_B, SLOT_A)
    } else {
        (SLOT_A, SLOT_B)
    };
    log::info!(
        "A/B slots: running '{}', inactive '{}'",
        running.0,
        inactive.0
    );
    Some(crabefi::FirmwareSlots {
        running: region(running),
        inactive: region(inactive),
    })
}

pub fn activate_slot(
    _backend: &mut CorebootCapsuleBackend,
    slot: &crabefi::FmapRegion,
) -> Result<(), crabefi::StorageError> {
    let value = match (slot.name.as_str(), slot.offset) {
        (name, offset) if (name, offset) == SLOT_A => 0x00,
        (name, offset) if (name, offset) == SLOT_B => 0x01,
        _ => return Err(crabefi::StorageError::InvalidArgument),
    };
    if !crabefi::efi::capsule::update_boot() {
        return Err(crabefi::StorageError::WriteProtected);
    }
    let erased = crabefi::efi::payload_mm::firmware_erase(u64::from(SELECTOR), SELECTOR_SIZE);
    let status = if erased == r_efi::efi::Status::SUCCESS {
        crabefi::efi::payload_mm::firmware_write(u64::from(SELECTOR), &[value])
    } else {
        erased
    };
    if status != r_efi::efi::Status::SUCCESS {
        log::error!("Writing the A/B test selector failed: {:?}", status);
        return Err(crabefi::StorageError::IoError);
    }
    Ok(())
}
