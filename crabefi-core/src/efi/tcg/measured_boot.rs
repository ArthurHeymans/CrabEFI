use alloc::vec::Vec;

use crabefi_efi_types::secure_boot::{
    DB_NAME, DBX_NAME, EFI_GLOBAL_VARIABLE_GUID, EFI_IMAGE_SECURITY_DATABASE_GUID, KEK_NAME,
    PK_NAME, SECURE_BOOT_NAME,
};
use r_efi::efi::Guid;

use crate::efi::utils::ucs2_len;

use super::types::*;

fn get_efi_variable(guid: &Guid, name: &[u16]) -> Option<Vec<u8>> {
    crate::efi::runtime_image::client::variables::get(guid, name).map(|(_, data)| data)
}

fn serialize_uefi_variable_data(
    guid: &Guid,
    name_utf16: &[u16],
    variable_data: &[u8],
) -> Option<Vec<u8>> {
    let name = &name_utf16[..ucs2_len(name_utf16)];
    let name_bytes = name.len().checked_mul(2)?;
    let total = 16usize
        .checked_add(8)?
        .checked_add(8)?
        .checked_add(name_bytes)?
        .checked_add(variable_data.len())?;
    let mut buf = alloc::vec![0; total];

    let mut off = 0;

    buf[off..off + 16].copy_from_slice(guid.as_bytes());
    off += 16;

    // UnicodeNameLength (number of UTF-16 code units, not bytes, no NUL)
    buf[off..off + 8].copy_from_slice(&(name.len() as u64).to_le_bytes());
    off += 8;

    buf[off..off + 8].copy_from_slice(&(variable_data.len() as u64).to_le_bytes());
    off += 8;

    for &ch in name {
        buf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        off += 2;
    }

    buf[off..off + variable_data.len()].copy_from_slice(variable_data);

    Some(buf)
}

fn measure_variable_all(
    pcr_index: u32,
    event_type: u32,
    guid: &Guid,
    name_utf16: &[u16],
    variable_data: &[u8],
    context: &str,
) {
    let event_buf = match serialize_uefi_variable_data(guid, name_utf16, variable_data) {
        Some(buf) => buf,
        None => {
            log::warn!("Failed to serialize variable data for {}", context);
            return;
        }
    };

    let data_to_hash = if event_type == EV_EFI_VARIABLE_DRIVER_CONFIG {
        event_buf.as_slice()
    } else {
        variable_data
    };
    measure_event_all(pcr_index, event_type, data_to_hash, &event_buf, context);
}

fn boot_option_name(option_number: u16) -> [u16; 9] {
    let mut name = [0u16; 9];
    name[0] = b'B' as u16;
    name[1] = b'o' as u16;
    name[2] = b'o' as u16;
    name[3] = b't' as u16;

    let hex_chars = *b"0123456789ABCDEF";
    name[4] = hex_chars[((option_number >> 12) & 0xF) as usize] as u16;
    name[5] = hex_chars[((option_number >> 8) & 0xF) as usize] as u16;
    name[6] = hex_chars[((option_number >> 4) & 0xF) as usize] as u16;
    name[7] = hex_chars[(option_number & 0xF) as usize] as u16;
    name
}

fn log_protocol_result(protocol: &str, context: &str, result: Option<Result<(), TcgError>>) {
    if let Some(Err(e)) = result {
        log::warn!("{} measurement failed for {}: {:?}", protocol, context, e);
    }
}

pub fn measure_event_all(
    pcr_index: u32,
    event_type: u32,
    data_to_hash: &[u8],
    event_data: &[u8],
    context: &str,
) {
    log_protocol_result(
        "TCG2",
        context,
        crate::efi::protocols::tcg2::measure_event(pcr_index, event_type, data_to_hash, event_data),
    );
    log_protocol_result(
        "TCG",
        context,
        crate::efi::protocols::tcg::measure_event(pcr_index, event_type, data_to_hash, event_data),
    );
}

pub fn measure_secure_boot_variables_all() {
    let global_guid = Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID);
    let security_guid = Guid::from_bytes(&EFI_IMAGE_SECURITY_DATABASE_GUID);

    let secure_boot = [u8::from(crate::efi::auth::is_secure_boot_enabled())];
    measure_variable_all(
        7,
        EV_EFI_VARIABLE_DRIVER_CONFIG,
        &global_guid,
        SECURE_BOOT_NAME,
        &secure_boot,
        "SecureBoot",
    );

    let variables: &[(&Guid, &[u16], &str)] = &[
        (&global_guid, PK_NAME, "PK"),
        (&global_guid, KEK_NAME, "KEK"),
        (&security_guid, DB_NAME, "db"),
        (&security_guid, DBX_NAME, "dbx"),
    ];

    for &(guid, name_utf16, display_name) in variables {
        let var_data = get_efi_variable(guid, name_utf16);
        let data = var_data.as_deref().unwrap_or(&[]);

        measure_variable_all(
            7,
            EV_EFI_VARIABLE_DRIVER_CONFIG,
            guid,
            name_utf16,
            data,
            display_name,
        );

        log::debug!(
            "Measured {} into PCR 7 ({} bytes)",
            display_name,
            data.len()
        );
    }

    let dbt_name = [0x64, 0x62, 0x74, 0x00];
    if let Some(dbt) = get_efi_variable(&security_guid, &dbt_name) {
        measure_variable_all(
            7,
            EV_EFI_VARIABLE_DRIVER_CONFIG,
            &security_guid,
            &dbt_name,
            &dbt,
            "dbt",
        );
    }

    measure_separator_all(7);
}

pub fn measure_boot_variables_all() {
    let global_guid = Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID);
    let boot_order_name: [u16; 10] = [
        b'B' as u16,
        b'o' as u16,
        b'o' as u16,
        b't' as u16,
        b'O' as u16,
        b'r' as u16,
        b'd' as u16,
        b'e' as u16,
        b'r' as u16,
        0,
    ];

    let Some(boot_order) = get_efi_variable(&global_guid, &boot_order_name) else {
        log::debug!("BootOrder not present; skipping PCR 1 boot variable measurements");
        return;
    };

    measure_variable_all(
        1,
        EV_EFI_VARIABLE_BOOT,
        &global_guid,
        &boot_order_name,
        &boot_order,
        "BootOrder",
    );

    for chunk in boot_order.as_chunks::<2>().0 {
        let option_number = u16::from_le_bytes([chunk[0], chunk[1]]);
        let name = boot_option_name(option_number);
        if let Some(data) = get_efi_variable(&global_guid, &name) {
            measure_variable_all(
                1,
                EV_EFI_VARIABLE_BOOT,
                &global_guid,
                &name,
                &data,
                "Boot####",
            );
        }
    }
}

const fn bounded_configuration_table_count(count: usize) -> usize {
    if count > crabefi_runtime_abi::MAX_CONFIGURATION_TABLES {
        crabefi_runtime_abi::MAX_CONFIGURATION_TABLES
    } else {
        count
    }
}

pub fn measure_handoff_tables_all() {
    const ENTRY_SIZE: usize = 16 + 8;
    let mut event_buf = [0u8; 8 + crabefi_runtime_abi::MAX_CONFIGURATION_TABLES * ENTRY_SIZE];
    let mut count = 0usize;
    let mut off = 8usize;

    let system = crate::efi::get_system_table();
    if !system.is_null() {
        // SAFETY: the runtime image owns a bounded initialized configuration array.
        let (tables, table_count) = unsafe {
            (
                (*system).configuration_table,
                (*system).number_of_table_entries,
            )
        };
        if !tables.is_null() {
            let bounded_count = bounded_configuration_table_count(table_count);
            if bounded_count != table_count {
                log::warn!(
                    "Clamping impossible configuration table count {} to {}",
                    table_count,
                    bounded_count
                );
            }
            for index in 0..bounded_count {
                // SAFETY: the count is clamped to the image-owned fixed array.
                let table = unsafe { &*tables.add(index) };
                if table.vendor_table.is_null() || off + ENTRY_SIZE > event_buf.len() {
                    continue;
                }
                event_buf[off..off + 16].copy_from_slice(table.vendor_guid.as_bytes());
                off += 16;
                event_buf[off..off + 8].copy_from_slice(&(table.vendor_table as u64).to_le_bytes());
                off += 8;
                count += 1;
            }
        }
    }

    if count == 0 {
        return;
    }

    event_buf[..8].copy_from_slice(&(count as u64).to_le_bytes());
    measure_event_all(
        1,
        EV_EFI_HANDOFF_TABLES,
        &event_buf[..off],
        &event_buf[..off],
        "EFI handoff tables",
    );
}

pub fn measure_separator_all(pcr_index: u32) {
    let separator_data = 0u32.to_le_bytes();
    measure_event_all(
        pcr_index,
        EV_SEPARATOR,
        &separator_data,
        &separator_data,
        "separator",
    );
}

pub fn measure_all_separators_all() {
    for pcr in 0..7 {
        measure_separator_all(pcr);
    }
}

pub fn measure_action_all(pcr_index: u32, action: &str) {
    measure_event_all(
        pcr_index,
        EV_EFI_ACTION,
        action.as_bytes(),
        action.as_bytes(),
        action,
    );
}

pub fn measure_s_crtm_version_all(version: &str) {
    let mut utf16_buf = [0u8; 512];
    let mut off = 0;
    for ch in version.encode_utf16() {
        if off + 2 > utf16_buf.len() {
            break;
        }
        utf16_buf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        off += 2;
    }
    if off + 2 <= utf16_buf.len() {
        utf16_buf[off..off + 2].copy_from_slice(&0u16.to_le_bytes());
        off += 2;
    }

    measure_event_all(
        0,
        EV_S_CRTM_VERSION,
        &utf16_buf[..off],
        &utf16_buf[..off],
        "S-CRTM version",
    );
    log::info!("Measured S-CRTM version into PCR 0: \"{}\"", version);
}

pub fn precompute_pe_image_digests_all(
    pe_data: &[u8],
) -> Result<Option<(usize, [TaggedDigest; 5])>, TcgError> {
    let mut first_error = None;
    let mut out = [TaggedDigest::zeroed(0); 5];
    let mut out_count = 0;

    if let Some(result) = crate::efi::protocols::tcg2::precompute_pe_image_digests(pe_data) {
        match result {
            Ok((count, digests)) => merge_digests(&mut out, &mut out_count, &digests[..count]),
            Err(e) => {
                first_error.get_or_insert(e);
                log::warn!("TCG2 PE image digest precompute failed: {:?}", e);
            }
        }
    }

    if let Some(result) = crate::efi::protocols::tcg::precompute_pe_image_digests(pe_data) {
        match result {
            Ok((count, digests)) => merge_digests(&mut out, &mut out_count, &digests[..count]),
            Err(e) => {
                first_error.get_or_insert(e);
                log::warn!("TCG PE image digest precompute failed: {:?}", e);
            }
        }
    }

    if let Some(e) = first_error {
        Err(e)
    } else if out_count == 0 {
        Ok(None)
    } else {
        Ok(Some((out_count, out)))
    }
}

fn merge_digests(out: &mut [TaggedDigest; 5], out_count: &mut usize, digests: &[TaggedDigest]) {
    for digest in digests {
        if out[..*out_count]
            .iter()
            .any(|existing| existing.algorithm == digest.algorithm)
        {
            continue;
        }
        if *out_count >= out.len() {
            break;
        }
        out[*out_count] = *digest;
        *out_count += 1;
    }
}

pub fn measure_pe_image_digests_all(
    pcr_index: u32,
    event_type: u32,
    digests: &[TaggedDigest],
    event_data: &[u8],
) -> Result<(), TcgError> {
    let mut first_error = None;

    if let Some(result) = crate::efi::protocols::tcg2::measure_pe_image_digests_event(
        pcr_index, event_type, digests, event_data,
    ) && let Err(e) = result
    {
        first_error.get_or_insert(e);
        log::warn!("TCG2 PE image measurement failed: {:?}", e);
    }

    if let Some(result) = crate::efi::protocols::tcg::measure_pe_image_digests_event(
        pcr_index, event_type, digests, event_data,
    ) && let Err(e) = result
    {
        first_error.get_or_insert(e);
        log::warn!("TCG PE image measurement failed: {:?}", e);
    }

    match first_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

pub const EV_S_CRTM_VERSION: u32 = 0x0000_0008;
