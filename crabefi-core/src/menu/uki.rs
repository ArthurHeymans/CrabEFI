use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::bls::OsRelease;
use crate::bls::entry::MAX_METADATA_LEN;
use crate::fs::boot::BootFilesystem;
use crate::pe::{self, SUBSYSTEM_EFI_APPLICATION};

const UKI_DIR: &str = "EFI/Linux";

const MAX_PE_HEADER_READ: usize = 8 * 1024;

const MAX_SECTION_READ: usize = 4 * 1024;

#[derive(Debug, Clone)]
pub(super) struct UkiEntry {
    pub filename: String,
    pub id: String,
    pub title: String,
    pub version: String,
    pub sort_key: String,
    pub efi_path: String,
}

pub(super) fn discover_ukis(fs: &mut dyn BootFilesystem) -> Vec<UkiEntry> {
    let Ok(files) = fs.list_files(UKI_DIR, ".efi") else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for filename in files.iter() {
        if filename.starts_with('.') {
            continue;
        }
        let fs_path = format!("{UKI_DIR}/{filename}");
        let Some(entry) = inspect_uki(fs, &fs_path, filename) else {
            continue;
        };
        if entries.try_reserve(1).is_err() {
            log::error!("UKI: out of heap; stopping discovery at {}", fs_path);
            break;
        }
        entries.push(entry);
    }
    entries
}

fn inspect_uki(fs: &mut dyn BootFilesystem, fs_path: &str, filename: &str) -> Option<UkiEntry> {
    let file_size = fs.file_size(fs_path).ok()?;
    if file_size < 64 {
        return None;
    }

    let header_len = usize::try_from(file_size.min(MAX_PE_HEADER_READ as u64)).ok()?;
    let mut header_buf = crabefi_boot::bounded::alloc_zeroed(header_len)?;
    let read = fs.read_file_at(fs_path, 0, &mut header_buf).ok()?;
    let headers = pe::parse_headers(header_buf.get(..read)?).ok()?;

    if !headers.is_native_machine() || headers.subsystem() != SUBSYSTEM_EFI_APPLICATION {
        log::debug!(
            "Skipping non-native/non-EFI UKI {} (machine={:#x}, subsystem={})",
            fs_path,
            headers.machine,
            headers.subsystem()
        );
        return None;
    }

    if headers.section_raw_range(".linux").is_none() {
        log::debug!("Skipping EFI binary without .linux section: {}", fs_path);
        return None;
    }
    let osrel_text = read_text_section(fs, fs_path, file_size, &headers, ".osrel")?;
    let osrel = OsRelease::parse(&osrel_text);
    let uname = read_text_section(fs, fs_path, file_size, &headers, ".uname")
        .map(|s| {
            let mut out = String::new();
            crabefi_boot::bounded::set_truncated(&mut out, s.trim_ascii(), MAX_METADATA_LEN);
            out
        })
        .unwrap_or_default();

    let id = strip_efi_suffix(filename);
    let version = osrel
        .version()
        .map(|v| {
            let mut out = String::new();
            crabefi_boot::bounded::set_truncated(&mut out, v, MAX_METADATA_LEN);
            out
        })
        .unwrap_or(uname);

    let mut title = String::new();
    match osrel.display_title() {
        Some(base) if !version.is_empty() && !base.contains(&version) => {
            crabefi_boot::bounded::set_truncated(
                &mut title,
                &format!("{base} ({version})"),
                MAX_METADATA_LEN,
            );
        }
        Some(base) => {
            crabefi_boot::bounded::set_truncated(&mut title, base, MAX_METADATA_LEN);
        }
        None => {
            crabefi_boot::bounded::set_truncated(&mut title, id, MAX_METADATA_LEN);
        }
    }

    let mut bounded_filename = String::new();
    crabefi_boot::bounded::set_truncated(&mut bounded_filename, filename, MAX_METADATA_LEN);
    let mut bounded_id = String::new();
    crabefi_boot::bounded::set_truncated(&mut bounded_id, id, MAX_METADATA_LEN);
    let mut bounded_sort_key = String::new();
    crabefi_boot::bounded::set_truncated(&mut bounded_sort_key, osrel.sort_key(), MAX_METADATA_LEN);

    Some(UkiEntry {
        filename: bounded_filename,
        id: bounded_id,
        title,
        version,
        sort_key: bounded_sort_key,
        efi_path: format!("EFI\\Linux\\{filename}"),
    })
}

fn strip_efi_suffix(filename: &str) -> &str {
    let bytes = filename.as_bytes();
    if let Some(prefix_len) = bytes.len().checked_sub(4)
        && bytes
            .get(prefix_len..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(b".efi"))
        && let Some(stem) = filename.get(..prefix_len)
    {
        return stem;
    }
    filename
}

fn read_text_section(
    fs: &mut dyn BootFilesystem,
    fs_path: &str,
    file_size: u64,
    headers: &pe::PeHeaders<'_>,
    name: &str,
) -> Option<String> {
    let (offset, len) = headers.section_raw_range(name)?;
    let end = offset.checked_add(len as u64)?;
    if end > file_size {
        return None;
    }
    let to_read = len.min(MAX_SECTION_READ);
    let mut buf = crabefi_boot::bounded::alloc_zeroed(to_read)?;
    let read = fs.read_file_at(fs_path, offset, &mut buf).ok()?;
    let trimmed = buf.get(..read)?.split(|&b| b == 0).next().unwrap_or(&[]);
    core::str::from_utf8(trimmed).ok().map(String::from)
}
