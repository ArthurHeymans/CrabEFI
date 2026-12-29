//! Capsule files on a real FAT32 ESP. ab-update-test covers what the firmware
//! makes of them.

use core::cell::Cell;
use std::io::Write;
use std::process::{Command, Stdio};
use std::{format, vec};

use zerocopy::{IntoBytes, little_endian::U32};

use super::*;
use crate::boot_policy::{BootPolicy, ExternalBoot};
use crate::drivers::block::{BlockDevice, BlockDeviceInfo, BlockError};
use crate::drivers::storage;
use crate::efi::allocator::with_host_pages;
use crate::efi::capsule::disk::{
    CAPSULE_FILE_DIRECTORY, CapsuleFile, MAX_CAPSULE_FILE_SIZE, MAX_CAPSULE_FILES, MAX_ESPS,
    MAX_READS,
};
use crate::efi::capsule::process_pending_capsules;
use crate::fs::fat::FatFilesystem;
use crate::platform::{CapsuleDelivery, CapsuleFileTrigger};
use crate::platform::{FirmwareInfo, FirmwareSlots, FmapRegion, StorageError};

const RELEASE_6: &[u8] = include_bytes!("testdata/release-6.cap");
/// The same signed payload in another envelope.
const RELEASE_6B: &[u8] = include_bytes!("testdata/release-6b.cap");
/// Release 6 with its one item listed twice.
const REPEATED: &[u8] = include_bytes!("testdata/repeated.cap");
const SIGNER: &[u8] = include_bytes!("testdata/signer.der");

const SECTOR: usize = 512;
const ESP_START: usize = 2048;
/// `mkfs.fat -R`: the sectors before the FAT.
const RESERVED: usize = 32;
const FILE: &str = "EFI\\UpdateCapsule\\fw.cap";

std::thread_local! {
    /// Writes to any medium until the power fails.
    static WRITES_LEFT: Cell<usize> = const { Cell::new(usize::MAX) };
}

/// Count one write. `false` once the power is gone: nothing changes any more.
fn powered() -> bool {
    let left = WRITES_LEFT.get();
    WRITES_LEFT.set(left.saturating_sub(1));
    left > 0
}

struct Disk {
    image: Vec<u8>,
    removable: bool,
    drops_writes: bool,
    reads: u32,
}

impl BlockDevice for Disk {
    fn info(&self) -> BlockDeviceInfo {
        BlockDeviceInfo {
            num_blocks: (self.image.len() / SECTOR) as u64,
            block_size: u32::try_from(SECTOR).unwrap(),
            media_id: 0,
            removable: self.removable,
            read_only: false,
        }
    }

    fn read_blocks(&mut self, lba: u64, count: u32, out: &mut [u8]) -> Result<(), BlockError> {
        self.validate_read(lba, count, out)?;
        self.reads += 1;
        let bytes = count as usize * SECTOR;
        let start = usize::try_from(lba).unwrap() * SECTOR;
        out[..bytes].copy_from_slice(&self.image[start..][..bytes]);
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, count: u32, data: &[u8]) -> Result<(), BlockError> {
        if powered() && !self.drops_writes {
            let bytes = count as usize * SECTOR;
            let start = usize::try_from(lba).unwrap() * SECTOR;
            self.image[start..][..bytes].copy_from_slice(&data[..bytes]);
        }
        Ok(())
    }
}

/// A GPT disk with `esps` ESPs from sfdisk. mkfs.fat formats the first.
fn disk(esps: usize) -> Disk {
    let file = tempfile();
    file.1.set_len(40 << 20).unwrap();
    let mut sfdisk = Command::new("sfdisk")
        .arg(&file.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("sfdisk (util-linux) makes the test disk");
    let size = if esps == 1 { "" } else { "size=1MiB, " };
    let table = format!("label: gpt\n{}", format!("{size}type=uefi\n").repeat(esps));
    let mut stdin = sfdisk.stdin.take().unwrap();
    stdin.write_all(table.as_bytes()).unwrap();
    drop(stdin);
    assert!(sfdisk.wait().unwrap().success());
    let mkfs = Command::new("mkfs.fat")
        .args(["-F32", "-s1", &format!("-R{RESERVED}")])
        .arg(format!("--offset={ESP_START}"))
        .arg(&file.0)
        .arg(format!("{}", 36 << 10))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("mkfs.fat (dosfstools) makes the test ESP");
    assert!(mkfs.success());
    let image = std::fs::read(&file.0).unwrap();
    std::fs::remove_file(&file.0).unwrap();
    Disk {
        image,
        removable: false,
        drops_writes: false,
        reads: 0,
    }
}

fn tempfile() -> (std::path::PathBuf, std::fs::File) {
    static NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    let number = NEXT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let name = format!("crabefi-esp-{}-{number}", std::process::id());
    let path = std::env::temp_dir().join(name);
    let file = std::fs::File::create(&path).unwrap();
    (path, file)
}

impl Disk {
    fn copy(&self) -> Self {
        Self {
            image: self.image.clone(),
            reads: 0,
            ..*self
        }
    }

    fn esp(&mut self) -> FatFilesystem<'_> {
        FatFilesystem::new(self, ESP_START as u64).unwrap()
    }

    fn put(&mut self, path: &str, data: &[u8]) {
        let mut esp = self.esp();
        for directory in ["EFI", CAPSULE_FILE_DIRECTORY] {
            if esp.find_file(directory).is_err() {
                esp.create(directory, true).unwrap();
            }
        }
        esp.create(path, false).unwrap();
        esp.write_path(path, 0, data).unwrap();
        esp.flush().unwrap();
    }

    /// Change the size in the directory entry of `path`.
    fn claim_size(&mut self, path: &str, size: u32) {
        let entry = self.esp().find_file(path).unwrap();
        let record = self.image.windows(32).position(|w| w == entry.as_bytes());
        let end = record.unwrap() + entry.as_bytes().len();
        let size = U32::new(size);
        self.image[end - size.as_bytes().len()..end].copy_from_slice(size.as_bytes());
    }

    /// Link the first cluster of `path` to itself.
    fn loop_chain(&mut self, path: &str) {
        let first = self.esp().find_file(path).unwrap().first_cluster();
        let link = U32::new(first);
        let at = (ESP_START + RESERVED) * SECTOR + first as usize * link.as_bytes().len();
        self.image[at..at + link.as_bytes().len()].copy_from_slice(link.as_bytes());
    }
}

/// Run `f` with `disks` as the disks of the platform.
fn with_disks<R>(disks: &mut [Disk], external_boot: ExternalBoot, f: impl FnOnce() -> R) -> R {
    let mut disks: Vec<&mut dyn BlockDevice> = disks.iter_mut().map(|disk| disk as _).collect();
    struct Registered;
    impl Drop for Registered {
        fn drop(&mut self) {
            // SAFETY: registers no disk.
            unsafe { storage::register_platform_block_devices(&mut []) };
        }
    }
    with_host_pages(|| {
        let _registered = Registered;
        // SAFETY: the disks outlive the registration, which ends in this
        // closure. Only the holder of the host pages registers disks.
        unsafe { storage::register_platform_block_devices(&mut disks) };
        boot_policy::configure(BootPolicy {
            external_boot,
            ..BootPolicy::default()
        });
        f()
    })
}

fn find(disks: &mut [Disk], external_boot: ExternalBoot) -> Option<Vec<CapsuleFile>> {
    with_disks(disks, external_boot, || {
        disk::find_capsule_files(&ReadBudget::default(), may_start_update)
    })
}

/// Whether the firmware would delete the first file.
fn deletable(disks: &mut [Disk]) -> bool {
    let files = find(disks, ExternalBoot::Allow).unwrap();
    with_disks(disks, ExternalBoot::Allow, || {
        files[0].is_deletable(&ReadBudget::default())
    })
}

fn count(disks: &mut [Disk]) -> Option<usize> {
    find(disks, ExternalBoot::Allow).map(|files| files.len())
}

#[test]
#[cfg_attr(miri, ignore = "runs mkfs.fat")]
fn an_external_disk_counts_only_where_it_may_boot_automatically() {
    let mut disks = [disk(1), disk(1)];
    disks[1].removable = true;
    for disk in &mut disks {
        disk.put(FILE, RELEASE_6);
    }
    for (policy, files) in [
        (ExternalBoot::Allow, 2),
        (ExternalBoot::MenuOnly, 1),
        (ExternalBoot::Deny, 1),
    ] {
        assert_eq!(find(&mut disks, policy).unwrap().len(), files, "{policy:?}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "runs mkfs.fat")]
fn too_many_files_esps_or_bytes_are_not_read() {
    let mut disks = [disk(1)];
    for number in 0..MAX_CAPSULE_FILES {
        disks[0].put(&format!("{CAPSULE_FILE_DIRECTORY}\\{number}"), SIGNER);
    }
    assert_eq!(count(&mut disks), Some(MAX_CAPSULE_FILES));
    disks[0].put(FILE, RELEASE_6);
    assert_eq!(count(&mut disks), None);

    assert_eq!(count(&mut [disk(MAX_ESPS + 1)]), None);

    // A file that is empty or too large does not keep the others from use.
    let mut disks = [disk(1)];
    disks[0].put(FILE, RELEASE_6);
    let others = [1, 2, 3].map(|number| format!("{CAPSULE_FILE_DIRECTORY}\\{number}"));
    for (path, size) in others.iter().zip([0, MAX_CAPSULE_FILE_SIZE + 1, u32::MAX]) {
        disks[0].put(path, SIGNER);
        disks[0].claim_size(path, size);
    }
    assert_eq!(count(&mut disks), Some(1));
    for path in &others {
        disks[0].claim_size(path, MAX_CAPSULE_FILE_SIZE);
    }
    assert_eq!(count(&mut disks), None);
}

#[test]
#[cfg_attr(miri, ignore = "runs mkfs.fat")]
fn a_looping_file_or_directory_does_not_keep_the_boot_busy() {
    let mut disks = [disk(1)];
    disks[0].put(FILE, RELEASE_6);
    disks[0].loop_chain(FILE);
    assert!(!deletable(&mut disks), "a delete would follow the loop");

    // Deleted names fill the first cluster, so the directory has no end.
    let mut disks = [disk(1)];
    let names = [1, 2, 3, 4, 5, 6]
        .map(|number| format!("{CAPSULE_FILE_DIRECTORY}\\a long name to fill it {number}"));
    for name in &names {
        disks[0].put(name, SIGNER);
    }
    let mut esp = disks[0].esp();
    for name in &names {
        esp.delete_path(name).unwrap();
    }
    esp.flush().unwrap();
    disks[0].loop_chain(CAPSULE_FILE_DIRECTORY);
    // The walk ends at the largest directory FAT allows, 4096 of its clusters.
    assert_eq!(count(&mut disks), Some(0));
    // With more of them it ends at the limit for all reads.
    let mut disks = [0; 3].map(|_| disks[0].copy());
    assert_eq!(count(&mut disks), None);
    // The partition tables come on top.
    let reads = disks.iter().map(|disk| disk.reads).sum::<u32>();
    assert!((MAX_READS..MAX_READS + 1024).contains(&reads), "{reads}");
}

/// FAT forbids `\` in a name, but nothing stops a crafted ESP.
#[test]
#[cfg_attr(miri, ignore = "runs mkfs.fat")]
fn a_name_cannot_lead_out_of_the_capsule_directory() {
    let mut disks = [disk(1)];
    disks[0].put("EFI\\outside.cap", RELEASE_6);
    disks[0].put("EFI\\UpdateCapsule\\..+outside.cap", SIGNER);
    // The start of the long name, in one piece in its directory entry.
    let units =
        |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let (from, to) = (units("..+ou"), units("..\\ou"));
    let image = &mut disks[0].image;
    let at = image.windows(from.len()).position(|w| w == from).unwrap();
    image[at..][..to.len()].copy_from_slice(&to);
    assert!(!deletable(&mut disks), "a delete would follow the name");
}

/// The inactive slot. QEMU cannot cut the power at a chosen write to it.
struct Flash {
    info: FirmwareInfo,
    has_slots: bool,
    inactive: Vec<u8>,
    activations: usize,
}

impl Flash {
    fn new(has_slots: bool) -> Self {
        Self {
            info: FirmwareInfo {
                guid: RELEASE_GUID,
                version: 5,
                lowest_supported_version: 5,
                fw_size: u32::try_from(SLOT_SIZE).unwrap(),
            },
            has_slots,
            inactive: vec![0xff; SLOT_SIZE],
            activations: 0,
        }
    }

    fn boot(&mut self, disks: &mut [Disk]) {
        with_disks(disks, ExternalBoot::Allow, || {
            let trigger = CapsuleFileTrigger::FilePresent;
            process_pending_capsules(self, CapsuleDelivery::DiskOnly, trigger)
        });
    }
}

const SLOT_SIZE: usize = 4096;

fn region(name: &str, offset: usize) -> FmapRegion {
    FmapRegion {
        name: name.try_into().unwrap(),
        offset: u32::try_from(offset).unwrap(),
        size: u32::try_from(SLOT_SIZE).unwrap(),
    }
}

impl CapsuleBackend for Flash {
    fn lock_firmware(&mut self) -> Result<(), StorageError> {
        Ok(())
    }
    fn firmware_info(&self) -> Option<&FirmwareInfo> {
        Some(&self.info)
    }
    fn capsule_trust_store(&self) -> &[&[u8]] {
        &[SIGNER]
    }
    fn platform_owns_trial(&self) -> bool {
        true
    }
    fn fmap_regions(&mut self) -> &[FmapRegion] {
        static REGIONS: std::sync::OnceLock<[FmapRegion; 1]> = std::sync::OnceLock::new();
        REGIONS.get_or_init(|| [region("RW_SLOT", SLOT_SIZE)])
    }
    fn firmware_slots(&mut self) -> Option<FirmwareSlots> {
        self.has_slots.then(|| FirmwareSlots {
            running: region("RUNNING", 0),
            inactive: region("RW_SLOT", SLOT_SIZE),
        })
    }
    fn write_firmware_region(
        &mut self,
        name: &str,
        _: u32,
        data: &[u8],
    ) -> Result<(), StorageError> {
        assert_eq!(name, "RW_SLOT");
        if powered() {
            self.inactive.fill(0xff);
        }
        if powered() {
            self.inactive.copy_from_slice(data);
        }
        Ok(())
    }
    fn read_firmware_region(
        &mut self,
        _: &str,
        offset: u32,
        buffer: &mut [u8],
    ) -> Result<(), StorageError> {
        buffer.copy_from_slice(&self.inactive[offset as usize..][..buffer.len()]);
        Ok(())
    }
    fn activate_slot(&mut self, _: &FmapRegion) -> Result<(), StorageError> {
        assert!(self.inactive.starts_with(b"release 6"));
        self.activations += usize::from(powered());
        Ok(())
    }
}

/// As a worn-out SD card does.
#[test]
#[cfg_attr(miri, ignore = "runs mkfs.fat")]
fn nothing_installs_from_a_medium_that_drops_writes() {
    let mut disks = [disk(1)];
    disks[0].put(FILE, RELEASE_6);
    disks[0].drops_writes = true;
    let mut flash = Flash::new(true);
    flash.boot(&mut disks);
    assert_eq!(flash.inactive, [0xff; SLOT_SIZE]);
}

#[test]
fn a_capsule_that_repeats_its_item_is_refused() {
    for has_slots in [false, true] {
        let mut flash = Flash::new(has_slots);
        assert!(apply::check_capsule(REPEATED, &mut flash).is_err());
        let result = apply::apply_capsule(REPEATED, &mut flash);
        assert_eq!(result.status, CapsuleResultStatus::ErrorInvalidImage);
        assert_eq!(flash.inactive, [0xff; SLOT_SIZE]);
    }
}

#[test]
fn a_lost_flash_write_fails_the_update() {
    for (writes, expected) in [
        (usize::MAX, CapsuleResultStatus::Success),
        (1, CapsuleResultStatus::ErrorFlashWriteFailed),
    ] {
        let mut flash = Flash::new(false);
        WRITES_LEFT.set(writes);
        let result = apply::apply_capsule(RELEASE_6, &mut flash);
        WRITES_LEFT.set(usize::MAX);
        assert_eq!(result.status, expected);
    }
}

/// Without slots the write would destroy the running firmware.
#[test]
#[cfg_attr(miri, ignore = "runs mkfs.fat")]
fn without_slots_a_file_waits_and_a_check_writes_nothing() {
    let mut disks = [disk(1)];
    disks[0].put(FILE, RELEASE_6);
    let mut flash = Flash::new(false);
    flash.boot(&mut disks);
    assert_eq!(count(&mut disks), Some(1));
    assert!(apply::check_capsule(RELEASE_6, &mut flash).is_ok());
    assert_eq!(flash.inactive, [0xff; SLOT_SIZE]);
}

/// Release 6 hangs, so release 5 runs again after the trial.
#[test]
#[cfg_attr(miri, ignore = "runs mkfs.fat")]
fn a_power_cut_at_any_write_never_repeats_an_install() {
    let mut fresh = [disk(1), disk(1)];
    fresh[0].put(FILE, RELEASE_6);
    fresh[1].put(FILE, RELEASE_6B);
    for cut in 0.. {
        let mut disks = fresh.each_ref().map(Disk::copy);
        let mut flash = Flash::new(true);
        WRITES_LEFT.set(cut);
        flash.boot(&mut disks);
        let complete = WRITES_LEFT.replace(usize::MAX) > 0;
        // The first may still install, the second follows the rollback.
        flash.boot(&mut disks);
        flash.boot(&mut disks);
        assert!(flash.activations <= 1, "cut after {cut} writes");
        if complete {
            assert_eq!(flash.activations, 1);
            assert_eq!(count(&mut disks), Some(0));
            // Both files, the erase, the image and the activation.
            assert!(cut >= 5, "only {cut} writes");
            break;
        }
    }
}

/// `--guid` of testdata/gen.sh in EFI byte order.
const RELEASE_GUID: [u8; 16] = *r_efi::efi::Guid::from_fields(
    0x0011_2233,
    0x4455,
    0x6677,
    0x88,
    0x99,
    &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
)
.as_bytes();
