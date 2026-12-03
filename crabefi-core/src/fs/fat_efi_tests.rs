#[path = "../../../crabefi-boot/src/fs/fat_test_disk.rs"]
mod disk;

use alloc::vec::Vec;
use disk::{DATA_CLUSTERS, LAYOUTS, PARTITION_START, RamDisk, format};

use crate::drivers::block::{BlockDevice, BlockDeviceInfo, BlockError};
use crate::drivers::storage::{self, StorageId};
use crate::efi::protocols::simple_file_system;
use crate::fs::fat::{FatError, FatFilesystem};
use r_efi::efi::Status;
use r_efi::protocols::file as ef;

fn mount() -> *mut ef::Protocol {
    mount_disk(format(LAYOUTS[0]))
}
fn mount_disk(disk: impl BlockDevice + 'static) -> *mut ef::Protocol {
    let disk = alloc::boxed::Box::leak(alloc::boxed::Box::new(disk));
    unsafe {
        storage::register_platform_block_devices(&mut [disk]);
    }
    let sfs = simple_file_system::init(StorageId::Platform { index: 0 }, PARTITION_START);
    assert!(!sfs.is_null());
    let mut root = core::ptr::null_mut();
    assert_eq!(
        unsafe { ((*sfs).open_volume)(sfs, &mut root) },
        Status::SUCCESS
    );
    root
}
fn open(root: *mut ef::Protocol, name: &str, create: bool) -> *mut ef::Protocol {
    open_with_attributes(root, name, create, 0)
}
fn open_with_attributes(
    root: *mut ef::Protocol,
    name: &str,
    create: bool,
    attributes: u64,
) -> *mut ef::Protocol {
    let mut name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut handle = core::ptr::null_mut();
    let mode = ef::MODE_READ | ef::MODE_WRITE | if create { ef::MODE_CREATE } else { 0 };
    assert_eq!(
        unsafe { ((*root).open)(root, &mut handle, name.as_mut_ptr(), mode, attributes) },
        Status::SUCCESS
    );
    handle
}
fn write(handle: *mut ef::Protocol, input: &[u8]) {
    let mut len = input.len();
    assert_eq!(
        unsafe { ((*handle).write)(handle, &mut len, input.as_ptr().cast_mut().cast()) },
        Status::SUCCESS
    );
}
fn seek(handle: *mut ef::Protocol, offset: u64) {
    assert_eq!(
        unsafe { ((*handle).set_position)(handle, offset) },
        Status::SUCCESS
    );
}
fn read_byte(handle: *mut ef::Protocol) -> (usize, u8) {
    let mut out = [0];
    let mut len = 1;
    assert_eq!(
        unsafe { ((*handle).read)(handle, &mut len, out.as_mut_ptr().cast()) },
        Status::SUCCESS
    );
    (len, out[0])
}
fn truncate(handle: *mut ef::Protocol, size: u64) {
    let mut info: ef::Info = unsafe { core::mem::zeroed() };
    info.file_size = size;
    let mut guid = ef::INFO_ID;
    assert_eq!(
        unsafe {
            ((*handle).set_info)(
                handle,
                &mut guid,
                core::mem::size_of::<ef::Info>(),
                (&mut info as *mut ef::Info).cast(),
            )
        },
        Status::SUCCESS
    );
}
/// A short open, write, read and close sequence through published
/// EFI_FILE_PROTOCOL pointers, for Miri. The full suite below takes too long
/// under Miri; ordinary runs cover these scenarios there, so this is ignored.
#[test]
#[cfg_attr(
    not(miri),
    ignore = "covered by efi_file_identity_metadata_and_durability"
)]
fn protocol_round_trip_under_miri() {
    truncate_regrow_invalidates_read_hint();
    two_handles_observe_the_same_file_size_and_cluster();
    handle_reborrowed_mutably_survives_pool_growth();
}

/// Callers such as uefi-rs turn a returned handle into `&mut`. That reborrow
/// must stay valid, and calls through it must work, after later opens grow the
/// handle pool. Under Miri this checks the handle's write provenance.
fn handle_reborrowed_mutably_survives_pool_growth() {
    let root = mount();
    let handle = open(root, "A.BIN", true);
    // SAFETY: the firmware keeps published protocols alive and in place.
    let protocol: &mut ef::Protocol = unsafe { &mut *handle };
    let handle: *mut ef::Protocol = protocol;
    write(handle, &[0x5a]);
    let aliases: Vec<_> = (0..40).map(|_| open(root, "A.BIN", false)).collect();
    seek(handle, 0);
    assert_eq!(read_byte(handle), (1, 0x5a));
    for alias in aliases {
        assert_eq!(unsafe { ((*alias).close)(alias) }, Status::SUCCESS);
    }
    assert_eq!(unsafe { ((*handle).close)(handle) }, Status::SUCCESS);
}

// These scenarios share the firmware's single-volume globals. Run them in one
// host test rather than racing registrations on parallel harness threads.
#[test]
fn efi_file_identity_metadata_and_durability() {
    truncate_regrow_invalidates_read_hint();
    two_handles_observe_the_same_file_size_and_cluster();
    deleted_handle_does_not_write_to_a_replacement_at_the_same_path();
    close_after_a_write_flushes_the_device_cache();
    delete_last_handle_finalizes_the_volume();
    failed_delete_finalization_closes_and_invalidates_handles();
    clean_read_only_close_does_not_require_flush_support();
    existing_read_only_file_cannot_be_overwritten();
    creation_preserves_attributes_and_utf16_names();
    filesystem_info_uses_the_flexible_label_offset();
    volume_label_rejects_changed_media();
    opens_are_relative_to_the_source_location_not_its_access_mode();
    allocator_failures_do_not_create_a_file();
    // After the allocator sweep, which needs the pool at a slab boundary.
    handle_reborrowed_mutably_survives_pool_growth();
    many_aliases_keep_identity_and_cursors_across_pool_growth();
    many_distinct_files_keep_metadata_across_pool_growth();
    exhausted_handle_pool_does_not_create_a_file();
}

fn volume_label_rejects_changed_media() {
    struct ChangingMediaDisk {
        disk: RamDisk,
        media_id: alloc::rc::Rc<core::cell::Cell<u32>>,
    }
    impl BlockDevice for ChangingMediaDisk {
        fn info(&self) -> BlockDeviceInfo {
            BlockDeviceInfo {
                media_id: self.media_id.get(),
                removable: true,
                read_only: true,
                ..self.disk.info()
            }
        }
        fn read_blocks(&mut self, lba: u64, count: u32, out: &mut [u8]) -> Result<(), BlockError> {
            self.disk.read_blocks(lba, count, out)
        }
    }

    let media_id = alloc::rc::Rc::new(core::cell::Cell::new(1));
    let root = mount_disk(ChangingMediaDisk {
        disk: format(LAYOUTS[0]),
        media_id: media_id.clone(),
    });
    let mut guid = ef::SYSTEM_VOLUME_LABEL_ID;
    let mut buffer = [0u16; 4];
    let mut size = core::mem::size_of_val(&buffer);
    assert_eq!(
        unsafe { ((*root).get_info)(root, &mut guid, &mut size, buffer.as_mut_ptr().cast()) },
        Status::SUCCESS
    );

    media_id.set(2);
    assert_eq!(
        unsafe { ((*root).get_info)(root, &mut guid, &mut size, buffer.as_mut_ptr().cast()) },
        Status::MEDIA_CHANGED
    );
    size = 0;
    assert_eq!(
        unsafe { ((*root).get_info)(root, &mut guid, &mut size, core::ptr::null_mut()) },
        Status::MEDIA_CHANGED
    );
    assert_eq!(unsafe { ((*root).close)(root) }, Status::MEDIA_CHANGED);
}

fn allocator_failures_do_not_create_a_file() {
    use crate::test_allocator::with_budget;

    let root = mount();
    let file = open(root, "A", true);
    write(file, &[0xaa, 0xbb]);
    seek(file, 1);
    let mut aliases = Vec::new();
    let mut name: Vec<_> = "A".encode_utf16().chain([0]).collect();
    let mut full = false;
    // Fill retained slots without allowing another slab. Reads by the RAM
    // disk fixture do not allocate, so only pool growth can hit this denial.
    for _ in 0..2048 {
        let mut handle = core::ptr::null_mut();
        let (status, attempts) = with_budget(0, || unsafe {
            ((*root).open)(
                root,
                &mut handle,
                name.as_mut_ptr(),
                ef::MODE_READ | ef::MODE_WRITE,
                0,
            )
        });
        if status == Status::OUT_OF_RESOURCES {
            assert_eq!(attempts, 1);
            full = true;
            break;
        }
        assert_eq!(status, Status::SUCCESS);
        assert_eq!(attempts, 0);
        aliases.push(handle);
    }
    assert!(full, "must reach a slab boundary before the payload budget");
    let mut name: Vec<_> = "NEW".encode_utf16().chain([0]).collect();
    for allowed in 0..3 {
        let sentinel = core::ptr::dangling_mut::<ef::Protocol>();
        let mut result = sentinel;
        let (status, attempts) = with_budget(allowed, || unsafe {
            ((*root).open)(
                root,
                &mut result,
                name.as_mut_ptr(),
                ef::MODE_READ | ef::MODE_WRITE | ef::MODE_CREATE,
                0,
            )
        });
        assert_eq!(status, Status::OUT_OF_RESOURCES);
        assert_eq!(attempts, allowed + 1);
        assert_eq!(result, sentinel);
    }
    // Earlier vtables, independent cursors and metadata survive every failure.
    assert_eq!(read_byte(file), (1, 0xbb));
    for alias in aliases.iter().copied() {
        assert_eq!(read_byte(alias), (1, 0xaa));
    }
    let released = aliases.pop().unwrap();
    assert_eq!(unsafe { ((*released).close)(released) }, Status::SUCCESS);
    let mut result = core::ptr::null_mut();
    let (status, attempts) = with_budget(0, || unsafe {
        ((*root).open)(root, &mut result, name.as_mut_ptr(), ef::MODE_READ, 0)
    });
    assert_eq!(
        status,
        Status::NOT_FOUND,
        "failed creation must not reach disk"
    );
    assert_eq!(
        attempts, 0,
        "a closed slot must remain reusable without heap"
    );
    let created = open(root, "NEW", true);
    // With the reused slot occupied, this retry must successfully grow.
    let grown = open(root, "A", false);
    assert_eq!(read_byte(grown), (1, 0xaa));
    for handle in aliases.into_iter().chain([file, created, grown, root]) {
        assert_eq!(unsafe { ((*handle).close)(handle) }, Status::SUCCESS);
    }
}

fn exhausted_handle_pool_does_not_create_a_file() {
    let root = mount();
    let mut aliases = Vec::from([open(root, "A", true)]);
    // Exhaust the actual fallible byte budget, not an obsolete fixed 32-slot
    // implementation detail. Keep the no-on-disk-creation-on-failure control.
    let mut exhausted = false;
    for _ in 0..2048 {
        let mut name: Vec<_> = "A".encode_utf16().chain([0]).collect();
        let mut handle = core::ptr::null_mut();
        let status = unsafe {
            ((*root).open)(
                root,
                &mut handle,
                name.as_mut_ptr(),
                ef::MODE_READ | ef::MODE_WRITE,
                0,
            )
        };
        if status == Status::OUT_OF_RESOURCES {
            exhausted = true;
            break;
        }
        assert_eq!(status, Status::SUCCESS);
        aliases.push(handle);
    }
    assert!(exhausted, "file-handle allocation must remain bounded");
    assert!(
        aliases.len() > 32,
        "available memory must service demand past the old slot limit"
    );
    let mut name: Vec<_> = "NEW".encode_utf16().chain([0]).collect();
    let mut result = core::ptr::null_mut();
    assert_eq!(
        unsafe {
            ((*root).open)(
                root,
                &mut result,
                name.as_mut_ptr(),
                ef::MODE_READ | ef::MODE_WRITE | ef::MODE_CREATE,
                0,
            )
        },
        Status::OUT_OF_RESOURCES
    );
    let released = aliases.pop().unwrap();
    assert_eq!(unsafe { ((*released).close)(released) }, Status::SUCCESS);
    assert_eq!(
        unsafe { ((*root).open)(root, &mut result, name.as_mut_ptr(), ef::MODE_READ, 0) },
        Status::NOT_FOUND
    );
    let created = open(root, "NEW", true);
    assert_eq!(unsafe { ((*created).close)(created) }, Status::SUCCESS);
    for alias in aliases {
        assert_eq!(unsafe { ((*alias).close)(alias) }, Status::SUCCESS);
    }
    assert_eq!(unsafe { ((*root).close)(root) }, Status::SUCCESS);
}

fn many_aliases_keep_identity_and_cursors_across_pool_growth() {
    let root = mount();
    let writer = open(root, "Long Name.bin", true);
    let initial: Vec<_> = (0..96u8).collect();
    write(writer, &initial);
    let mut aliases = Vec::new();
    for index in 0..96 {
        let alias = open(
            root,
            if index % 2 == 0 {
                "Long Name.bin"
            } else {
                "LONGNA~1.BIN"
            },
            false,
        );
        seek(alias, index as u64);
        aliases.push(alias);
    }
    // Actual vtable calls through every earlier pointer after later slabs grew.
    // Seek cursors stay independent while both FAT names share one record.
    for (index, alias) in aliases.iter().copied().enumerate() {
        assert_eq!(read_byte(alias), (1, index as u8));
    }
    seek(writer, 0);
    write(writer, &[0xdd]);
    // Growth/truncation metadata must propagate to aliases in older slabs,
    // not merely leave their pointers readable or expose shared sector bytes.
    seek(writer, initial.len() as u64);
    write(writer, &[0xee]);
    for alias in aliases.iter().copied() {
        seek(alias, initial.len() as u64);
        assert_eq!(read_byte(alias), (1, 0xee));
    }
    truncate(writer, 32);
    for alias in aliases.iter().copied() {
        seek(alias, 32);
        assert_eq!(read_byte(alias), (0, 0));
        seek(alias, 0);
        assert_eq!(read_byte(alias), (1, 0xdd));
    }
    assert_eq!(unsafe { ((*writer).close)(writer) }, Status::SUCCESS);
    for alias in aliases {
        assert_eq!(unsafe { ((*alias).close)(alias) }, Status::SUCCESS);
    }
    let reopened = open(root, "Long Name.bin", false);
    assert_eq!(read_byte(reopened), (1, 0xdd));
    assert_eq!(unsafe { ((*reopened).close)(reopened) }, Status::SUCCESS);
    assert_eq!(unsafe { ((*root).close)(root) }, Status::SUCCESS);
}

fn many_distinct_files_keep_metadata_across_pool_growth() {
    let root = mount();
    let mut files = Vec::new();
    // Exceed the storage retained by the preceding 96-alias scenario too.
    for index in 0..192 {
        let name = alloc::format!("F{index:03}.BIN");
        let file = open(root, &name, true);
        // Every live record has a different size and contents. Keep its cursor
        // on the last byte while later slabs and the node vector grow.
        let data = [index as u8; 192];
        write(file, &data[..=index]);
        seek(file, index as u64);
        files.push(file);
    }
    for (index, file) in files.into_iter().enumerate() {
        assert_eq!(read_byte(file), (1, index as u8));
        assert_eq!(read_byte(file), (0, 0));
        let name = alloc::format!("F{index:03}.BIN");
        let alias = open(root, &name, false);
        seek(alias, index as u64);
        assert_eq!(read_byte(alias), (1, index as u8));
        assert_eq!(read_byte(alias), (0, 0));
        assert_eq!(unsafe { ((*file).close)(file) }, Status::SUCCESS);
        assert_eq!(unsafe { ((*alias).close)(alias) }, Status::SUCCESS);
        let reopened = open(root, &name, false);
        seek(reopened, index as u64);
        assert_eq!(read_byte(reopened), (1, index as u8));
        assert_eq!(read_byte(reopened), (0, 0));
        assert_eq!(unsafe { ((*reopened).close)(reopened) }, Status::SUCCESS);
    }
    assert_eq!(unsafe { ((*root).close)(root) }, Status::SUCCESS);
}

fn truncate_regrow_invalidates_read_hint() {
    let root = mount();
    let a = open(root, "A.BIN", true);
    write(a, &[0xaa; 1500]);
    seek(a, 512);
    assert_eq!(read_byte(a), (1, 0xaa));
    truncate(a, 100);
    let mut byte = [0u8];
    let mut count = 1;
    assert_eq!(
        unsafe { ((*a).read)(a, &mut count, byte.as_mut_ptr().cast()) },
        Status::DEVICE_ERROR
    );
    assert_eq!(count, 0);
    let b = open(root, "B.BIN", true);
    write(b, &[0xbb; 512]);
    seek(a, 512);
    write(a, &[0xcc]);
    seek(a, 512);
    assert_eq!(read_byte(a), (1, 0xcc));
}
fn opens_are_relative_to_the_source_location_not_its_access_mode() {
    let root = mount();
    let directory = open_with_attributes(root, "DIR", true, ef::DIRECTORY);
    let mut info: ef::Info = unsafe { core::mem::zeroed() };
    info.attribute = ef::DIRECTORY | ef::READ_ONLY;
    let mut guid = ef::INFO_ID;
    assert_eq!(
        unsafe {
            ((*directory).set_info)(
                directory,
                &mut guid,
                core::mem::size_of::<ef::Info>(),
                (&mut info as *mut ef::Info).cast(),
            )
        },
        Status::SUCCESS
    );
    assert_eq!(unsafe { ((*directory).close)(directory) }, Status::SUCCESS);
    let mut name: Vec<_> = "DIR".encode_utf16().chain([0]).collect();
    let mut directory = core::ptr::null_mut();
    assert_eq!(
        unsafe { ((*root).open)(root, &mut directory, name.as_mut_ptr(), ef::MODE_READ, 0) },
        Status::SUCCESS
    );
    let file = open(directory, "A.BIN", true);
    // A regular-file source names its parent directory, not "DIR/A.BIN/B.BIN".
    let sibling = open(file, "B.BIN", true);
    write(sibling, &[0xaa]);
    let alias = open(root, "DIR/B.BIN", false);
    assert_eq!(read_byte(alias), (1, 0xaa));
}

fn two_handles_observe_the_same_file_size_and_cluster() {
    let root = mount();
    let a = open(root, "Long Name.bin", true);
    let b = open(root, "LONGNA~1.BIN", false);
    write(a, &[0xaa]);
    assert_eq!(read_byte(b), (1, 0xaa));
}
fn deleted_handle_does_not_write_to_a_replacement_at_the_same_path() {
    let root = mount();
    let a = open(root, "A.BIN", true);
    let b = open(root, "A.BIN", false);
    assert_eq!(unsafe { ((*a).delete)(a) }, Status::SUCCESS);
    let replacement = open(root, "A.BIN", true);
    write(replacement, &[0xbb]);
    let mut len = 1;
    let mut data = [0xcc];
    let status = unsafe { ((*b).write)(b, &mut len, data.as_mut_ptr().cast()) };
    assert_ne!(status, Status::SUCCESS);
    seek(replacement, 0);
    assert_eq!(read_byte(replacement), (1, 0xbb));
}

struct FlushDisk {
    disk: RamDisk,
    flushes: alloc::rc::Rc<core::cell::Cell<usize>>,
    fail_flush: alloc::rc::Rc<core::cell::Cell<Option<usize>>>,
}
impl BlockDevice for FlushDisk {
    fn info(&self) -> BlockDeviceInfo {
        self.disk.info()
    }
    fn read_blocks(&mut self, lba: u64, count: u32, out: &mut [u8]) -> Result<(), BlockError> {
        self.disk.read_blocks(lba, count, out)
    }
    fn write_blocks(&mut self, lba: u64, count: u32, input: &[u8]) -> Result<(), BlockError> {
        self.disk.write_blocks(lba, count, input)
    }
    fn flush(&mut self) -> Result<(), BlockError> {
        self.flushes.set(self.flushes.get() + 1);
        if self.fail_flush.get() == Some(self.flushes.get()) {
            Err(BlockError::DeviceError)
        } else {
            Ok(())
        }
    }
}
fn close_after_a_write_flushes_the_device_cache() {
    let flushes = alloc::rc::Rc::new(core::cell::Cell::new(0));
    let root = mount_disk(FlushDisk {
        disk: format(LAYOUTS[0]),
        flushes: flushes.clone(),
        fail_flush: Default::default(),
    });
    let a = open(root, "A.BIN", true);
    write(a, &[0xaa]);
    flushes.set(0);
    assert_eq!(unsafe { ((*a).close)(a) }, Status::SUCCESS);
    assert!(flushes.get() > 0);
}

fn delete_last_handle_finalizes_the_volume() {
    let root = mount();
    let file = open(root, "A", true);
    assert_eq!(unsafe { ((*root).close)(root) }, Status::SUCCESS);
    assert_eq!(unsafe { ((*file).delete)(file) }, Status::SUCCESS);
    storage::with_disk(StorageId::Platform { index: 0 }, |disk| {
        let mut fat = FatFilesystem::new(disk, PARTITION_START).unwrap();
        assert!(!fat.is_read_only());
        assert!(matches!(fat.open_file("A"), Err(FatError::NotFound)));
    })
    .unwrap();
}

fn failed_delete_finalization_closes_and_invalidates_handles() {
    // Empty short-name deletion has three durability barriers. Fail either
    // the initial finalization flush or the clean-bit flush, after unlinking.
    for nth in [4, 5] {
        let flushes = alloc::rc::Rc::new(core::cell::Cell::new(0));
        let fail_flush = alloc::rc::Rc::new(core::cell::Cell::new(None));
        let root = mount_disk(FlushDisk {
            disk: format(LAYOUTS[0]),
            flushes: flushes.clone(),
            fail_flush: fail_flush.clone(),
        });
        let file = open(root, "A", true);
        let alias = open(root, "A", false);
        assert_eq!(unsafe { ((*root).flush)(root) }, Status::SUCCESS);
        flushes.set(0);
        fail_flush.set(Some(nth));
        assert_eq!(
            unsafe { ((*file).delete)(file) },
            Status::WARN_DELETE_FAILURE
        );
        let mut position = 0;
        assert_eq!(
            unsafe { ((*file).get_position)(file, &mut position) },
            Status::INVALID_PARAMETER
        );
        let mut count = 1;
        assert_eq!(
            unsafe { ((*alias).write)(alias, &mut count, [0xaa].as_mut_ptr().cast()) },
            Status::DEVICE_ERROR
        );
        assert_eq!(count, 0);
        fail_flush.set(None);
        storage::with_disk(StorageId::Platform { index: 0 }, |disk| {
            assert!(
                FatFilesystem::new(disk, PARTITION_START)
                    .unwrap()
                    .is_read_only()
            );
        })
        .unwrap();
    }
}

struct ReadOnlyNoFlush(RamDisk);
impl BlockDevice for ReadOnlyNoFlush {
    fn info(&self) -> BlockDeviceInfo {
        BlockDeviceInfo {
            read_only: true,
            ..self.0.info()
        }
    }
    fn read_blocks(&mut self, lba: u64, count: u32, out: &mut [u8]) -> Result<(), BlockError> {
        self.0.read_blocks(lba, count, out)
    }
    fn flush(&mut self) -> Result<(), BlockError> {
        panic!("a clean read-only mount has nothing to flush")
    }
}
fn clean_read_only_close_does_not_require_flush_support() {
    let root = mount_disk(ReadOnlyNoFlush(format(LAYOUTS[0])));
    assert_eq!(unsafe { ((*root).close)(root) }, Status::SUCCESS);
}

fn creation_preserves_attributes_and_utf16_names() {
    let root = mount();
    let mut invalid_name: Vec<_> = "readonly.bin".encode_utf16().chain([0]).collect();
    let mut invalid_handle = core::ptr::null_mut();
    assert_eq!(
        unsafe {
            ((*root).open)(
                root,
                &mut invalid_handle,
                invalid_name.as_mut_ptr(),
                ef::MODE_READ | ef::MODE_WRITE | ef::MODE_CREATE,
                ef::READ_ONLY,
            )
        },
        Status::INVALID_PARAMETER
    );
    assert!(invalid_handle.is_null());
    let name = "界".repeat(255);
    let attributes = ef::HIDDEN | ef::SYSTEM;
    let file = open_with_attributes(root, &name, true, attributes);
    let mut guid = ef::INFO_ID;
    let mut size = 0;
    assert_eq!(
        unsafe { ((*file).get_info)(file, &mut guid, &mut size, core::ptr::null_mut()) },
        Status::BUFFER_TOO_SMALL
    );
    let mut buffer = alloc::vec![0u8; size + 1];
    let ptr = unsafe { buffer.as_mut_ptr().add(1) };
    assert_eq!(
        unsafe { ((*file).get_info)(file, &mut guid, &mut size, ptr.cast()) },
        Status::SUCCESS
    );
    let mut info = unsafe { ptr.cast::<ef::Info>().read_unaligned() };
    assert_eq!(info.attribute, attributes);
    assert_eq!(size, core::mem::size_of::<ef::Info>() + 512);
    let name_ptr = unsafe {
        ptr.add(core::mem::offset_of!(ef::Info, file_name))
            .cast::<u16>()
    };
    let returned: Vec<_> = (0..256)
        .map(|i| unsafe { name_ptr.add(i).read_unaligned() })
        .collect();
    assert_eq!(returned, name.encode_utf16().chain([0]).collect::<Vec<_>>());
    // READ_ONLY is applied through SetInfo, not a read-write creation request.
    info.attribute |= ef::READ_ONLY;
    unsafe {
        ptr.cast::<ef::Info>().write_unaligned(info);
    }
    assert_eq!(
        unsafe { ((*file).set_info)(file, &mut guid, size, ptr.cast()) },
        Status::SUCCESS
    );
    let mut count = 1;
    assert_eq!(
        unsafe { ((*file).write)(file, &mut count, [0xaa].as_mut_ptr().cast()) },
        Status::WRITE_PROTECTED
    );
    assert_eq!(count, 0);
    assert_eq!(unsafe { ((*file).close)(file) }, Status::SUCCESS);
}

fn filesystem_info_uses_the_flexible_label_offset() {
    let root = mount();
    let mut guid = ef::SYSTEM_INFO_ID;
    let mut size = 0;
    assert_eq!(
        unsafe { ((*root).get_info)(root, &mut guid, &mut size, core::ptr::null_mut()) },
        Status::BUFFER_TOO_SMALL
    );
    let offset = core::mem::offset_of!(ef::SystemInfo, volume_label);
    assert_eq!(size, offset + 8);
    let mut buffer = alloc::vec![0xffu8; size + 1];
    let ptr = unsafe { buffer.as_mut_ptr().add(1) };
    assert_eq!(
        unsafe { ((*root).get_info)(root, &mut guid, &mut size, ptr.cast()) },
        Status::SUCCESS
    );
    let label = unsafe { ptr.add(offset).cast::<u16>() };
    let returned: Vec<_> = (0..4)
        .map(|i| unsafe { label.add(i).read_unaligned() })
        .collect();
    assert_eq!(
        returned,
        "EFI".encode_utf16().chain([0]).collect::<Vec<_>>()
    );
    // The dedicated format exposes the same label, without the SystemInfo header.
    guid = ef::SYSTEM_VOLUME_LABEL_ID;
    size = 0;
    assert_eq!(
        unsafe { ((*root).get_info)(root, &mut guid, &mut size, core::ptr::null_mut()) },
        Status::BUFFER_TOO_SMALL
    );
    assert_eq!(size, returned.len() * 2);
    let mut label_only = alloc::vec![0xa5; size + 2];
    assert_eq!(
        unsafe {
            ((*root).get_info)(
                root,
                &mut guid,
                &mut size,
                label_only.as_mut_ptr().add(1).cast(),
            )
        },
        Status::SUCCESS
    );
    let expected: Vec<_> = returned.into_iter().flat_map(u16::to_ne_bytes).collect();
    assert_eq!(&label_only[1..1 + size], expected);
    assert_eq!(label_only[0], 0xa5);
    assert_eq!(label_only[size + 1], 0xa5);
    assert_eq!(
        unsafe { ((*root).set_info)(root, &mut guid, size, label_only.as_mut_ptr().add(1).cast()) },
        Status::UNSUPPORTED
    );
    assert_eq!(unsafe { ((*root).close)(root) }, Status::SUCCESS);
}

fn existing_read_only_file_cannot_be_overwritten() {
    let mut disk = format(LAYOUTS[0]);
    {
        let mut fat = FatFilesystem::new(&mut disk, PARTITION_START).unwrap();
        fat.create("A.BIN", false).unwrap();
        fat.write_path("A.BIN", 0, &[0xaa]).unwrap();
        fat.flush().unwrap();
    }
    let spf = (DATA_CLUSTERS + 2).div_ceil(128);
    let root = PARTITION_START * 512 + (32 + 2 * spf as u64) * 512;
    let attr = disk.peek(root + 11, 1)[0] | ef::READ_ONLY as u8;
    disk.poke(root + 11, &[attr]);
    let root = mount_disk(disk);
    let mut name16: Vec<u16> = "A.BIN".encode_utf16().chain([0]).collect();
    let mut handle = core::ptr::null_mut();
    let status = unsafe {
        ((*root).open)(
            root,
            &mut handle,
            name16.as_mut_ptr(),
            ef::MODE_READ | ef::MODE_WRITE,
            0,
        )
    };
    if status == Status::SUCCESS {
        let mut len = 1;
        let mut data = [0xcc];
        assert_eq!(
            unsafe { ((*handle).write)(handle, &mut len, data.as_mut_ptr().cast()) },
            Status::WRITE_PROTECTED
        );
    } else {
        assert!(status == Status::WRITE_PROTECTED || status == Status::ACCESS_DENIED);
    }
}
