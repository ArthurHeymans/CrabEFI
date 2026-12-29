//! On-demand USB and the external boot policy, across cold boots that share
//! one variable store. The NVMe disk holds this app as the removable-media
//! default and an unloadable \EFI\POLICY\BROKEN.EFI; the USB disk holds it as
//! the default and as \EFI\POLICY\USB.EFI.
//! Driven by `./crabefi test --app boot-policy-test` on x86-64 QEMU.
#![no_std]
#![no_main]
#![expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "UEFI passes a valid system table to the application entry point"
)]

#[path = "../../qemu.rs"]
mod qemu;
use core::panic::PanicInfo;
use core::ptr;
use qemu::{exit, serial};
use r_efi::efi::{self, BootServices, Guid, Handle, RuntimeServices, Status, SystemTable};
use r_efi::protocols::{
    block_io, device_path, device_path_from_text, file, loaded_image, simple_file_system,
};

const GLOBAL: Guid = Guid::from_fields(
    0x8be4df61,
    0x93ca,
    0x11d2,
    0xaa,
    0x0d,
    &[0, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
);
const SETTINGS: Guid = Guid::from_fields(
    0x9e80634c,
    0xcdc7,
    0x41d5,
    0xa3,
    0x45,
    &[0x4a, 0x29, 0x7f, 0x9c, 0x7d, 0x1a],
);
const SHIM_LOCK: Guid = Guid::from_fields(
    0x605dab50,
    0xe046,
    0x4300,
    0xab,
    0xb6,
    &[0x3d, 0xd8, 0x10, 0xdd, 0x8b, 0x23],
);
const TEST: Guid = Guid::from_fields(0x0b9d1c3e, 0x5a2f, 0x4e61, 0x9c, 0x4d, &[1, 2, 3, 4, 5, 6]);
/// Installed only for USB mass storage.
const EXT_SCSI_PASS_THRU: Guid = Guid::from_fields(
    0x143b7632,
    0xb81b,
    0x4cb7,
    0xab,
    0xd3,
    &[0xb6, 0x25, 0xa5, 0xb9, 0xbf, 0xfe],
);
const BS: u32 = 2;
const NV_BS: u32 = 3;
const NV_BS_RT: u32 = 7;

/// Its `EFI_FILE_INFO` is larger than 256 bytes.
const LONG_NAME: &str = concat!(
    "\\EFI\\POLICY\\",
    "LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL",
    "LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL",
    ".EFI"
);

/// Encode a variable name or path as NUL-terminated UTF-16.
fn name(text: &str) -> [u16; 128] {
    let mut out = [0; 128];
    for (dest, ch) in out.iter_mut().zip(text.encode_utf16()) {
        *dest = ch;
    }
    out
}

fn get(rt: *mut RuntimeServices, guid: &Guid, key: &str) -> Option<[u8; 8]> {
    let mut data = [0; 8];
    let mut len = data.len();
    let mut attrs = 0;
    let status = unsafe {
        ((*rt).get_variable)(
            name(key).as_ptr().cast_mut(),
            (guid as *const Guid).cast_mut(),
            &mut attrs,
            &mut len,
            data.as_mut_ptr().cast(),
        )
    };
    (status == Status::SUCCESS).then_some(data)
}

fn try_set(rt: *mut RuntimeServices, guid: &Guid, key: &str, attrs: u32, data: &[u8]) -> Status {
    unsafe {
        ((*rt).set_variable)(
            name(key).as_ptr().cast_mut(),
            (guid as *const Guid).cast_mut(),
            attrs,
            data.len(),
            data.as_ptr().cast_mut().cast(),
        )
    }
}

fn set(rt: *mut RuntimeServices, guid: &Guid, key: &str, attrs: u32, data: &[u8]) {
    check(
        try_set(rt, guid, key, attrs, data) == Status::SUCCESS,
        "SetVariable",
    );
}

/// OptionalData of Boot0001, which the image must get as its LoadOptions:
/// a UTF-16 command line longer than 256 bytes, as `efibootmgr --unicode`
/// writes for a Linux EFI stub.
const OPTIONAL_DATA: [u8; 2 * CMDLINE.len()] = {
    let mut out = [0; 2 * CMDLINE.len()];
    let mut i = 0;
    while i < CMDLINE.len() {
        out[2 * i] = CMDLINE[i];
        i += 1;
    }
    out
};
const CMDLINE: &[u8] = b"root=UUID=0b9d1c3e-5a2f-4e61-9c4d-010203040506 \
rd.luks.uuid=luks-7f2b9a41-3c6d-4e8f-a1b2-c3d4e5f60718 rw quiet splash \
initrd=\\EFI\\Linux\\initramfs.img\0";

/// Write an active Boot#### option with a file-only device path.
fn set_boot_option(rt: *mut RuntimeServices, key: &str, path: &str) {
    set_boot_option_with(rt, key, path, &[]);
}

/// Write an active Boot#### option with a file-only device path and
/// `optional` as its OptionalData.
fn set_boot_option_with(rt: *mut RuntimeServices, key: &str, path: &str, optional: &[u8]) {
    let mut option = [0u8; 1024];
    option[..4].copy_from_slice(&1u32.to_le_bytes()); // LOAD_OPTION_ACTIVE
    let mut pos = 6;
    for ch in "Boot policy test\0".encode_utf16() {
        option[pos..pos + 2].copy_from_slice(&ch.to_le_bytes());
        pos += 2;
    }
    let start = pos;
    let node_len = 4 + (path.encode_utf16().count() + 1) * 2;
    option[pos..pos + 4].copy_from_slice(&[4, 4, node_len as u8, 0]);
    pos += 4;
    for ch in path.encode_utf16().chain(core::iter::once(0)) {
        option[pos..pos + 2].copy_from_slice(&ch.to_le_bytes());
        pos += 2;
    }
    option[pos..pos + 4].copy_from_slice(&[0x7f, 0xff, 4, 0]);
    pos += 4;
    option[4..6].copy_from_slice(&((pos - start) as u16).to_le_bytes());
    option[pos..pos + optional.len()].copy_from_slice(optional);
    pos += optional.len();
    set(rt, &GLOBAL, key, NV_BS_RT, &option[..pos]);
}

fn set_boot_order(rt: *mut RuntimeServices, options: &[u16]) {
    let mut order = [0u8; 8];
    for (chunk, option) in order.chunks_exact_mut(2).zip(options) {
        chunk.copy_from_slice(&option.to_le_bytes());
    }
    set(
        rt,
        &GLOBAL,
        "BootOrder",
        NV_BS_RT,
        &order[..options.len() * 2],
    );
}

#[derive(PartialEq)]
enum Media {
    Nvme,
    Usb,
    Other,
}

/// Classify the disk this image was loaded from by its messaging node.
fn boot_media(bs: &BootServices, image: Handle) -> Media {
    let mut interface = ptr::null_mut();
    let mut guid = loaded_image::PROTOCOL_GUID;
    if unsafe { (bs.handle_protocol)(image, &mut guid, &mut interface) } != Status::SUCCESS {
        return Media::Other;
    }
    let device = unsafe { (*interface.cast::<loaded_image::Protocol>()).device_handle };
    let mut guid = device_path::PROTOCOL_GUID;
    let mut interface = ptr::null_mut();
    if unsafe { (bs.handle_protocol)(device, &mut guid, &mut interface) } != Status::SUCCESS {
        return Media::Other;
    }
    let mut node = interface.cast::<u8>().cast_const();
    for _ in 0..32 {
        let (kind, subtype, len) = unsafe {
            (
                *node,
                *node.add(1),
                u16::from_le_bytes([*node.add(2), *node.add(3)]),
            )
        };
        match (kind, subtype) {
            (0x7f, 0xff) => break,
            (3, 0x17) => return Media::Nvme,
            (3, 0x05) => return Media::Usb,
            _ => {}
        }
        if len < 4 {
            break;
        }
        node = unsafe { node.add(usize::from(len)) };
    }
    Media::Other
}

/// This image's LoadedImage.LoadOptions.
fn load_options(bs: &BootServices, image: Handle) -> &'static [u8] {
    let mut interface = ptr::null_mut();
    let mut guid = loaded_image::PROTOCOL_GUID;
    if unsafe { (bs.handle_protocol)(image, &mut guid, &mut interface) } != Status::SUCCESS {
        return &[];
    }
    let image = unsafe { &*interface.cast::<loaded_image::Protocol>() };
    if image.load_options.is_null() {
        return &[];
    }
    unsafe {
        core::slice::from_raw_parts(
            image.load_options.cast::<u8>(),
            image.load_options_size as usize,
        )
    }
}

/// Whether any USB mass-storage pass-through handle exists.
fn usb_storage_initialized(bs: &BootServices) -> bool {
    let mut count = 0;
    let mut handles = ptr::null_mut();
    let mut guid = EXT_SCSI_PASS_THRU;
    let status = unsafe {
        (bs.locate_handle_buffer)(
            efi::BY_PROTOCOL,
            &mut guid,
            ptr::null_mut(),
            &mut count,
            &mut handles,
        )
    };
    if status == Status::SUCCESS {
        unsafe { (bs.free_pool)(handles.cast()) };
    }
    status == Status::SUCCESS && count != 0
}

/// The device path on a handle, without its end node.
fn path_of(bs: &BootServices, handle: Handle) -> &'static [u8] {
    let mut interface = ptr::null_mut();
    let mut guid = device_path::PROTOCOL_GUID;
    if unsafe { (bs.handle_protocol)(handle, &mut guid, &mut interface) } != Status::SUCCESS {
        return &[];
    }
    let path = interface.cast::<u8>().cast_const();
    unsafe { core::slice::from_raw_parts(path, path_length(path)) }
}

/// Length of a device path up to its end node.
///
/// # Safety
/// `path` must be a complete device path.
unsafe fn path_length(path: *const u8) -> usize {
    let mut len = 0;
    unsafe {
        while *path.add(len) != 0x7f {
            len += usize::from(u16::from_le_bytes([*path.add(len + 2), *path.add(len + 3)]));
        }
    }
    len
}

fn loaded_image(bs: &BootServices, image: Handle) -> &'static loaded_image::Protocol {
    let mut interface = ptr::null_mut();
    let mut guid = loaded_image::PROTOCOL_GUID;
    let status = unsafe { (bs.handle_protocol)(image, &mut guid, &mut interface) };
    check(status == Status::SUCCESS, "no LoadedImage protocol");
    unsafe { &*interface.cast() }
}

/// Load this app again by its own full path, and by the short form: from the
/// partition node on, recorded before the partition was resized. The other disk
/// holds the same file, so the device must match too.
///
/// The test disks have the same partition GUID, and the first one published wins:
/// the boot disk, unless `held` keeps the other one's handle from before.
fn loads_from_own_disk(bs: &BootServices, image: Handle, held: bool) -> bool {
    let own = loaded_image(bs, image);
    let device = path_of(bs, own.device_handle);
    const HARD_DRIVE: usize = 42;
    const SIZE_FIELD: usize = 16;
    // The file nodes and the end node.
    let file = unsafe {
        let start = own.file_path.cast::<u8>().cast_const();
        core::slice::from_raw_parts(start, path_length(start) + 4)
    };
    let loads = |device: &[u8], resized: bool| {
        let mut path = [0u8; 256];
        path[..device.len()].copy_from_slice(device);
        path[SIZE_FIELD] ^= u8::from(resized);
        path[device.len()..device.len() + file.len()].copy_from_slice(file);
        let mut loaded = ptr::null_mut();
        let status = unsafe {
            (bs.load_image)(
                efi::Boolean::FALSE,
                image,
                path.as_mut_ptr().cast(),
                ptr::null_mut(),
                0,
                &mut loaded,
            )
        };
        status == Status::SUCCESS
            && loaded_image(bs, loaded).device_handle == own.device_handle
            && unsafe { (bs.unload_image)(loaded) } == Status::SUCCESS
    };
    loads(device, false) && (held || loads(&device[device.len() - HARD_DRIVE..], true))
}

/// Load a file that only the image's own disk has, by its full path. The device
/// handle alone does not show which disk the bytes came from.
fn loads_unique_file(bs: &BootServices, image: Handle, file: &str) -> bool {
    let mut interface = ptr::null_mut();
    let mut guid = device_path_from_text::PROTOCOL_GUID;
    let status = unsafe { (bs.locate_protocol)(&mut guid, ptr::null_mut(), &mut interface) };
    check(status == Status::SUCCESS, "no DevicePathFromText protocol");
    let from_text = interface.cast::<device_path_from_text::Protocol>();
    let mut text = name(file);
    let node = unsafe { ((*from_text).convert_text_to_device_path)(text.as_mut_ptr()) };
    check(!node.is_null(), "ConvertTextToDevicePath");
    let node = node.cast::<u8>().cast_const();
    let node = unsafe { core::slice::from_raw_parts(node, path_length(node) + 4) };
    let device = path_of(bs, loaded_image(bs, image).device_handle);
    let mut path = [0u8; 512];
    path[..device.len()].copy_from_slice(device);
    path[device.len()..device.len() + node.len()].copy_from_slice(node);
    let mut loaded = ptr::null_mut();
    let status = unsafe {
        (bs.load_image)(
            efi::Boolean::FALSE,
            image,
            path.as_mut_ptr().cast(),
            ptr::null_mut(),
            0,
            &mut loaded,
        )
    };
    status == Status::SUCCESS && unsafe { (bs.unload_image)(loaded) } == Status::SUCCESS
}

fn own_volume(bs: &BootServices, image: Handle) -> *mut simple_file_system::Protocol {
    let mut interface = ptr::null_mut();
    let mut guid = simple_file_system::PROTOCOL_GUID;
    let device = loaded_image(bs, image).device_handle;
    let status = unsafe { (bs.handle_protocol)(device, &mut guid, &mut interface) };
    check(
        status == Status::SUCCESS,
        "no file system on the boot device",
    );
    interface.cast()
}

/// Open the file the first attempt leaves behind.
fn open_left_file(volume: *mut simple_file_system::Protocol, mode: u64) -> *mut file::Protocol {
    let mut root = ptr::null_mut();
    let mut left = ptr::null_mut();
    let status = unsafe { ((*volume).open_volume)(volume, &mut root) };
    check(status == Status::SUCCESS, "OpenVolume of the boot device");
    let mut path = name("\\EFI\\POLICY\\LEFT.TXT");
    let status = unsafe { ((*root).open)(root, &mut left, path.as_mut_ptr(), mode, 0) };
    check(status == Status::SUCCESS, "a file on the boot device");
    left
}

/// Exit with a written file still open, and note the volume's address.
fn leave_file_open(bs: &BootServices, rt: *mut RuntimeServices, image: Handle) {
    let volume = own_volume(bs, image);
    let mode = file::MODE_READ | file::MODE_WRITE | file::MODE_CREATE;
    let left = open_left_file(volume, mode);
    let mut size = LEFT.len();
    let status = unsafe { ((*left).write)(left, &mut size, LEFT.as_ptr().cast_mut().cast()) };
    check(status == Status::SUCCESS, "write to the boot device");
    let address = (volume as u64).to_le_bytes();
    set(rt, &TEST, "BootPolicyTestVolume", BS, &address);
}

const LEFT: &[u8] = b"left";

/// The firmware finished the file, left the volume writable, and refuses the
/// volume's old address.
fn left_file_was_finished(bs: &BootServices, rt: *mut RuntimeServices, image: Handle) -> bool {
    let old = get(rt, &TEST, "BootPolicyTestVolume").map_or(0, u64::from_le_bytes);
    let old = old as *mut simple_file_system::Protocol;
    let mut root = ptr::null_mut();
    // SAFETY: CrabEFI keeps withdrawn protocol instances allocated.
    let refused = unsafe { ((*old).open_volume)(old, &mut root) } != Status::SUCCESS;
    let mode = file::MODE_READ | file::MODE_WRITE;
    let left = open_left_file(own_volume(bs, image), mode);
    let mut data = [0u8; 8];
    let mut size = data.len();
    let status = unsafe { ((*left).read)(left, &mut size, data.as_mut_ptr().cast()) };
    unsafe { ((*left).close)(left) };
    refused && status == Status::SUCCESS && data[..size] == *LEFT
}

/// Keep the boot partition in use after this image exits, as a resident driver
/// does. The partition stands in for the driver's own handle.
fn hold_boot_partition(bs: &BootServices, image: Handle) {
    let device = loaded_image(bs, image).device_handle;
    let mut interface = ptr::null_mut();
    let mut guid = block_io::PROTOCOL_GUID;
    let status = unsafe {
        (bs.open_protocol)(
            device,
            &mut guid,
            &mut interface,
            device,
            device,
            efi::OPEN_PROTOCOL_BY_DRIVER,
        )
    };
    check(status == Status::SUCCESS, "OpenProtocol BY_DRIVER");
}

/// Whether every handle with a device path has its own.
fn paths_are_unique(bs: &BootServices) -> bool {
    let mut count = 0;
    let mut handles = ptr::null_mut();
    let mut guid = device_path::PROTOCOL_GUID;
    let status = unsafe {
        (bs.locate_handle_buffer)(
            efi::BY_PROTOCOL,
            &mut guid,
            ptr::null_mut(),
            &mut count,
            &mut handles,
        )
    };
    if status != Status::SUCCESS {
        return false;
    }
    let all = unsafe { core::slice::from_raw_parts(handles, count) };
    let unique = all.iter().enumerate().all(|(index, &handle)| {
        all[..index]
            .iter()
            .all(|&other| path_of(bs, other) != path_of(bs, handle))
    });
    unsafe { (bs.free_pool)(handles.cast()) };
    unique
}

/// How many volumes hold `name`, each opened through its own file system.
/// All roots stay open at once: volumes must not share state.
fn volumes_with(bs: &BootServices, name: &str) -> usize {
    let mut count = 0;
    let mut handles = ptr::null_mut();
    let mut guid = simple_file_system::PROTOCOL_GUID;
    let status = unsafe {
        (bs.locate_handle_buffer)(
            efi::BY_PROTOCOL,
            &mut guid,
            ptr::null_mut(),
            &mut count,
            &mut handles,
        )
    };
    check(status == Status::SUCCESS, "no file system handles");
    let mut roots = [ptr::null_mut::<file::Protocol>(); 8];
    check(count <= roots.len(), "too many file systems");
    let handles_slice = unsafe { core::slice::from_raw_parts(handles, count) };
    for (&handle, root) in handles_slice.iter().zip(&mut roots) {
        let mut interface = ptr::null_mut();
        let mut guid = simple_file_system::PROTOCOL_GUID;
        let status = unsafe { (bs.handle_protocol)(handle, &mut guid, &mut interface) };
        check(
            status == Status::SUCCESS,
            "HandleProtocol for a file system",
        );
        let volume = interface.cast::<simple_file_system::Protocol>();
        let status = unsafe { ((*volume).open_volume)(volume, root) };
        check(status == Status::SUCCESS, "OpenVolume");
    }
    unsafe { (bs.free_pool)(handles.cast()) };
    let mut path = [0u16; 64];
    for (unit, value) in path.iter_mut().zip(name.encode_utf16()) {
        *unit = value;
    }
    let found = roots[..count]
        .iter()
        .filter(|&&root| {
            let mut file = ptr::null_mut();
            let status =
                unsafe { ((*root).open)(root, &mut file, path.as_mut_ptr(), file::MODE_READ, 0) };
            if status == Status::SUCCESS {
                unsafe { ((*file).close)(file) };
            }
            status == Status::SUCCESS
        })
        .count();
    for &root in &roots[..count] {
        unsafe { ((*root).close)(root) };
    }
    found
}

/// Report an assertion failure to the host and terminate the guest.
fn check(ok: bool, message: &str) {
    if !ok {
        serial("BPOL TEST FAILED: ");
        serial(message);
        serial("\r\n");
        exit();
    }
}

fn exit_boot_services(image: Handle, bs: &BootServices) {
    #[repr(align(16))]
    struct Map([u8; 32 * 1024]);
    let mut map = Map([0; 32 * 1024]);
    let mut size = map.0.len();
    let mut key = 0;
    let mut desc_size = 0;
    let mut version = 0;
    let status = unsafe {
        (bs.get_memory_map)(
            &mut size,
            map.0.as_mut_ptr().cast(),
            &mut key,
            &mut desc_size,
            &mut version,
        )
    };
    check(status == Status::SUCCESS, "GetMemoryMap");
    let status = unsafe { (bs.exit_boot_services)(image, key) };
    check(status == Status::SUCCESS, "ExitBootServices");
}

/// Reset through firmware; the host runs every boot with -no-reboot.
fn reset(rt: *mut RuntimeServices) -> ! {
    unsafe { ((*rt).reset_system)(efi::RESET_COLD, Status::SUCCESS, 0, ptr::null_mut()) };
    check(false, "ResetSystem returned");
    exit()
}

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image: Handle, system: *mut SystemTable) -> Status {
    let rt = unsafe { (*system).runtime_services };
    let bs = unsafe { &*(*system).boot_services };
    let media = boot_media(bs, image);
    let usb = usb_storage_initialized(bs);
    let phase = get(rt, &TEST, "BootPolicyTestPhase").map_or(0, |data| data[0]);
    match phase {
        // Fresh store: the removable-media default path started us.
        0 => {
            check(
                media == Media::Nvme,
                "fallback did not start the NVMe default",
            );
            check(usb, "USB mass storage missing after the fallback menu");
            check(
                load_options(bs, image).is_empty(),
                "the fallback path passed load options",
            );
            // Info level shows the firmware's USB and policy decisions.
            set(rt, &SETTINGS, "CrabEFILogLevel", NV_BS_RT, &[3]);
            set_boot_option_with(rt, "Boot0001", "\\EFI\\BOOT\\BOOTX64.EFI", &OPTIONAL_DATA);
            set_boot_order(rt, &[1]);
            set(rt, &GLOBAL, "Timeout", NV_BS_RT, &1u16.to_le_bytes());
            set(rt, &TEST, "BootPolicyTestPhase", NV_BS_RT, &[1]);
            serial("BPOL FALLBACK PASSED\r\n");
            reset(rt);
        }
        1 => {
            check(media == Media::Nvme, "BootOrder did not start from NVMe");
            check(!usb, "USB mass storage was initialized for an NVMe boot");
            check(
                load_options(bs, image) == OPTIONAL_DATA.as_slice(),
                "Boot0001 OptionalData is not the image's LoadOptions",
            );
            // BROKEN.EFI is on NVMe but does not load; USB.EFI is on USB only.
            set_boot_option(rt, "Boot0002", "\\EFI\\POLICY\\BROKEN.EFI");
            set_boot_option(rt, "Boot0003", "\\EFI\\POLICY\\USB.EFI");
            set_boot_order(rt, &[2, 3]);
            set(rt, &TEST, "BootPolicyTestPhase", NV_BS_RT, &[2]);
            serial("BPOL INTERNAL PASSED\r\n");
            reset(rt);
        }
        2 => {
            check(
                media == Media::Usb,
                "failed internal boot did not fall back to USB",
            );
            check(usb, "USB mass storage missing after the USB fallback");
            set(rt, &SETTINGS, "CrabEFIExternalBoot", NV_BS, &[2]);
            set(rt, &TEST, "BootPolicyTestPhase", NV_BS_RT, &[3]);
            serial("BPOL USB FALLBACK PASSED\r\n");
            reset(rt);
        }
        // Deny: Boot0003 is refused and the menu only offers NVMe.
        3 => {
            check(media == Media::Nvme, "Deny policy booted external media");
            set(rt, &SETTINGS, "CrabEFIExternalBoot", NV_BS, &[1]);
            // A pending MokManager request needs USB before automatic boot.
            set(rt, &SHIM_LOCK, "MokSB", NV_BS_RT, &[0]);
            set(rt, &TEST, "BootPolicyTestPhase", NV_BS_RT, &[4]);
            serial("BPOL DENY PASSED\r\n");
            reset(rt);
        }
        // MenuOnly: USB is up for MokManager, Boot0003 on USB is refused and
        // the menu times out into NVMe.
        4 => {
            check(
                media == Media::Nvme,
                "MenuOnly policy booted external media",
            );
            check(usb, "USB is down despite the MokManager request");
            check(
                volumes_with(bs, "\\EFI\\POLICY\\USB.EFI") == 0,
                "MenuOnly showed the USB volume to an internal image",
            );
            // Each boot is a new QEMU process, so the deferred journal of
            // runtime writes does not survive: move on before ExitBootServices.
            set(rt, &TEST, "BootPolicyTestPhase", NV_BS_RT, &[5]);
            exit_boot_services(image, bs);
            check(
                try_set(rt, &SETTINGS, "CrabEFIExternalBoot", NV_BS_RT, &[0]) != Status::SUCCESS,
                "OS loosened the policy",
            );
            check(
                try_set(rt, &SETTINGS, "CrabEFIExternalBoot", 0, &[]) != Status::SUCCESS,
                "OS deleted the policy",
            );
            // An append keeps the stored NV+BS attributes; it must fail too,
            // or it would leave a malformed policy for the next boot.
            check(
                try_set(
                    rt,
                    &SETTINGS,
                    "CrabEFIExternalBoot",
                    NV_BS_RT | efi::VARIABLE_APPEND_WRITE,
                    &[0],
                ) != Status::SUCCESS,
                "OS appended to the policy",
            );
            check(
                try_set(
                    rt,
                    &SETTINGS,
                    "CrabEFIExternalBoot",
                    NV_BS | efi::VARIABLE_APPEND_WRITE,
                    &[0],
                ) != Status::SUCCESS,
                "OS appended to the policy without runtime access",
            );
            serial("BPOL MENU ONLY PASSED\r\n");
            reset(rt);
        }
        // The runtime writes above did not change the policy.
        5 => {
            check(
                media == Media::Nvme,
                "MenuOnly policy booted external media",
            );
            check(
                get(rt, &SETTINGS, "CrabEFIExternalBoot").is_some_and(|data| data[0] == 1),
                "the policy changed at runtime",
            );
            // Boot-time code wrote something CrabEFI cannot read.
            set(rt, &SETTINGS, "CrabEFIExternalBoot", NV_BS, &[9]);
            set(rt, &TEST, "BootPolicyTestPhase", NV_BS_RT, &[6]);
            serial("BPOL RUNTIME WRITES PASSED\r\n");
            reset(rt);
        }
        // A malformed policy denies external boot.
        6 => {
            check(
                media == Media::Nvme,
                "malformed policy booted external media",
            );
            set(rt, &SETTINGS, "CrabEFIExternalBoot", NV_BS, &[0]);
            set_boot_order(rt, &[1, 1]);
            set(rt, &TEST, "BootPolicyTestPhase", NV_BS_RT, &[7]);
            serial("BPOL MALFORMED PASSED\r\n");
            reset(rt);
        }
        // Boot0001 starts from NVMe, fails, is retried on USB, fails, and
        // starts from NVMe again.
        7 => {
            let attempt = get(rt, &TEST, "BootPolicyTestAttempt").map_or(0, |data| data[0]);
            let expected = if attempt == 1 {
                Media::Usb
            } else {
                Media::Nvme
            };
            check(media == expected, "a retry started from the wrong disk");
            check(paths_are_unique(bs), "two handles share a device path");
            check(
                volumes_with(bs, "\\EFI\\POLICY\\BROKEN.EFI") == 1
                    && volumes_with(bs, "\\EFI\\POLICY\\USB.EFI") == usize::from(usb),
                "a volume is missing or shows another volume's files",
            );
            check(
                loads_from_own_disk(bs, image, attempt == 2),
                "LoadImage by a full or short-form device path",
            );
            match attempt {
                0 => leave_file_open(bs, rt, image),
                1 => {
                    check(
                        loads_unique_file(bs, image, "\\EFI\\POLICY\\USB.EFI"),
                        "LoadImage read another disk",
                    );
                    check(
                        loads_unique_file(bs, image, LONG_NAME),
                        "LoadImage of a file with a long name",
                    );
                    hold_boot_partition(bs, image);
                }
                _ => check(
                    left_file_was_finished(bs, rt, image),
                    "an exited image's volume was not finished",
                ),
            }
            if attempt < 2 {
                set(rt, &TEST, "BootPolicyTestAttempt", BS, &[attempt + 1]);
                return Status::DEVICE_ERROR;
            }
            serial("BPOL RETRIES PASSED\r\nBPOL TEST PASSED\r\n");
            exit();
        }
        _ => check(false, "unexpected phase"),
    }
    Status::SUCCESS
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    serial("BPOL TEST FAILED: panic\r\n");
    exit()
}
