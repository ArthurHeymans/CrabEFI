//! The firmware phase: from the loaded variables to locked flash.
//!
//! The order of these steps is a security property. Each stage consumes the
//! one before it, and the boot manager only takes the last, [`ReadyToBoot`]:
//!
//! 1. [`Variables`]: the store is open and last session's OS writes replayed.
//! 2. [`Storage`]: disks are up and Secure Boot has its keys.
//! 3. [`LockedFirmware`]: pending capsules ran and nothing can write firmware.
//! 4. [`ReadyToBoot`]: the variable import is closed. Other code may run now.

use crate::efi::runtime_image::client::RuntimeImageClient;
use crate::platform::{
    CapsuleBackend, CapsuleDelivery, CapsuleFileTrigger, RuntimePlatformConfig, VariableStorage,
};
use crate::{
    arch, boot_event_log, boot_manager, boot_policy, drivers, efi, handoff, logger, os_indications,
    timestamp,
};

type Backend = Option<&'static mut dyn CapsuleBackend>;

/// What this boot can do with persistent variables.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StoreAccess {
    /// No usable store: variables last until reset
    Volatile,
    /// Stored variables were loaded, but the store takes no writes
    #[cfg(feature = "variable-store")]
    ReadOnly,
    /// Stored variables were loaded and changes persist
    Writable,
}

/// Failure to replay previously acknowledged OS writes must block updates.
/// Having no journal in the first place does not block boot-service requests.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Journal {
    Unavailable,
    Ready,
    ReplayFailed,
}

const fn supports_capsule_delivery(
    writable_persistence: bool,
    retained_staging_ready: bool,
    backend_available: bool,
) -> bool {
    writable_persistence && retained_staging_ready && backend_available
}

/// Open the configured variable store.
///
/// The runtime never receives a borrowed backend's vtable: it uses the boot
/// bridge only until it is sealed, including for the deferred replay, erases
/// that bridge on seal, and ExitBootServices then detaches this boot-owned
/// reference.
///
/// A configured but unusable store (corrupted contents, protected media, I/O
/// errors) never halts the boot: log the failure and continue with volatile
/// variables.
fn open_variable_store(variable_storage: VariableStorage<'static>) -> StoreAccess {
    match variable_storage {
        VariableStorage::None => {
            log::info!("No persistent variable store configured; variables will be volatile");
            StoreAccess::Volatile
        }
        #[cfg(feature = "variable-store")]
        storage => match efi::varstore::init_persistence(storage) {
            Ok(()) => {
                log::info!("Variable store persistence initialized");
                if efi::varstore::is_varstore_writable() {
                    StoreAccess::Writable
                } else {
                    log::warn!(
                        "Variable store is preserved read-only; capsule updates are disabled"
                    );
                    StoreAccess::ReadOnly
                }
            }
            Err(e) => {
                log::error!(
                    "Variable persistence unavailable ({:?}); variables will be volatile",
                    e
                );
                StoreAccess::Volatile
            }
        },
    }
}

/// What the later stages need to know about the variable store.
struct Context {
    runtime: RuntimeImageClient,
    store: StoreAccess,
    journal: Journal,
    /// Payload MM serves the variables; boot code only forwards to it.
    mm_variables: bool,
    #[cfg(feature = "capsule-update")]
    delivery: CapsuleDelivery<'static>,
    /// The delivery the OS may be told about.
    advertised: Option<CapsuleDelivery<'static>>,
}

/// Stage 1: variables are loaded.
pub(crate) struct Variables {
    context: Context,
    backend: Backend,
}

impl Variables {
    pub(crate) fn load(
        runtime_config: RuntimePlatformConfig<'static>,
        variable_storage: VariableStorage<'static>,
        backend: Backend,
        delivery: CapsuleDelivery<'static>,
    ) -> Self {
        let runtime = crate::installed_runtime();
        let mm_variables = runtime_config.mm_proxy.enabled != 0;
        let store = if mm_variables {
            log::info!("Variables are served by payload MM");
            #[cfg(target_arch = "x86_64")]
            efi::payload_mm::configure(runtime_config.mm_proxy);
            // MM's store is writable: retained capsule staging, Secure Boot
            // and capsules persist through it.
            StoreAccess::Writable
        } else {
            open_variable_store(variable_storage)
        };
        let journal = if store == StoreAccess::Writable && runtime_config.deferred_buffer.size != 0
        {
            replay_journal(&runtime, delivery)
        } else {
            Journal::Unavailable
        };
        let advertised = advertise(&runtime, store, journal, delivery, backend.is_some());

        if store != StoreAccess::Volatile {
            logger::apply_persisted_level();
        }
        // Also record boots that apply a capsule and reset below.
        if cfg!(feature = "boot-event-log") && store == StoreAccess::Writable {
            boot_event_log::record_boot();
        }
        Self {
            context: Context {
                runtime,
                store,
                journal,
                mm_variables,
                #[cfg(feature = "capsule-update")]
                delivery,
                advertised,
            },
            backend,
        }
    }

    /// Bring up storage (and input devices, before any indefinite setup
    /// session), then Secure Boot, which looks for key files on the ESP.
    pub(crate) fn start_storage(self) -> Storage {
        let Self { context, backend } = self;
        boot_policy::apply_variable();
        let usb_init = boot_policy::get().usb_init;
        boot_manager::init_storage_subsystem::<false>(usb_init == boot_policy::UsbInit::Always);

        #[cfg(feature = "secure-boot")]
        if context.store != StoreAccess::Volatile {
            match efi::auth::boot::init_secure_boot_default() {
                Ok(status) => log::info!(
                    "Secure Boot: mode={}, enabled={}",
                    if status.setup_mode { "Setup" } else { "User" },
                    status.secure_boot_enabled
                ),
                Err(e) => log::warn!("Secure Boot init failed: {:?}", e),
            }
        }
        Storage { context, backend }
    }
}

fn replay_journal(runtime: &RuntimeImageClient, delivery: CapsuleDelivery<'_>) -> Journal {
    // Disk-only platforms retain the variable journal themselves. Only a
    // platform that coalesces capsules needs the reservation descriptor.
    let prepared = match delivery {
        CapsuleDelivery::DiskOnly => Journal::Ready,
        CapsuleDelivery::RuntimeAndDisk(_) => match runtime.prepare_retained_staging() {
            Ok(()) => Journal::Ready,
            Err(status) => {
                log::warn!("Runtime image retained staging setup failed: {:?}", status);
                Journal::Unavailable
            }
        },
    };
    // With payload MM the local store never imported MM's variables, so
    // replaying against it could acknowledge a record that did nothing:
    // leave any journal untouched.
    #[cfg(target_arch = "x86_64")]
    let mm_owns_variables = efi::payload_mm::active();
    #[cfg(not(target_arch = "x86_64"))]
    let mm_owns_variables = false;
    if mm_owns_variables {
        log::info!("Payload MM owns the variables; the retained journal is not replayed");
        prepared
    } else if let Err(status) = runtime.replay_deferred() {
        log::warn!("Runtime image deferred replay failed: {:?}", status);
        Journal::ReplayFailed
    } else {
        prepared
    }
}

fn advertise(
    runtime: &RuntimeImageClient,
    store: StoreAccess,
    journal: Journal,
    delivery: CapsuleDelivery<'static>,
    has_backend: bool,
) -> Option<CapsuleDelivery<'static>> {
    let backend_available = cfg!(feature = "capsule-update") && has_backend;
    match delivery {
        CapsuleDelivery::DiskOnly => {
            if store == StoreAccess::Writable {
                efi::capsule::delete_capsule_update_data();
            }
            // Boot services can also request delivery before a reset.
            let files = store == StoreAccess::Writable
                && journal != Journal::ReplayFailed
                && backend_available;
            files.then_some(delivery)
        }
        CapsuleDelivery::RuntimeAndDisk(_)
            if supports_capsule_delivery(
                store == StoreAccess::Writable,
                journal == Journal::Ready,
                backend_available,
            ) =>
        {
            match runtime.enable_capsule_delivery() {
                Ok(()) => Some(delivery),
                Err(status) => {
                    log::warn!("Runtime capsule delivery setup failed: {:?}", status);
                    None
                }
            }
        }
        CapsuleDelivery::RuntimeAndDisk(_) => None,
    }
}

/// Stage 2: disks are up and Secure Boot is configured.
pub(crate) struct Storage {
    context: Context,
    backend: Backend,
}

impl Storage {
    /// Apply pending capsules, then give up the firmware writer.
    pub(crate) fn update_firmware(
        self,
        #[cfg_attr(
            not(feature = "capsule-update"),
            expect(unused_variables, reason = "only capsule updates read it")
        )]
        file_trigger: CapsuleFileTrigger,
    ) -> LockedFirmware {
        let Self {
            context,
            mut backend,
        } = self;
        #[cfg(feature = "capsule-update")]
        apply_capsules(&context, backend.as_deref_mut(), file_trigger);
        LockedFirmware {
            context,
            lock: FirmwareLock::take(backend.take()),
        }
    }
}

/// Apply pending capsules and reset if any ran.
///
/// A firmware update must not run before the journal was replayed: the new
/// firmware may not replay it (payload MM does not), and the OS was told those
/// writes succeeded.
#[cfg(feature = "capsule-update")]
fn apply_capsules(
    context: &Context,
    backend: Option<&mut (dyn CapsuleBackend + 'static)>,
    file_trigger: CapsuleFileTrigger,
) {
    if context.journal == Journal::ReplayFailed {
        log::error!("Skipping pending capsules: the runtime variable journal was not replayed");
        return;
    }
    let Some(backend) = backend else { return };
    if context.store != StoreAccess::Writable {
        log::warn!("Skipping pending capsules because writable result persistence is unavailable");
        return;
    }
    efi::capsule::latch_update_boot(file_trigger);
    // Before any capsule: a rollback boot must not re-apply one.
    if efi::capsule::trial::check(backend) {
        crate::reset_system();
    }
    // A capsule file may sit on a USB ESP; scanning without USB would
    // consume the request without finding it.
    if !boot_manager::usb_ready() && efi::capsule::disk::is_file_capsule_delivery_requested() {
        boot_manager::ensure_usb("capsule-on-disk request pending");
    }
    let applied = efi::capsule::process_pending_capsules(backend, context.delivery, file_trigger);
    if applied != 0 {
        log::info!("Applied {} pending firmware capsule(s)", applied);
        // Run the new firmware; the OS must not boot on the old one.
        crate::reset_system();
    }
}

/// Proof that no boot-time code can write the firmware flash any more.
pub(crate) struct FirmwareLock(());

impl FirmwareLock {
    /// Consume the last boot-time writer, including on paths that skip updates.
    pub(crate) fn take(backend: Backend) -> Self {
        if let Some(backend) = backend
            && let Err(error) = backend.lock_firmware()
        {
            log::error!("Firmware lock failed: {:?}; halting", error);
            loop {
                arch::halt();
            }
        }
        Self(())
    }
}

/// Stage 3: capsules ran and the firmware is locked.
pub(crate) struct LockedFirmware {
    context: Context,
    lock: FirmwareLock,
}

impl LockedFirmware {
    /// Close the variable import, take the initial measurements and settle
    /// whether this boot goes to the firmware setup.
    pub(crate) fn finish(self) -> ReadyToBoot {
        let Self { context, lock } = self;
        // Reinstall ESRT after persistent variables and this boot's capsule attempts
        // are visible so its last-attempt fields are authoritative across reboots.
        let firmware_info = handoff::get().efi_fw_info;
        if let Some(firmware) = firmware_info {
            efi::esrt::install_esrt(
                &firmware,
                matches!(context.advertised, Some(CapsuleDelivery::RuntimeAndDisk(_))),
            );
        }
        // Persistent records and firmware-created status values have now been
        // copied into the authoritative Runtime Services store.
        close_import(&context.runtime);
        timestamp::record(timestamp::TS_CRABEFI_VARSTORE_INIT);

        // TCG protocols are installed during EFI initialization, but initial
        // measurements must wait until persistent variables and Secure Boot state
        // have been loaded so PCR7 reflects the actual PK/KEK/db/dbx contents.
        #[cfg(feature = "tpm")]
        efi::measure_initial_boot();

        ReadyToBoot {
            _lock: lock,
            firmware_ui_requested: take_firmware_ui_request(&context),
        }
    }
}

/// Bring up the input a pending setup request needs, advertise what this boot
/// supports, and consume the request if setup is usable.
fn take_firmware_ui_request(context: &Context) -> bool {
    let firmware_ui_pending = os_indications::firmware_ui_request_pending();
    if !boot_manager::usb_ready() && firmware_ui_pending {
        boot_manager::ensure_usb("firmware UI requested");
    }
    #[cfg(feature = "ui")]
    let graphical_pointer =
        drivers::mouse_cursor::is_initialized() && drivers::pointer::is_available();
    #[cfg(not(feature = "ui"))]
    let graphical_pointer = false;
    if firmware_ui_pending
        && handoff::framebuffer().is_some()
        && !drivers::serial::supports_console_input()
        && !graphical_pointer
        && !drivers::keyboard_common::is_available()
    {
        drivers::keyboard_common::wait_until_settled();
    }
    let firmware_ui_supported =
        os_indications::firmware_ui_supported(os_indications::FirmwareUiAvailability {
            writable_persistence: context.store == StoreAccess::Writable,
            // Payload MM persists OS runtime writes without the retained journal.
            runtime_persistence_ready: context.journal == Journal::Ready || context.mm_variables,
            framebuffer: handoff::framebuffer().is_some(),
            // Deferred USB and pending PS/2 BAT settle before a requested setup session.
            keyboard: drivers::keyboard_common::is_available()
                || drivers::keyboard_common::is_pending()
                || boot_manager::usb_deferred(),
            graphical_pointer,
            serial_console: drivers::serial::supports_console_input(),
        });
    efi::capsule::disk::install_os_indications_supported(
        context.advertised.is_some(),
        firmware_ui_supported,
    );
    os_indications::take_firmware_ui_request(firmware_ui_supported)
}

fn close_import(runtime: &RuntimeImageClient) {
    runtime
        .complete_import()
        .expect("runtime image rejected variable import completion");
}

/// Stage 4: code from outside the firmware may run.
pub(crate) struct ReadyToBoot {
    _lock: FirmwareLock,
    firmware_ui_requested: bool,
}

impl ReadyToBoot {
    /// A staged image needs no variables, disks or updates: it only gives up
    /// the firmware writer and closes the import.
    pub(crate) fn for_staged_image(backend: Backend) -> Self {
        let lock = FirmwareLock::take(backend);
        close_import(&crate::installed_runtime());
        Self {
            _lock: lock,
            firmware_ui_requested: false,
        }
    }

    /// Whether the user asked for the firmware setup instead of a boot.
    pub(crate) fn firmware_ui_requested(&self) -> bool {
        self.firmware_ui_requested
    }
}
