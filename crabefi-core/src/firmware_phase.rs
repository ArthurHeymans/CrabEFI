use crate::efi::runtime_image::client::RuntimeImageClient;
use crate::efi::varstore::owner::{owner, set_owner};
use crate::platform::{
    CapsuleBackend, CapsuleDelivery, CapsuleFileTrigger, RuntimePlatformConfig, VariableStorage,
};
use crate::{
    arch, boot_event_log, boot_manager, boot_policy, drivers, efi, handoff, logger, os_indications,
    timestamp,
};

type Backend = Option<&'static mut dyn CapsuleBackend>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StoreAccess {
    Volatile,
    #[cfg(feature = "variable-store")]
    ReadOnly,
    Writable,
}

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

/// Find out who owns the variables, and have them imported.
fn open_store(
    runtime: &RuntimeImageClient,
    runtime_config: RuntimePlatformConfig<'static>,
    variable_storage: VariableStorage<'static>,
) -> StoreAccess {
    #[cfg(target_arch = "x86_64")]
    if runtime_config.mm_proxy.enabled != 0 {
        log::info!("Variables are served by payload MM");
        efi::payload_mm::configure(runtime_config.mm_proxy);
        set_owner(&efi::varstore::owner::PayloadMm);
        return StoreAccess::Writable;
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = runtime_config;
    let opened = runtime.open_store();
    if opened == Err(r_efi::efi::Status::NOT_FOUND) {
        return open_variable_store(variable_storage);
    }
    // Also if that failed: with the backend of the boot firmware there would be
    // a second owner.
    set_owner(&efi::varstore::owner::RuntimeImage);
    match opened {
        Ok(()) => {
            log::info!("Variables are kept by the runtime image");
            StoreAccess::Writable
        }
        Err(status) => {
            log::error!(
                "Variable store of the runtime image unavailable ({status:?}); variables will be volatile"
            );
            StoreAccess::Volatile
        }
    }
}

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

struct Context {
    runtime: RuntimeImageClient,
    store: StoreAccess,
    journal: Journal,
    #[cfg(feature = "capsule-update")]
    delivery: CapsuleDelivery<'static>,
    advertised: Option<CapsuleDelivery<'static>>,
}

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
        let store = open_store(&runtime, runtime_config, variable_storage);
        let journal = if store == StoreAccess::Writable && runtime_config.deferred_buffer.size != 0
        {
            replay_journal(&runtime, delivery)
        } else {
            Journal::Unavailable
        };
        let advertised = advertise(
            &runtime,
            store,
            journal,
            delivery,
            offers_capsules(backend.as_deref()),
        );

        if store != StoreAccess::Volatile {
            logger::apply_persisted_level();
        }
        if cfg!(feature = "boot-event-log") && store == StoreAccess::Writable {
            boot_event_log::record_boot();
        }
        Self {
            context: Context {
                runtime,
                store,
                journal,
                #[cfg(feature = "capsule-update")]
                delivery,
                advertised,
            },
            backend,
        }
    }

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

/// A backend without firmware information only locks the flash.
pub(crate) fn offers_capsules(backend: Option<&dyn CapsuleBackend>) -> bool {
    cfg!(feature = "capsule-update")
        && backend.is_some_and(|backend| backend.firmware_info().is_some())
}

fn advertise(
    runtime: &RuntimeImageClient,
    store: StoreAccess,
    journal: Journal,
    delivery: CapsuleDelivery<'static>,
    backend_available: bool,
) -> Option<CapsuleDelivery<'static>> {
    match delivery {
        CapsuleDelivery::DiskOnly => {
            if store == StoreAccess::Writable {
                efi::capsule::delete_capsule_update_data();
            }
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

pub(crate) struct Storage {
    context: Context,
    backend: Backend,
}

impl Storage {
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
    if efi::capsule::trial::check(backend) {
        crate::reset_system();
    }
    if !offers_capsules(Some(backend)) {
        return;
    }
    if !boot_manager::usb_ready() && efi::capsule::disk::is_file_capsule_delivery_requested() {
        boot_manager::ensure_usb("capsule-on-disk request pending");
    }
    let applied = efi::capsule::process_pending_capsules(backend, context.delivery, file_trigger);
    if applied != 0 {
        log::info!("Applied {} pending firmware capsule(s)", applied);
        crate::reset_system();
    }
}

pub(crate) struct FirmwareLock(());

impl FirmwareLock {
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

pub(crate) struct LockedFirmware {
    context: Context,
    lock: FirmwareLock,
}

impl LockedFirmware {
    pub(crate) fn finish(self) -> ReadyToBoot {
        let Self { context, lock } = self;
        let firmware_info = handoff::get().efi_fw_info;
        if let Some(firmware) = firmware_info {
            efi::esrt::install_esrt(
                &firmware,
                matches!(context.advertised, Some(CapsuleDelivery::RuntimeAndDisk(_))),
            );
        }
        close_import(&context.runtime);
        timestamp::record(timestamp::TS_CRABEFI_VARSTORE_INIT);

        #[cfg(feature = "tpm")]
        efi::measure_initial_boot();

        ReadyToBoot {
            _lock: lock,
            firmware_ui_requested: take_firmware_ui_request(&context),
        }
    }
}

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
            runtime_persistence_ready: context.journal == Journal::Ready
                || context.store == StoreAccess::Writable && owner().serves_os(),
            framebuffer: handoff::framebuffer().is_some(),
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

pub(crate) struct ReadyToBoot {
    _lock: FirmwareLock,
    firmware_ui_requested: bool,
}

impl ReadyToBoot {
    pub(crate) fn for_staged_image(backend: Backend) -> Self {
        let lock = FirmwareLock::take(backend);
        close_import(&crate::installed_runtime());
        Self {
            _lock: lock,
            firmware_ui_requested: false,
        }
    }

    pub(crate) fn firmware_ui_requested(&self) -> bool {
        self.firmware_ui_requested
    }
}
