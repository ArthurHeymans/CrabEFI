use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::NonNull;

use crabefi_runtime_abi::{
    ConfigurationRegistration, ConsoleRegistration, EsrtRegistration, ExportOffsets,
    MemoryDescriptor, RelocationImport, RuntimeHandoff, VariableImport, VariableTimestamp,
};
use r_efi::efi::{self, Guid, Status};

macro_rules! define_runtime_exports {
    ($($field:ident: $symbol:ident => $signature:ty;)*) => {
        #[derive(Clone, Copy)]
        struct RuntimeExports {
            $($field: $signature,)*
        }

        impl RuntimeExports {
            /// # Safety
            ///
            /// `offsets` must come from a validated image loaded at `base`.
            unsafe fn resolve(base: u64, offsets: ExportOffsets) -> Self {
                Self {
                    // SAFETY: forwarded from the caller.
                    $($field: unsafe { entry_point(base, offsets.$field) },)*
                }
            }
        }
    };
}
crabefi_runtime_abi::runtime_exports!(define_runtime_exports);

/// # Safety
///
/// `F` must be the function pointer type of the export at `base + offset`.
unsafe fn entry_point<F: Copy>(base: u64, offset: u32) -> F {
    const { assert!(core::mem::size_of::<F>() == core::mem::size_of::<usize>()) };
    let address = base.wrapping_add(u64::from(offset)) as usize;
    // SAFETY: `F` is a pointer-sized function pointer type naming this address.
    unsafe { core::mem::transmute_copy(&address) }
}

pub(crate) struct UninitRuntimeImage {
    exports: RuntimeExports,
}

impl UninitRuntimeImage {
    /// # Safety
    ///
    /// `offsets` must come from the validated image loaded and relocated at `base`.
    pub(crate) unsafe fn new(base: u64, offsets: ExportOffsets) -> Self {
        Self {
            // SAFETY: forwarded from the caller.
            exports: unsafe { RuntimeExports::resolve(base, offsets) },
        }
    }

    pub(crate) fn initialize(self, handoff: &RuntimeHandoff) -> Result<LoadedRuntimeImage, Status> {
        // SAFETY: the handoff is a live reference for this immediate call.
        status_result(unsafe { (self.exports.init)(handoff) })?;
        Ok(LoadedRuntimeImage {
            exports: self.exports,
        })
    }
}

pub(crate) struct LoadedRuntimeImage {
    exports: RuntimeExports,
}

impl LoadedRuntimeImage {
    pub(crate) fn import_relocation(&self, relocation: &RelocationImport) -> Result<(), Status> {
        // SAFETY: the record is a live reference for this immediate call.
        status_result(unsafe { (self.exports.import_relocation)(relocation) })
    }

    pub(crate) fn activate(
        self,
        boot_services: *mut efi::BootServices,
    ) -> Result<RuntimeImageClient, Status> {
        status_result((self.exports.activate)(boot_services as u64))?;
        let runtime_services =
            NonNull::new((self.exports.runtime_services)() as *mut efi::RuntimeServices)
                .ok_or(Status::LOAD_ERROR)?;
        let system_table = NonNull::new((self.exports.system_table)() as *mut efi::SystemTable)
            .ok_or(Status::LOAD_ERROR)?;
        Ok(RuntimeImageClient {
            exports: self.exports,
            runtime_services,
            system_table,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Variable<'a> {
    pub guid: &'a Guid,
    /// Ends at its first NUL, if it has one.
    pub name: &'a [u16],
    pub attributes: u32,
    pub data: &'a [u8],
    pub timestamp: Option<VariableTimestamp>,
}

impl Variable<'_> {
    /// The record that crosses the image boundary, valid as long as the buffers.
    fn record(&self) -> Result<VariableImport, Status> {
        let end = crate::efi::utils::ucs2_len(self.name);
        let name = &self.name[..end];
        if name.is_empty() || name.len() > crabefi_runtime_abi::MAX_VARIABLE_NAME_LEN {
            return Err(Status::INVALID_PARAMETER);
        }
        Ok(VariableImport {
            name_address: name.as_ptr() as u64,
            name_len: name.len() as u32,
            attributes: self.attributes,
            guid: *self.guid.as_bytes(),
            data_address: self.data.as_ptr() as u64,
            data_len: u32::try_from(self.data.len()).map_err(|_| Status::OUT_OF_RESOURCES)?,
            timestamp_valid: u32::from(self.timestamp.is_some()),
            timestamp: self.timestamp.unwrap_or_default(),
        })
    }
}

#[derive(Clone, Copy)]
pub struct RuntimeImageClient {
    exports: RuntimeExports,
    runtime_services: NonNull<efi::RuntimeServices>,
    system_table: NonNull<efi::SystemTable>,
}

// SAFETY: this boot-only value contains validated image addresses. Firmware is
// single-threaded and no client address is copied into post-seal image state.
unsafe impl Send for RuntimeImageClient {}
unsafe impl Sync for RuntimeImageClient {}

impl RuntimeImageClient {
    /// Let the image keep the variables in the flash its platform linked into
    /// it. `NOT_FOUND` if it has none.
    pub fn open_store(&self) -> Result<(), Status> {
        status_result((self.exports.open_store)())
    }

    /// Durably write and publish a variable that belongs to the firmware, in the
    /// flash of the image.
    pub fn write_firmware_variable(&self, variable: Variable<'_>) -> Result<(), Status> {
        let record = variable.record()?;
        // SAFETY: the record and the buffers it names are live for this call.
        status_result(unsafe { (self.exports.write_firmware_variable)(&record) })
    }

    /// The timestamp that a newer authenticated write of `variable` has to
    /// exceed, `None` if it never had one. Attributes and data are ignored.
    pub fn variable_timestamp(
        &self,
        variable: Variable<'_>,
    ) -> Result<Option<VariableTimestamp>, Status> {
        let record = variable.record()?;
        let mut timestamp = VariableTimestamp::default();
        // SAFETY: as in `write_firmware_variable`; `timestamp` is live, too.
        match status_result(unsafe { (self.exports.variable_timestamp)(&record, &mut timestamp) }) {
            Ok(()) => Ok(Some(timestamp)),
            Err(Status::NOT_FOUND) => Ok(None),
            Err(status) => Err(status),
        }
    }

    pub fn import_variable(&self, variable: Variable<'_>) -> Result<(), Status> {
        let record = variable.record()?;
        // SAFETY: as in `write_firmware_variable`.
        status_result(unsafe { (self.exports.import_variable)(&record) })
    }

    pub fn prepare_retained_staging(&self) -> Result<(), Status> {
        status_result((self.exports.prepare_retained_staging)())
    }

    pub fn replay_deferred(&self) -> Result<(), Status> {
        status_result((self.exports.replay_deferred)())
    }

    pub fn enable_capsule_delivery(&self) -> Result<(), Status> {
        status_result((self.exports.enable_capsule_delivery)())
    }

    pub fn complete_import(&self) -> Result<(), Status> {
        status_result((self.exports.complete_import)())
    }

    pub fn register_configuration(
        &self,
        registration: &ConfigurationRegistration,
    ) -> Result<(), Status> {
        // SAFETY: the record is a live reference for this immediate call.
        status_result(unsafe { (self.exports.register_configuration)(registration) })
    }

    pub fn set_console(&self, registration: &ConsoleRegistration) -> Result<(), Status> {
        // SAFETY: the record is a live reference for this immediate call.
        status_result(unsafe { (self.exports.set_console)(registration) })
    }

    pub fn install_esrt(&self, registration: &EsrtRegistration) -> Result<(), Status> {
        // SAFETY: the record is a live reference for this immediate call.
        status_result(unsafe { (self.exports.install_esrt)(registration) })
    }

    pub fn prepare_ebs(&self, descriptors: &[MemoryDescriptor]) -> Result<(), Status> {
        // SAFETY: the descriptor slice is live for this immediate call.
        status_result(unsafe {
            (self.exports.prepare_ebs)(descriptors.as_ptr(), descriptors.len())
        })
    }

    pub fn seal(&self) -> Result<(), Status> {
        status_result((self.exports.seal)())
    }

    pub const fn runtime_services(&self) -> *mut efi::RuntimeServices {
        self.runtime_services.as_ptr()
    }

    pub const fn system_table(&self) -> *mut efi::SystemTable {
        self.system_table.as_ptr()
    }
}

fn status_result(status: usize) -> Result<(), Status> {
    let status = Status::from_usize(status);
    if status == Status::SUCCESS {
        Ok(())
    } else {
        Err(status)
    }
}

static CLIENT: crate::cell::LocalCell<Option<RuntimeImageClient>> =
    crate::cell::LocalCell::new(None);

pub fn installed() -> Option<RuntimeImageClient> {
    CLIENT.get()
}

pub fn install(client: RuntimeImageClient) {
    CLIENT.set(Some(client));
}

fn client() -> Option<RuntimeImageClient> {
    installed()
}

pub fn get_system_table() -> *mut efi::SystemTable {
    client().map_or(core::ptr::null_mut(), |client| client.system_table())
}

pub fn get_runtime_services() -> *mut efi::RuntimeServices {
    client().map_or(core::ptr::null_mut(), |client| client.runtime_services())
}

pub mod variables {
    use super::*;

    #[cfg(all(test, feature = "capsule-update"))]
    type HostVariables = std::collections::BTreeMap<([u8; 16], Vec<u16>), (u32, Vec<u8>)>;
    #[cfg(all(test, feature = "capsule-update"))]
    std::thread_local! {
        static HOST_STORE: core::cell::RefCell<Option<HostVariables>> =
            const { core::cell::RefCell::new(None) };
    }

    /// Stands in for the image's variables on this thread until it is dropped.
    #[cfg(all(test, feature = "capsule-update"))]
    pub(crate) struct HostStore(());

    #[cfg(all(test, feature = "capsule-update"))]
    impl HostStore {
        pub(crate) fn new() -> Self {
            HOST_STORE.set(Some(HostVariables::new()));
            Self(())
        }

        pub(crate) fn len(&self) -> usize {
            HOST_STORE.with_borrow(|store| store.as_ref().map_or(0, HostVariables::len))
        }
    }

    #[cfg(all(test, feature = "capsule-update"))]
    impl Drop for HostStore {
        fn drop(&mut self) {
            HOST_STORE.set(None);
        }
    }

    pub fn get(guid: &Guid, name: &[u16]) -> Option<(u32, Vec<u8>)> {
        try_get(guid, name).ok().flatten()
    }

    pub fn try_get(guid: &Guid, name: &[u16]) -> Result<Option<(u32, Vec<u8>)>, Status> {
        #[cfg(all(test, feature = "capsule-update"))]
        if let Some(found) = HOST_STORE.with_borrow(|store| {
            let key = (*guid.as_bytes(), nul_terminated(name)?);
            Some(store.as_ref()?.get(&key).cloned())
        }) {
            return Ok(found);
        }
        let client = client().ok_or(Status::NOT_READY)?;
        let runtime = client.runtime_services();
        let mut name = nul_terminated(name).ok_or(Status::INVALID_PARAMETER)?;
        let mut guid = *guid;
        let mut attributes = 0u32;
        let mut size = 0usize;
        // SAFETY: runtime points to the validated image table and all inputs
        // are immediate boot-owned buffers.
        let first = crate::efi::boot_services::with_image_callback(|| unsafe {
            ((*runtime).get_variable)(
                name.as_mut_ptr(),
                &mut guid,
                &mut attributes,
                &mut size,
                core::ptr::null_mut(),
            )
        });
        if first == Status::NOT_FOUND {
            return Ok(None);
        }
        if first != Status::BUFFER_TOO_SMALL {
            return Err(first);
        }
        if size > crabefi_runtime_abi::MAX_VARIABLE_DATA_SIZE {
            return Err(Status::BAD_BUFFER_SIZE);
        }
        let mut data = Vec::new();
        data.try_reserve_exact(size)
            .map_err(|_| Status::OUT_OF_RESOURCES)?;
        data.resize(size, 0);
        let status = crate::efi::boot_services::with_image_callback(|| unsafe {
            ((*runtime).get_variable)(
                name.as_mut_ptr(),
                &mut guid,
                &mut attributes,
                &mut size,
                data.as_mut_ptr().cast::<c_void>(),
            )
        });
        if status != Status::SUCCESS {
            return Err(status);
        }
        Ok(Some((attributes, data)))
    }

    pub fn set(guid: &Guid, name: &[u16], attributes: u32, data: &[u8]) -> Status {
        #[cfg(all(test, feature = "capsule-update"))]
        if let Some(status) = HOST_STORE.with_borrow_mut(|store| {
            let key = (*guid.as_bytes(), nul_terminated(name)?);
            let store = store.as_mut()?;
            if data.is_empty() {
                store.remove(&key);
            } else {
                store.insert(key, (attributes, data.to_vec()));
            }
            Some(Status::SUCCESS)
        }) {
            return status;
        }
        let Some(client) = client() else {
            return Status::NOT_READY;
        };
        let runtime = client.runtime_services();
        let Some(mut name) = nul_terminated(name) else {
            return Status::INVALID_PARAMETER;
        };
        let mut guid = *guid;
        // SAFETY: runtime points to the validated image table and all immediate
        // caller buffers remain live for the duration of this call.
        crate::efi::boot_services::with_image_callback(|| unsafe {
            ((*runtime).set_variable)(
                name.as_mut_ptr(),
                &mut guid,
                attributes,
                data.len(),
                data.as_ptr() as *mut c_void,
            )
        })
    }

    pub fn delete(guid: &Guid, name: &[u16]) -> Status {
        set(guid, name, 0, &[])
    }

    fn nul_terminated(name: &[u16]) -> Option<Vec<u16>> {
        let len = crate::efi::utils::ucs2_len(name);
        if len == 0 || len > crabefi_runtime_abi::MAX_VARIABLE_NAME_LEN {
            return None;
        }
        let mut output = Vec::new();
        output.try_reserve_exact(len + 1).ok()?;
        output.extend_from_slice(&name[..len]);
        output.push(0);
        Some(output)
    }
}
