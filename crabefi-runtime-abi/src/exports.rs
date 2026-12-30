#[macro_export]
macro_rules! runtime_exports {
    ($callback:ident) => {
        $callback! {
            init: runtime_image_init
                => unsafe extern "C" fn(*const $crate::RuntimeHandoff) -> usize;
            import_relocation: runtime_image_import_relocation
                => unsafe extern "C" fn(*const $crate::RelocationImport) -> usize;
            activate: runtime_image_activate => extern "C" fn(u64) -> usize;
            open_store: runtime_image_open_store => extern "C" fn() -> usize;
            write_firmware_variable: runtime_image_write_firmware_variable
                => unsafe extern "C" fn(*const $crate::VariableImport) -> usize;
            variable_timestamp: runtime_image_variable_timestamp
                => unsafe extern "C" fn(
                    *const $crate::VariableImport,
                    *mut $crate::VariableTimestamp,
                ) -> usize;
            import_variable: runtime_image_import_variable
                => unsafe extern "C" fn(*const $crate::VariableImport) -> usize;
            prepare_retained_staging: runtime_image_prepare_retained_staging
                => extern "C" fn() -> usize;
            replay_deferred: runtime_image_replay_deferred => extern "C" fn() -> usize;
            enable_capsule_delivery: runtime_image_enable_capsule_delivery
                => extern "C" fn() -> usize;
            complete_import: runtime_image_complete_import => extern "C" fn() -> usize;
            register_configuration: runtime_image_register_configuration
                => unsafe extern "C" fn(*const $crate::ConfigurationRegistration) -> usize;
            set_console: runtime_image_set_console
                => unsafe extern "C" fn(*const $crate::ConsoleRegistration) -> usize;
            install_esrt: runtime_image_install_esrt
                => unsafe extern "C" fn(*const $crate::EsrtRegistration) -> usize;
            prepare_ebs: runtime_image_prepare_ebs
                => unsafe extern "C" fn(*const $crate::MemoryDescriptor, usize) -> usize;
            seal: runtime_image_seal => extern "C" fn() -> usize;
            runtime_services: runtime_image_get_runtime_services => extern "C" fn() -> u64;
            system_table: runtime_image_get_system_table => extern "C" fn() -> u64;
        }
    };
}

macro_rules! define_export_offsets {
    ($($field:ident: $symbol:ident => $signature:ty;)*) => {
        pub const EXPORT_COUNT: usize = [$(stringify!($symbol)),*].len();

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct ExportOffsets {
            $(pub $field: u32,)*
        }

        impl ExportOffsets {
            pub const SYMBOLS: [&'static str; EXPORT_COUNT] = [$(stringify!($symbol)),*];

            pub const fn from_array(offsets: [u32; EXPORT_COUNT]) -> Self {
                let [$($field),*] = offsets;
                Self { $($field),* }
            }
        }
    };
}

crate::runtime_exports!(define_export_offsets);
