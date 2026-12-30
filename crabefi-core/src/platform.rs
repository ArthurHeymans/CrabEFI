pub use crabefi_memmap::{MemoryRegion, RegionType as MemoryType};

pub use crate::drivers::block::{BlockDevice, BlockDeviceInfo, BlockError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StorageError {
    NotInitialized,
    WriteProtected,
    AccessDenied,
    Timeout,
    InvalidArgument,
    IoError,
    NotSupported,
}

#[cfg(feature = "spi-flash")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareStorageRegion {
    pub offset: u64,
    pub size: u64,
}

#[cfg(feature = "spi-flash")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareMmapWindow {
    pub phys_base: u64,
    pub storage_offset: u64,
    pub size: u64,
}

#[cfg(feature = "spi-flash")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareStorageLocation {
    Offset(FirmwareStorageRegion),
    OffsetWithMappedRead {
        region: FirmwareStorageRegion,
        phys_base: u64,
    },
    Mapped {
        phys_base: u64,
        size: u64,
    },
}

#[cfg(feature = "spi-flash")]
pub trait FirmwareStorage {
    fn name(&self) -> &str;

    fn capacity(&self) -> Option<u64> {
        None
    }

    fn mmap_windows(&self) -> &[FirmwareMmapWindow] {
        &[]
    }

    fn resolve_location(&self, location: FirmwareStorageLocation) -> Option<FirmwareStorageRegion> {
        match location {
            FirmwareStorageLocation::Offset(region)
            | FirmwareStorageLocation::OffsetWithMappedRead { region, .. } => {
                self.validate_region(region)
            }
            FirmwareStorageLocation::Mapped { phys_base, size } => {
                self.resolve_mapped_region(phys_base, size)
            }
        }
    }

    fn validate_region(&self, region: FirmwareStorageRegion) -> Option<FirmwareStorageRegion> {
        if region.size == 0 {
            return None;
        }

        let end = region.offset.checked_add(region.size)?;
        if let Some(capacity) = self.capacity()
            && end > capacity
        {
            return None;
        }

        Some(region)
    }

    fn resolve_mapped_region(&self, phys_base: u64, size: u64) -> Option<FirmwareStorageRegion> {
        if size == 0 {
            return None;
        }

        self.mmap_windows().iter().find_map(|window| {
            let relative = phys_base.checked_sub(window.phys_base)?;
            let mapped_end = relative.checked_add(size)?;
            if mapped_end > window.size {
                return None;
            }

            let offset = window.storage_offset.checked_add(relative)?;
            self.validate_region(FirmwareStorageRegion { offset, size })
        })
    }

    fn enable_writes(&mut self) -> Result<(), StorageError>;

    fn read(&mut self, offset: u64, buffer: &mut [u8]) -> Result<(), StorageError>;

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), StorageError>;

    fn erase(&mut self, offset: u64, size: u64) -> Result<(), StorageError>;
}

#[cfg(feature = "spi-flash")]
#[derive(Debug, Clone)]
pub struct VariableStoreRegion {
    pub name: heapless::String<32>,
    pub location: FirmwareStorageLocation,
}

#[cfg(feature = "spi-flash")]
impl VariableStoreRegion {
    pub fn from_offset(name: &str, offset: u64, size: u64) -> Self {
        Self::new(
            name,
            FirmwareStorageLocation::Offset(FirmwareStorageRegion { offset, size }),
        )
    }

    pub fn from_offset_with_mapped_read(
        name: &str,
        offset: u64,
        phys_base: u64,
        size: u64,
    ) -> Self {
        Self::new(
            name,
            FirmwareStorageLocation::OffsetWithMappedRead {
                region: FirmwareStorageRegion { offset, size },
                phys_base,
            },
        )
    }

    pub fn from_mapped(name: &str, phys_base: u64, size: u64) -> Self {
        Self::new(name, FirmwareStorageLocation::Mapped { phys_base, size })
    }

    fn new(name: &str, location: FirmwareStorageLocation) -> Self {
        let mut region_name = heapless::String::new();
        for ch in name.chars() {
            if region_name.push(ch).is_err() {
                break;
            }
        }

        Self {
            name: region_name,
            location,
        }
    }
}

#[cfg(feature = "spi-flash")]
pub trait VariableStoreLocator {
    fn locate_variable_store(
        &self,
        storage: &mut dyn FirmwareStorage,
    ) -> Option<VariableStoreRegion>;
}

pub use crate::efi::varstore::storage::StorageBackend;

#[cfg(feature = "variable-store")]
#[derive(Default)]
pub enum VariableStorage<'a> {
    #[default]
    None,
    Platform(&'a mut dyn StorageBackend),
    #[cfg(feature = "spi-flash")]
    Spi(&'a dyn VariableStoreLocator),
}

/// Without `variable-store`, only explicitly absent storage can be selected.
/// A host backend must never be silently ignored.
///
/// ```compile_fail
/// use crabefi::{StorageBackend, VariableStorage};
/// fn select(backend: &mut dyn StorageBackend) -> VariableStorage<'_> {
///     VariableStorage::Platform(backend)
/// }
/// ```
#[cfg(not(feature = "variable-store"))]
pub type VariableStorage<'a> = VolatileVariableStorage;

#[cfg(not(feature = "variable-store"))]
#[derive(Default)]
pub enum VolatileVariableStorage {
    #[default]
    None,
}

#[derive(Debug, Clone, Copy)]
pub struct FirmwareInfo {
    pub guid: [u8; 16],
    pub version: u32,
    pub lowest_supported_version: u32,
    pub fw_size: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct CapsuleRegion {
    pub base: u64,
    pub size: u32,
}

#[derive(Clone, Copy)]
pub enum CapsuleDelivery<'a> {
    DiskOnly,
    RuntimeAndDisk(&'a [CapsuleRegion]),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CapsuleFileTrigger {
    #[default]
    OsIndications,
    FilePresent,
}

#[derive(Debug, Clone)]
pub struct FmapRegion {
    pub name: heapless::String<32>,
    pub offset: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct FirmwareSlots {
    pub running: FmapRegion,
    pub inactive: FmapRegion,
}

pub trait CapsuleBackend {
    fn lock_firmware(&mut self) -> Result<(), StorageError>;

    /// `None` if the platform takes no capsules. CrabEFI then offers none and
    /// leaves requests alone, but still calls [`Self::lock_firmware`].
    fn firmware_info(&self) -> Option<&FirmwareInfo>;

    fn capsule_trust_store(&self) -> &[&[u8]] {
        &[]
    }

    fn verify_vendor_capsule_auth(
        &self,
        _cert_type: &[u8; 16],
        _cert_data: &[u8],
        _monotonic_count: u64,
        _signed_image: &[u8],
    ) -> bool {
        false
    }

    fn write_firmware_region(
        &mut self,
        region_name: &str,
        offset: u32,
        data: &[u8],
    ) -> Result<(), StorageError>;

    fn fmap_regions(&mut self) -> &[FmapRegion];

    fn running_firmware_offset(&self) -> Option<u32> {
        None
    }

    fn firmware_slots(&mut self) -> Option<FirmwareSlots> {
        None
    }

    fn firmware_slots_expected(&mut self) -> bool {
        false
    }

    fn read_firmware_region(
        &mut self,
        region_name: &str,
        offset: u32,
        buffer: &mut [u8],
    ) -> Result<(), StorageError>;

    fn activate_slot(&mut self, _slot: &FmapRegion) -> Result<(), StorageError> {
        Err(StorageError::NotSupported)
    }

    fn platform_owns_trial(&self) -> bool {
        false
    }
}

pub trait PlatformHooks {
    fn pci_window_accessible(&self, _window: &crate::fdt::PciWindow) -> bool {
        true
    }

    fn on_exit_boot_services(&self) {}

    fn quiesce_dma(&self) {}

    fn on_tpm2_log_area_ready(&self, _address: u64, _size: usize) {}

    fn firmware_settings_available(&self) -> bool {
        false
    }

    fn show_firmware_settings(&self) -> bool {
        false
    }

    #[cfg(feature = "ui")]
    fn show_graphical_firmware_settings(&self) -> crate::ui::ScreenNav {
        self.show_firmware_settings();
        crate::ui::ScreenNav::Back
    }
}

pub use crabefi_drivers::platform::Timer;

pub trait TimestampRecorder {
    fn record(&self, id: u32);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResetType {
    Cold,
    Warm,
    Shutdown,
}

pub trait ResetHandler {
    fn reset(&self, reset_type: ResetType) -> !;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RngError {
    Unsupported,
    HardwareError,
    NotReady,
}

pub trait Rng {
    fn get_random(&self, buffer: &mut [u8]) -> Result<(), RngError>;
}

pub use crabefi_drivers::platform::{ConsoleInput, DebugOutput, Key, KeyState};

pub use crabefi_ui::FramebufferConfig;

pub struct TpmEventLogConfig<'a> {
    pub existing_log: Option<&'a [u8]>,
    pub log_area: Option<PlatformEventLog>,
    pub format: TpmLogFormat,
    pub tpm2_device: Tpm2DeviceConfig,
    pub tpm1_tis_base: Option<u64>,
}

pub struct PlatformEventLog {
    pub area: &'static mut [u8],
    pub used: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmLogFormat {
    CryptoAgile,
    Sha1Only,
    Both,
}

pub enum Tpm2DeviceConfig {
    None,
    TisMmio { base: u64 },
    Crb { control_area: u64, start: CrbStart },
    Driver(&'static mut dyn Tpm2Device),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrbStart {
    /// ACPI TPM2 start method 7 (full CRB register set).
    Crb,
    /// ACPI TPM2 start methods 2 and 8 (start doorbell, error bit, buffer regs only).
    Acpi,
}

impl Tpm2DeviceConfig {
    pub fn is_some(&self) -> bool {
        !matches!(self, Self::None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TpmPcrBanks {
    algorithms: [u16; 16],
    count: usize,
    truncated: bool,
}

impl TpmPcrBanks {
    pub fn new(algorithms: &[u16]) -> Self {
        let count = algorithms.len().min(16);
        let mut out = [0u16; 16];
        out[..count].copy_from_slice(&algorithms[..count]);
        let truncated = algorithms.len() > out.len();
        Self {
            algorithms: out,
            count,
            truncated,
        }
    }

    pub fn algorithms(&self) -> &[u16] {
        &self.algorithms[..self.count]
    }

    pub fn contains(&self, algorithm: u16) -> bool {
        self.algorithms().contains(&algorithm)
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }
}

#[derive(Clone, Copy)]
pub struct TpmDigest<'a> {
    pub algorithm: u16,
    pub digest: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TpmError {
    DeviceError,
    InvalidParameter,
    BufferTooSmall,
    Unsupported,
}

pub trait Tpm2Device: Send {
    fn active_pcr_banks(&self) -> TpmPcrBanks;

    fn manufacturer_id(&self) -> u32 {
        0
    }

    fn max_command_size(&self) -> u16 {
        0
    }

    fn max_response_size(&self) -> u16 {
        0
    }

    fn pcr_extend(&mut self, pcr_index: u32, digests: &[TpmDigest<'_>]) -> Result<(), TpmError>;

    fn submit_command(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TpmError>;
}

#[derive(Debug, Clone, Copy)]
pub struct RuntimeImageSource<'a> {
    pub bytes: &'a [u8],
    pub expected_sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
pub struct DeferredBufferConfig {
    /// Page-aligned physical base.
    pub base: u64,
    /// Page-aligned size, at least 12 KiB and below 4 GiB. First two pages
    /// are reserved for optional capsule descriptors.
    pub size: usize,
}

impl DeferredBufferConfig {
    pub const fn disabled() -> Self {
        Self { base: 0, size: 0 }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RuntimePlatformConfig<'a> {
    pub time: crabefi_runtime_abi::RuntimeTimeConfig,
    pub reset: crabefi_runtime_abi::RuntimeResetConfig,
    pub external_ranges: &'a [crabefi_runtime_abi::RuntimeExternalRange],
    pub deferred_buffer: DeferredBufferConfig,
    pub mm_proxy: crabefi_runtime_abi::MmProxyConfig,
}

pub use crabefi_drivers::platform::{EcamReadWidth, PciEcamRegion};

pub struct PlatformConfig<'a> {
    pub memory_map: &'a [MemoryRegion],
    pub timer: &'a dyn Timer,
    pub timestamp_recorder: Option<&'a dyn TimestampRecorder>,
    pub reset: &'a dyn ResetHandler,
    pub block_devices: &'a mut [&'a mut dyn BlockDevice],
    pub variable_storage: VariableStorage<'a>,
    pub debug_output: Option<&'a mut dyn DebugOutput>,
    pub console_input: Option<&'a mut dyn ConsoleInput>,
    pub peripherals: alloc::vec::Vec<crate::peripheral::Peripheral>,
    pub framebuffer: Option<FramebufferConfig>,
    pub acpi_rsdp: Option<u64>,
    pub smbios: Option<u64>,
    pub fdt: Option<&'a [u8]>,
    pub acpi_info: Option<crate::fdt::PlatformInfo>,
    pub discover_mmio: bool,
    pub firmware_info: Option<FirmwareInfo>,
    pub capsule_delivery: CapsuleDelivery<'a>,
    pub capsule_file_trigger: CapsuleFileTrigger,
    pub capsule_backend: Option<&'a mut dyn CapsuleBackend>,
    pub boot_events: Option<&'a [u8]>,
    pub hooks: Option<&'a dyn PlatformHooks>,
    pub rng: Option<&'a dyn Rng>,
    pub ecam_regions: &'a [PciEcamRegion],
    pub runtime_image: RuntimeImageSource<'a>,
    pub runtime: RuntimePlatformConfig<'a>,
    #[cfg(feature = "tpm")]
    pub tpm_event_log: Option<TpmEventLogConfig<'a>>,
    pub boot_policy: crate::boot_policy::BootPolicy,
    pub heap_init: HeapInit,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HeapInit {
    #[default]
    Managed,
    PreInitialized,
}

impl<'a> PlatformConfig<'a> {
    pub fn new(
        memory_map: &'a [MemoryRegion],
        timer: &'a dyn Timer,
        reset: &'a dyn ResetHandler,
        block_devices: &'a mut [&'a mut dyn BlockDevice],
        runtime_image: RuntimeImageSource<'a>,
        runtime: RuntimePlatformConfig<'a>,
    ) -> Self {
        Self {
            memory_map,
            timer,
            timestamp_recorder: None,
            reset,
            block_devices,
            variable_storage: VariableStorage::None,
            debug_output: None,
            console_input: None,
            peripherals: alloc::vec::Vec::new(),
            framebuffer: None,
            acpi_rsdp: None,
            smbios: None,
            fdt: None,
            acpi_info: None,
            discover_mmio: false,
            firmware_info: None,
            capsule_delivery: CapsuleDelivery::DiskOnly,
            capsule_file_trigger: CapsuleFileTrigger::OsIndications,
            capsule_backend: None,
            boot_events: None,
            hooks: None,
            rng: None,
            ecam_regions: &[],
            runtime_image,
            runtime,
            #[cfg(feature = "tpm")]
            tpm_event_log: None,
            boot_policy: crate::boot_policy::BootPolicy::default(),
            heap_init: HeapInit::Managed,
        }
    }

    #[cfg(all(
        feature = "native-boot",
        target_arch = "x86_64",
        not(feature = "secure-boot-enforced")
    ))]
    pub fn new_native(
        memory_map: &'a [MemoryRegion],
        timer: &'a dyn Timer,
        reset: &'a dyn ResetHandler,
        block_devices: &'a mut [&'a mut dyn BlockDevice],
    ) -> Self {
        Self::new(
            memory_map,
            timer,
            reset,
            block_devices,
            RuntimeImageSource {
                bytes: &[],
                expected_sha256: [0; 32],
            },
            RuntimePlatformConfig {
                time: Default::default(),
                reset: Default::default(),
                external_ranges: &[],
                deferred_buffer: DeferredBufferConfig::disabled(),
                mm_proxy: Default::default(),
            },
        )
    }
}

#[deprecated(note = "use PlatformConfig::new and set its fields")]
pub struct PlatformConfigBuilder<'a>(PlatformConfig<'a>);

#[expect(deprecated, reason = "implements the deprecated builder")]
impl<'a> PlatformConfigBuilder<'a> {
    pub fn new(
        memory_map: &'a [MemoryRegion],
        timer: &'a dyn Timer,
        reset: &'a dyn ResetHandler,
        block_devices: &'a mut [&'a mut dyn BlockDevice],
        runtime_image: RuntimeImageSource<'a>,
        runtime: RuntimePlatformConfig<'a>,
    ) -> Self {
        Self(PlatformConfig::new(
            memory_map,
            timer,
            reset,
            block_devices,
            runtime_image,
            runtime,
        ))
    }

    #[cfg(all(
        feature = "native-boot",
        target_arch = "x86_64",
        not(feature = "secure-boot-enforced")
    ))]
    pub fn new_native(
        memory_map: &'a [MemoryRegion],
        timer: &'a dyn Timer,
        reset: &'a dyn ResetHandler,
        block_devices: &'a mut [&'a mut dyn BlockDevice],
    ) -> Self {
        Self(PlatformConfig::new_native(
            memory_map,
            timer,
            reset,
            block_devices,
        ))
    }

    pub fn timestamp_recorder(mut self, value: &'a dyn TimestampRecorder) -> Self {
        self.0.timestamp_recorder = Some(value);
        self
    }

    #[cfg(feature = "spi-flash")]
    pub fn variable_store_locator(mut self, value: &'a dyn VariableStoreLocator) -> Self {
        self.0.variable_storage = VariableStorage::Spi(value);
        self
    }

    #[cfg(feature = "variable-store")]
    pub fn variable_storage(mut self, value: &'a mut dyn StorageBackend) -> Self {
        self.0.variable_storage = VariableStorage::Platform(value);
        self
    }

    pub fn debug_output(mut self, value: &'a mut dyn DebugOutput) -> Self {
        self.0.debug_output = Some(value);
        self
    }

    pub fn console_input(mut self, value: &'a mut dyn ConsoleInput) -> Self {
        self.0.console_input = Some(value);
        self
    }

    pub fn peripheral(mut self, value: crate::peripheral::Peripheral) -> Self {
        self.0.peripherals.push(value);
        self
    }

    pub fn framebuffer(mut self, value: FramebufferConfig) -> Self {
        self.0.framebuffer = Some(value);
        self
    }

    pub fn acpi_rsdp(mut self, value: u64) -> Self {
        self.0.acpi_rsdp = Some(value);
        self
    }

    pub fn smbios(mut self, value: u64) -> Self {
        self.0.smbios = Some(value);
        self
    }

    pub fn fdt(mut self, value: &'a [u8]) -> Self {
        self.0.fdt = Some(value);
        self
    }

    pub fn acpi_info(mut self, value: crate::fdt::PlatformInfo) -> Self {
        self.0.acpi_info = Some(value);
        self
    }

    pub fn discover_mmio(mut self, value: bool) -> Self {
        self.0.discover_mmio = value;
        self
    }

    pub fn firmware_info(mut self, value: FirmwareInfo) -> Self {
        self.0.firmware_info = Some(value);
        self
    }

    pub fn capsule_delivery(mut self, value: CapsuleDelivery<'a>) -> Self {
        self.0.capsule_delivery = value;
        self
    }

    pub fn capsule_backend(mut self, value: &'a mut dyn CapsuleBackend) -> Self {
        self.0.capsule_backend = Some(value);
        self
    }

    pub fn boot_events(mut self, value: &'a [u8]) -> Self {
        self.0.boot_events = Some(value);
        self
    }

    pub fn hooks(mut self, value: &'a dyn PlatformHooks) -> Self {
        self.0.hooks = Some(value);
        self
    }

    pub fn rng(mut self, value: &'a dyn Rng) -> Self {
        self.0.rng = Some(value);
        self
    }

    pub fn ecam_regions(mut self, value: &'a [PciEcamRegion]) -> Self {
        self.0.ecam_regions = value;
        self
    }

    #[cfg(feature = "tpm")]
    pub fn tpm_event_log(mut self, value: TpmEventLogConfig<'a>) -> Self {
        self.0.tpm_event_log = Some(value);
        self
    }

    pub fn boot_policy(mut self, value: crate::boot_policy::BootPolicy) -> Self {
        self.0.boot_policy = value;
        self
    }

    pub fn heap_init(mut self, value: HeapInit) -> Self {
        self.0.heap_init = value;
        self
    }

    pub fn build(self) -> PlatformConfig<'a> {
        self.0
    }
}
