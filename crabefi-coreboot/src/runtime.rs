pub(crate) fn runtime_image_source() -> crabefi::RuntimeImageSource<'static> {
    #[cfg(not(feature = "external-runtime-image"))]
    {
        crabefi::BUNDLED_RUNTIME_IMAGE
    }

    #[cfg(feature = "external-runtime-image")]
    {
        crabefi::RuntimeImageSource {
            bytes: crate::runtime_blob::RUNTIME_IMAGE,
            expected_sha256: crate::runtime_blob::RUNTIME_IMAGE_SHA256,
        }
    }
}

const EXTERNAL_RANGES: &[crabefi::RuntimeExternalRange] = if cfg!(feature = "qemu-virt-flash") {
    &[crabefi::RuntimeExternalRange::mmio(0x0400_0000, 0x10_0000)]
} else {
    &[]
};

pub(crate) fn runtime_platform_config() -> crabefi::RuntimePlatformConfig<'static> {
    unsafe extern "C" {
        static _deferred_buffer_start: u8;
        static _deferred_buffer_end: u8;
    }

    // Coreboot only preserves this range via the CapsuleUpdateData reservation.
    let deferred_buffer = if cfg!(feature = "capsule-on-disk-only") {
        crabefi::DeferredBufferConfig::disabled()
    } else {
        let start = core::ptr::addr_of!(_deferred_buffer_start) as usize;
        let end = core::ptr::addr_of!(_deferred_buffer_end) as usize;
        let size = end
            .checked_sub(start)
            .expect("deferred-buffer linker symbols are reversed");
        assert!(
            start.is_multiple_of(4096) && size != 0 && size.is_multiple_of(4096),
            "deferred-buffer linker range must be nonzero and page aligned"
        );
        crabefi::DeferredBufferConfig {
            base: start as u64,
            size,
        }
    };

    #[cfg(target_arch = "x86_64")]
    let (time, reset) = (
        crabefi::RuntimeTimeConfig {
            mechanism: crabefi::time_mechanism::X86_CMOS,
            reserved: 0,
            io_or_mmio_base: 0,
        },
        crabefi::RuntimeResetConfig {
            mechanism: crabefi::reset_mechanism::X86_LEGACY,
            reserved: 0,
            io_or_mmio_base: 0xcf9,
        },
    );
    #[cfg(target_arch = "aarch64")]
    let (time, reset) = (
        crabefi::RuntimeTimeConfig {
            mechanism: crabefi::time_mechanism::UNSUPPORTED,
            reserved: 0,
            io_or_mmio_base: 0,
        },
        crabefi::RuntimeResetConfig {
            mechanism: crabefi::reset_mechanism::PSCI_SMC,
            reserved: 0,
            io_or_mmio_base: 0,
        },
    );
    #[cfg(target_arch = "riscv64")]
    let (time, reset) = (
        crabefi::RuntimeTimeConfig {
            mechanism: crabefi::time_mechanism::UNSUPPORTED,
            reserved: 0,
            io_or_mmio_base: 0,
        },
        crabefi::RuntimeResetConfig {
            mechanism: crabefi::reset_mechanism::SBI_SRST,
            reserved: 0,
            io_or_mmio_base: 0,
        },
    );
    #[cfg(feature = "payload-mm")]
    let mm_proxy = crate::payload_mm::runtime_config();
    #[cfg(not(feature = "payload-mm"))]
    let mm_proxy = Default::default();
    crabefi::RuntimePlatformConfig {
        time,
        reset,
        external_ranges: EXTERNAL_RANGES,
        deferred_buffer,
        mm_proxy,
    }
}
