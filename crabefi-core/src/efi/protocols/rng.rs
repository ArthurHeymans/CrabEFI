//! Reference: UEFI Specification 2.10, Section 37.2

use r_efi::efi::{Guid, Status};

use crate::arch::rng as arch_rng;
use crate::efi::utils::allocate_protocol_value_with_log;

pub const RNG_PROTOCOL_GUID: Guid = r_efi::protocols::rng::PROTOCOL_GUID;

const ALGORITHM_SP800_90_CTR_256: Guid = r_efi::protocols::rng::ALGORITHM_SP800_90_CTR_256_GUID;

extern "efiapi" fn rng_get_info(
    _this: *mut r_efi::protocols::rng::Protocol,
    rng_algorithm_list_size: *mut usize,
    rng_algorithm_list: *mut Guid,
) -> Status {
    if rng_algorithm_list_size.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let size = unsafe { *rng_algorithm_list_size };
    const REQUIRED_SIZE: usize = size_of::<Guid>();

    if size < REQUIRED_SIZE {
        unsafe {
            *rng_algorithm_list_size = REQUIRED_SIZE;
        }
        return Status::BUFFER_TOO_SMALL;
    }

    if rng_algorithm_list.is_null() {
        return Status::INVALID_PARAMETER;
    }

    log::debug!("RNG.GetInfo()");

    unsafe {
        *rng_algorithm_list_size = REQUIRED_SIZE;
        *rng_algorithm_list = ALGORITHM_SP800_90_CTR_256;
    }

    log::debug!("  -> SUCCESS (1 algorithm)");
    Status::SUCCESS
}

extern "efiapi" fn rng_get_rng(
    _this: *mut r_efi::protocols::rng::Protocol,
    rng_algorithm: *mut Guid,
    rng_value_length: usize,
    rng_value: *mut u8,
) -> Status {
    if rng_value.is_null() || rng_value_length == 0 {
        return Status::INVALID_PARAMETER;
    }

    log::debug!("RNG.GetRNG(length={})", rng_value_length);

    let algorithm = if rng_algorithm.is_null() {
        ALGORITHM_SP800_90_CTR_256
    } else {
        unsafe { *rng_algorithm }
    };

    if algorithm != ALGORITHM_SP800_90_CTR_256 {
        log::debug!("  -> UNSUPPORTED (algorithm not supported)");
        return Status::UNSUPPORTED;
    }

    let buffer = unsafe { core::slice::from_raw_parts_mut(rng_value, rng_value_length) };

    if !arch_rng::fill_random(buffer) {
        log::error!("RNG.GetRNG: hardware RNG failed");
        return Status::DEVICE_ERROR;
    }

    log::debug!("  -> SUCCESS (generated {} bytes)", rng_value_length);
    Status::SUCCESS
}

pub fn is_supported() -> bool {
    arch_rng::is_supported()
}

pub fn init() {
    arch_rng::init();
}

pub fn create_protocol() -> *mut r_efi::protocols::rng::Protocol {
    let ptr = allocate_protocol_value_with_log(
        "RNGProtocol",
        r_efi::protocols::rng::Protocol {
            get_info: rng_get_info,
            get_rng: rng_get_rng,
        },
    );

    if ptr.is_null() {
        return ptr;
    }

    log::info!("EFI_RNG_PROTOCOL installed");
    ptr
}
