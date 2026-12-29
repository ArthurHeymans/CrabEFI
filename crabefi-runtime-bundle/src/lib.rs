#![no_std]
#![deny(unsafe_code)]

#[cfg(all(target_arch = "x86_64", feature = "secure-boot"))]
const IMAGE_BYTES: &[u8] = include_bytes!("../images/x86_64/runtime.img");
#[cfg(all(target_arch = "x86_64", not(feature = "secure-boot")))]
const IMAGE_BYTES: &[u8] = include_bytes!("../images/basic/x86_64/runtime.img");
#[cfg(all(target_arch = "x86_64", feature = "secure-boot"))]
const DIGEST_BYTES: &[u8; 32] = include_bytes!("../images/x86_64/sha256.bin");
#[cfg(all(target_arch = "x86_64", not(feature = "secure-boot")))]
const DIGEST_BYTES: &[u8; 32] = include_bytes!("../images/basic/x86_64/sha256.bin");

#[cfg(all(target_arch = "aarch64", feature = "secure-boot"))]
const IMAGE_BYTES: &[u8] = include_bytes!("../images/aarch64/runtime.img");
#[cfg(all(target_arch = "aarch64", not(feature = "secure-boot")))]
const IMAGE_BYTES: &[u8] = include_bytes!("../images/basic/aarch64/runtime.img");
#[cfg(all(target_arch = "aarch64", feature = "secure-boot"))]
const DIGEST_BYTES: &[u8; 32] = include_bytes!("../images/aarch64/sha256.bin");
#[cfg(all(target_arch = "aarch64", not(feature = "secure-boot")))]
const DIGEST_BYTES: &[u8; 32] = include_bytes!("../images/basic/aarch64/sha256.bin");

#[cfg(all(target_arch = "riscv64", feature = "secure-boot"))]
const IMAGE_BYTES: &[u8] = include_bytes!("../images/riscv64/runtime.img");
#[cfg(all(target_arch = "riscv64", not(feature = "secure-boot")))]
const IMAGE_BYTES: &[u8] = include_bytes!("../images/basic/riscv64/runtime.img");
#[cfg(all(target_arch = "riscv64", feature = "secure-boot"))]
const DIGEST_BYTES: &[u8; 32] = include_bytes!("../images/riscv64/sha256.bin");
#[cfg(all(target_arch = "riscv64", not(feature = "secure-boot")))]
const DIGEST_BYTES: &[u8; 32] = include_bytes!("../images/basic/riscv64/sha256.bin");

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
)))]
compile_error!("CrabEFI has no bundled Runtime Services image for this architecture");

pub static IMAGE: &[u8] = IMAGE_BYTES;

pub const SHA256: [u8; 32] = *DIGEST_BYTES;

#[cfg(test)]
mod tests {
    use crabefi_runtime_abi::{ValidatedImage, architecture, feature_bits};
    use sha2::{Digest, Sha256};

    fn validate(bytes: &[u8], digest: &[u8; 32], arch: u16, secure_boot: bool) {
        let image = ValidatedImage::parse(bytes, arch).expect("valid bundled runtime image");
        let expected = feature_bits::REQUIRED
            | if secure_boot {
                feature_bits::SECURE_BOOT
            } else {
                0
            };
        assert_eq!(image.header().feature_bits, expected);
        let actual: [u8; 32] = Sha256::digest(bytes).into();
        assert_eq!(&actual, digest);
    }

    #[test]
    fn bundles_are_digest_and_capability_bound() {
        validate(
            include_bytes!("../images/x86_64/runtime.img"),
            include_bytes!("../images/x86_64/sha256.bin"),
            architecture::X86_64,
            true,
        );
        validate(
            include_bytes!("../images/basic/x86_64/runtime.img"),
            include_bytes!("../images/basic/x86_64/sha256.bin"),
            architecture::X86_64,
            false,
        );
        validate(
            include_bytes!("../images/aarch64/runtime.img"),
            include_bytes!("../images/aarch64/sha256.bin"),
            architecture::AARCH64,
            true,
        );
        validate(
            include_bytes!("../images/basic/aarch64/runtime.img"),
            include_bytes!("../images/basic/aarch64/sha256.bin"),
            architecture::AARCH64,
            false,
        );
        validate(
            include_bytes!("../images/riscv64/runtime.img"),
            include_bytes!("../images/riscv64/sha256.bin"),
            architecture::RISCV64,
            true,
        );
        validate(
            include_bytes!("../images/basic/riscv64/runtime.img"),
            include_bytes!("../images/basic/riscv64/sha256.bin"),
            architecture::RISCV64,
            false,
        );
    }

    #[test]
    fn rejects_duplicate_patch_destinations_before_loading() {
        use crabefi_runtime_abi::{AbiError, RELOCATION_SIZE};
        let bytes = include_bytes!("../images/basic/x86_64/runtime.img");
        let image = ValidatedImage::parse(bytes, architecture::X86_64).unwrap();
        let first = image.header().relocation_offset as usize;
        let second = first + RELOCATION_SIZE;
        let mut duplicate = bytes.to_vec();
        duplicate.copy_within(first..second, second);
        assert_eq!(
            ValidatedImage::parse(&duplicate, architecture::X86_64).err(),
            Some(AbiError::BadRelocation)
        );
    }

    #[test]
    fn rejects_relocation_slots_in_an_unused_read_only_section() {
        use crabefi_runtime_abi::{AbiError, SECTION_SIZE, section_flags};
        let bytes = include_bytes!("../images/basic/x86_64/runtime.img");
        let image = ValidatedImage::parse(bytes, architecture::X86_64).unwrap();
        let index = (0..usize::from(image.header().section_count))
            .find(|&i| {
                let section = image.section(i).unwrap();
                !section.writable() && !section.executable()
            })
            .unwrap();
        let mut section = image.section(index).unwrap();
        section.flags |= section_flags::RELOCATION_SLOTS;
        let start = image.header().section_offset as usize + index * SECTION_SIZE;
        let mut invalid = bytes.to_vec();
        invalid[start..start + SECTION_SIZE].copy_from_slice(&section.to_bytes());
        assert_eq!(
            ValidatedImage::parse(&invalid, architecture::X86_64).err(),
            Some(AbiError::BadRelocation)
        );
    }

    #[test]
    fn selected_bundle_matches_cargo_capability() {
        let architecture = if cfg!(target_arch = "x86_64") {
            architecture::X86_64
        } else if cfg!(target_arch = "aarch64") {
            architecture::AARCH64
        } else {
            architecture::RISCV64
        };
        validate(
            super::IMAGE,
            &super::SHA256,
            architecture,
            cfg!(feature = "secure-boot"),
        );
    }
}
