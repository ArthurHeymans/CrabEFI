use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use crabefi_runtime_abi::format::ValidatedImage;
use crabefi_runtime_build::{Arch, ImageBuild, RuntimeArtifact, expected_capabilities, hex};
use sha2::{Digest, Sha256};

use crate::project_root;

pub fn bundle(arch: Arch, secure_boot: bool) -> Result<()> {
    let artifact = Image::Bundled.build(arch, secure_boot)?;
    let destination = bundle_directory(arch, secure_boot);
    fs::create_dir_all(&destination)?;
    atomic_copy(&artifact.image, &destination.join("runtime.img"))?;
    atomic_write(&destination.join("sha256.bin"), &artifact.digest)?;
    println!(
        "Updated bundled Runtime Services image: {}",
        destination.display()
    );
    Ok(())
}

fn bundle_directory(arch: Arch, secure_boot: bool) -> PathBuf {
    let images = project_root().join("crabefi-runtime-bundle/images");
    if secure_boot {
        images
    } else {
        images.join("basic")
    }
    .join(arch.dir_name())
}

pub fn check_bundle(rebuild: bool) -> Result<()> {
    for arch in [Arch::X86_64, Arch::Aarch64, Arch::Riscv64] {
        for secure_boot in [false, true] {
            let dir = bundle_directory(arch, secure_boot);
            let read = |name: &str| {
                let path = dir.join(name);
                fs::read(&path).with_context(|| format!("read {}", path.display()))
            };
            let digest = check_bundle_pair(
                &read("runtime.img")?,
                &read("sha256.bin")?,
                arch,
                secure_boot,
            )
            .with_context(|| format!("invalid runtime bundle in {}", dir.display()))?;
            if rebuild {
                let fresh = Image::Bundled.build(arch, secure_boot)?;
                check_bundle_freshness(digest, fresh.digest, arch, secure_boot)
                    .with_context(|| format!("stale runtime bundle in {}", dir.display()))?;
            }
        }
    }
    if rebuild {
        println!("All runtime bundles match the audited builds from current sources.");
    } else {
        println!(
            "All runtime bundle pairs are consistent. Use --rebuild to check source freshness."
        );
    }
    Ok(())
}

fn check_bundle_pair(
    image: &[u8],
    digest: &[u8],
    arch: Arch,
    secure_boot: bool,
) -> Result<[u8; 32]> {
    let actual: [u8; 32] = Sha256::digest(image).into();
    if actual.as_slice() != digest {
        bail!("sha256.bin does not match the raw SHA-256 of runtime.img");
    }
    let parsed = ValidatedImage::parse(image, arch.image_id())
        .map_err(|error| anyhow::anyhow!("runtime.img failed ABI validation: {error}"))?;
    if parsed.header().feature_bits != expected_capabilities(secure_boot) {
        bail!("runtime.img has the wrong capabilities for this bundle");
    }
    Ok(actual)
}

fn check_bundle_freshness(
    bundled: [u8; 32],
    rebuilt: [u8; 32],
    arch: Arch,
    secure_boot: bool,
) -> Result<()> {
    if bundled != rebuilt {
        let arch = arch
            .to_possible_value()
            .expect("all architectures have CLI names");
        let feature = if secure_boot { " --secure-boot" } else { "" };
        bail!(
            "checked-in SHA-256 {} differs from rebuilt {}; regenerate this profile with ./crabefi bundle-runtime --arch {}{feature}",
            hex(&bundled),
            hex(&rebuilt),
            arch.get_name(),
        );
    }
    Ok(())
}

fn atomic_copy(source: &Path, destination: &Path) -> Result<()> {
    let bytes = fs::read(source)
        .with_context(|| format!("read generated runtime image {}", source.display()))?;
    atomic_write(destination, &bytes)
}

fn atomic_write(destination: &Path, bytes: &[u8]) -> Result<()> {
    let temporary = destination.with_extension("tmp");
    fs::write(&temporary, bytes)
        .with_context(|| format!("write temporary bundle file {}", temporary.display()))?;
    fs::rename(&temporary, destination).with_context(|| {
        format!(
            "replace bundled runtime file {} with {}",
            destination.display(),
            temporary.display()
        )
    })?;
    Ok(())
}

#[derive(Clone, Copy)]
pub enum Image {
    /// The one in `crabefi-runtime-bundle`.
    Bundled,
    /// Keeps the variables in the flash of QEMU's Arm `virt` machine.
    QemuVirt,
}

impl Image {
    pub fn build(self, arch: Arch, secure_boot: bool) -> Result<RuntimeArtifact> {
        let root = project_root();
        let runtime = root.join("target/runtime");
        let (directory, program, output) = match self {
            Self::Bundled => (
                "crabefi-runtime-image",
                "crabefi-runtime-image",
                runtime.clone(),
            ),
            Self::QemuVirt => (
                "runtime-images/qemu-virt",
                "qemu-virt-runtime-image",
                runtime.join("qemu-virt"),
            ),
        };
        let output = if secure_boot {
            output
        } else {
            output.join("basic")
        };
        ImageBuild {
            arch,
            secure_boot,
            manifest: &root.join(directory).join("Cargo.toml"),
            program,
            toolchain: &crate::pinned_toolchain()?,
            target_dir: &runtime.join(".cargo").join(arch.dir_name()),
            output: &output.join(arch.dir_name()),
        }
        .run()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_pair_checks_raw_digest_architecture_and_capabilities() {
        let image = include_bytes!("../../crabefi-runtime-bundle/images/basic/x86_64/runtime.img");
        let digest: [u8; 32] = Sha256::digest(image).into();
        assert_eq!(
            check_bundle_pair(image, &digest, Arch::X86_64, false).unwrap(),
            digest
        );
        let mut corrupt = digest;
        corrupt[0] ^= 1;
        assert!(check_bundle_pair(image, &corrupt, Arch::X86_64, false).is_err());
        assert!(check_bundle_pair(image, &digest[..31], Arch::X86_64, false).is_err());
        assert!(check_bundle_pair(image, &digest, Arch::Aarch64, false).is_err());
        assert!(check_bundle_pair(image, &digest, Arch::X86_64, true).is_err());
    }

    #[test]
    fn matching_sidecar_is_not_proof_of_freshness() {
        assert!(check_bundle_freshness([1; 32], [1; 32], Arch::Aarch64, true).is_ok());
        for (arch, secure_boot, command) in [
            (
                Arch::Aarch64,
                true,
                "./crabefi bundle-runtime --arch aarch64 --secure-boot",
            ),
            (
                Arch::X86_64,
                false,
                "./crabefi bundle-runtime --arch x86-64",
            ),
        ] {
            let error = check_bundle_freshness([1; 32], [2; 32], arch, secure_boot).unwrap_err();
            assert!(error.to_string().ends_with(command), "{error}");
        }
    }
}
