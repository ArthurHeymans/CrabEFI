//! Lazy `OnceLock`-cached FAT ESP disk image for `ExitBootServices` profiles.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result, bail};

/// Lazily builds the test FAT ESP disk image at most once per `verify femu` run,
/// only when at least one selected profile requires it.
pub(crate) struct EspCache {
    app_path: PathBuf,
    disk: OnceLock<Result<Vec<u8>, String>>,
}

impl EspCache {
    pub(crate) fn new(root: &Path, efi_app_override: Option<&Path>) -> Self {
        let app_path = match efi_app_override {
            Some(path) => path.to_path_buf(),
            None => root.join(
                "test-apps/image-exit-test/target/x86_64-unknown-uefi/release/image-exit-test.efi",
            ),
        };
        Self {
            app_path,
            disk: OnceLock::new(),
        }
    }

    /// Returns the cached ESP image bytes, building it on first request.
    pub(crate) fn get(&self) -> Result<&[u8]> {
        let cached = self
            .disk
            .get_or_init(|| build_esp_disk(&self.app_path).map_err(|err| format!("{err:#}")));
        match cached {
            Ok(bytes) => Ok(bytes.as_slice()),
            Err(msg) => bail!("{msg}"),
        }
    }
}

fn build_esp_disk(app_path: &Path) -> Result<Vec<u8>> {
    if !app_path.exists() {
        bail!(
            "EFI test app not found at {} (build with `./crabefi build-test-app image-exit-test` or pass --efi-app)",
            app_path.display()
        );
    }
    let temp = tempfile::tempdir()?;
    let disk_path = temp.path().join("esp.img");
    crate::disk::create_test_disk(
        disk_path.to_str().context("non-UTF8 temp path")?,
        Some(app_path.to_str().context("non-UTF8 efi app path")?),
        crate::Arch::X86_64,
    )?;
    fs::read(&disk_path)
        .with_context(|| format!("reading generated ESP at {}", disk_path.display()))
}
