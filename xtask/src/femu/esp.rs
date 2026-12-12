//! Lazy cached FAT ESP disk images for `ExitBootServices` and EFI-app profiles.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};

const DEFAULT_EXIT_APP: &str =
    "test-apps/image-exit-test/target/x86_64-unknown-uefi/release/image-exit-test.efi";

type CachedEsp = Result<Arc<[u8]>, String>;

/// Lazily builds and caches FAT ESP disk images keyed by EFI application path.
pub(crate) struct EspCache {
    root: PathBuf,
    override_app: Option<PathBuf>,
    disks: Mutex<HashMap<PathBuf, CachedEsp>>,
}

impl EspCache {
    pub(crate) fn new(root: &Path, efi_app_override: Option<&Path>) -> Self {
        Self {
            root: root.to_path_buf(),
            override_app: efi_app_override.map(Path::to_path_buf),
            disks: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the cached default `image-exit-test.efi` ESP image bytes.
    pub(crate) fn get(&self) -> Result<Arc<[u8]>> {
        self.get_app(DEFAULT_EXIT_APP)
    }

    /// Network boot serves the EFI binary itself, without a disk or partition table.
    pub(crate) fn raw_app(&self, default: &str) -> Result<Arc<[u8]>> {
        let path = self
            .override_app
            .clone()
            .unwrap_or_else(|| self.root.join(default));
        fs::read(&path)
            .map(Arc::from)
            .with_context(|| format!("reading {}", path.display()))
    }

    /// Returns a cached ESP image for `relative_default` (or the `--efi-app` override).
    pub(crate) fn get_app(&self, relative_default: &str) -> Result<Arc<[u8]>> {
        let app_path = match &self.override_app {
            Some(path) => path.clone(),
            None => self.root.join(relative_default),
        };
        let mut cache = self.disks.lock().unwrap();
        let entry = cache.entry(app_path.clone()).or_insert_with(|| {
            build_esp_disk(&app_path)
                .map(Arc::from)
                .map_err(|err| format!("{err:#}"))
        });
        match entry {
            Ok(bytes) => Ok(Arc::clone(bytes)),
            Err(msg) => bail!("{msg}"),
        }
    }
}

fn build_esp_disk(app_path: &Path) -> Result<Vec<u8>> {
    if !app_path.exists() {
        bail!(
            "EFI test app not found at {} (build the test app or pass --efi-app)",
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
