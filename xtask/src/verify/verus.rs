//! Check the contracts that firmware callers need, not a count of functions.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, fs};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

mod source;

#[derive(Deserialize)]
struct Config {
    version: String,
    rust: String,
    targets: Vec<Target>,
}

#[derive(Deserialize)]
struct Target {
    directory: String,
    crate_name: String,
    required_items: BTreeSet<String>,
    contracts: BTreeSet<String>,
}

#[derive(Deserialize)]
struct Release {
    version: String,
    toolchain: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Report {
    verus: Release,
    verification_results: Results,
    func_details: BTreeMap<String, Details>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "kebab-case")]
struct Results {
    success: bool,
    errors: usize,
    verified: usize,
    is_verifying_entire_crate: bool,
}

#[derive(Deserialize)]
struct Details {
    failed_proof_notes: Vec<serde::de::IgnoredAny>,
}

pub(super) fn run(root: &Path) -> Result<()> {
    let config: Config = serde_json::from_slice(&fs::read(root.join("ci/verus.json"))?)?;
    ensure!(!config.targets.is_empty(), "no Verus targets configured");
    let dist = PathBuf::from(
        env::var_os("VERUS_ROOT")
            .context("set VERUS_ROOT to the extracted Verus distribution (see docs/BUILDING.md)")?,
    )
    .canonicalize()
    .context("locating VERUS_ROOT")?;
    for target in &config.targets {
        super::ci_group(&format!("Verus: {}", target.directory), || {
            target.verify(root, &dist, &config)
        })?;
    }
    Ok(())
}

impl Target {
    fn verify(&self, root: &Path, dist: &Path, config: &Config) -> Result<()> {
        let dir = root.join(&self.directory);
        source::check(&dir.join("src"))?;
        // A Cargo cache hit can produce no report. Use a fresh directory per
        // package, even when the caller normally shares intermediate files.
        let target = tempfile::tempdir()?;
        let output = Command::new(dist.join("cargo-verus"))
            .current_dir(root)
            // `cargo run` sets CARGO to the nightly binary, bypassing rustup.
            .env_remove("CARGO")
            .env_remove("RUSTC")
            .env_remove("RUSTC_WRAPPER")
            .env_remove("RUSTC_WORKSPACE_WRAPPER")
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env("RUSTUP_TOOLCHAIN", &config.rust)
            .env("CARGO_BUILD_BUILD_DIR", target.path())
            .args(["verus", "verify", "--manifest-path"])
            .arg(dir.join("Cargo.toml"))
            .args(["--locked", "--target-dir"])
            .arg(target.path())
            .args(["--", "--no-cheating", "--output-json", "-L"])
            .arg(dist)
            .arg("--extern")
            .arg(format!("vstd={}", dist.join("libvstd.rlib").display()))
            .arg("--import")
            .arg(format!("vstd={}", dist.join("vstd.vir").display()))
            .stderr(Stdio::inherit())
            .output()
            .context("running cargo-verus")?;
        if !output.status.success() {
            // rustc writes source diagnostics to inherited stderr. If Cargo
            // failed before verification there may be no report at all.
            let stdout = String::from_utf8_lossy(&output.stdout);
            let tail = stdout.lines().rev().take(20).collect::<Vec<_>>();
            for line in tail.into_iter().rev() {
                eprintln!("{line:.512}");
            }
            bail!("{}: cargo-verus {}", self.directory, output.status);
        }
        self.check_reports(&output.stdout, config)?;
        let names = self
            .contracts
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        println!("{}: verified {names}", self.directory);
        Ok(())
    }

    fn check_reports(&self, stdout: &[u8], config: &Config) -> Result<()> {
        let prefix = format!("{}::", self.crate_name);
        let mut missing = self.required_items.clone();
        let mut found = BTreeSet::new();
        // Verified dependencies can emit their own JSON objects before the root.
        for report in serde_json::Deserializer::from_slice(stdout).into_iter::<Report>() {
            let report = report.map_err(|error| {
                let output = String::from_utf8_lossy(stdout);
                let line = output
                    .lines()
                    .nth(error.line().saturating_sub(1))
                    .unwrap_or_default();
                anyhow::anyhow!("reading Verus report: {error}: {line:.512}")
            })?;
            let release = report.verus;
            ensure!(
                release.version == config.version
                    && release.toolchain.starts_with(&format!("{}-", config.rust)),
                "expected Verus {} on Rust {}, got {} on {}",
                config.version,
                config.rust,
                release.version,
                release.toolchain
            );
            let r = report.verification_results;
            ensure!(
                r.success && r.errors == 0 && r.verified > 0 && r.is_verifying_entire_crate,
                "incomplete Verus run for {}: {r:?}",
                self.directory
            );
            for (name, details) in report.func_details {
                ensure!(
                    details.failed_proof_notes.is_empty(),
                    "failed proof: {name}"
                );
                if let Some(item) = name.strip_prefix(&prefix) {
                    missing.remove(item);
                    if let Some(contract) = item.strip_prefix("contracts::") {
                        found.insert(contract.to_owned());
                    }
                }
            }
        }
        ensure!(!found.is_empty(), "{}: no contract report", self.directory);
        ensure!(
            missing.is_empty(),
            "{}: Verus skipped {missing:?}",
            self.directory
        );
        ensure!(
            found == self.contracts,
            "{}: expected contracts {:?}, Verus reported {found:?}",
            self.directory,
            self.contracts
        );
        Ok(())
    }
}
