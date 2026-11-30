//! Check additive firmware capabilities without workspace feature unification.

use std::{path::Path, process::Command};

use anyhow::{Context, Result, ensure};

const X86: &str = "x86_64-unknown-none";
const TARGETS: &[&str] = &[X86, "aarch64-unknown-none", "riscv64gc-unknown-none-elf"];
const CORE: &[&str] = &["-p", "crabefi-core"];
const COREBOOT: &[&str] = &["-p", "crabefi-coreboot"];
const RUNTIME: &[&str] = &["--manifest-path", "crabefi-runtime-image/Cargo.toml"];
const ABI: &[&str] = &["--manifest-path", "crabefi-runtime-abi/Cargo.toml"];
const BUNDLE: &[&str] = &["-p", "crabefi-runtime-bundle"];
const LEGACY_AUTH: &[&str] = &[
    "asn1",
    "cms",
    "der",
    "x509-cert",
    "num-bigint",
    "num-bigint-dig",
];
const BIGINT_AUTH: &[&str] = &["rsa", "crypto-bigint", "allocator-api2"];

pub(crate) fn check(root: &Path) -> Result<()> {
    let version = Command::new("rustc")
        .arg("-vV")
        .current_dir(root)
        .output()
        .context("query rustc host triple")?;
    ensure!(version.status.success(), "rustc -vV: {}", version.status);
    let version = String::from_utf8(version.stdout)?;
    let host = crate::parse_rustc_host(&version).context("rustc -vV has no valid host line")?;

    deny_dependencies(
        root,
        CORE,
        X86,
        "bundled-runtime-image,variable-store",
        &[
            "xhci",
            "rflasher-*",
            "rsa",
            "x509-cert",
            "cms",
            "der",
            "const-oid",
            "signature",
            "noto-sans-mono-bitmap",
        ],
    )?;
    deny_dependencies(
        root,
        COREBOOT,
        X86,
        "native-only",
        &[
            "crabefi-runtime-bundle",
            "crabefi-pkcs7",
            "rflasher-*",
            "sha1",
        ],
    )?;
    // The core's additive TPM feature may also be enabled by another consumer.
    cargo(root, "check", COREBOOT)
        .args([
            "--target",
            X86,
            "--release",
            "--no-default-features",
            "--features",
            "native-only,crabefi/tpm",
        ])
        .checked_status()?;
    let basic_auth = [BIGINT_AUTH, &["sha2"]].concat();
    deny_dependencies(root, RUNTIME, X86, "", &basic_auth)?;

    // Guard normal dependencies only: host tests may use independent implementations.
    // Cargo resolves target-specific edges separately, so check every runtime target.
    let runtime_auth = [LEGACY_AUTH, BIGINT_AUTH].concat();
    for target in TARGETS {
        deny_dependencies(root, RUNTIME, target, "full", &runtime_auth)?;
    }
    deny_dependencies(root, CORE, X86, "capsule-update", &["rflasher-*"])?;
    for features in ["secure-boot", "capsule-update"] {
        deny_dependencies(root, CORE, X86, features, LEGACY_AUTH)?;
    }

    for target in TARGETS {
        for (features, no_defaults) in [
            ("bundled-runtime-image,variable-store", true),
            ("full,ui,bundled-runtime-image", false),
        ] {
            let mut check = cargo(root, "check", CORE);
            check.args(["--target", target, "--release"]);
            select_features(&mut check, features, no_defaults).checked_status()?;
        }
    }
    for features in ["tpm", "secure-boot", "capsule-update", "ui", "cfr"] {
        select_features(&mut cargo(root, "check", CORE), features, true)
            .arg("--release")
            .checked_status()?;
    }

    for (features, kind, test) in [
        ("cfr", "--test", "cfr_store"),
        ("", "--doc", "platform::VariableStorage"),
    ] {
        select_features(&mut cargo(root, "test", CORE), features, true)
            .args(["--target", host, kind, test])
            .checked_status()?;
    }
    for features in ["", "variable-store", "full"] {
        select_features(&mut cargo(root, "test", CORE), features, true)
            .args(["--target", host, "--lib"])
            .checked_status()?;
    }
    if host == "x86_64-unknown-linux-gnu" {
        for features in [
            "variable-store,bundled-runtime-image",
            "full,bundled-runtime-image",
        ] {
            cargo(root, "test", CORE)
                .args([
                    "--target",
                    host,
                    "--features",
                    features,
                    "--test",
                    "runtime_lifecycle",
                ])
                .checked_status()?;
        }
    }
    cargo(root, "test", ABI)
        .args(["--target", host])
        .checked_status()?;
    for (scope, optional) in [(RUNTIME, "full"), (BUNDLE, "secure-boot")] {
        for features in ["", optional] {
            select_features(&mut cargo(root, "test", scope), features, true)
                .args(["--target", host])
                .checked_status()?;
        }
    }
    Ok(())
}

fn cargo(root: &Path, subcommand: &str, scope: &[&str]) -> Command {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .args([subcommand, "--locked"])
        .args(scope);
    cmd
}

fn select_features<'a>(cmd: &'a mut Command, features: &str, no_defaults: bool) -> &'a mut Command {
    if no_defaults {
        cmd.arg("--no-default-features");
    }
    if !features.is_empty() {
        cmd.args(["--features", features]);
    }
    cmd
}

trait CheckedStatus {
    fn checked_status(&mut self) -> Result<()>;
}

impl CheckedStatus for Command {
    fn checked_status(&mut self) -> Result<()> {
        let status = self.status().with_context(|| format!("run {self:?}"))?;
        ensure!(status.success(), "{self:?} failed: {status}");
        Ok(())
    }
}

fn deny_dependencies(
    root: &Path,
    scope: &[&str],
    target: &str,
    features: &str,
    denied: &[&str],
) -> Result<()> {
    let mut cmd = cargo(root, "tree", scope);
    select_features(&mut cmd, features, true).args([
        "--target", target, "--edges", "normal", "--prefix", "none", "--format", "{p}",
    ]);
    let output = cmd.output().with_context(|| format!("run {cmd:?}"))?;
    if !output.stderr.is_empty() {
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
    }
    ensure!(output.status.success(), "{cmd:?} failed: {}", output.status);
    let output = String::from_utf8(output.stdout)?;
    ensure!(!output.is_empty(), "{cmd:?} returned no packages");
    let unexpected = unexpected_packages(&output, denied);
    ensure!(
        unexpected.is_empty(),
        "unexpected dependencies in {cmd:?}: {}",
        unexpected.join(", ")
    );
    Ok(())
}

fn unexpected_packages<'a>(tree: &'a str, denied: &[&str]) -> Vec<&'a str> {
    let mut hits: Vec<_> = tree
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|package| {
            denied.iter().any(|rule| match rule.strip_suffix('*') {
                Some(prefix) => package.starts_with(prefix),
                None => package == rule,
            })
        })
        .collect();
    hits.sort_unstable();
    hits.dedup();
    hits
}

#[cfg(test)]
mod tests {
    use super::unexpected_packages;

    #[test]
    fn matches_package_names_not_versions_paths_or_similar_names() {
        let tree = "core v1 (/path/to/rsa)\nrsa-helper v1\nrflasher-core v1 (*)\nrsa v2\nrsa v1\n";
        assert_eq!(
            unexpected_packages(tree, &["rsa", "rflasher-*"]),
            ["rflasher-core", "rsa"]
        );
    }
}
