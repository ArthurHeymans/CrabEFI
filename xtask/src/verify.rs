//! Host, formal-verification, sanitizer, and fuzzing runners.
//!
//! Consolidates the verification checks previously split across `ci/*.sh` and
//! inline CI steps into a single typed `xtask` surface (`./crabefi verify`).

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, bail, ensure};
use clap::{Subcommand, ValueEnum};

use crate::{checks, parse_rustc_host, pinned_toolchain, runtime};

/// Verification subcommands exposed under `./crabefi verify`.
#[derive(Debug, Subcommand)]
pub(crate) enum VerifyCommand {
    /// Prove page ownership with the Verus distribution in VERUS_ROOT
    Verus,
    /// Run Kani formal verification proofs by exact harness name
    Kani {
        /// Proof group to run (default: all)
        #[arg(long, value_enum, default_value_t = KaniGroup::All)]
        group: KaniGroup,
    },
    /// Run host unit tests under Miri to check unsafe code
    Miri,
    /// Run parser fuzz targets for a bounded duration
    Fuzz {
        /// Seconds to run each target
        #[arg(long, default_value_t = 60)]
        seconds: u64,
        /// Run only a single named fuzz target (default: all)
        #[arg(long)]
        target: Option<String>,
        /// Maximum number of fuzz targets to run in parallel
        #[arg(short = 'j', long)]
        jobs: Option<usize>,
    },
    /// Run standalone host regression tests for coreboot/driver logic and CFR
    FeatureTests,
    /// Run all host-side unit, feature, excluded-crate, and capability tests
    Host,
    /// Run fast local checks: formatting, host tests, and host clippy
    Fast,
    /// Run strict hardware/driver validation suites against the real CrabEFI ELF in femu
    Femu {
        /// Validation suite(s) to run (repeatable; defaults to the suites for the
        /// default build; net-boot, memory-boot and ui suites need --suite)
        #[arg(long)]
        suite: Vec<String>,
        /// Run only a single named profile (bare name or `suite/profile`)
        #[arg(long)]
        profile: Option<String>,
        /// List available femu suites and profiles and exit
        #[arg(long)]
        list: bool,
        /// Path to the CrabEFI x86-64 ELF (defaults to target/x86_64-unknown-none/release/crabefi)
        #[arg(long)]
        elf: Option<PathBuf>,
        /// Path to a bootable EFI test app (defaults to image-exit-test.efi) for ExitBootServices quiesce profiles
        #[arg(long)]
        efi_app: Option<PathBuf>,
        /// Maximum number of profiles to run in parallel
        #[arg(short = 'j', long)]
        jobs: Option<usize>,
    },
    /// Run full verification: fast checks, Miri, Kani, Verus, and runtime bundle check
    Full {
        /// Also rebuild all six runtime images to check bundle freshness
        #[arg(long)]
        rebuild_bundle: bool,
    },
}

/// Subset of Kani harnesses to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum KaniGroup {
    /// Run every Kani proof (workspace + runtime SVAM)
    All,
    /// Run workspace proofs in `crabefi-bounds` and `crabefi-memmap`
    Workspace,
    /// Run runtime address-mapping proofs in `crabefi-runtime-image`
    Svam,
}

struct KaniHarness {
    package: &'static str,
    harness: &'static str,
}

/// Workspace Kani harnesses run by exact name so renames/deletions fail CI.
const WORKSPACE_KANI_HARNESSES: &[KaniHarness] = &[
    KaniHarness {
        package: "crabefi-bounds",
        harness: "proofs::pages_cover_exactly_the_length",
    },
    KaniHarness {
        package: "crabefi-bounds",
        harness: "proofs::mask_admits_only_allocations_whose_last_byte_is_visible",
    },
    KaniHarness {
        package: "crabefi-bounds",
        harness: "proofs::dma_translation_maps_every_byte_into_the_window",
    },
    KaniHarness {
        package: "crabefi-bounds",
        harness: "proofs::subrange_is_half_open_and_inside_the_buffer",
    },
    KaniHarness {
        package: "crabefi-bounds",
        harness: "proofs::cache_maintenance_covers_the_buffer_and_at_most_one_extra_line_each_side",
    },
    KaniHarness {
        package: "crabefi-bounds",
        harness: "proofs::aligned_sync_prefix_is_valid_cache_subrange",
    },
    KaniHarness {
        package: "crabefi-bounds",
        harness: "proofs::block_range_stays_inside_the_device",
    },
    KaniHarness {
        package: "crabefi-bounds",
        harness: "proofs::mmio_access_is_aligned_and_inside_the_region",
    },
    KaniHarness {
        package: "crabefi-bounds",
        harness: "proofs::mmio_region_is_nonempty_nonnull_and_does_not_wrap",
    },
    KaniHarness {
        package: "crabefi-memmap",
        harness: "proofs::descriptor_and_owner_splits_agree",
    },
    KaniHarness {
        package: "crabefi-memmap",
        harness: "proofs::owner_split_keeps_every_page_owned_once",
    },
    KaniHarness {
        package: "crabefi-memmap",
        harness: "proofs::exact_cover_requires_an_exact_tiling",
    },
    KaniHarness {
        package: "crabefi-boot",
        harness: "proofs::vercmp_is_reflexive_and_antisymmetric",
    },
    KaniHarness {
        package: "crabefi-boot",
        harness: "proofs::glob_match_is_panic_free_and_matches_wildcards",
    },
    KaniHarness {
        package: "crabefi-boot",
        harness: "proofs::grub_lexer_always_makes_progress_without_panicking",
    },
    KaniHarness {
        package: "crabefi-boot",
        harness: "proofs::grub_path_normalization_never_emits_traversal_or_nul",
    },
    KaniHarness {
        package: "crabefi-boot",
        harness: "proofs::grub_device_var_extraction_is_panic_free_and_valid",
    },
    KaniHarness {
        package: "crabefi-boot",
        harness: "proofs::bls_key_value_and_osrel_split_are_panic_free",
    },
];

/// Runtime image SVAM Kani harnesses run by exact name.
const SVAM_KANI_HARNESSES: &[&str] = &[
    "svam::proofs::svam_overlap_agrees_with_intersection",
    "svam::proofs::svam_validated_pair_has_disjoint_extents",
    "svam::proofs::svam_covered_translation_preserves_every_byte",
    "svam::proofs::svam_canonical_addresses_copy_their_top_bit",
    "svam::proofs::svam_canonical_ends_in_one_half_cover_the_range",
];

struct FuzzTarget {
    name: &'static str,
    max_len: usize,
}

/// Parser fuzz targets and their maximum input sizes.
const FUZZ_TARGETS: &[FuzzTarget] = &[
    FuzzTarget {
        name: "pe",
        max_len: 65536,
    },
    FuzzTarget {
        name: "partitions",
        max_len: 65536,
    },
    FuzzTarget {
        name: "fat",
        max_len: 131072,
    },
    FuzzTarget {
        name: "iso9660",
        max_len: 131072,
    },
    FuzzTarget {
        name: "boot_config",
        max_len: 4096,
    },
    FuzzTarget {
        name: "pkcs7",
        max_len: 8192,
    },
    FuzzTarget {
        name: "device_path",
        max_len: 70000,
    },
];

struct StandaloneTest {
    edition: &'static str,
    rel_path: &'static str,
    bin_name: &'static str,
}

const STANDALONE_TESTS: &[StandaloneTest] = &[
    StandaloneTest {
        edition: "2024",
        rel_path: "crabefi-coreboot/src/memory_map.rs",
        bin_name: "memory_map_tests",
    },
    StandaloneTest {
        edition: "2024",
        rel_path: "crabefi-core/src/efi/pool_free_list.rs",
        bin_name: "pool_free_list_tests",
    },
    StandaloneTest {
        edition: "2024",
        rel_path: "crabefi-drivers/src/drivers/nvme/logic.rs",
        bin_name: "nvme_logic_tests",
    },
    StandaloneTest {
        edition: "2024",
        rel_path: "crabefi-drivers/src/drivers/ahci/logic.rs",
        bin_name: "ahci_logic_tests",
    },
    StandaloneTest {
        edition: "2024",
        rel_path: "crabefi-drivers/src/drivers/sdhci/logic.rs",
        bin_name: "sdhci_logic_tests",
    },
    StandaloneTest {
        edition: "2024",
        rel_path: "crabefi-drivers/src/drivers/pci/access_rules.rs",
        bin_name: "pci_access_rules_tests",
    },
    StandaloneTest {
        edition: "2024",
        rel_path: "crabefi-drivers/src/drivers/pci/capability.rs",
        bin_name: "pci_capability_tests",
    },
    StandaloneTest {
        edition: "2024",
        rel_path: "crabefi-drivers/src/drivers/pci/command.rs",
        bin_name: "pci_command_tests",
    },
];

pub(crate) fn run(root: &Path, command: VerifyCommand) -> Result<()> {
    match command {
        VerifyCommand::Verus => run_verus(root),
        VerifyCommand::Kani { group } => run_kani(root, group),
        VerifyCommand::Miri => run_miri(root),
        VerifyCommand::Fuzz {
            seconds,
            target,
            jobs,
        } => run_fuzz(root, seconds, target.as_deref(), jobs),
        VerifyCommand::FeatureTests => run_feature_tests(root),
        VerifyCommand::Host => run_host(root),
        VerifyCommand::Fast => run_fast(root),
        VerifyCommand::Femu {
            suite,
            profile,
            list,
            elf,
            efi_app,
            jobs,
        } => {
            #[cfg(feature = "femu")]
            {
                crate::femu::run_femu_suites(crate::femu::RunOptions {
                    root,
                    suites: &suite,
                    profile: profile.as_deref(),
                    list,
                    elf: elf.as_deref(),
                    efi_app: efi_app.as_deref(),
                    jobs,
                })
            }
            #[cfg(not(feature = "femu"))]
            {
                let _ = (suite, profile, list, elf, efi_app, jobs);
                bail!(
                    "femu requires the optional `femu` feature: \
                     cargo run --release --manifest-path xtask/Cargo.toml --features femu -- verify femu"
                )
            }
        }
        VerifyCommand::Full { rebuild_bundle } => {
            run_verus(root)?;
            run_fast(root)?;
            run_miri(root)?;
            run_kani(root, KaniGroup::All)?;
            runtime::check_bundle(rebuild_bundle)
        }
    }
}

fn run_verus(root: &Path) -> Result<()> {
    let dist = PathBuf::from(
        env::var_os("VERUS_ROOT")
            .context("set VERUS_ROOT to the extracted Verus distribution (see docs/BUILDING.md)")?,
    )
    .canonicalize()
    .context("locating VERUS_ROOT")?;
    // Keep both Cargo outputs and intermediate files local to this proof run.
    let target = tempfile::tempdir()?;
    let output = Command::new(dist.join("cargo-verus"))
        .current_dir(root)
        // `cargo run` sets CARGO to the nightly binary, bypassing rustup.
        .env_remove("CARGO")
        .env("RUSTUP_TOOLCHAIN", "1.100.1")
        .env("CARGO_BUILD_BUILD_DIR", target.path())
        .env_remove("RUSTC_WRAPPER")
        .args(["verus", "verify", "-p", "crabefi-memmap", "--locked"])
        .arg("--target-dir")
        .arg(target.path())
        .args(["--", "--no-cheating", "--output-json"])
        .arg("-L")
        .arg(&dist)
        .arg("--extern")
        .arg(format!("vstd={}", dist.join("libvstd.rlib").display()))
        .arg("--import")
        .arg(format!("vstd={}", dist.join("vstd.vir").display()))
        .stderr(std::process::Stdio::inherit())
        .output()
        .context("running cargo-verus")?;
    ensure!(output.status.success(), "Verus failed: {}", output.status);
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("expected a fresh Verus report")?;
    let results = &report["verification-results"];
    ensure!(
        results["success"] == true
            && results["errors"] == 0
            && results["verified"].as_u64().is_some_and(|n| n > 0)
            && results["is-verifying-entire-crate"] == true,
        "incomplete Verus run: {results}"
    );
    // Derived methods count towards the total. Check the named entry points,
    // not just that Verus proved some nonzero number of functions.
    for name in [
        "MemoryType::eq",
        "exact_cover",
        "page_ownership::exact_cover",
        "page_ownership::next_tile",
        "page_ownership::touching_count",
        "page_ownership::split_allocation",
        "page_ownership::PageAllocation::contains",
        "page_ownership::PageAddr::from_bytes",
        "page_ownership::PageAddr::bytes",
        "page_ownership::PageAddr::checked_add",
        "page_ownership::PageAddr::pages_since",
        "page_ownership::PageCount::new",
        "page_ownership::PageCount::get",
        "page_ownership::PageCount::is_zero",
        "page_ownership::PageCount::bytes",
        "page_ownership::PageCount::covering_bytes",
        "page_ownership::PageRange::new",
        "page_ownership::PageRange::spanning",
        "page_ownership::PageRange::from_bytes",
        "page_ownership::PageRange::start",
        "page_ownership::PageRange::end",
        "page_ownership::PageRange::pages",
        "page_ownership::PageRange::start_bytes",
        "page_ownership::PageRange::end_bytes",
        "page_ownership::PageRange::is_empty",
        "page_ownership::PageRange::contains",
        "page_ownership::PageRange::intersection",
        "page_ownership::PageRange::overlaps",
        "page_ownership::PageRange::is_adjacent_to",
        "page_ownership::PageRange::split_around",
        "page_ownership::RangeSplit::replacement_count",
        "page_ownership::fits_after_replacement",
    ] {
        let path = format!("crabefi_memmap::{name}");
        ensure!(
            report["func-details"][&path].is_object(),
            "Verus skipped {path}"
        );
    }
    println!("crabefi-memmap: {} verified, 0 errors", results["verified"]);
    Ok(())
}

fn run_kani(root: &Path, group: KaniGroup) -> Result<()> {
    if matches!(group, KaniGroup::All | KaniGroup::Workspace) {
        for entry in WORKSPACE_KANI_HARNESSES {
            ci_group(&format!("{} {}", entry.package, entry.harness), || {
                let mut cmd = Command::new("cargo");
                cmd.current_dir(root).env_remove("RUSTC_WRAPPER").args([
                    "kani",
                    "-p",
                    entry.package,
                    "--exact",
                    "--harness",
                    entry.harness,
                    "--output-format",
                    "terse",
                ]);
                run_checked(&mut cmd, "cargo kani")
            })?;
        }
    }

    if matches!(group, KaniGroup::All | KaniGroup::Svam) {
        let runtime_dir = root.join("crabefi-runtime-image");
        for harness in SVAM_KANI_HARNESSES {
            ci_group(&format!("crabefi-runtime-image {harness}"), || {
                let mut cmd = Command::new("cargo");
                cmd.current_dir(&runtime_dir)
                    .env_remove("RUSTC_WRAPPER")
                    .args([
                        "kani",
                        "--exact",
                        "--harness",
                        harness,
                        "--output-format",
                        "terse",
                    ]);
                run_checked(&mut cmd, "cargo kani (svam)")
            })?;
        }
    }

    Ok(())
}

fn run_miri(root: &Path) -> Result<()> {
    // Host tests deliberately leak the RAM they hand the page allocator.
    let miriflags = match env::var("MIRIFLAGS") {
        Ok(existing)
            if existing
                .split_whitespace()
                .any(|f| f == "-Zmiri-ignore-leaks") =>
        {
            existing
        }
        Ok(existing) if !existing.trim().is_empty() => format!("{existing} -Zmiri-ignore-leaks"),
        _ => "-Zmiri-ignore-leaks".to_owned(),
    };

    let workspace_runs: &[&[&str]] = &[
        &["miri", "test", "--locked", "-p", "crabefi-core", "--lib"],
        &["miri", "test", "--locked", "-p", "crabefi-drivers", "--lib"],
        &["miri", "test", "--locked", "-p", "crabefi-boot", "--lib"],
        &["miri", "test", "--locked", "-p", "crabefi-memmap", "--lib"],
    ];

    for args in workspace_runs {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(root)
            .env_remove("RUSTC_WRAPPER")
            .env("MIRIFLAGS", &miriflags)
            .args(*args);
        run_checked(&mut cmd, "cargo miri test")?;
    }

    // Excluded crates run outside the repo so `.cargo/config.toml` is bypassed.
    let outside = outside_repo_dir();
    let toolchain = format!("+{}", pinned_toolchain()?);
    let excluded_runs: &[(&str, &[&str])] = &[
        ("crabefi-runtime-abi/Cargo.toml", &["--lib"]),
        ("crabefi-runtime-image/Cargo.toml", &["--bins"]),
    ];
    for (manifest, extra) in excluded_runs {
        let manifest_path = root.join(manifest);
        let mut cmd = Command::new("cargo");
        cmd.current_dir(&outside)
            .env_remove("RUSTC_WRAPPER")
            .env("MIRIFLAGS", &miriflags)
            .args([&toolchain, "miri", "test", "--locked", "--manifest-path"])
            .arg(&manifest_path)
            .args(*extra);
        run_checked(&mut cmd, "cargo miri test (excluded crate)")?;
    }

    Ok(())
}

fn run_fuzz(root: &Path, seconds: u64, filter: Option<&str>, jobs: Option<usize>) -> Result<()> {
    let selected: Vec<&FuzzTarget> = match filter {
        Some(name) => {
            let Some(found) = FUZZ_TARGETS.iter().find(|t| t.name == name) else {
                let valid = FUZZ_TARGETS
                    .iter()
                    .map(|t| t.name)
                    .collect::<Vec<_>>()
                    .join(", ");
                bail!("unknown fuzz target '{name}' (valid targets: {valid})");
            };
            vec![found]
        }
        None => FUZZ_TARGETS.iter().collect(),
    };

    let host = rustc_host(root)?;
    let fuzz_dir = root.join("fuzz");
    let temp_root = env::var_os("RUNNER_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir)
        .join("crabefi-fuzz");

    let mut build = Command::new("cargo");
    build
        .current_dir(&fuzz_dir)
        .args(["fuzz", "build", "-O", "--target", &host]);
    run_checked(&mut build, "cargo fuzz build")?;

    let default_jobs = std::thread::available_parallelism()
        .map(|n| n.get().min(4))
        .unwrap_or(1);
    let max_jobs = jobs.unwrap_or(default_jobs).clamp(1, selected.len().max(1));
    let time_arg = format!("-max_total_time={seconds}");

    // Resolve Cargo's target directory so CARGO_TARGET_DIR and build.target-dir
    // are honored when locating the built libFuzzer binaries.
    let meta_output = Command::new("cargo")
        .current_dir(&fuzz_dir)
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .output()
        .context("failed to run cargo metadata in fuzz/")?;
    ensure!(
        meta_output.status.success(),
        "cargo metadata in fuzz/ failed with {}",
        meta_output.status
    );
    let meta: serde_json::Value = serde_json::from_slice(&meta_output.stdout)
        .context("failed to parse cargo metadata output in fuzz/")?;
    let target_dir = PathBuf::from(
        meta["target_directory"]
            .as_str()
            .context("cargo metadata missing target_directory")?,
    );

    // Run the already-built libFuzzer binaries in parallel batches so a 4-core
    // CI runner finishes 7×60s targets in ~2 minutes instead of 7+ minutes.
    let bin_dir = target_dir.join(&host).join("release");
    let mut failures = Vec::new();
    for chunk in selected.chunks(max_jobs) {
        let mut results: Vec<(&str, Result<std::process::Output>)> =
            Vec::with_capacity(chunk.len());
        std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|target| {
                    let bin = bin_dir.join(target.name);
                    let corpus = temp_root.join(target.name);
                    let artifacts = fuzz_dir.join("artifacts").join(target.name);
                    let fuzz_dir = &fuzz_dir;
                    let time_arg = &time_arg;
                    scope.spawn(move || -> (&str, Result<std::process::Output>) {
                        let res = (|| {
                            fs::create_dir_all(&corpus).with_context(|| {
                                format!("create corpus dir {}", corpus.display())
                            })?;
                            fs::create_dir_all(&artifacts).with_context(|| {
                                format!("create artifacts dir {}", artifacts.display())
                            })?;
                            let max_len_arg = format!("-max_len={}", target.max_len);
                            let artifact_prefix =
                                format!("-artifact_prefix=artifacts/{}/", target.name);
                            let seeds = format!("seeds/{}", target.name);

                            let mut cmd = Command::new(&bin);
                            cmd.current_dir(fuzz_dir)
                                .env("ASAN_OPTIONS", "detect_odr_violation=0")
                                .arg(time_arg)
                                .arg(&max_len_arg)
                                .arg("-rss_limit_mb=4096")
                                .arg(&artifact_prefix)
                                .arg("-print_final_stats=1")
                                .arg(&corpus)
                                .arg(&seeds);
                            cmd.output()
                                .with_context(|| format!("failed to run {}", bin.display()))
                        })();
                        (target.name, res)
                    })
                })
                .collect();
            for handle in handles {
                results.push(handle.join().expect("fuzz worker thread panicked"));
            }
        });

        for (name, outcome) in results {
            ci_group(&format!("fuzz {name}"), || match outcome {
                Ok(output) => {
                    use std::io::Write;
                    let _ = std::io::stdout().write_all(&output.stdout);
                    let _ = std::io::stderr().write_all(&output.stderr);
                    if !output.status.success() {
                        failures.push(format!("{name} exited with {}", output.status));
                    }
                    Ok(())
                }
                Err(err) => {
                    failures.push(format!("{name}: {err:#}"));
                    Ok(())
                }
            })?;
        }
    }

    if !failures.is_empty() {
        bail!("fuzzing failed: {}", failures.join(", "));
    }

    Ok(())
}

fn run_feature_tests(root: &Path) -> Result<()> {
    let tmp = tempfile::tempdir().context("create tempdir for standalone feature tests")?;

    let extra_rustc_flags: Vec<String> = env::var("CARGO_HOST_RUSTFLAGS")
        .map(|flags| flags.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();

    for test in STANDALONE_TESTS {
        let src = root.join(test.rel_path);
        let out = tmp.path().join(test.bin_name);
        let mut compile = Command::new("rustc");
        compile
            .current_dir(root)
            .args(&extra_rustc_flags)
            .args(["--edition", test.edition, "--test"])
            .arg(&src)
            .arg("-o")
            .arg(&out);
        run_checked(&mut compile, "rustc --test")?;

        let mut run = Command::new(&out);
        run.current_dir(root);
        run_checked(&mut run, test.bin_name)?;
    }

    let host = rustc_host(root)?;
    let manifest = root.join("Cargo.toml");

    // Check real CFR writes, reads, deletion and error propagation.
    let mut cfr = Command::new("cargo");
    cfr.current_dir(root)
        .args(["test", "--locked", "--manifest-path"])
        .arg(&manifest)
        .args([
            "-p",
            "crabefi-core",
            "--target",
            &host,
            "--no-default-features",
            "--features",
            "cfr",
            "--test",
            "cfr_store",
        ]);
    run_checked(&mut cfr, "cargo test cfr_store")?;

    Ok(())
}

fn run_host(root: &Path) -> Result<()> {
    run_feature_tests(root)?;

    let workspace_runs: &[&[&str]] = &[
        &["test", "--locked", "--workspace"],
        &[
            "test",
            "--locked",
            "-p",
            "crabefi-coreboot",
            "--lib",
            "--features",
            "fallback-memory-map",
        ],
        &[
            "test",
            "--locked",
            "-p",
            "crabefi-coreboot",
            "--lib",
            "--features",
            "ui",
        ],
        &[
            "test",
            "--locked",
            "-p",
            "crabefi-core",
            "--features",
            "secure-boot,ui,elan-i2c,hid-i2c",
        ],
        &[
            "test",
            "--locked",
            "-p",
            "crabefi-drivers",
            "--lib",
            "--features",
            "ui",
        ],
    ];
    for args in workspace_runs {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(root).args(*args);
        run_checked(&mut cmd, "cargo test")?;
    }

    let outside = outside_repo_dir();
    let toolchain = format!("+{}", pinned_toolchain()?);
    let excluded_runs: &[(&str, &[&str])] = &[
        ("crabefi-runtime-abi/Cargo.toml", &[]),
        ("crabefi-runtime-image/Cargo.toml", &[]),
        (
            "crabefi-runtime-image/Cargo.toml",
            &["--features", "secure-boot"],
        ),
        ("crabefi-runtime-bundle/Cargo.toml", &[]),
        ("xtask/Cargo.toml", &[]),
    ];
    for (manifest, extra) in excluded_runs {
        let manifest_path = root.join(manifest);
        let mut cmd = Command::new("cargo");
        cmd.current_dir(&outside)
            .args([&toolchain, "test", "--locked", "--manifest-path"])
            .arg(&manifest_path)
            .args(*extra);
        run_checked(&mut cmd, "cargo test (excluded crate)")?;
    }

    checks::capabilities::check(root)
}

fn run_fast(root: &Path) -> Result<()> {
    let mut fmt = Command::new("cargo");
    fmt.current_dir(root).args(["fmt", "--all", "--check"]);
    run_checked(&mut fmt, "cargo fmt --all --check")?;
    crate::checks::test_fixtures::check(root)?;

    let outside = outside_repo_dir();
    let toolchain = format!("+{}", pinned_toolchain()?);
    for manifest in [
        "xtask/Cargo.toml",
        "crabefi-runtime-abi/Cargo.toml",
        "crabefi-runtime-image/Cargo.toml",
    ] {
        let manifest_path = root.join(manifest);
        let mut fmt = Command::new("cargo");
        fmt.current_dir(&outside)
            .args([&toolchain, "fmt", "--manifest-path"])
            .arg(&manifest_path)
            .args(["--", "--check"]);
        run_checked(&mut fmt, "cargo fmt --check")?;
    }

    run_host(root)?;

    for manifest in ["xtask/Cargo.toml", "crabefi-runtime-abi/Cargo.toml"] {
        let manifest_path = root.join(manifest);
        let mut clippy = Command::new("cargo");
        clippy
            .current_dir(&outside)
            .args([&toolchain, "clippy", "--locked", "--manifest-path"])
            .arg(&manifest_path)
            .args(["--", "-D", "warnings"]);
        run_checked(&mut clippy, "cargo clippy")?;
    }

    Ok(())
}

fn rustc_host(root: &Path) -> Result<String> {
    let output = Command::new("rustc")
        .arg("-vV")
        .current_dir(root)
        .output()
        .context("query rustc host triple")?;
    ensure!(output.status.success(), "rustc -vV: {}", output.status);
    let stdout = String::from_utf8(output.stdout)?;
    parse_rustc_host(&stdout)
        .map(str::to_owned)
        .context("rustc -vV has no valid host line")
}

fn outside_repo_dir() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_dir())
        .unwrap_or_else(env::temp_dir)
}

fn ci_group<T>(title: &str, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let in_ci = env::var_os("GITHUB_ACTIONS").is_some();
    if in_ci {
        println!("::group::{title}");
    } else {
        println!("== {title}");
    }
    let result = f();
    if in_ci {
        println!("::endgroup::");
    }
    result
}

fn run_checked(cmd: &mut Command, label: &str) -> Result<()> {
    let status = cmd.status().with_context(|| format!("spawn {label}"))?;
    ensure!(status.success(), "{label} failed with {status}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn extract_kani_proofs(path: &Path, prefix: &str) -> BTreeSet<String> {
        let src =
            fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let mut proofs = BTreeSet::new();
        let mut awaiting_fn = false;
        for line in src.lines() {
            let trimmed = line.trim();
            if trimmed == "#[kani::proof]" {
                awaiting_fn = true;
                continue;
            }
            if awaiting_fn {
                if trimmed.starts_with("#[") || trimmed.starts_with("//") || trimmed.is_empty() {
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("fn ") {
                    let name = rest.split('(').next().unwrap().trim();
                    proofs.insert(format!("{prefix}{name}"));
                }
                awaiting_fn = false;
            }
        }
        proofs
    }

    #[test]
    fn kani_harness_lists_match_source_proofs() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();

        let mut expected_workspace: BTreeSet<(String, String)> = BTreeSet::new();
        for (pkg, rel) in [
            ("crabefi-bounds", "crabefi-bounds/src/proofs.rs"),
            ("crabefi-memmap", "crabefi-memmap/src/proofs.rs"),
            ("crabefi-boot", "crabefi-boot/src/proofs.rs"),
        ] {
            for harness in extract_kani_proofs(&root.join(rel), "proofs::") {
                expected_workspace.insert((pkg.to_owned(), harness));
            }
        }
        let actual_workspace: BTreeSet<(String, String)> = WORKSPACE_KANI_HARNESSES
            .iter()
            .map(|h| (h.package.to_owned(), h.harness.to_owned()))
            .collect();
        assert_eq!(actual_workspace, expected_workspace);

        let expected_svam = extract_kani_proofs(
            &root.join("crabefi-runtime-image/src/svam.rs"),
            "svam::proofs::",
        );
        let actual_svam: BTreeSet<String> =
            SVAM_KANI_HARNESSES.iter().map(|&h| h.to_owned()).collect();
        assert_eq!(actual_svam, expected_svam);
    }
}
