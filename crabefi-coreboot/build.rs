//! Build script for the coreboot payload binary.
//!
//! Handles linker script selection, runtime-image embedding, and payload symbols.

use crabefi_runtime_abi::{ValidatedImage, architecture};
use sha2::{Digest, Sha256};

#[cfg(feature = "payload-mm")]
#[path = "build/payload_mm.rs"]
mod payload_mm;

fn main() {
    let target = std::env::var("TARGET").unwrap_or_default();
    if std::env::var_os("CARGO_FEATURE_ENTRY64").is_some() && !target.starts_with("x86_64") {
        panic!("the entry64 feature is only supported on x86-64");
    }
    let runtime_architecture = if target.starts_with("x86_64") {
        architecture::X86_64
    } else if target.starts_with("aarch64") {
        architecture::AARCH64
    } else if target.starts_with("riscv64") {
        architecture::RISCV64
    } else {
        panic!("unsupported coreboot payload target: {target}");
    };
    let bundled_runtime = std::env::var_os("CARGO_FEATURE_BUNDLED_RUNTIME_IMAGE").is_some();
    let external_runtime = std::env::var_os("CARGO_FEATURE_EXTERNAL_RUNTIME_IMAGE").is_some();
    let native_only = std::env::var_os("CARGO_FEATURE_NATIVE_ONLY").is_some();
    let memory_boot = std::env::var_os("CARGO_FEATURE_MEMORY_BOOT").is_some();
    match (bundled_runtime, external_runtime, native_only, memory_boot) {
        (true, false, false, false) => println!(
            "cargo:warning=bundled-runtime-image uses a checked-in image, not local runtime source edits; verify with ./crabefi check-runtime-bundle --rebuild"
        ),
        (false, true, false, false) => embed_runtime_image(runtime_architecture),
        (false, false, false, true) => {
            // Everything else configures hardware or a boot path this
            // profile never runs.
            const ALLOWED: &[&str] = &[
                "MEMORY_BOOT",
                "ENTRY64",
                "EFI",
                "MAX_LOG_LEVEL_ERROR",
                "DEFAULT_LOG_LEVEL_ERROR",
            ];
            for (key, _) in std::env::vars_os() {
                let key = key.to_string_lossy();
                if let Some(feature) = key.strip_prefix("CARGO_FEATURE_") {
                    assert!(
                        ALLOWED.contains(&feature),
                        "memory-boot is incompatible with {feature}"
                    );
                }
            }
        }
        (false, false, true, false) => {
            assert!(target.starts_with("x86_64"), "native-only requires x86-64");
            for (env, feature) in [
                ("SECURE_BOOT_ENFORCED", "secure-boot-enforced"),
                ("PAYLOAD_MM", "payload-mm"),
                ("CAPSULE_ON_DISK_ONLY", "capsule-on-disk-only"),
                ("BOOT_EVENT_LOG", "boot-event-log"),
                ("EXTERNAL_BOOT_SETTING", "external-boot-setting"),
                (
                    "REPLAY_TEST_RESET_AFTER_PERSIST",
                    "replay-test-reset-after-persist",
                ),
                (
                    "PAYLOAD_MM_TEST_LOSE_READY_TO_BOOT",
                    "payload-mm-test-lose-ready-to-boot",
                ),
                ("UI", "ui"),
                ("USB_ON_DEMAND", "usb-on-demand"),
                ("DIRECT_LINUX_AUTOBOOT", "direct-linux-autoboot"),
            ] {
                assert!(
                    std::env::var_os(format!("CARGO_FEATURE_{env}")).is_none(),
                    "native-only is incompatible with {feature}"
                );
            }
        }
        _ => panic!(
            "select exactly one of bundled-runtime-image, external-runtime-image, native-only, or memory-boot (use --no-default-features to replace bundled-runtime-image)"
        ),
    }
    // The capability features follow from the profile; enabling one
    // directly must not give a profile another profile's modules.
    let firmware = bundled_runtime || external_runtime;
    for (feature, expected) in [
        ("EFI", firmware || memory_boot),
        ("FIRMWARE", firmware),
        ("DISCOVERY", firmware || native_only),
    ] {
        assert_eq!(
            std::env::var_os(format!("CARGO_FEATURE_{feature}")).is_some(),
            expected,
            "the {feature} capability does not match the selected profile"
        );
    }
    if firmware {
        embed_capsule_trust_store();
        #[cfg(feature = "payload-mm")]
        {
            assert!(target.starts_with("x86_64"), "payload-mm requires x86-64");
            payload_mm::embed();
        }
    }
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let manifest_path = std::path::Path::new(&manifest_dir);

    if target.starts_with("x86_64") {
        let ld = manifest_path.join("x86_64-coreboot.ld");
        println!("cargo:rerun-if-changed={}", ld.display());

        // Define the symbol before the linker script evaluates its PROVIDE fallback.
        println!("cargo:rerun-if-env-changed=PAYLOAD_BASE");
        let payload_base = std::env::var("PAYLOAD_BASE").unwrap_or_else(|_| "0x100000".to_string());
        println!("cargo:rustc-link-arg-bin=crabefi=--defsym=__payload_base={payload_base}");
        println!("cargo:rustc-link-arg-bin=crabefi=-T{}", ld.display());
        println!("cargo:rustc-link-arg-bin=crabefi=-no-pie");
    } else if target.starts_with("aarch64") {
        let ld = manifest_path.join("aarch64-coreboot.ld");
        println!("cargo:rerun-if-changed={}", ld.display());
        println!("cargo:rustc-link-arg-bin=crabefi=-T{}", ld.display());
        println!("cargo:rustc-link-arg-bin=crabefi=-no-pie");

        // Allow overriding the aarch64 payload base address at build time.
        // Default is for QEMU SBSA (DRAM starts at 0x100_0000_0000).
        // For QEMU virt (aarch64), set PAYLOAD_BASE=0x62000000.
        println!("cargo:rerun-if-env-changed=PAYLOAD_BASE");
        let payload_base =
            std::env::var("PAYLOAD_BASE").unwrap_or_else(|_| "0x10022000000".to_string());
        println!("cargo:rustc-link-arg-bin=crabefi=--defsym=PAYLOAD_BASE={payload_base}");
    } else if target.starts_with("riscv64") {
        let ld = manifest_path.join("riscv64-coreboot.ld");
        println!("cargo:rerun-if-changed={}", ld.display());
        println!("cargo:rustc-link-arg-bin=crabefi=-T{}", ld.display());
        println!("cargo:rustc-link-arg-bin=crabefi=-no-pie");

        // Allow overriding the riscv64 payload base address at build time.
        // Default is for QEMU virt (DRAM at 0x80000000, payload at +16MB).
        println!("cargo:rerun-if-env-changed=PAYLOAD_BASE");
        let payload_base =
            std::env::var("PAYLOAD_BASE").unwrap_or_else(|_| "0x81000000".to_string());
        println!("cargo:rustc-link-arg-bin=crabefi=--defsym=PAYLOAD_BASE={payload_base}");
    }
}

fn embed_runtime_image(expected_architecture: u16) {
    println!("cargo:rerun-if-env-changed=RUNTIME_IMAGE_PATH");
    println!("cargo:rerun-if-env-changed=RUNTIME_IMAGE_SHA256");
    let source = std::env::var("RUNTIME_IMAGE_PATH")
        .expect("RUNTIME_IMAGE_PATH is mandatory; build through ./crabefi build");
    println!(
        "cargo:warning=external-runtime-image embeds the image supplied via RUNTIME_IMAGE_PATH: {source}"
    );
    println!("cargo:rerun-if-changed={source}");
    let bytes = std::fs::read(&source).expect("read normalized runtime image");
    ValidatedImage::parse(&bytes, expected_architecture)
        .expect("runtime image failed checked format/architecture validation");
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let expected =
        std::env::var("RUNTIME_IMAGE_SHA256").expect("RUNTIME_IMAGE_SHA256 is mandatory");
    let actual = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(
        expected, actual,
        "runtime image digest does not match xtask output"
    );

    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(out.join("runtime.img"), bytes).expect("copy runtime image to OUT_DIR");
    let digest_source = format!("pub const RUNTIME_IMAGE_SHA256: [u8; 32] = {digest:?};\n");
    std::fs::write(out.join("runtime_digest.rs"), digest_source)
        .expect("write runtime image digest source");
}

/// Embed the capsule signing roots listed in CRABEFI_CAPSULE_TRUST_CERTS
/// (`:`-separated DER certificate files). Without it every capsule is refused.
///
/// The bytes read here are copied into OUT_DIR and embedded from there, and
/// the build reruns when the listed path, the file it resolves to or the
/// directory holding it changes. Retargeting a symlink to another certificate
/// therefore rebuilds with the new root rather than keeping the retired one.
fn embed_capsule_trust_store() {
    println!("cargo:rerun-if-env-changed=CRABEFI_CAPSULE_TRUST_CERTS");
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let mut source = String::from("pub static CAPSULE_TRUST_STORE: &[&[u8]] = &[\n");
    for (index, path) in std::env::var("CRABEFI_CAPSULE_TRUST_CERTS")
        .unwrap_or_default()
        .split(':')
        .filter(|path| !path.is_empty())
        .enumerate()
    {
        let path = std::path::Path::new(path);
        let resolved = std::fs::canonicalize(path).expect("read capsule trust certificate");
        let der = std::fs::read(&resolved).expect("read capsule trust certificate");
        assert!(
            der.first() == Some(&0x30),
            "{} is not a DER certificate",
            path.display()
        );
        println!("cargo:rerun-if-changed={}", path.display());
        println!("cargo:rerun-if-changed={}", resolved.display());
        if let Some(directory) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            println!("cargo:rerun-if-changed={}", directory.display());
        }
        let copy = out.join(format!("capsule_trust_{index}.der"));
        std::fs::write(&copy, &der).expect("copy capsule trust certificate");
        source.push_str(&format!(
            "    include_bytes!({:?}),\n",
            copy.display().to_string()
        ));
    }
    source.push_str("];\n");
    std::fs::write(out.join("capsule_trust.rs"), source).expect("write capsule trust store");
}
