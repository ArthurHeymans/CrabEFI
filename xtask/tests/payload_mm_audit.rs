//! Exercise the mandatory MM audit through direct Cargo, without xtask building the payload.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

#[test]
#[ignore = "requires GNU binutils and the x86_64-unknown-none Rust target"]
fn cargo_audits_the_elf_before_embedding() {
    let dir = tempfile::tempdir().unwrap();
    let xtask = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = xtask.parent().unwrap();
    let fixture = xtask.join("tests/fixtures/payload_mm.S");
    let object = dir.path().join("mm.o");
    let link = |variant: &str| -> PathBuf {
        let elf = dir.path().join(format!("{variant}.elf"));
        require_success(
            Command::new("cc")
                .args(["-c", "-x", "assembler-with-cpp", "-o"])
                .arg(&object)
                .arg(format!("-D{variant}"))
                .arg(&fixture),
        );
        require_success(
            Command::new("ld")
                .args([
                    "-shared",
                    "-Bsymbolic",
                    "--build-id=none",
                    "--emit-relocs",
                    "--no-warn-rwx-segments",
                    "-T",
                    "crabefi-runtime-image/link/x86_64-mm.ld",
                ])
                .current_dir(root)
                .arg(&object)
                .arg("-o")
                .arg(&elf),
        );
        elf
    };

    let mut cargo = Command::new(env!("CARGO"));
    cargo.current_dir(root).args([
        "check",
        "--locked",
        "--release",
        "--target",
        "x86_64-unknown-none",
        "-p",
        "crabefi-coreboot",
        "--features",
        "payload-mm",
    ]);

    let good = link("GOOD");
    require_success(cargo.env("CRABEFI_MM_ELF", &good));
    for (variant, reason) in [
        (
            "PANIC_SYMBOL",
            "linked Rust panic symbol crabefi_runtime_panic_is_possible",
        ),
        ("UD2", "trap instruction Ud2"),
        ("INT3", "trap instruction Int3"),
        ("UNDEFINED", "undefined symbol missing_mm_function"),
        ("EXTRA_TEXT", "unexpected executable section .extra"),
        ("BAD_INSTRUCTION", "invalid x86 instruction"),
        ("MID_INSTRUCTION", "direct branch"),
        // The bytes after .text share the executable segment but are not
        // audited, so execution must not continue past the last instruction.
        (
            "CONDITIONAL_AT_END",
            "last .text instruction can fall through",
        ),
        ("CALL_AT_END", "last .text instruction can fall through"),
    ] {
        require_rejected(&mut cargo, &link(variant), reason);
    }

    let stripped = dir.path().join("stripped.elf");
    require_success(
        Command::new("strip")
            .args(["--strip-all", "-o"])
            .arg(&stripped)
            .arg(&good),
    );
    require_rejected(&mut cargo, &stripped, "missing .symtab");

    // The loader receives offsets from .rela.dyn. A fixup into text must be
    // rejected even when the original instructions decode cleanly.
    let rela = dir.path().join("relocation");
    let mut record = Vec::new();
    record.extend_from_slice(&1u64.to_le_bytes()); // r_offset: .text + 1
    record.extend_from_slice(&8u64.to_le_bytes()); // r_info: R_X86_64_RELATIVE
    record.extend_from_slice(&0u64.to_le_bytes()); // r_addend
    fs::write(&rela, &record).unwrap();
    let text_reloc = dir.path().join("text-relocation.elf");
    require_success(
        Command::new("objcopy")
            .args(["--update-section", &format!(".rela.dyn={}", rela.display())])
            .arg(&good)
            .arg(&text_reloc),
    );
    require_rejected(
        &mut cargo,
        &text_reloc,
        "relocation at 0x1 would modify audited .text",
    );

    // A rebuild of the MM image keeps CRABEFI_MM_ELF unchanged. Cargo must
    // invalidate the previously successful audit when the file is replaced.
    let rebuilt = dir.path().join("rebuilt.elf");
    fs::copy(&good, &rebuilt).unwrap();
    require_success(cargo.env("CRABEFI_MM_ELF", &rebuilt));
    fs::copy(dir.path().join("UD2.elf"), &rebuilt).unwrap();
    require_rejected(&mut cargo, &rebuilt, "trap instruction Ud2");
}

fn require_rejected(cargo: &mut Command, elf: &Path, reason: &str) {
    let output = run(cargo.env("CRABEFI_MM_ELF", elf));
    let expected = format!("payload MM audit failed for {}: {reason}", elf.display());
    assert!(
        !output.status.success() && String::from_utf8_lossy(&output.stderr).contains(&expected),
        "expected rejection with {expected:?}, got:\n{}",
        log(&output)
    );
}

fn run(cmd: &mut Command) -> Output {
    cmd.output()
        .unwrap_or_else(|err| panic!("run {cmd:?}: {err}"))
}

fn require_success(cmd: &mut Command) {
    let output = run(cmd);
    assert!(output.status.success(), "{cmd:?} failed:\n{}", log(&output));
}

fn log(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}
