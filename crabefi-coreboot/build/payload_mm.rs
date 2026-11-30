//! Reject panic machinery and explicit traps before flattening the MM ELF for SMRAM.

use std::{error::Error, fs, path::PathBuf};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};
use object::{
    LittleEndian, Object, ObjectSection, ObjectSegment, ObjectSymbol, SectionFlags, elf,
    read::elf::{ElfFile64, ProgramHeader, Rela, SectionHeader},
};

pub(crate) fn embed() {
    println!("cargo:rerun-if-env-changed=CRABEFI_MM_ELF");
    let source = PathBuf::from(std::env::var_os("CRABEFI_MM_ELF").expect(
        "the payload-mm feature needs CRABEFI_MM_ELF (crabefi-runtime-image/mm-build.sh prints it)",
    ));
    println!("cargo:rerun-if-changed={}", source.display());
    let elf = fs::read(&source)
        .unwrap_or_else(|err| panic!("read payload MM ELF {}: {err}", source.display()));
    let blob = audit_and_flatten(&elf)
        .unwrap_or_else(|err| panic!("payload MM audit failed for {}: {err}", source.display()));
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    fs::write(out.join("payload_mm.img"), blob).expect("write payload MM blob");
}

/// Audit and package the same bytes. The loader copies one segment linked at 0
/// and applies the relative fixups, which must not change the audited code.
fn audit_and_flatten(elf_bytes: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let file = ElfFile64::<LittleEndian>::parse(elf_bytes)?;
    if file.architecture() != object::Architecture::X86_64
        || file.kind() != object::ObjectKind::Dynamic
    {
        return Err("expected an x86-64 ELF64 PIE".into());
    }
    let mut segments = file.segments();
    let segment = segments.next().ok_or("missing PT_LOAD")?;
    if segments.next().is_some() || segment.address() != 0 {
        return Err("expected exactly one PT_LOAD linked at 0".into());
    }
    let endian = file.endian();
    if !segment
        .elf_program_header()
        .p_flags(endian)
        .contains(elf::PF_X)
    {
        return Err("PT_LOAD is not executable".into());
    }
    let mut image = segment.data()?.to_vec();
    let filesz = u32::try_from(image.len())?;
    let memsz = u32::try_from(segment.size())?;
    if filesz > memsz {
        return Err("PT_LOAD file size exceeds its memory size".into());
    }

    // The MM linker script puts all executable sections in .text at the start
    // of the load segment. Check that we are decoding the bytes actually copied.
    let text = file.section_by_name(".text").ok_or("missing .text")?;
    let code = text.data()?;
    let executable = |flags| {
        matches!(flags, SectionFlags::Elf { sh_flags, .. }
        if sh_flags.contains(elf::SHF_ALLOC | elf::SHF_EXECINSTR))
    };
    if !executable(text.flags())
        || code.is_empty()
        || text.address() != 0
        || text.file_range() != Some((segment.file_range().0, code.len() as u64))
        || !image.starts_with(code)
    {
        return Err(".text must be executable and start at the beginning of PT_LOAD".into());
    }
    for section in file.sections() {
        if executable(section.flags()) && section.index() != text.index() {
            return Err(format!("unexpected executable section {}", section.name()?).into());
        }
    }

    if file.symbol_table().is_none() {
        return Err("missing .symtab; payload MM ELF must not be stripped".into());
    }
    let mut entries = [None, None];
    for symbol in file.symbols().chain(file.dynamic_symbols()) {
        let name = symbol.name()?;
        if symbol.is_undefined() && symbol.index().0 != 0 {
            return Err(format!("undefined symbol {name}").into());
        }
        if is_panic_symbol(name) {
            return Err(format!("linked Rust panic symbol {name}").into());
        }
        let slot = match name {
            "crabefi_mm_init" => &mut entries[0],
            "crabefi_mm_runtime" => &mut entries[1],
            _ => continue,
        };
        if symbol.section_index() != Some(text.index()) {
            return Err(format!("{name} is not in .text").into());
        }
        *slot = Some(symbol.address());
    }
    let [Some(init), Some(runtime)] = entries else {
        return Err("missing crabefi_mm_init or crabefi_mm_runtime symbol".into());
    };
    if init != file.entry() || init == runtime {
        return Err("ELF entry must be crabefi_mm_init, distinct from crabefi_mm_runtime".into());
    }
    audit_code(code, [init, runtime])?;

    // --emit-relocs preserves static link-time relocations too, but only
    // .rela.dyn applies at load, per the MM linker script.
    let mut relocations = Vec::new();
    if let Some(section) = file.section_by_name(".rela.dyn") {
        let (relas, _) = section
            .elf_section_header()
            .rela(endian, elf_bytes)?
            .ok_or(".rela.dyn is not a RELA section")?;
        for rela in relas {
            if rela.r_type(endian, false) != elf::R_X86_64_RELATIVE
                || rela.r_sym(endian, false) != 0
            {
                return Err("only R_X86_64_RELATIVE relocations are supported".into());
            }
            let offset = u32::try_from(rela.r_offset(endian))?;
            if (offset as usize) < code.len() {
                return Err(format!("relocation at {offset:#x} would modify audited .text").into());
            }
            let addend = u64::try_from(rela.r_addend(endian))?;
            if addend >= u64::from(memsz) {
                return Err(format!("relocation at {offset:#x} points outside the image").into());
            }
            let end = offset
                .checked_add(8)
                .ok_or("relative relocation overflow")?;
            image
                .get_mut(offset as usize..end as usize)
                .ok_or("relative relocation outside the file image")?
                .copy_from_slice(&addend.to_le_bytes());
            relocations.push(offset);
        }
        relocations.sort_unstable();
        if relocations.windows(2).any(|pair| pair[1] - pair[0] < 8) {
            return Err("overlapping relative relocations".into());
        }
    }

    // Header, relocation offsets (addends already stored in place), load bytes.
    let mut blob = b"CRABMMI\0".to_vec();
    for value in [
        filesz,
        memsz,
        u32::try_from(init)?,
        u32::try_from(relocations.len())?,
    ] {
        blob.extend_from_slice(&value.to_le_bytes());
    }
    for offset in relocations {
        blob.extend_from_slice(&offset.to_le_bytes());
    }
    blob.extend_from_slice(&image);
    Ok(blob)
}

fn is_panic_symbol(name: &str) -> bool {
    const MARKERS: &[&str] = &[
        "rust_begin_unwind",
        "rust_panic",
        "panicking",
        "panic_",
        "unwrap_failed",
        "expect_failed",
        "slice_index_fail",
        "len_mismatch_fail",
        "alloc_error",
        "rust_eh_personality",
    ];
    name == "panic" || MARKERS.iter().any(|marker| name.contains(marker))
}

fn audit_code(code: &[u8], entries: [u64; 2]) -> Result<(), Box<dyn Error>> {
    let mut starts = vec![false; code.len()];
    let mut branches = Vec::new();
    let mut falls_through = false;
    // The linked MM .text contains only code and decodable alignment padding.
    // Do not exempt padding from trap rejection or scan for raw opcode bytes
    // (which may legitimately appear in immediates and displacements).
    for instruction in Decoder::new(64, code, DecoderOptions::NONE) {
        let ip = instruction.ip();
        if instruction.is_invalid() {
            return Err(format!("invalid x86 instruction at .text+{ip:#x}").into());
        }
        if matches!(
            instruction.mnemonic(),
            Mnemonic::Ud0
                | Mnemonic::Ud1
                | Mnemonic::Ud2
                | Mnemonic::Int
                | Mnemonic::Int1
                | Mnemonic::Int3
                | Mnemonic::Into
        ) {
            return Err(format!(
                "trap instruction {:?} at .text+{ip:#x}",
                instruction.mnemonic()
            )
            .into());
        }
        starts[ip as usize] = true;
        if instruction.op0_kind() == OpKind::NearBranch64 {
            branches.push((ip, instruction.near_branch_target()));
        }
        // Conditional branches and returning calls continue at the next
        // instruction, which must still be audited .text.
        falls_through = !matches!(
            instruction.flow_control(),
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch | FlowControl::Return
        );
    }
    if falls_through {
        return Err("last .text instruction can fall through past the audited code".into());
    }
    let is_start = |ip| usize::try_from(ip).ok().and_then(|ip| starts.get(ip)) == Some(&true);
    for entry in entries {
        if !is_start(entry) {
            return Err(format!("MM entry {entry:#x} is not a .text instruction boundary").into());
        }
    }
    // A direct branch to an overlapping decode or outside the audited bytes
    // would escape the linear scan. Indirect transfers (e.g. coreboot flash
    // callbacks) are outside this check's scope.
    for (ip, target) in branches {
        if !is_start(target) {
            return Err(format!("direct branch at .text+{ip:#x} targets {target:#x}, not a .text instruction boundary").into());
        }
    }
    Ok(())
}
