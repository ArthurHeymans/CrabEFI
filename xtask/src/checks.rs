pub(crate) mod c_style;
pub(crate) mod capabilities;
pub(crate) mod test_fixtures;

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use object::{
    Architecture, LittleEndian, Object, ObjectKind, ObjectSection, SectionFlags, elf,
    read::elf::{ElfFile64, ProgramHeader},
};

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub(crate) enum X86Entry {
    Coreboot,
    Entry64,
}

pub(crate) fn check_x86_entry(mode: X86Entry, path: &Path, summary: Option<&Path>) -> Result<()> {
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let stack_kib = inspect_x86_entry(mode, &bytes, summary.is_some())
        .with_context(|| format!("check {mode:?} entry in {}", path.display()))?;
    if let Some((path, kib)) = summary.zip(stack_kib) {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("open stack summary {}", path.display()))?;
        writeln!(
            file,
            "## x86_64 memory report\n\n- Reserved stack: {kib} KiB"
        )
        .with_context(|| format!("write stack summary {}", path.display()))?;
    }
    println!("PASS: {mode:?} entry in {}", path.display());
    Ok(())
}

fn inspect_x86_entry(mode: X86Entry, bytes: &[u8], report_stack: bool) -> Result<Option<u64>> {
    let file = ElfFile64::<LittleEndian>::parse(bytes)?;
    ensure!(
        file.architecture() == Architecture::X86_64 && file.kind() == ObjectKind::Executable,
        "expected a linked x86-64 ELF executable"
    );
    let (expected, opposite) = match mode {
        X86Entry::Coreboot => (".entry32", ".entry64"),
        X86Entry::Entry64 => (".entry64", ".entry32"),
    };
    let entry = file
        .section_by_name(expected)
        .with_context(|| format!("missing {expected}"))?;
    ensure!(
        matches!(entry.flags(), SectionFlags::Elf { sh_flags, .. }
            if sh_flags.contains(elf::SHF_ALLOC | elf::SHF_EXECINSTR)),
        "{expected} is not an allocated executable section"
    );
    ensure!(
        entry.size() != 0 && file.entry() == entry.address(),
        "ELF entry is not at the start of {expected}"
    );
    ensure!(
        file.section_by_name(opposite).is_none(),
        "unexpected {opposite}"
    );

    // Loaders look at PT_NOTE, not section headers. Check the owner, type and
    // descriptor of the same note advertised in the allocated note section.
    let note_section = file.section_by_name(".note.crabefi");
    if let Some(section) = &note_section {
        ensure!(
            matches!(section.flags(), SectionFlags::Elf { sh_type: elf::SHT_NOTE, sh_flags }
                if sh_flags.contains(elf::SHF_ALLOC)),
            ".note.crabefi is not an allocated note section"
        );
    }
    let note_range = note_section.as_ref().and_then(ObjectSection::file_range);
    let endian = file.endian();
    let mut note_count = 0;
    for segment in file.elf_program_headers() {
        let Some(notes) = segment.notes(endian, bytes)? else {
            continue;
        };
        for note in notes {
            let note = note?;
            if note.name() != b"CrabEFI" {
                continue;
            }
            ensure!(
                matches!(mode, X86Entry::Entry64),
                "unexpected CrabEFI ABI note"
            );
            ensure!(
                note_range == Some(segment.file_range(endian)),
                "CrabEFI ABI note must be in .note.crabefi and PT_NOTE"
            );
            ensure!(
                note.name_bytes() == b"CrabEFI\0"
                    && note.n_type(endian) == elf::NoteType(1)
                    && note.desc() == 1u32.to_le_bytes(),
                "bad CrabEFI entry ABI note (expected version 1)"
            );
            note_count += 1;
        }
    }
    match mode {
        X86Entry::Coreboot => ensure!(note_section.is_none(), "unexpected .note.crabefi"),
        X86Entry::Entry64 => ensure!(note_count == 1, "expected one CrabEFI ABI note in PT_NOTE"),
    }

    let stack_kib = if report_stack {
        let stack = file.section_by_name(".stack").context("missing .stack")?;
        ensure!(stack.size() >= 1024, "invalid reserved stack size");
        Some(stack.size() / 1024)
    } else {
        None
    };
    Ok(stack_kib)
}
