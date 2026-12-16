//! ELF64 loader and validator for CrabEFI `femu` validation runs.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use femu_pc::coreboot::LoadSegment;
use object::Endianness;
use object::elf::{FileHeader64, NoteType, PT_LOAD, PT_NOTE};
use object::read::elf::{FileHeader, ProgramHeader};

struct OwnedSegment {
    paddr: u64,
    data: Vec<u8>,
    memsz: usize,
}

/// How the ELF expects to be entered, from its `.note.crabefi` entry ABI note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EntryAbi {
    /// coreboot's 32-bit protected-mode call, table pointer at `[esp+4]`.
    Coreboot,
    /// The u-root/LinuxBoot long-mode entry, table pointer in RDI.
    Entry64,
}

/// CrabEFI note types and the versions this harness implements
/// (`docs/X86_ENTRY_ABI.md`).
const ENTRY_ABI_NOTE: NoteType = NoteType(1);
const MEMORY_BOOT_NOTE: NoteType = NoteType(2);
const VERSION_1: [u8; 4] = 1u32.to_le_bytes();

/// Validated ELF64 image loaded once and shared across all `femu` workers.
pub(crate) struct LoadedElf {
    entry: u64,
    abi: EntryAbi,
    /// Carries the memory-boot handoff note u-root requires.
    memory_boot: bool,
    segments: Vec<OwnedSegment>,
}

impl LoadedElf {
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let raw =
            fs::read(path).with_context(|| format!("reading CrabEFI ELF at {}", path.display()))?;
        let header = FileHeader64::<Endianness>::parse(raw.as_slice())
            .context("parsing CrabEFI ELF64 header")?;
        let endian = header.endian().context("reading ELF endianness")?;
        let entry = header.e_entry(endian);
        ensure!(entry != 0, "CrabEFI ELF has zero entry point");

        let phdrs = header.program_headers(endian, raw.as_slice())?;
        let mut segments = Vec::new();
        let mut abi = EntryAbi::Coreboot;
        let mut memory_boot = false;
        for ph in phdrs {
            if ph.p_type(endian) == PT_NOTE
                && let Some(mut notes) = ph.notes(endian, raw.as_slice())?
            {
                while let Some(note) = notes.next()? {
                    if note.name() != b"CrabEFI" {
                        continue;
                    }
                    let kind = note.n_type(endian);
                    ensure!(
                        note.desc() == VERSION_1,
                        "unsupported CrabEFI note type {} version {:02x?}",
                        kind.0,
                        note.desc()
                    );
                    match kind {
                        ENTRY_ABI_NOTE => abi = EntryAbi::Entry64,
                        MEMORY_BOOT_NOTE => memory_boot = true,
                        _ => bail!("unknown CrabEFI note type {}", kind.0),
                    }
                }
            }
            if ph.p_type(endian) != PT_LOAD {
                continue;
            }
            let paddr = ph.p_paddr(endian);
            let memsz = usize::try_from(ph.p_memsz(endian))
                .with_context(|| format!("PT_LOAD memsz overflows usize at {paddr:#x}"))?;
            let data = ph
                .data(endian, raw.as_slice())
                .map_err(|()| anyhow::anyhow!("truncated PT_LOAD segment at {paddr:#x}"))?
                .to_vec();
            ensure!(
                memsz >= data.len(),
                "PT_LOAD segment at {paddr:#x} has memsz ({memsz}) < filesz ({})",
                data.len()
            );
            segments.push(OwnedSegment { paddr, data, memsz });
        }
        if segments.is_empty() {
            bail!(
                "CrabEFI ELF at {} contains no PT_LOAD segments",
                path.display()
            );
        }
        ensure!(
            !memory_boot || abi == EntryAbi::Entry64,
            "memory-boot note without the entry64 ABI note"
        );
        Ok(Self {
            entry,
            abi,
            memory_boot,
            segments,
        })
    }

    pub(crate) fn entry(&self) -> u64 {
        self.entry
    }

    pub(crate) fn abi(&self) -> EntryAbi {
        self.abi
    }

    pub(crate) fn memory_boot(&self) -> bool {
        self.memory_boot
    }

    /// Whether any loaded byte lies in `range`.
    pub(crate) fn overlaps(&self, range: std::ops::Range<u64>) -> bool {
        self.segments
            .iter()
            .any(|s| s.paddr < range.end && range.start < s.paddr + s.memsz as u64)
    }

    pub(crate) fn as_load_segments(&self) -> Vec<LoadSegment<'_>> {
        self.segments
            .iter()
            .map(|s| LoadSegment {
                paddr: s.paddr,
                data: &s.data,
                memsz: s.memsz,
            })
            .collect()
    }
}
