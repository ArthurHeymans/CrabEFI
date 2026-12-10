//! ELF64 loader and validator for CrabEFI `femu` validation runs.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use femu_pc::coreboot::LoadSegment;
use object::Endianness;
use object::elf::{FileHeader64, PT_LOAD};
use object::read::elf::{FileHeader, ProgramHeader};

struct OwnedSegment {
    paddr: u64,
    data: Vec<u8>,
    memsz: usize,
}

/// Validated ELF64 image loaded once and shared across all `femu` workers.
pub(crate) struct LoadedElf {
    entry: u64,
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
        for ph in phdrs {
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
        Ok(Self { entry, segments })
    }

    pub(crate) fn entry(&self) -> u64 {
        self.entry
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
