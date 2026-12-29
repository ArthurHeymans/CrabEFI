//! ACPI tables for test boards, which have no firmware to provide them.

use std::ops::Range;

use femu_bus::Ram;
use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{Immutable, IntoBytes};

/// Where the tables go: BIOS memory at `0xE0000`.
pub(crate) const DEFAULT_ACPI_BASE: u64 = 0x000e_0000;

const OEM_ID: [u8; 6] = *b"FEMU  ";
const PM1A_EVENT: u32 = 0x0400;
const PM1A_EVENT_LEN: u8 = 4;
const PM1A_CONTROL: u32 = 0x0404;
const PM1A_CONTROL_LEN: u8 = 2;

/// Root System Description Pointer, ACPI 2.0 and later.
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct Rsdp {
    signature: [u8; 8],
    checksum: u8,
    oem_id: [u8; 6],
    revision: u8,
    rsdt: U32,
    length: U32,
    xsdt: U64,
    extended_checksum: u8,
    _reserved: [u8; 3],
}

/// The header of every table that the XSDT lists.
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct Header {
    signature: [u8; 4],
    length: U32,
    revision: u8,
    checksum: u8,
    oem_id: [u8; 6],
    oem_table_id: [u8; 8],
    oem_revision: U32,
    creator_id: [u8; 4],
    creator_revision: U32,
}

/// Generic Address Structure of a register in I/O space.
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct IoRegister {
    space: u8,
    bit_width: u8,
    bit_offset: u8,
    access_size: u8,
    address: U64,
}

impl IoRegister {
    fn new(port: u32, bytes: u8) -> Self {
        Self {
            space: 1,
            bit_width: bytes * 8,
            bit_offset: 0,
            access_size: 2,
            address: u64::from(port).into(),
        }
    }
}

/// Fixed ACPI Description Table, revision 6, after its header.
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct Fadt {
    _firmware_control: U32,
    dsdt: U32,
    _unused44: [u8; 12],
    pm1a_event: U32,
    _pm1b_event: U32,
    pm1a_control: U32,
    _unused68: [u8; 8],
    pm_timer: U32,
    _unused80: [u8; 8],
    pm1_event_len: u8,
    pm1_control_len: u8,
    _unused90: u8,
    pm_timer_len: u8,
    _unused92: [u8; 48],
    x_dsdt: U64,
    x_pm1a_event: IoRegister,
    _x_pm1b_event: [u8; 12],
    x_pm1a_control: IoRegister,
    _unused184: [u8; 92],
}

/// Interrupt controllers of a board with one CPU and one I/O APIC, after the
/// table header.
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct Madt {
    local_apic: U32,
    /// Bit 0: dual 8259 present.
    flags: U32,
    cpu: LocalApic,
    io_apic: IoApic,
}

#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct LocalApic {
    kind: u8,
    length: u8,
    processor_uid: u8,
    apic_id: u8,
    enabled: U32,
}

#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct IoApic {
    kind: u8,
    length: u8,
    id: u8,
    _reserved: u8,
    address: U32,
    gsi_base: U32,
}

/// One PCIe ECAM window, after the table header.
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct Mcfg {
    _reserved: U64,
    base: U64,
    segment: U16,
    start_bus: u8,
    end_bus: u8,
    _entry_reserved: U32,
}

/// TPM2 table, revision 4, after its header.
#[derive(IntoBytes, Immutable)]
#[repr(C)]
struct Tpm2 {
    platform_class: U16,
    _reserved: U16,
    control_area: U64,
    start_method: U32,
    _parameters: [u8; 12],
    log_length: U32,
    log_address: U64,
}

/// How firmware reaches the TPM, and its event log.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tpm2Config {
    pub(crate) platform_class: u16,
    pub(crate) control_area: u64,
    pub(crate) start_method: u32,
    /// Whether the table has the optional log fields at its end.
    pub(crate) include_log_area: bool,
    /// Address and length of an event log that is already there.
    pub(crate) log_area: Option<(u64, u32)>,
}

/// Where the installed tables are.
pub(crate) struct InstalledAcpi {
    pub(crate) rsdp_addr: u64,
    pub(crate) tpm2_addr: Option<u64>,
    /// For [`femu_pc::coreboot::CorebootConfig::reserved`].
    pub(crate) reserved: Range<u64>,
}

/// A FADT, MADT and DSDT, with the optional tables a board needs.
#[derive(Default)]
pub(crate) struct AcpiTables {
    ecam: Option<(u64, u8)>,
    tpm2: Option<Tpm2Config>,
    dsdt_aml: Vec<u8>,
    pm_timer: u32,
}

impl AcpiTables {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn with_dsdt_aml(mut self, aml: Vec<u8>) -> Self {
        self.dsdt_aml = aml;
        self
    }

    /// PCIe configuration space at `base` for buses 0 to `end_bus`.
    pub(crate) fn with_ecam(mut self, base: u64, end_bus: u8) -> Self {
        self.ecam = Some((base, end_bus));
        self
    }

    /// The PM timer at I/O port `port`. Boards have none otherwise.
    pub(crate) fn with_pm_timer(mut self, port: u16) -> Self {
        self.pm_timer = port.into();
        self
    }

    pub(crate) fn with_tpm2(mut self, tpm2: Tpm2Config) -> Self {
        self.tpm2 = Some(tpm2);
        self
    }

    /// Write the tables to `ram`, from `base_addr` up.
    pub(crate) fn install(&self, ram: &mut Ram, base_addr: u64) -> InstalledAcpi {
        // The RSDP comes first but points at the last table.
        let mut image = vec![0; size_of::<Rsdp>()];
        let mut place = |table: Vec<u8>| {
            image.resize(image.len().next_multiple_of(16), 0);
            let address = base_addr + image.len() as u64;
            image.extend(table);
            address
        };

        let dsdt = place(table(b"DSDT", 2, &self.dsdt_aml));
        let mut listed = vec![
            place(table(b"FACP", 6, fadt(dsdt, self.pm_timer).as_bytes())),
            place(table(b"APIC", 3, madt().as_bytes())),
        ];
        if let Some((base, end_bus)) = self.ecam {
            let mcfg = Mcfg {
                _reserved: U64::ZERO,
                base: base.into(),
                segment: U16::ZERO,
                start_bus: 0,
                end_bus,
                _entry_reserved: U32::ZERO,
            };
            listed.push(place(table(b"MCFG", 1, mcfg.as_bytes())));
        }
        let tpm2_addr = self.tpm2.map(|config| {
            let (log_address, log_length) = config.log_area.unwrap_or_default();
            let tpm2 = Tpm2 {
                platform_class: config.platform_class.into(),
                _reserved: U16::ZERO,
                control_area: config.control_area.into(),
                start_method: config.start_method.into(),
                _parameters: [0; 12],
                log_length: log_length.into(),
                log_address: log_address.into(),
            };
            let has_log = config.include_log_area || config.log_area.is_some();
            let end = if has_log {
                size_of::<Tpm2>()
            } else {
                std::mem::offset_of!(Tpm2, _parameters)
            };
            place(table(b"TPM2", 4, &tpm2.as_bytes()[..end]))
        });
        listed.extend(tpm2_addr);
        let entries: Vec<U64> = listed.into_iter().map(U64::new).collect();
        let xsdt = place(table(b"XSDT", 1, entries.as_bytes()));

        let rsdp = rsdp(xsdt);
        image[..size_of::<Rsdp>()].copy_from_slice(rsdp.as_bytes());
        image.resize(image.len().next_multiple_of(16), 0);
        let start = usize::try_from(base_addr).expect("tables lie in low memory");
        ram.as_mut_slice()[start..start + image.len()].copy_from_slice(&image);
        InstalledAcpi {
            rsdp_addr: base_addr,
            tpm2_addr,
            reserved: base_addr..base_addr + image.len() as u64,
        }
    }
}

fn rsdp(xsdt: u64) -> Rsdp {
    let mut rsdp = Rsdp {
        signature: *b"RSD PTR ",
        checksum: 0,
        oem_id: OEM_ID,
        revision: 2,
        rsdt: U32::ZERO,
        length: u32::try_from(size_of::<Rsdp>())
            .expect("RSDP size fits its length field")
            .into(),
        xsdt: xsdt.into(),
        extended_checksum: 0,
        _reserved: [0; 3],
    };
    // The first checksum covers the ACPI 1.0 part only.
    rsdp.checksum = checksum(&rsdp.as_bytes()[..std::mem::offset_of!(Rsdp, length)]);
    rsdp.extended_checksum = checksum(rsdp.as_bytes());
    rsdp
}

fn fadt(dsdt: u64, pm_timer: u32) -> Fadt {
    Fadt {
        _firmware_control: U32::ZERO,
        dsdt: u32::try_from(dsdt)
            .expect("tables lie in low memory")
            .into(),
        _unused44: [0; 12],
        pm1a_event: PM1A_EVENT.into(),
        _pm1b_event: U32::ZERO,
        pm1a_control: PM1A_CONTROL.into(),
        _unused68: [0; 8],
        pm_timer: pm_timer.into(),
        _unused80: [0; 8],
        pm1_event_len: PM1A_EVENT_LEN,
        pm1_control_len: PM1A_CONTROL_LEN,
        _unused90: 0,
        pm_timer_len: if pm_timer == 0 { 0 } else { 4 },
        _unused92: [0; 48],
        x_dsdt: dsdt.into(),
        x_pm1a_event: IoRegister::new(PM1A_EVENT, PM1A_EVENT_LEN),
        _x_pm1b_event: [0; 12],
        x_pm1a_control: IoRegister::new(PM1A_CONTROL, PM1A_CONTROL_LEN),
        _unused184: [0; 92],
    }
}

fn madt() -> Madt {
    Madt {
        local_apic: 0xfee0_0000.into(),
        flags: 1.into(),
        cpu: LocalApic {
            kind: 0,
            length: u8::try_from(size_of::<LocalApic>()).expect("LAPIC size fits its length field"),
            processor_uid: 0,
            apic_id: 0,
            enabled: 1.into(),
        },
        io_apic: IoApic {
            kind: 1,
            length: u8::try_from(size_of::<IoApic>()).expect("I/O APIC size fits its length field"),
            id: 0,
            _reserved: 0,
            address: 0xfec0_0000.into(),
            gsi_base: U32::ZERO,
        },
    }
}

/// A table with its header and checksum.
fn table(signature: &[u8; 4], revision: u8, body: &[u8]) -> Vec<u8> {
    let mut header = Header {
        signature: *signature,
        length: u32::try_from(size_of::<Header>() + body.len())
            .expect("ACPI table fits its length field")
            .into(),
        revision,
        checksum: 0,
        oem_id: OEM_ID,
        oem_table_id: *b"FEMUTEST",
        oem_revision: 1.into(),
        creator_id: *b"FEMU",
        creator_revision: 1.into(),
    };
    header.checksum = checksum(header.as_bytes()).wrapping_add(checksum(body));
    [header.as_bytes(), body].concat()
}

/// The byte that makes the sum of all bytes zero.
fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |sum, byte| sum.wrapping_sub(*byte))
}
