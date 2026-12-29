//! Security commands from an EFI application to emulated Opal drives.
//!
//! Each drive logs the commands it decodes, and sits where a wrong path or port
//! number shows: behind a bridge, on SATA port 1, or behind a USB hub.
//!
//! Needs a build of `storage-security-test` of its own, see `docs/BUILDING.md`.

use femu_ahci::{AhciConfig, AhciController, AhciDevice, SataDisk};
use femu_bus::{Clock, Device as _, Width};
use femu_nvme::{Nvme, NvmeConfig, NvmeNamespaceConfig};
use femu_pc::test_board::TestBoard;
use femu_pci::{Bdf, StrictFunctionConfig};
use femu_storage::tcg::{
    BASE_COM_ID,
    Direction::{self, Receive, Send},
    SecurityCommand, SecuritySubsystem,
};
use femu_usb::{Hub, HubKind, MassStorage, PortPath, UsbSpeed, XhciConfig, XhciController};

use crate::femu::{Build, BuiltProfile, Expect, Milestone, Profile, ProfileOutcome, Suite};

const RAM_BYTES: usize = 128 * 1024 * 1024;

pub(crate) const SUITE: Suite = Suite {
    name: "opal",
    description: "TCG security commands to NVMe, SATA and USB drives behind bridges and hubs",
    build: Build::Opal,
    efi_app: Some(
        "test-apps/storage-security-test/target/opal/x86_64-unknown-uefi/release/storage-security-test.efi",
    ),
    profiles: PROFILES,
};

/// Direction, Security Protocol, ComID, length, and whether the drive accepts.
type Command = (Direction, u8, u16, usize, bool);

/// What the application sends each disk through Storage Security.
const STORAGE_SECURITY: [Command; 8] = [
    (Receive, 0, 0, 512, true),
    (Receive, 1, 1, 2048, true),
    (Receive, 1, 1, 512, true),
    (Send, 2, 4, 512, true),
    (Send, 2, 4, 4096, true),
    (Receive, 1, BASE_COM_ID, 0, false),
    (Send, 1, BASE_COM_ID, 0, false),
    (Receive, 1, BASE_COM_ID, 512, true),
];
const NVME_PASS_THRU: [Command; 3] = [
    (Receive, 1, 1, 512, true),
    (Receive, 1, BASE_COM_ID, 512, true),
    (Send, 2, 4, 512, true),
];
const ATA_PASS_THRU: [Command; 7] = [
    (Receive, 1, 1, 512, true),
    (Receive, 1, BASE_COM_ID, 512, true),
    (Send, 2, 4, 512, true),
    (Receive, 1, BASE_COM_ID, 512, true),
    (Send, 2, 4, 512, true),
    (Receive, 1, BASE_COM_ID, 0, false),
    (Receive, 1, BASE_COM_ID, 512, true),
];

const SCSI_PASS_THRU: [Command; 5] = [
    (Receive, 1, 1, 512, true),
    (Receive, 1, BASE_COM_ID, 512, true),
    (Send, 2, 4, 512, true),
    (Receive, 1, BASE_COM_ID, 512, false),
    (Receive, 1, BASE_COM_ID, 512, true),
];

/// Check the log of each drive against Storage Security, then `pass_thru`.
fn finish(
    board: TestBoard,
    drives: Vec<SecuritySubsystem>,
    pass_thru: &'static [Command],
) -> BuiltProfile {
    BuiltProfile {
        check: Some(Box::new(move |_| {
            let expected: Vec<Command> =
                STORAGE_SECURITY.iter().chain(pass_thru).copied().collect();
            let mut outcome = ProfileOutcome::default();
            for (index, drive) in drives.iter().enumerate() {
                let commands = drive.commands();
                let seen: Vec<Command> = commands
                    .iter()
                    .map(|c| (c.direction, c.protocol, c.sp_specific, c.length, c.accepted))
                    .collect();
                if seen != expected {
                    outcome.errors.push(format!(
                        "drive {index} received {seen:x?}, expected {expected:x?}"
                    ));
                }
                if !commands.iter().all(carries_the_pattern) {
                    outcome
                        .errors
                        .push(format!("drive {index} received wrong data"));
                }
            }
            outcome
        })),
        ..BuiltProfile::new(board)
    }
}

/// `Buffer::pattern()` in the application.
fn carries_the_pattern(command: &SecurityCommand) -> bool {
    command
        .data
        .iter()
        .copied()
        .zip((0u8..251).cycle())
        .all(|(byte, expected)| byte == expected)
}

/// Two drives that are both device 0, function 0, behind different bridges. The
/// second is not the one that boots.
fn build_nvme_behind_bridges(clock: Clock, esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut drives = Vec::new();
    let slots = [
        (0x1c, 1, 0xe000_0000u32, esp.to_vec()),
        (0x1d, 2, 0xe800_0000, vec![0; 1 << 20]),
    ];
    for (bridge, bus, base, disk) in slots {
        board.pci.add_bridge(
            Bdf::new(0, bridge, 0),
            bus,
            bus,
            base,
            base + 0x07ff_ffff,
            StrictFunctionConfig::default(),
        );
        let drive = SecuritySubsystem::with_tper_reset();
        let config = NvmeConfig {
            security: Some(drive.clone()),
            ..NvmeConfig::strict()
        };
        let namespaces = vec![NvmeNamespaceConfig::new_512(1, disk)];
        let mut nvme = Nvme::with_config(config, namespaces, Some(clock.clone()));
        nvme.pci.write(0x10, Width::B4, base.into());
        // Keeps the BAR inside the window of its own bridge.
        board
            .pci
            .insert_endpoint(Bdf::new(bus, 0, 0), Box::new(nvme));
        drives.push(drive);
    }
    finish(board, drives, &NVME_PASS_THRU)
}

/// Port 0 is empty, so the port number is not the index of the drive.
fn build_sata_port_1(clock: Clock, esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let config = AhciConfig {
        intel_pcs_quirk: false,
        ..AhciConfig::intel_ich9(2)
    };
    let mut hba = AhciController::new(config, clock);
    let drive = SecuritySubsystem::with_tper_reset();
    let mut disk = SataDisk::new("FEMU OPAL SSD", esp.to_vec());
    disk.security = Some(drive.clone());
    hba.attach(1, AhciDevice::Sata(disk));
    board.pci.add_endpoint(Bdf::new(0, 0x11, 0), Box::new(hba));
    finish(board, vec![drive], &ATA_PASS_THRU)
}

fn build_usb_behind_hub(clock: Clock, esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let drive = SecuritySubsystem::with_tper_reset();
    let mut disk = MassStorage::new(UsbSpeed::High, esp.to_vec());
    disk.security = Some(drive.clone());
    let mut hub = Hub::new(HubKind::HighSpeedMultiTt, 4);
    hub.port_mut(3)
        .expect("a four-port hub has a port 3")
        .attach(Box::new(disk));
    let xhci = XhciController::new(XhciConfig::amd_fch(4, 2), clock);
    xhci.bus
        .borrow_mut()
        .attach(&PortPath::root(2), Box::new(hub))
        .expect("root port 2 is free");
    board.pci.add_endpoint(Bdf::new(0, 0x10, 0), Box::new(xhci));
    finish(board, vec![drive], &SCSI_PASS_THRU)
}

const fn profile(
    name: &'static str,
    markers: &'static [&'static str],
    build: fn(Clock, &[u8]) -> BuiltProfile,
) -> Profile {
    Profile {
        name,
        milestone: Milestone::SerialMarkers {
            pass: &[PASSED],
            fail: &["[FAIL]", "!!! PANIC !!!"],
        },
        expect: Expect::markers(markers),
        needs_esp: true,
        build,
    }
}

const PASSED: &str = "STORAGE SECURITY TEST PASSED";

const PROFILES: &[Profile] = &[
    profile(
        "nvme-behind-bridges",
        &[
            "Opal Commands",
            "NVMe controller at 0000:02:00.0 initialized",
        ],
        build_nvme_behind_bridges,
    ),
    profile("sata-port-1", &["Opal Commands"], build_sata_port_1),
    profile("usb-behind-hub", &["Opal Commands"], build_usb_behind_hub),
];
