//! A/B firmware updates on payload MM: signed capsule-on-disk into the
//! inactive slot, unconfirmed trial boots and the rollback, an OS
//! confirmation, a capsule that reaches outside the slots, and capsule files
//! that start an update without a request from the OS. Every boot is a
//! separate QEMU process on one persistent flash and ESP; ab-update-test
//! reports the trial and ESRT state and acts on marker files placed here.
use super::*;
use crate::capsule::{self, CapsuleSpec, Region, guid, openssl};
use crate::fmap::Fmap;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Synthetic slot regions of the `ab-test-slots` payload, in the blank lower
/// half of the payload MM fixture ROM.
const SLOT_A: (&str, usize) = ("AB_TEST_A", 0x10_0000);
const SLOT_B: (&str, usize) = ("AB_TEST_B", 0x20_0000);
const SLOT_SIZE: usize = 0x10_0000;
/// Byte 0 == 0x01 selects slot B.
const SELECTOR: usize = 0x30_0000;
/// 0x01 when a capsule file alone starts an update.
const FILE_TRIGGER: usize = 0x30_1000;
/// An FMAP region outside both slots that RMAP validation approves. The
/// capsule carries its current bytes, so a wrong write would not change it.
const OUTSIDE_REGION: &str = "FMAP";

const FW_CLASS: [u8; 16] = guid(
    0x0011_2233,
    0x4455,
    0x6677,
    [0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
);
const CURRENT_VERSION: u32 = 0x0001_0000;
const V1: u32 = 0x0001_0001;
const V2: u32 = 0x0001_0002;
const V3: u32 = 0x0001_0003;
const V4: u32 = 0x0001_0004;
const V5: u32 = 0x0001_0005;
/// Unconfirmed boots of a new slot before the firmware rolls back.
const MAX_TRIALS: usize = 3;

/// Test-only capsule signer; its certificate is the payload's trust root.
fn signer_dir() -> PathBuf {
    crate::project_root().join("target/ab-update-test/signer")
}

/// Create the test signing key once and make its certificate the capsule
/// trust root of the payload built next (CRABEFI_CAPSULE_TRUST_CERTS).
/// The key is kept so repeated runs do not rebuild the payload.
pub(crate) fn prepare_trust_root() -> Result<()> {
    if std::env::var_os("CRABEFI_PAYLOAD_MM").is_none() {
        bail!(
            "ab-update-test needs CRABEFI_PAYLOAD_MM=1 (A/B slots are written through payload MM)"
        );
    }
    let dir = signer_dir();
    let (key, cert, der) = (
        dir.join("key.pem"),
        dir.join("cert.pem"),
        dir.join("cert.der"),
    );
    if !(key.exists() && cert.exists() && der.exists()) {
        fs::create_dir_all(&dir)?;
        let os = std::ffi::OsStr::new;
        openssl(
            [
                os("req"),
                os("-x509"),
                os("-newkey"),
                os("rsa:2048"),
                os("-nodes"),
                os("-sha256"),
                os("-days"),
                os("3650"),
                os("-subj"),
                os("/CN=CrabEFI A-B update test capsule signer"),
                os("-keyout"),
                key.as_os_str(),
                os("-out"),
                cert.as_os_str(),
            ],
            "req (capsule signer)",
        )?;
        openssl(
            [
                os("x509"),
                os("-in"),
                cert.as_os_str(),
                os("-outform"),
                os("DER"),
                os("-out"),
                der.as_os_str(),
            ],
            "x509 -outform DER",
        )?;
    }
    let mut roots = der.to_string_lossy().into_owned();
    if let Ok(existing) = std::env::var("CRABEFI_CAPSULE_TRUST_CERTS")
        && !existing.is_empty()
        && !existing.split(':').any(|path| Path::new(path) == der)
    {
        roots = format!("{existing}:{roots}");
    }
    // SAFETY: xtask is single-threaded here, before the payload build.
    unsafe { std::env::set_var("CRABEFI_CAPSULE_TRUST_CERTS", roots) };
    Ok(())
}

/// Recognisable contents of one region in the capsule of `version`: 16-byte
/// records of an ASCII tag and the offset within the region.
fn region_data(version: u32, slot: &str, size: usize) -> Vec<u8> {
    let tag = format!("v{:x}{}", version & 0xff, &slot[slot.len() - 1..]);
    let mut tag = format!("ABUP{tag:<4}").into_bytes();
    tag.truncate(8);
    (0..size / 16)
        .flat_map(|record| {
            tag.iter()
                .copied()
                .chain((record as u64 * 16).to_le_bytes())
        })
        .collect()
}

/// A signed FMP capsule for `version` whose image covers `regions` in order,
/// followed by the RMAP manifest naming them.
fn build_capsule(version: u32, regions: &[(&str, Vec<u8>)], work: &Path) -> Result<Vec<u8>> {
    let dir = signer_dir();
    let borrowed: Vec<Region<'_>> = regions
        .iter()
        .map(|(name, data)| Region { name, data })
        .collect();
    let capsule = capsule::build_fmp_capsule(&CapsuleSpec {
        fw_class: FW_CLASS,
        fw_version: version,
        lsv: CURRENT_VERSION,
        monotonic_count: u64::from(version),
        initiate_reset: false,
        regions: &borrowed,
        signer_cert: &dir.join("cert.pem"),
        signer_key: &dir.join("key.pem"),
        other_cert: None,
        passin: None,
    })?;
    fs::write(work.join(format!("{version:08x}.cap")), &capsule)?;
    Ok(capsule)
}

/// The ESP of the test disk, changed between boots.
struct Esp {
    image: String,
}

impl Esp {
    fn put(&self, data: &[u8], dest: &str) -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        fs::write(file.path(), data)?;
        let status = Command::new("mcopy")
            .args(["-o", "-i", &self.image])
            .arg(file.path())
            .arg(format!("::{dest}"))
            .status()
            .context("failed to run mcopy")?;
        if !status.success() {
            bail!("mcopy {dest} failed");
        }
        Ok(())
    }

    /// Set the read-only attribute: CrabEFI then cannot delete the file.
    fn protect(&self, dest: &str) -> Result<()> {
        let status = Command::new("mattrib")
            .args(["+r", "-i", &self.image])
            .arg(format!("::{dest}"))
            .status()
            .context("failed to run mattrib")?;
        if !status.success() {
            bail!("mattrib {dest} failed");
        }
        Ok(())
    }

    /// Check the number of files in the capsule directory.
    fn check_capsules(&self, label: &str, expected: usize) -> Result<()> {
        let output = Command::new("mdir")
            .args(["-a", "-i", &self.image, "::/EFI/UpdateCapsule"])
            .output()
            .context("failed to run mdir")?;
        if !output.status.success() {
            bail!("mdir failed: {}", String::from_utf8_lossy(&output.stderr));
        }
        let listing = String::from_utf8(output.stdout)?;
        let found = listing.lines().filter(|l| l.contains(" CAP ")).count();
        if found != expected {
            bail!("{label}: expected {expected} capsule files on the ESP:\n{listing}");
        }
        println!("[PASS] {label}: {expected} capsule file(s) left on the ESP");
        Ok(())
    }

    fn remove(&self, dest: &str) -> Result<()> {
        let status = Command::new("mdel")
            .args(["-i", &self.image])
            .arg(format!("::{dest}"))
            .status()
            .context("failed to run mdel")?;
        if !status.success() {
            bail!("mdel {dest} failed");
        }
        Ok(())
    }
}

const DELIVER: &str = "/AB/DELIVER";
const CONFIRM: &str = "/AB/CONFIRM";
const ODD_ATTRIBUTES: &str = "/AB/ODDATTR";

fn capsule_path(version: u32) -> String {
    format!("/EFI/UpdateCapsule/AB{:X}.CAP", version & 0xff)
}

/// Boot once until the guest resets or exits (-no-reboot); return its serial log.
fn boot(
    config: &QemuConfig,
    flash: &Path,
    disk: &Path,
    report: &Path,
    label: &str,
) -> Result<String> {
    let serial = report.join(format!("{label}.serial.log"));
    let stderr = fs::File::create(report.join(format!("{label}.stderr.log")))?;
    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.args([
        "-machine",
        "q35",
        "-m",
        "2G",
        "-display",
        "none",
        "-no-reboot",
    ]);
    // Like AMD ROM Armor 3, only SMM may write the flash.
    cmd.args(["-global", "driver=cfi.pflash01,property=secure,value=on"]);
    cmd.args([
        "-drive",
        &format!("if=pflash,format=raw,file={}", flash.display()),
    ]);
    cmd.args(["-serial", &format!("file:{}", serial.display())]);
    cmd.args(["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]);
    if !config.disable_kvm && is_kvm_available() {
        cmd.args(["-enable-kvm", "-cpu", "host"]);
    } else {
        cmd.args(["-cpu", "max"]);
    }
    cmd.args([
        "-drive",
        &format!("file={},if=none,id=nvme0,format=raw", disk.display()),
    ]);
    cmd.args(["-device", "nvme,serial=deadbeef,drive=nvme0"]);
    fs::write(
        report.join(format!("{label}.command.txt")),
        format!("{cmd:?}\n"),
    )?;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(config.timeout_secs.unwrap_or(120));
    while child.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            cleanup_child(&mut child);
            println!("[FAIL] {label}: timed out");
            bail!("{label} timed out; see {}", serial.display());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let log = fs::read_to_string(&serial).unwrap_or_default();
    if let Some(line) = log.lines().find(|line| line.contains("ABTEST FAILED")) {
        println!("[FAIL] {label}: {}", line.trim());
        bail!("{label}: {}", line.trim());
    }
    Ok(log)
}

/// What one boot must and must not show.
#[derive(Default)]
struct Expect<'a> {
    /// The app ran (`ABTEST DONE`) or the firmware reset before it.
    app: bool,
    /// The slot the selector picks; any slot the firmware logs must match.
    running: Option<&'a str>,
    /// Whether `CrabEFIFirmwareTrialPending` exists.
    trial: Option<bool>,
    /// ESRT LastAttemptVersion and whether LastAttemptStatus is success.
    esrt: Option<(u32, bool)>,
    present: &'a [&'a str],
    absent: &'a [&'a str],
}

fn esrt(log: &str) -> Option<(u32, u32)> {
    let line = log.lines().find(|line| line.starts_with("ABTEST ESRT "))?;
    let field = |key: &str| {
        line.split_whitespace()
            .find_map(|word| word.strip_prefix(key))
    };
    let version = u32::from_str_radix(field("version=")?.trim_start_matches("0x"), 16).ok()?;
    let status = field("status=")?.parse().ok()?;
    Some((version, status))
}

/// Check one boot's log; `flash` is read for the selector, which no boot that
/// reaches the app changes.
fn check_boot(log: &str, label: &str, what: &str, expect: &Expect, flash: &Path) -> Result<()> {
    let mut problems = Vec::new();
    let done = log.contains("ABTEST DONE");
    if expect.app != done {
        problems.push(if done {
            "the app ran; expected a firmware reset before it".to_owned()
        } else {
            "the app did not run (no ABTEST DONE)".to_owned()
        });
    }
    // The firmware only logs the slots when it needs them (trials, capsules);
    // the selector decides which slot runs.
    if let Some(slot) = expect.running {
        let selector = fs::read(flash)?[SELECTOR];
        if (selector == 0x01) != (slot == SLOT_B.0) {
            problems.push(format!(
                "selector byte {selector:#04x}, expected {slot} to run"
            ));
        }
        let marker = format!("A/B slots: running '{slot}'");
        if let Some(line) = log
            .lines()
            .find(|line| line.contains("A/B slots: running '") && !line.contains(&marker))
        {
            problems.push(format!("expected {marker:?}, got {:?}", line.trim()));
        }
    }
    if let Some(pending) = expect.trial {
        let marker = if pending {
            "ABTEST TRIAL pending"
        } else {
            "ABTEST TRIAL none"
        };
        if !log.contains(marker) {
            problems.push(format!("missing {marker:?}"));
        }
    }
    if let Some((version, success)) = expect.esrt {
        match esrt(log) {
            Some((found, status)) if found == version && (status == 0) == success => {}
            found => problems.push(format!(
                "ESRT last attempt {found:x?}, expected version {version:#x} with {} status",
                if success { "success" } else { "a failure" }
            )),
        }
    }
    for marker in expect.present {
        if !log.contains(marker) {
            problems.push(format!("missing {marker:?}"));
        }
    }
    for marker in expect.absent {
        if log.contains(marker) {
            problems.push(format!("unexpected {marker:?}"));
        }
    }
    if problems.is_empty() {
        println!("[PASS] {label}: {what}");
        return Ok(());
    }
    for problem in &problems {
        println!("[FAIL] {label}: {problem}");
    }
    bail!("{label}: {what} failed: {}", problems.join("; "));
}

/// Check the slot regions and selector in the flash file.
fn check_flash(flash: &Path, label: &str, b: &[u8], selected_b: bool) -> Result<()> {
    let bytes = fs::read(flash)?;
    let mut problems = Vec::new();
    if bytes[SLOT_A.1..SLOT_A.1 + SLOT_SIZE]
        .iter()
        .any(|byte| *byte != 0xff)
    {
        problems.push(format!(
            "{} (running during every update) was written",
            SLOT_A.0
        ));
    }
    if bytes[SLOT_B.1..SLOT_B.1 + SLOT_SIZE] != *b {
        problems.push(format!("{} does not hold the expected image", SLOT_B.0));
    }
    if (bytes[SELECTOR] == 0x01) != selected_b {
        problems.push(format!(
            "selector byte {:#04x}, expected slot {}",
            bytes[SELECTOR],
            if selected_b { "B" } else { "A" }
        ));
    }
    if problems.is_empty() {
        println!(
            "[PASS] {label}: flash holds A blank, B as expected, selector on {}",
            if selected_b { "B" } else { "A" }
        );
        return Ok(());
    }
    for problem in &problems {
        println!("[FAIL] {label}: {problem}");
    }
    bail!("{label}: flash check failed: {}", problems.join("; "));
}

/// Check that `slot` holds `image`.
fn check_slot(flash: &Path, label: &str, slot: (&str, usize), image: &[u8]) -> Result<()> {
    if fs::read(flash)?[slot.1..slot.1 + SLOT_SIZE] != *image {
        bail!("{label}: {} does not hold the capsule's image", slot.0);
    }
    println!("[PASS] {label}: {} holds the capsule's image", slot.0);
    Ok(())
}

pub(super) fn run(config: &QemuConfig, disk: &Path) -> Result<()> {
    if !matches!(config.arch, Arch::X86_64) {
        bail!("ab-update-test currently requires x86-64 QEMU");
    }
    if std::env::var_os("CRABEFI_PAYLOAD_MM").is_none() {
        bail!("ab-update-test needs CRABEFI_PAYLOAD_MM=1");
    }
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let report = crate::project_root().join(format!("target/ab-update-reports/{stamp}"));
    fs::create_dir_all(&report)?;
    println!("A/B update test logs: {}", report.display());

    let flash = prepare_runtime_test_flash(Path::new(&config.coreboot_rom))?;
    let rom = fs::read(flash.path())?;
    if rom.len() <= FILE_TRIGGER
        || rom[SLOT_A.1..=FILE_TRIGGER]
            .iter()
            .any(|byte| *byte != 0xff)
    {
        bail!("the test ROM's A/B slot range is not blank; use the 8 MiB payload MM fixture");
    }
    let (fmap_offset, fmap_size) = Fmap::parse(&rom)?.require_area(OUTSIDE_REGION)?;
    if (SLOT_A.1..=FILE_TRIGGER).contains(&fmap_offset) {
        bail!("FMAP area {OUTSIDE_REGION} overlaps the test slots");
    }
    let outside = rom[fmap_offset..fmap_offset + fmap_size].to_vec();

    let slots = |version| {
        [
            (SLOT_A.0, region_data(version, SLOT_A.0, SLOT_SIZE)),
            (SLOT_B.0, region_data(version, SLOT_B.0, SLOT_SIZE)),
        ]
    };
    let v1_regions = slots(V1);
    let b1 = v1_regions[1].1.clone();
    let v1 = build_capsule(V1, &v1_regions, &report)?;
    let v2_regions = slots(V2);
    let b2 = v2_regions[1].1.clone();
    let v2 = build_capsule(V2, &v2_regions, &report)?;
    let [a3, b3] = slots(V3);
    let v3 = build_capsule(V3, &[a3, b3, (OUTSIDE_REGION, outside)], &report)?;

    let esp = Esp {
        image: crate::disk::mtools_esp_image(disk),
    };
    crate::disk::create_mtools_dir(&esp.image, "::/AB")?;
    crate::disk::create_mtools_dir(&esp.image, "::/EFI/UpdateCapsule")?;
    let boot = |label: &str| boot(config, flash.path(), disk, &report, label);
    let check = |log: &str, label: &str, what: &str, expect: &Expect| {
        check_boot(log, label, what, expect, flash.path())
    };

    // The default log level hides the firmware's slot and trial messages
    // until the app raises it.
    let log = boot("setup")?;
    check(
        &log,
        "setup",
        "the app raised the log level",
        &Expect {
            app: true,
            ..Default::default()
        },
    )?;

    // a. Slot A runs; deliver v1, which carries images for both slots.
    esp.put(&v1, &capsule_path(V1))?;
    esp.put(b"1\n", DELIVER)?;
    let log = boot("deliver-v1")?;
    check(
        &log,
        "deliver-v1",
        "slot A runs without a trial; capsule delivery requested",
        &Expect {
            app: true,
            running: Some(SLOT_A.0),
            trial: Some(false),
            present: &["ABTEST DELIVER"],
            ..Default::default()
        },
    )?;
    esp.remove(DELIVER)?;

    let log = boot("apply-v1")?;
    check(
        &log,
        "apply-v1",
        "v1 written to slot B only, then reset",
        &Expect {
            present: &[
                "Capsule applied successfully",
                "Keeping region 'AB_TEST_A'",
                "to region 'AB_TEST_B'",
            ],
            absent: &["to region 'AB_TEST_A'"],
            ..Default::default()
        },
    )?;
    esp.remove(&capsule_path(V1))?;
    check_flash(flash.path(), "apply-v1", &b1, true)?;

    // b. Never confirmed: trial boots of slot B, then the rollback, although
    // the OS left an OsIndications the firmware cannot simply update.
    esp.put(b"1\n", ODD_ATTRIBUTES)?;
    let mut trials = 0;
    let (label, log) = loop {
        let label = format!("trial-v1-{}", trials + 1);
        let log = boot(&label)?;
        if log.contains("rolling back") || trials >= MAX_TRIALS {
            break (label, log);
        }
        trials += 1;
        let marker = format!("Trial boot {trials} of {MAX_TRIALS} of firmware ");
        check(
            &log,
            &label,
            "unconfirmed trial boot of v1 in slot B",
            &Expect {
                app: true,
                running: Some(SLOT_B.0),
                trial: Some(true),
                esrt: Some((V1, true)),
                present: &[&marker, "in slot 'AB_TEST_B'", "ABTEST ODDATTR"],
                ..Default::default()
            },
        )?;
    };
    esp.remove(ODD_ATTRIBUTES)?;
    if trials != MAX_TRIALS {
        println!("[FAIL] {label}: rollback after {trials} trial boots, expected {MAX_TRIALS}");
        bail!("rollback after {trials} trial boots");
    }
    check(
        &log,
        &label,
        "unconfirmed v1 requests the rollback boot and resets",
        &Expect {
            present: &["not confirmed after", "rolling back"],
            ..Default::default()
        },
    )?;
    let log = boot("rollback")?;
    check(
        &log,
        "rollback",
        "the capsule-update boot activates slot A again and resets",
        &Expect {
            present: &["slot 'AB_TEST_A' boots again"],
            absent: &["Processing ESP capsule"],
            ..Default::default()
        },
    )?;
    check_flash(flash.path(), "rollback", &b1, false)?;

    // c. Slot A again; deliver v2 and confirm its first trial boot.
    esp.put(&v2, &capsule_path(V2))?;
    esp.put(b"1\n", DELIVER)?;
    let log = boot("rolled-back")?;
    check(
        &log,
        "rolled-back",
        "slot A runs, no trial, ESRT reports v1 failed; deliver v2",
        &Expect {
            app: true,
            running: Some(SLOT_A.0),
            trial: Some(false),
            esrt: Some((V1, false)),
            present: &["ABTEST DELIVER"],
            ..Default::default()
        },
    )?;
    esp.remove(DELIVER)?;

    let log = boot("apply-v2")?;
    check(
        &log,
        "apply-v2",
        "v2 written to slot B only, then reset",
        &Expect {
            present: &[
                "Capsule applied successfully",
                "Keeping region 'AB_TEST_A'",
                "to region 'AB_TEST_B'",
            ],
            absent: &["to region 'AB_TEST_A'"],
            ..Default::default()
        },
    )?;
    esp.remove(&capsule_path(V2))?;
    check_flash(flash.path(), "apply-v2", &b2, true)?;

    esp.put(b"1\n", CONFIRM)?;
    let log = boot("trial-v2")?;
    let marker = format!("Trial boot 1 of {MAX_TRIALS} of firmware ");
    check(
        &log,
        "trial-v2",
        "first trial boot of v2 in slot B; the OS confirms it",
        &Expect {
            app: true,
            running: Some(SLOT_B.0),
            trial: Some(true),
            esrt: Some((V2, true)),
            present: &[&marker, "in slot 'AB_TEST_B'", "ABTEST CONFIRM"],
            ..Default::default()
        },
    )?;
    esp.remove(CONFIRM)?;

    // d. v3 also names a region outside the slots.
    esp.put(&v3, &capsule_path(V3))?;
    esp.put(b"1\n", DELIVER)?;
    let log = boot("confirmed")?;
    check(
        &log,
        "confirmed",
        "v2 confirmed in slot B, trial over; deliver v3",
        &Expect {
            app: true,
            running: Some(SLOT_B.0),
            trial: Some(false),
            esrt: Some((V2, true)),
            present: &["in slot 'AB_TEST_B' confirmed", "ABTEST DELIVER"],
            absent: &["Trial boot", "rolling back"],
        },
    )?;
    esp.remove(DELIVER)?;

    let rejection = format!("RMAP region '{OUTSIDE_REGION}' is not inside one firmware slot");
    let log = boot("reject-v3")?;
    check(
        &log,
        "reject-v3",
        "v3 rejected without a write or reset; slot B keeps running",
        &Expect {
            app: true,
            running: Some(SLOT_B.0),
            trial: Some(false),
            esrt: Some((V3, false)),
            present: &["Processing ESP capsule", &rejection],
            absent: &["Capsule applied successfully", "bytes to region '"],
        },
    )?;
    esp.remove(&capsule_path(V3))?;

    let log = boot("after-reject")?;
    check(
        &log,
        "after-reject",
        "no capsule processing or reset loop after the rejection",
        &Expect {
            app: true,
            running: Some(SLOT_B.0),
            trial: Some(false),
            esrt: Some((V3, false)),
            absent: &["Processing ESP capsule", "Trial boot"],
            ..Default::default()
        },
    )?;

    // e. Slot A was running during both updates and was never written.
    check_flash(flash.path(), "final", &b2, true)?;

    // f. The platform now takes a file alone as the request. Slot A is the
    // inactive one.
    let mut bytes = fs::read(flash.path())?;
    bytes[FILE_TRIGGER] = 0x01;
    fs::write(flash.path(), &bytes)?;
    let v4_regions = slots(V4);
    let v4 = build_capsule(V4, &v4_regions, &report)?;
    esp.put(&v4, &capsule_path(V4))?;
    esp.put(&v4, "/EFI/UpdateCapsule/COPY.CAP")?;
    esp.put(b"1\n", CONFIRM)?;
    let log = boot("file-v4")?;
    check(
        &log,
        "file-v4",
        "v4 written to slot A without a request, then reset",
        &Expect {
            present: &["Capsule applied successfully", "to region 'AB_TEST_A'"],
            absent: &["requested via OsIndications", "to region 'AB_TEST_B'"],
            ..Default::default()
        },
    )?;
    check_slot(flash.path(), "file-v4", SLOT_A, &v4_regions[0].1)?;
    esp.check_capsules("file-v4", 0)?;
    let log = boot("file-trial-v4")?;
    check(
        &log,
        "file-trial-v4",
        "trial boot of v4 in slot A; the OS confirms it",
        &Expect {
            app: true,
            running: Some(SLOT_A.0),
            trial: Some(true),
            esrt: Some((V4, true)),
            present: &["ABTEST CONFIRM"],
            ..Default::default()
        },
    )?;
    esp.remove(CONFIRM)?;

    // g. Files that must not install, and leave the ESRT result of v4 alone:
    // too many, then garbage, v3 of above and the running release.
    let extra: Vec<String> = (0..17)
        .map(|number| format!("/EFI/UpdateCapsule/X{number}.CAP"))
        .collect();
    for path in &extra {
        esp.put(b"not a capsule\n", path)?;
    }
    let same_regions = slots(CURRENT_VERSION);
    let same = build_capsule(CURRENT_VERSION, &same_regions, &report)?;
    esp.put(&same, &capsule_path(CURRENT_VERSION))?;
    let not_installed = |label: &str, what: &str, present: &[&str]| -> Result<()> {
        check(
            &boot(label)?,
            label,
            what,
            &Expect {
                app: true,
                running: Some(SLOT_A.0),
                trial: Some(false),
                esrt: Some((V4, true)),
                present,
                absent: &["bytes to region '", "Deleting capsule file"],
            },
        )
    };
    not_installed(
        "file-too-many",
        "18 files are not read and the OS boots",
        &["Ignoring all capsule files: too much to read"],
    )?;
    for path in &extra[1..] {
        esp.remove(path)?;
    }
    esp.put(&v3, &capsule_path(V3))?;
    esp.put(b"1\n", DELIVER)?;
    not_installed(
        "file-ignored",
        "garbage, a refused and the running release are ignored; request delivery",
        &[&rejection, "is not newer than", "ABTEST DELIVER"],
    )?;
    esp.remove(DELIVER)?;
    esp.check_capsules("file-ignored", 3)?;

    // h. The request allows the running release.
    let log = boot("file-requested")?;
    check(
        &log,
        "file-requested",
        "the running release written to slot B on request, then reset",
        &Expect {
            present: &["Capsule applied successfully", "to region 'AB_TEST_B'"],
            absent: &["to region 'AB_TEST_A'"],
            ..Default::default()
        },
    )?;
    check_slot(flash.path(), "file-requested", SLOT_B, &same_regions[1].1)?;
    esp.check_capsules("file-requested", 2)?;
    esp.remove(&extra[0])?;
    esp.remove(&capsule_path(V3))?;

    // i. v5 cannot be deleted, so it must not install.
    let v5_regions = slots(V5);
    let v5 = build_capsule(V5, &v5_regions, &report)?;
    esp.put(b"1\n", CONFIRM)?;
    let log = boot("file-trial-requested")?;
    check(
        &log,
        "file-trial-requested",
        "trial boot in slot B; the OS confirms it",
        &Expect {
            app: true,
            running: Some(SLOT_B.0),
            trial: Some(true),
            present: &["ABTEST CONFIRM"],
            ..Default::default()
        },
    )?;
    esp.remove(CONFIRM)?;
    esp.put(&v5, &capsule_path(V5))?;
    esp.protect(&capsule_path(V5))?;
    let log = boot("file-read-only")?;
    check(
        &log,
        "file-read-only",
        "v5 not installed, because its file cannot be deleted",
        &Expect {
            app: true,
            running: Some(SLOT_B.0),
            trial: Some(false),
            esrt: Some((CURRENT_VERSION, true)),
            present: &["it cannot be deleted"],
            absent: &["bytes to region '"],
        },
    )?;
    check_slot(flash.path(), "file-read-only", SLOT_A, &v4_regions[0].1)?;
    esp.check_capsules("file-read-only", 1)?;

    // j. A second copy can be deleted and installs. It is never confirmed. The
    // first must not bring it back after the rollback.
    esp.put(&v5, "/EFI/UpdateCapsule/COPY.CAP")?;
    let log = boot("file-v5")?;
    check(
        &log,
        "file-v5",
        "v5 written to slot A, then reset",
        &Expect {
            present: &["Capsule applied successfully", "to region 'AB_TEST_A'"],
            absent: &["to region 'AB_TEST_B'"],
            ..Default::default()
        },
    )?;
    check_slot(flash.path(), "file-v5", SLOT_A, &v5_regions[0].1)?;
    esp.check_capsules("file-v5", 1)?;
    for trial in 1..=MAX_TRIALS {
        let label = format!("file-trial-v5-{trial}");
        let marker = format!("Trial boot {trial} of {MAX_TRIALS} of firmware ");
        check(
            &boot(&label)?,
            &label,
            "unconfirmed trial boot of v5 in slot A",
            &Expect {
                app: true,
                running: Some(SLOT_A.0),
                trial: Some(true),
                present: &[&marker],
                ..Default::default()
            },
        )?;
    }
    check(
        &boot("file-rollback")?,
        "file-rollback",
        "slot B is activated again without a second reset",
        &Expect {
            present: &["slot 'AB_TEST_B' boots again"],
            absent: &["bytes to region '"],
            ..Default::default()
        },
    )?;
    check(
        &boot("file-rolled-back")?,
        "file-rolled-back",
        "slot B runs and the failed v5 is not installed again",
        &Expect {
            app: true,
            running: Some(SLOT_B.0),
            trial: Some(false),
            esrt: Some((V5, false)),
            absent: &["bytes to region '", "Trial boot"],
            ..Default::default()
        },
    )?;
    crate::disk::check_test_filesystem(disk)?;
    println!("\nA/B update test passed; logs in {}", report.display());
    Ok(())
}
