//! Shared `femu` hardware/driver validation harness and suite registry.

mod acpi;
pub(crate) mod elf;
mod entry64;
pub(crate) mod esp;
pub(crate) mod report;
pub(crate) mod runner;
pub(crate) mod suites;

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use anyhow::{Result, bail, ensure};
use femu_bus::{Clock, Device, Width};
use femu_pc::coreboot::CorebootConfig;
use femu_pc::test_board::{IoPeripheral, MmioPeripheral, TestBoard};
use femu_pci::{DeviceViolation, PciDma};

use self::elf::LoadedElf;
use self::esp::EspCache;
use self::runner::{SelectedProfile, SerialWatcher};

/// Default instruction budget per `femu` profile.
pub(crate) const DEFAULT_MAX_INSTRUCTIONS: u64 = 120_000_000;

/// Options passed from `verify femu` into [`run_femu_suites`].
pub(crate) struct RunOptions<'a> {
    pub(crate) root: &'a Path,
    pub(crate) suites: &'a [String],
    pub(crate) profile: Option<&'a str>,
    pub(crate) list: bool,
    pub(crate) elf: Option<&'a Path>,
    pub(crate) efi_app: Option<&'a Path>,
    pub(crate) jobs: Option<usize>,
}

/// A named collection of `femu` validation profiles for a subsystem.
pub(crate) struct Suite {
    pub(crate) name: &'static str,
    pub(crate) description: &'static str,
    /// The CrabEFI build the profiles need.
    pub(crate) build: Build,
    /// EFI application the profiles boot, raw or on an ESP per
    /// [`Profile::needs_esp`]; `None` uses `image-exit-test` on an ESP.
    pub(crate) efi_app: Option<&'static str>,
    pub(crate) profiles: &'static [Profile],
}

/// The CrabEFI build a suite runs against. Only `Default` suites run without
/// `--suite`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Build {
    /// `target/x86_64-unknown-none/release/crabefi` as `./crabefi build` makes it.
    Default,
    /// The default payload, with an application that needs a special build.
    Opal,
    /// Built with `--features net-boot`.
    NetBoot,
    /// Built with `--features ui`: pointer drivers and the graphical menu.
    Ui,
    /// Built with `--features memory-boot`; carries the memory-boot note.
    MemoryBoot,
}

/// Stop condition governing when a profile has reached its target state.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Milestone {
    /// Stop once CrabEFI reaches the boot menu (`"Showing boot menu"` or `"No bootable"`).
    BootMenu,
    /// Stop once any `pass` or `fail` serial marker appears.
    SerialMarkers {
        pass: &'static [&'static str],
        fail: &'static [&'static str],
    },
    /// Stop once `isa-debug-exit` (`0xf4`) is written, requiring an exact code match.
    #[expect(
        dead_code,
        reason = "no current FEMU profile stops on debug exit alone"
    )]
    DebugExit { expected: u32 },
    /// Boot an EFI app through `ExitBootServices`, stopping on exact `isa-debug-exit`
    /// or pass/fail serial markers, then run the post-handoff DMA/quiesce audit.
    ExitBootServices {
        pass_marker: &'static str,
        fail_marker: &'static str,
        expected_debug_exit: Option<u32>,
    },
    /// Driven by [`BuiltProfile::step_hook`] for interactive or multi-phase profiles.
    Scripted,
}

/// Declarative expectations checked by the runner after a profile stops.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Expect {
    pub(crate) required_markers: &'static [&'static str],
    pub(crate) forbidden_markers: &'static [&'static str],
    pub(crate) post_handoff_audit: bool,
    pub(crate) max_instructions: u64,
}

impl Expect {
    pub(crate) const fn markers(required_markers: &'static [&'static str]) -> Self {
        Self {
            required_markers,
            forbidden_markers: &[],
            post_handoff_audit: false,
            max_instructions: DEFAULT_MAX_INSTRUCTIONS,
        }
    }

    pub(crate) const fn with_post_handoff_audit(mut self) -> Self {
        self.post_handoff_audit = true;
        self
    }

    pub(crate) const fn with_forbidden(
        mut self,
        forbidden_markers: &'static [&'static str],
    ) -> Self {
        self.forbidden_markers = forbidden_markers;
        self
    }

    pub(crate) const fn with_max_instructions(mut self, max_instructions: u64) -> Self {
        self.max_instructions = max_instructions;
        self
    }
}

/// Static descriptor for a single `femu` validation profile.
pub(crate) struct Profile {
    pub(crate) name: &'static str,
    pub(crate) milestone: Milestone,
    pub(crate) expect: Expect,
    pub(crate) needs_esp: bool,
    pub(crate) build: fn(Clock, &[u8]) -> BuiltProfile,
}

/// Optional bounded settling window run immediately after [`Milestone::BootMenu`].
pub(crate) struct MilestoneSettle {
    pub(crate) max_instructions: u64,
    pub(crate) ready: Box<dyn Fn() -> bool>,
}

/// Context passed to [`BuiltProfile::step_hook`] during [`Milestone::Scripted`] runs.
pub(crate) struct StepContext<'a> {
    pub(crate) insns: u64,
    pub(crate) now_ns: u64,
    pub(crate) serial: &'a SerialWatcher,
}

/// Action returned by [`BuiltProfile::step_hook`].
pub(crate) enum StepAction {
    Continue,
    Done,
    Fail(String),
}

/// Suite-specific telemetry and assertion errors returned after execution.
#[derive(Default)]
pub(crate) struct ProfileOutcome {
    pub(crate) metrics: Vec<(&'static str, String)>,
    pub(crate) errors: Vec<String>,
}

/// Per-poll callback driving [`Milestone::Scripted`] profiles.
pub(crate) type StepHook = Box<dyn FnMut(&StepContext<'_>) -> StepAction>;

/// Post-run verification hook returning suite-specific telemetry and errors.
pub(crate) type ProfileCheck = Box<dyn FnOnce(&mut TestBoard) -> ProfileOutcome>;

/// Non-`Send` per-worker board and hooks constructed by [`Profile::build`].
pub(crate) struct BuiltProfile {
    pub(crate) board: TestBoard,
    pub(crate) coreboot: Option<CorebootConfig>,
    pub(crate) use_board_serial: bool,
    pub(crate) step_hook: Option<StepHook>,
    pub(crate) milestone_settle: Option<MilestoneSettle>,
    pub(crate) check: Option<ProfileCheck>,
    pub(crate) init_error: Option<String>,
    /// Text of the one kind of violation the profile provokes on purpose.
    pub(crate) expected_violation: Option<&'static str>,
}

impl BuiltProfile {
    pub(crate) fn new(board: TestBoard) -> Self {
        Self {
            board,
            coreboot: None,
            use_board_serial: false,
            step_hook: None,
            milestone_settle: None,
            check: None,
            init_error: None,
            expected_violation: None,
        }
    }

    pub(crate) fn error(clock: Clock, msg: String) -> Self {
        Self {
            init_error: Some(msg),
            ..Self::new(TestBoard::new(4096, clock))
        }
    }
}

/// Shared adapter letting a suite keep an `Rc<RefCell<T>>` handle to a PIO peripheral
/// mounted on [`TestBoard`].
pub(crate) struct SharedIo<T>(pub(crate) Rc<RefCell<T>>);

impl<T: Device> Device for SharedIo<T> {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        self.0.borrow_mut().read(offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        self.0.borrow_mut().write(offset, width, value);
    }
}

impl<T: IoPeripheral + 'static> IoPeripheral for SharedIo<T> {
    fn label(&self) -> &'static str {
        self.0.borrow().label()
    }

    fn tick(&mut self, dma: &mut PciDma<'_>) {
        self.0.borrow_mut().tick(dma);
    }

    fn next_event_ns(&self) -> Option<u64> {
        self.0.borrow().next_event_ns()
    }

    fn take_violations(&mut self) -> Vec<Box<dyn DeviceViolation>> {
        self.0.borrow_mut().take_violations()
    }

    fn arm_handoff(&mut self) {
        self.0.borrow_mut().arm_handoff();
    }

    fn check_quiesced(&mut self) -> Vec<String> {
        self.0.borrow_mut().check_quiesced()
    }
}

/// Shared adapter letting a suite keep an `Rc<RefCell<T>>` handle to an MMIO peripheral
/// mounted on [`TestBoard`].
pub(crate) struct SharedMmio<T>(pub(crate) Rc<RefCell<T>>);

impl<T: Device> Device for SharedMmio<T> {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        self.0.borrow_mut().read(offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        self.0.borrow_mut().write(offset, width, value);
    }
}

impl<T: MmioPeripheral + 'static> MmioPeripheral for SharedMmio<T> {
    fn label(&self) -> &'static str {
        self.0.borrow().label()
    }

    fn tick(&mut self, dma: &mut PciDma<'_>) {
        self.0.borrow_mut().tick(dma);
    }

    fn next_event_ns(&self) -> Option<u64> {
        self.0.borrow().next_event_ns()
    }

    fn take_violations(&mut self) -> Vec<Box<dyn DeviceViolation>> {
        self.0.borrow_mut().take_violations()
    }

    fn arm_handoff(&mut self) {
        self.0.borrow_mut().arm_handoff();
    }

    fn check_quiesced(&mut self) -> Vec<String> {
        self.0.borrow_mut().check_quiesced()
    }
}

/// Registered validation suites.
pub(crate) const SUITES: &[Suite] = &[
    suites::usb::SUITE,
    suites::serial::SUITE,
    suites::i8042::SUITE,
    suites::pci::SUITE,
    suites::ahci::SUITE,
    suites::nvme::SUITE,
    suites::opal::SUITE,
    suites::sdhci::SUITE,
    suites::i2c::SUITE,
    suites::tpm::SUITE,
    suites::spi::SUITE,
    suites::net::SUITE,
    suites::memory_boot::SUITE,
];

/// Entry point for `./crabefi verify femu`.
pub(crate) fn run_femu_suites(opts: RunOptions<'_>) -> Result<()> {
    let selected = select_profiles(opts.suites, opts.profile, opts.list)?;

    if opts.list {
        print_listing(&selected);
        return Ok(());
    }

    let default_elf = opts.root.join("target/x86_64-unknown-none/release/crabefi");
    let elf_path = opts.elf.unwrap_or(&default_elf);
    let elf = LoadedElf::load(elf_path)?;
    for item in &selected {
        let build = SUITES
            .iter()
            .find(|s| s.name == item.suite)
            .map_or(Build::Default, |s| s.build);
        ensure!(
            elf.memory_boot() == (build == Build::MemoryBoot),
            "{}: suite {} needs {} ELF",
            elf_path.display(),
            item.suite,
            if build == Build::MemoryBoot {
                "a memory-boot"
            } else {
                "a non-memory-boot"
            }
        );
    }
    ensure!(
        elf.abi() != elf::EntryAbi::Entry64 || !elf.overlaps(entry64::SCRATCH),
        "{} overlaps the entry64 caller's page tables",
        elf_path.display()
    );
    let esp_cache = EspCache::new(opts.root, opts.efi_app);

    runner::run_all(&selected, &elf, &esp_cache, opts.jobs)
}

fn select_profiles(
    requested_suites: &[String],
    requested_profile: Option<&str>,
    list_all: bool,
) -> Result<Vec<SelectedProfile>> {
    for name in requested_suites {
        if !SUITES.iter().any(|s| s.name == name) {
            let known: Vec<&str> = SUITES.iter().map(|s| s.name).collect();
            bail!(
                "unknown femu suite {name:?} (available: {})",
                known.join(", ")
            );
        }
    }

    let active_suites: Vec<&Suite> = if requested_suites.is_empty() {
        // Opt-in suites still show in `--list`.
        SUITES
            .iter()
            .filter(|s| list_all || s.build == Build::Default)
            .collect()
    } else {
        SUITES
            .iter()
            .filter(|s| requested_suites.iter().any(|req| req == s.name))
            .collect()
    };

    let selected: Vec<SelectedProfile> = active_suites
        .into_iter()
        .flat_map(|suite| {
            suite.profiles.iter().filter_map(move |profile| {
                let matched = match requested_profile {
                    None => true,
                    Some(filter) => {
                        profile.name == filter
                            || filter
                                .split_once('/')
                                .is_some_and(|(s, p)| s == suite.name && p == profile.name)
                    }
                };
                matched.then_some(SelectedProfile {
                    suite: suite.name,
                    efi_app: suite.efi_app,
                    profile,
                })
            })
        })
        .collect();

    if selected.is_empty() {
        bail!(
            "unknown femu profile: {}",
            requested_profile.unwrap_or("<none>")
        );
    }

    Ok(selected)
}

fn print_listing(selected: &[SelectedProfile]) {
    let mut current_suite = "";
    for item in selected {
        if item.suite != current_suite {
            current_suite = item.suite;
            if let Some(suite) = SUITES.iter().find(|s| s.name == current_suite) {
                println!("suite {}: {}", suite.name, suite.description);
            }
        }
        println!("  {}/{}", item.suite, item.profile.name);
    }
}
