//! Failures at every flash operation of the variable log, on a NOR-like medium:
//! programming only clears bits, erasing works on whole blocks.

use std::cell::RefCell;
use std::rc::Rc;

use crabefi_efi_types::authentication::EfiTime;
use crabefi_efi_types::varstore::log::{
    Error, Media, NewRecord, Overflow, VariableLog, record_size,
};
use crabefi_efi_types::varstore::{VARIABLE_DATA_OFFSET, read_variable_data_from_region};

const BLOCK: u32 = 4096;
const SIZE: usize = 8 * BLOCK as usize;
const HALF: usize = SIZE / 2;

/// How much of an operation happens.
#[derive(Clone, Copy, Debug)]
enum Part {
    None,
    FewBytes,
    Half,
    FirstBlock,
    AllButOne,
    /// An erase does not work from start to end.
    AllButStart,
    All,
}
const PARTS: [Part; 7] = [
    Part::None,
    Part::FewBytes,
    Part::Half,
    Part::FirstBlock,
    Part::AllButOne,
    Part::AllButStart,
    Part::All,
];

#[derive(Default)]
struct Flash {
    bytes: Vec<u8>,
    writes: usize,
    accesses: usize,
    erases: usize,
    off: bool,
    /// Lose power during this program or erase.
    cut: Option<(usize, Part)>,
    /// Report an error for this program or erase, but stay on.
    fault: Option<(usize, Part)>,
    /// Fail this access once, reads included.
    glitch: Option<usize>,
    /// Also fail the access after `fault`.
    second_failure: bool,
}

#[derive(Clone)]
struct Chip(Rc<RefCell<Flash>>);

impl Chip {
    fn new(bytes: Vec<u8>) -> Self {
        Self::failing(bytes, None, None)
    }

    fn failing(bytes: Vec<u8>, fault: Option<(usize, Part)>, cut: Option<(usize, Part)>) -> Self {
        Self(Rc::new(RefCell::new(Flash {
            bytes,
            fault,
            cut,
            ..Flash::default()
        })))
    }

    fn bytes(&self) -> Vec<u8> {
        self.0.borrow().bytes.clone()
    }

    fn writes(&self) -> usize {
        self.0.borrow().writes
    }

    /// Whether this access goes through.
    fn access(&self) -> bool {
        let mut flash = self.0.borrow_mut();
        flash.accesses += 1;
        !flash.off && flash.glitch != Some(flash.accesses - 1)
    }

    fn mutate(&self, offset: u32, len: usize, new: impl Fn(usize, u8) -> u8) -> Result<(), ()> {
        let works = self.access();
        let mut flash = self.0.borrow_mut();
        if flash.off {
            return Err(());
        }
        let index = flash.writes;
        flash.writes += 1;
        let hit = |failure: Option<(usize, Part)>| failure.filter(|&(at, _)| at == index);
        flash.off = hit(flash.cut).is_some();
        if flash.second_failure && hit(flash.fault).is_some() {
            flash.glitch = Some(flash.accesses);
        }
        let failure = hit(flash.cut).or(hit(flash.fault)).map(|(_, part)| part);
        let failure = failure.or((!works).then_some(Part::Half));
        let done = match failure {
            Some(Part::None) => 0..0,
            Some(Part::FewBytes) => 0..len.min(5),
            Some(Part::Half) => 0..len / 2,
            Some(Part::FirstBlock) => 0..len.min(BLOCK as usize),
            Some(Part::AllButOne) => 0..len - 1,
            Some(Part::AllButStart) => (len / 2).min(200)..len,
            Some(Part::All) | None => 0..len,
        };
        let bytes = &mut flash.bytes[offset as usize..][..len];
        for (i, byte) in done.clone().zip(&mut bytes[done]) {
            *byte = new(i, *byte);
        }
        failure.map_or(Ok(()), |_| Err(()))
    }
}

impl Media for Chip {
    type Error = ();
    fn read(&mut self, offset: u32, buffer: &mut [u8]) -> Result<(), ()> {
        if !self.access() {
            return Err(());
        }
        buffer.copy_from_slice(&self.0.borrow().bytes[offset as usize..][..buffer.len()]);
        Ok(())
    }
    fn program(&mut self, offset: u32, data: &[u8]) -> Result<(), ()> {
        self.mutate(offset, data.len(), |i, old| old & data[i])?;
        assert!(self.0.borrow().bytes[offset as usize..].starts_with(data));
        Ok(())
    }
    fn clear_bits(&mut self, offset: u32, value: u8) -> Result<(), ()> {
        self.mutate(offset, 1, |_, old| old & value)
    }
    fn erase(&mut self, offset: u32, len: u32) -> Result<(), ()> {
        assert!(offset.is_multiple_of(BLOCK) && len.is_multiple_of(BLOCK));
        self.0.borrow_mut().erases += 1;
        self.mutate(offset, len as usize, |_, _| 0xff)
    }
}

type Log = VariableLog<Chip>;
type Outcome<T = ()> = Result<T, Error<()>>;
/// Name, value and the year of its timestamp.
type Variable = (String, Vec<u8>, u16);

const GUID: [u8; 16] = [7; 16];

fn var(name: &str, value: u8, len: usize) -> Variable {
    (name.into(), vec![value; len], 2000 + u16::from(value))
}

fn utf16(name: &str) -> Vec<u16> {
    name.encode_utf16().chain([0]).collect()
}

fn size((name, value, _): &Variable) -> u32 {
    record_size(&utf16(name), value).unwrap()
}

fn open(chip: &Chip) -> Outcome<Log> {
    let size = chip.0.borrow().bytes.len();
    VariableLog::open(chip.clone(), u32::try_from(size).unwrap(), BLOCK)
}

fn append(log: &mut Log, (name, value, year): &Variable, overflow: Overflow) -> Outcome {
    let new = NewRecord {
        guid: &GUID,
        name: &utf16(name),
        attributes: 7,
        data: value,
        timestamp: EfiTime {
            year: *year,
            ..EfiTime::zero()
        },
    };
    log.append(&new, overflow)
}

fn save(log: &mut Log, new: &Variable) -> Outcome {
    append(log, new, Overflow::Refuse)
}

fn live(log: &mut Log) -> Vec<Variable> {
    log.check().unwrap();
    let mut found = Vec::new();
    let mut record = log.next_live(None).unwrap();
    while let Some(live) = record {
        let mut name = vec![0; live.name_size as usize];
        let mut value = vec![0; live.data_size as usize];
        log.read(live.name_offset(), &mut name).unwrap();
        log.read(live.data_offset(), &mut value).unwrap();
        let name = name.as_chunks().0.iter().copied();
        let name: Vec<_> = name.map(u16::from_le_bytes).collect();
        let name = String::from_utf16(name.strip_suffix(&[0]).unwrap()).unwrap();
        found.push((name, value, live.timestamp.year));
        record = log.next_live(Some(&live)).unwrap();
    }
    found.sort();
    found
}

/// What the next boot finds. coreboot's reader, which knows nothing of the
/// spare, has to agree.
fn after_boot(chip: &Chip) -> Vec<Variable> {
    let chip = Chip::new(chip.bytes());
    let found = live(&mut open(&chip).unwrap());
    let bytes = chip.bytes();
    for (name, value, _) in &found {
        let mut read = vec![0; value.len()];
        let len = read_variable_data_from_region(&bytes, &GUID, &utf16(name), &mut read);
        // The images of older firmware have variables of other vendors.
        assert!(len.is_none_or(|_| read == *value), "{name}");
        assert!(
            len.is_some() || !matches!(&name[..], "A" | "B" | "C" | "D" | "next"),
            "{name}"
        );
    }
    found
}

fn store(variables: &[Variable]) -> Vec<u8> {
    let chip = Chip::new(vec![0xff; SIZE]);
    let mut log = open(&chip).unwrap();
    for variable in variables {
        append(&mut log, variable, Overflow::Allow).unwrap();
    }
    chip.bytes()
}

/// Old values of A up to `last`, 3000 bytes each.
fn history(last: u8) -> Vec<Variable> {
    let old = (0..=last).map(|value| var("A", value, 3000));
    [var("B", 2, 700)].into_iter().chain(old).collect()
}

/// Lose power at every operation of `change`, again at every operation of the
/// next boot, and check what the boot after that finds.
fn every_power_loss(start: &[u8], change: impl Fn(&mut Log) -> Outcome) {
    let whole = Chip::new(start.to_vec());
    let mut log = open(&whole).unwrap();
    let before = live(&mut log);
    let opened = whole.writes();
    change(&mut log).unwrap();
    let after = live(&mut log);
    assert!(before != after && after_boot(&whole) == after);

    let next = var("next", 4, 10);
    for cut in (opened..whole.writes()).flat_map(|at| PARTS.map(|part| (at, part))) {
        let torn = Chip::failing(start.to_vec(), None, Some(cut));
        let _ = change(&mut open(&torn).unwrap());

        let boot = Chip::new(torn.bytes());
        let mut log = open(&boot).unwrap();
        let seen = live(&mut log);
        assert!(seen == before || seen == after, "{cut:?}");
        let recovery = boot.writes();

        save(&mut log, &next).unwrap();
        let mut expected = seen.clone();
        expected.push(next.clone());
        expected.sort();
        assert!(after_boot(&boot) == expected, "{cut:?}");
        if matches!(cut.1, Part::All) {
            for value in 0..60 {
                save(&mut log, &var("next", value, 1000)).unwrap();
            }
        }

        for again in (0..recovery).flat_map(|at| [Part::Half, Part::All].map(|part| (at, part))) {
            let second = Chip::failing(torn.bytes(), None, Some(again));
            let _ = open(&second);
            assert!(after_boot(&second) == seen, "{cut:?}, {again:?}");
        }
    }
}

#[test]
fn a_write_and_a_deletion_are_atomic() {
    let start = store(&[var("A", 1, 100), var("B", 2, 700)]);
    every_power_loss(&start, |log| save(log, &var("A", 3, 300)));
    every_power_loss(&start, |log| log.retire(&GUID, &utf16("A")));
    // Losing power may keep the large value. Then that one has to fit in a spare.
    let large = store(&[var("A", 0, 9000), var("A", 1, 9000), var("B", 2, 2000)]);
    every_power_loss(&large, |log| save(log, &var("A", 3, 200)));
}

#[test]
fn an_interrupted_first_boot_leaves_a_usable_store() {
    for part in PARTS {
        let torn = Chip::failing(vec![0xff; SIZE], None, Some((0, part)));
        let _ = open(&torn);
        let chip = Chip::new(torn.bytes());
        save(&mut open(&chip).unwrap(), &var("A", 1, 10)).unwrap();
        assert_eq!(after_boot(&chip), [var("A", 1, 10)], "{part:?}");
    }
    // Something else is not formatted over, even if there is little of it.
    let other = Chip::new([vec![0x5a; 100], vec![0xff; SIZE - 100]].concat());
    assert!(matches!(open(&other), Err(Error::Corrupt)));
    assert_eq!(other.writes(), 0);
}

#[test]
fn a_compaction_is_atomic() {
    let used = VARIABLE_DATA_OFFSET + history(3).iter().map(size).sum::<u32>();
    let up_to = |end: usize| end - used as usize - 64;
    let starts = [
        // The spare goes behind the long log.
        (store(&history(8)), 3000),
        // Or to the middle, if a large value does not fit behind a short one.
        (store(&history(3)), 9000),
        // Right behind the log it would hide the log's end.
        (
            store(&[history(3), vec![var("A", 4, up_to(HALF))]].concat()),
            9000,
        ),
    ];
    for (start, len) in starts {
        let new = var("A", 9, len);
        let chip = Chip::new(start.clone());
        save(&mut open(&chip).unwrap(), &new).unwrap();
        assert!(chip.0.borrow().erases > 0, "nothing was compacted");
        every_power_loss(&start, |log| save(log, &new));
    }
}

/// The 64 KiB SMMSTORE of a Q35 guest that lost power while it ran the firmware
/// from before the spare copy: its log runs through the middle, and its last
/// write is torn.
#[test]
fn a_store_of_older_firmware_is_taken_over() {
    let start = include_bytes!("testdata/store-before-spare-copy.bin");
    let names = |found: &[Variable]| -> Vec<_> {
        let found = found.iter();
        found
            .map(|(name, value, _)| (name.clone(), value.len()))
            .collect()
    };
    let expected = [
        ("CapsuleUpdateData", 8),
        ("KEK", 1560),
        ("PK", 1560),
        ("V0", 300),
        ("V1", 700),
        ("V2", 1100),
        ("V3", 1500),
        ("V4", 1900),
        ("V5", 2300),
        ("db", 3143),
    ];
    let found = after_boot(&Chip::new(start.to_vec()));
    assert_eq!(
        names(&found),
        expected.map(|(name, len)| (name.into(), len))
    );
    every_power_loss(start, |log| save(log, &var("A", 1, 3000)));
}

/// Written by the first payload MM build, which lost power while it erased the
/// primary: its headers are still there, its records are not.
#[test]
fn an_interrupted_cleanup_of_the_first_payload_mm_build_is_finished() {
    let start = include_bytes!("testdata/payload-mm-cut-in-cleanup.bin");
    let found = after_boot(&Chip::new(start.to_vec()));
    let found: Vec<_> = found
        .iter()
        .map(|(name, value, _)| (&name[..], &value[..]))
        .collect();
    let expected = [
        ("BootOrder", &[5; 6][..]),
        ("PK", &[5; 1500]),
        ("db", &[7; 4000]),
    ];
    assert_eq!(found, expected);
    every_power_loss(start, |log| save(log, &var("A", 1, 3000)));
}

/// Its live records fill the half to the last byte, so that the spare starts where
/// the end of the primary is looked for.
#[test]
fn a_full_store_of_the_first_payload_mm_build_is_taken_over() {
    let cut = include_bytes!("testdata/payload-mm-full-cut-in-cleanup.bin");
    let half = cut.len() / 2;
    // What the build has when its cleanup is done.
    let clean = [&cut[half..], &vec![0xff; half]].concat();
    for start in [&cut[..], &clean] {
        let found = after_boot(&Chip::new(start.to_vec()));
        let found: Vec<_> = found
            .iter()
            .map(|(name, value, _)| (&name[..], value[0]))
            .collect();
        assert_eq!(found, [("BootOrder", 1), ("PK", 2), ("db", 3), ("dbx", 4)]);
        let mut log = open(&Chip::new(start.to_vec())).unwrap();
        let refused = append(&mut log, &var("A", 1, 4), Overflow::Allow);
        assert_eq!(refused, Err(Error::Full));

        // The live records and the new one then take less than half.
        let make_room = |chip: &Chip| {
            let mut log = open(chip)?;
            log.retire(&GUID, &utf16("BootOrder"))?;
            save(&mut log, &var("A", 1, 4))
        };
        let chip = Chip::new(start.to_vec());
        make_room(&chip).unwrap();
        assert!(after_boot(&chip).contains(&var("A", 1, 4)));
        for cut in (0..chip.writes()).flat_map(|at| PARTS.map(|part| (at, part))) {
            let torn = Chip::failing(start.to_vec(), None, Some(cut));
            let _ = make_room(&torn);
            let kept = after_boot(&torn);
            let kept: Vec<_> = kept
                .iter()
                .filter(|(_, value, _)| value.len() > 6)
                .collect();
            assert_eq!(kept.len(), 3, "{cut:?}");
            // Unless it is saved already, there is still room for it.
            if !after_boot(&torn).contains(&var("A", 1, 4)) {
                make_room(&Chip::new(torn.bytes())).unwrap();
            }
        }
    }
}

/// A read, program or erase that fails once must not make a later write drop
/// the records it could not see.
#[test]
fn a_single_failed_access_loses_nothing() {
    let old_firmware = include_bytes!("testdata/store-before-spare-copy.bin");
    // Power was lost when only the spare was complete.
    let compacted = store(&history(8));
    let only_spare = (0..)
        .map(|at| {
            let torn = Chip::failing(compacted.clone(), None, Some((at, Part::All)));
            let _ = save(&mut open(&torn).unwrap(), &var("A", 8, 3000));
            torn.bytes()
        })
        .find(|bytes| bytes[..HALF].iter().all(|&byte| byte == 0xff))
        .unwrap();

    for start in [compacted, only_spare, old_firmware.to_vec()] {
        let before = after_boot(&Chip::new(start.clone()));
        for at in 0.. {
            let chip = Chip::new(start.clone());
            chip.0.borrow_mut().glitch = Some(at);
            let mut expected = before.clone();
            if let Ok(mut log) = open(&chip) {
                for new in (10..14).map(|value| var("A", value, 3000)) {
                    if save(&mut log, &new).is_ok() {
                        expected.retain(|(name, ..)| *name != new.0);
                        expected.push(new);
                    }
                }
            }
            expected.sort();
            assert!(after_boot(&chip) == expected, "access {at}");
            if chip.0.borrow().accesses <= at {
                break;
            }
        }
    }
}

/// A program or erase reports an error, whatever it did, and then power is lost
/// while the caller tries again.
#[test]
fn a_failed_operation_and_a_power_loss_keep_a_readable_store() {
    // What the first payload MM build has when its cleanup is done, then filled up.
    let old_build = include_bytes!("testdata/payload-mm-cut-in-cleanup.bin");
    let half = old_build.len() / 2;
    let chip = Chip::new([&old_build[half..], &vec![0xff; half]].concat());
    let mut log = open(&chip).unwrap();
    let old_build = loop {
        let full = chip.bytes();
        save(&mut log, &var("A", 1, 3000)).unwrap();
        after_boot(&chip);
        if chip.0.borrow().erases > 0 {
            break full;
        }
    };
    // The first write compacts all but one of these.
    for (start, len) in [
        (store(&history(8)), 3000),
        (store(&history(3)), 9000),
        (store(&history(1)), 3000),
        (old_build, 3000),
    ] {
        let before = after_boot(&Chip::new(start.clone()));
        let with = |new: &Variable| {
            let others = before.iter().filter(|(name, ..)| *name != new.0);
            let mut all: Vec<_> = others.chain([new]).cloned().collect();
            all.sort();
            all
        };
        let (first, second) = (var("A", 20, len), var("A", 21, 10));
        let run = |fault, cut| {
            let chip = Chip::failing(start.clone(), fault, cut);
            let mut log = open(&chip).unwrap();
            // The caller goes on with what it was told.
            let saved = save(&mut log, &first).is_ok();
            let told = if saved { with(&first) } else { before.clone() };
            let retry = chip.writes();
            assert!(live(&mut log) == told, "{fault:?}");
            let saved = save(&mut log, &second);
            assert!(saved.is_ok() || chip.0.borrow().off, "{fault:?} {cut:?}");
            (chip, told, retry)
        };
        let writes = run(None, None).2;
        for fault in (0..writes).flat_map(|at| PARTS.map(|part| (at, part))) {
            let (chip, told, retry) = run(Some(fault), None);
            assert!(after_boot(&chip) == with(&second), "{fault:?}");
            for cut in (retry..chip.writes())
                .flat_map(|at| [Part::Half, Part::AllButStart, Part::All].map(|part| (at, part)))
            {
                let seen = after_boot(&run(Some(fault), Some(cut)).0);
                assert!(seen == told || seen == with(&second), "{fault:?} {cut:?}");
            }
        }
    }
}

/// The caller goes on with the old value after an error. So the log has to find
/// out whether the change happened, even if the first look fails, too.
#[test]
fn a_reported_failure_did_not_happen() {
    let start = store(&[var("A", 1, 10), var("B", 2, 10)]);
    let new = var("A", 3, 10);
    for delete in [false, true] {
        let change = |log: &mut Log| {
            if delete {
                log.retire(&GUID, &utf16("A"))
            } else {
                save(log, &new)
            }
        };
        let whole = Chip::new(start.clone());
        change(&mut open(&whole).unwrap()).unwrap();
        let after = after_boot(&whole);
        for write in 0..whole.writes() {
            let chip = Chip::failing(start.clone(), Some((write, Part::All)), None);
            let mut log = open(&chip).unwrap();
            chip.0.borrow_mut().second_failure = true;
            let told = change(&mut log).is_ok();
            let expected = if told {
                after.clone()
            } else {
                vec![var("A", 1, 10), var("B", 2, 10)]
            };
            assert_eq!(after_boot(&chip), expected, "write {write}");
        }
    }
}

/// Nobody can tell what is behind a damaged record, so nothing may be erased.
#[test]
fn a_store_with_a_damaged_record_is_left_alone() {
    let first = VARIABLE_DATA_OFFSET as usize;
    let used = first + history(3).iter().map(size).sum::<u32>() as usize;
    let aligned = [history(3), vec![var("A", 4, HALF - used - 64)], history(1)].concat();
    // The start of a record becomes zeros or blank, also where a spare can be, or
    // all of the record in front of that becomes zeros.
    for (start, at, damage) in [
        (store(&history(8)), first, vec![0; 2]),
        (store(&history(8)), first, vec![0xff; 2]),
        (store(&aligned), HALF, vec![0; 16]),
        (store(&aligned), used, vec![0; HALF - used]),
    ] {
        let bytes = [&start[..at], &damage, &start[at + damage.len()..]].concat();
        let chip = Chip::new(bytes.clone());
        let mut log = open(&chip).unwrap();
        assert_eq!(log.check(), Err(Error::Corrupt));
        let refused = append(&mut log, &var("C", 3, 3000), Overflow::Allow);
        assert_eq!(refused, Err(Error::Corrupt));
        assert_eq!(log.retire(&GUID, &utf16("B")), Err(Error::Corrupt));
        assert!(chip.bytes() == bytes, "a damaged store was changed");
    }
}

/// A bit that no state uses must not make a variable disappear.
#[test]
fn a_stray_bit_in_a_state_loses_nothing() {
    let start = store(&history(8));
    let state = VARIABLE_DATA_OFFSET as usize + 2;
    let bytes = [&start[..state], &[start[state] & !8], &start[state + 1..]].concat();
    let chip = Chip::new(bytes);
    save(&mut open(&chip).unwrap(), &var("A", 9, 3000)).unwrap();
    assert!(chip.0.borrow().erases > 0, "nothing was compacted");
    assert_eq!(after_boot(&chip), [var("A", 9, 3000), var("B", 2, 700)]);
}

/// A caller that must not risk the only copy never fills the store that far.
#[test]
fn a_value_that_leaves_no_room_for_the_spare_is_up_to_the_caller() {
    let chip = Chip::new(store(&[var("A", 1, 9000)]));
    let mut log = open(&chip).unwrap();
    let large = var("B", 2, 9000);
    assert_eq!(save(&mut log, &large), Err(Error::Full));
    assert_eq!(live(&mut log), [var("A", 1, 9000)]);
    append(&mut log, &large, Overflow::Allow).unwrap();
    assert_eq!(after_boot(&chip), [var("A", 1, 9000), large]);
    // There is room to append, but not to compact afterwards.
    assert_eq!(save(&mut log, &var("C", 3, 3000)), Err(Error::Full));
}

/// The OS chooses a variable's data. What looks like a spare could take over the
/// store, or block every later compaction.
#[test]
fn variable_data_cannot_pass_for_a_spare() {
    let smaller = Chip::new(vec![0xff; HALF]);
    save(&mut open(&smaller).unwrap(), &var("A", 66, 10)).unwrap();
    let planted = smaller.bytes()[..200].to_vec();
    let start = store(&history(3));
    let end = VARIABLE_DATA_OFFSET + history(3).iter().map(size).sum::<u32>();
    let before = HALF - end as usize - 64;
    let value = [vec![0; before], planted, vec![0; 500]].concat();
    let new = ("C".into(), value, 0);

    for overflow in [Overflow::Refuse, Overflow::Allow] {
        let chip = Chip::new(start.clone());
        let mut log = open(&chip).unwrap();
        assert_eq!(append(&mut log, &new, overflow), Err(Error::Invalid));
        assert_eq!(chip.writes(), 0);
        for value in 10..20 {
            append(&mut log, &var("A", value, 3000), overflow).unwrap();
        }
    }

    // Older firmware did not refuse it. Then nothing may clear the primary's
    // headers first, or the planted store would be all there is.
    let chip = Chip::new(start);
    let size = u32::try_from(SIZE).unwrap();
    let mut old = VariableLog::open(chip.clone(), size, size).unwrap();
    append(&mut old, &new, Overflow::Allow).unwrap();
    let mut log = open(&chip).unwrap();
    while save(&mut log, &var("A", 5, 3000)).is_ok() {}
    assert_eq!(chip.0.borrow().erases, 0);
    for cut in (0..6).flat_map(|at| PARTS.map(|part| (at, part))) {
        let chip = Chip::failing(chip.bytes(), None, Some(cut));
        let _ = open(&chip).unwrap().clear();
        if let Ok(mut log) = open(&Chip::new(chip.bytes()))
            && log.check().is_ok()
        {
            assert!(!live(&mut log).contains(&var("A", 66, 10)), "{cut:?}");
        }
    }
}

/// Its last bytes cannot be erased. The store stays usable until it is full.
#[test]
fn a_region_that_ends_inside_a_block_is_never_erased() {
    let chip = Chip::new(vec![0xff; SIZE + BLOCK as usize / 2 + 1]);
    let mut log = open(&chip).unwrap();
    let mut last = 0;
    while append(&mut log, &var("A", last + 1, 6000), Overflow::Allow).is_ok() {
        last += 1;
    }
    assert_eq!(log.clear(), Err(Error::Full));
    assert_eq!(after_boot(&chip), [var("A", last, 6000)]);
}

/// In SMM the whole machine waits for these reads.
#[test]
fn a_save_does_not_read_the_store_over_and_over() {
    let chip = Chip::new(vec![0xff; 256 * 1024]);
    let mut log = open(&chip).unwrap();
    let names: Vec<_> = (0..40).map(|n| format!("Variable{n}")).collect();
    for name in names.iter().chain(names.iter().take(5).cycle().take(2000)) {
        let before = chip.0.borrow().accesses;
        save(&mut log, &var(name, 1, 300)).unwrap();
        let accesses = chip.0.borrow().accesses - before;
        assert!(accesses < 5000, "{accesses} flash accesses for one save");
    }
}

/// Saves, deletions, failures, power losses and boots in any order, compared
/// with a model of what must be there.
#[test]
fn random_histories_match_a_model() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 33) as usize % below
    };
    let rounds = option_env!("VARIABLE_LOG_ROUNDS").map_or(60, |rounds| rounds.parse().unwrap());
    for round in 0..rounds {
        let blocks = [4, 5, 8, 9][round % 4];
        let half = blocks / 2 * BLOCK;
        let mut bytes = vec![0xff; (blocks * BLOCK) as usize];
        // Every state that the store may be in.
        let mut allowed = vec![Vec::<Variable>::new()];
        for boot in 0..40 {
            let chip = Chip::new(bytes);
            let failure = Some((random(60), PARTS[random(PARTS.len())]));
            match random(4) {
                0 => {}
                1 => chip.0.borrow_mut().fault = failure,
                2 => chip.0.borrow_mut().glitch = Some(random(400)),
                _ => chip.0.borrow_mut().cut = failure,
            }
            let mut opened = open(&chip);
            for _ in 0..random(8) {
                let Ok(log) = &mut opened else { break };
                let name = ["A", "B", "C", "D"][random(4)];
                let new = var(
                    name,
                    u8::try_from(random(200)).unwrap(),
                    random(half as usize / 2),
                );
                let delete = random(4) == 0;
                let result = if delete {
                    log.retire(&GUID, &utf16(name))
                } else {
                    save(log, &new)
                };
                let mut after = allowed.clone();
                for values in &mut after {
                    values.retain(|(other, ..)| other != name);
                    values.extend((!delete).then(|| new.clone()));
                    values.sort();
                }
                match result {
                    Ok(()) => allowed = after,
                    Err(Error::Media(())) => allowed.extend(after),
                    Err(Error::Full) => {
                        let fits = |values: &Vec<_>| {
                            let live = values.iter().map(size).sum::<u32>();
                            VARIABLE_DATA_OFFSET + live + size(&new) < half
                        };
                        assert!(
                            !allowed.iter().all(fits),
                            "round {round}, boot {boot}: full"
                        );
                    }
                    Err(error) => panic!("round {round}, boot {boot}: {error:?}"),
                }
            }
            let seen = after_boot(&chip);
            assert!(allowed.contains(&seen), "round {round}, boot {boot}");
            allowed = vec![seen];
            bytes = chip.bytes();
        }
    }
}
