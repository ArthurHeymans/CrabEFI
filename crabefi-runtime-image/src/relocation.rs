//! Plan the physical writes for SetVirtualAddressMap before changing image state.

#[cfg(verus_only)]
use vstd::prelude::*;

/// Only writable, non-executable sections marked for relocation may be patched.
#[derive(Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub enum SectionKind {
    Code,
    ReadOnly,
    Data,
    RelocationSlots,
}

#[derive(Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct SectionRecord {
    pub physical_base: u64,
    pub virtual_base: u64,
    pub image_offset: u32,
    pub byte_len: u32,
    pub kind: SectionKind,
}

/// The import boundary accepts only Absolute64 relocations.
#[derive(Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct Absolute64 {
    pub patch_offset: u32,
    pub target_offset: u32,
    pub patch_section: u8,
    pub target_section: u8,
}

/// Addresses that must remain physical until after the transition lock is released.
#[cfg_attr(verus_only, verus_verify)]
pub struct Transition<'a> {
    pub table_start: u64,
    pub table_end: u64,
    pub sensitive: &'a [u64],
}

#[derive(Clone, Copy)]
#[cfg_attr(verus_only, verus_verify)]
pub struct SlotPatch {
    pub address: u64,
    pub value: u64,
}

#[cfg(verus_only)]
verus! {
    pub open spec fn relative(section: SectionRecord, offset: u32) -> int {
        offset - section.image_offset
    }

    pub open spec fn valid(sections: Seq<SectionRecord>, bases: Seq<u64>, r: Absolute64, tr: &Transition) -> bool {
        let pi = r.patch_section as int;
        let ti = r.target_section as int;
        &&& pi < sections.len() && ti < sections.len() && ti < bases.len()
        &&& {
            let patch = sections[pi];
            let target = sections[ti];
            let dst = relative(patch, r.patch_offset);
            let src = relative(target, r.target_offset);
            let address = patch.physical_base + dst;
            &&& patch.kind is RelocationSlots
            &&& 0 <= dst && dst + 8 <= patch.byte_len && address % 8 == 0
            &&& 0 < address && address + 7 <= u64::MAX
            &&& 0 <= src < target.byte_len
            &&& target.physical_base + src <= u64::MAX && bases[ti] + src <= u64::MAX
            &&& address < tr.table_end && tr.table_start < address + 8 ==> deferred(target, src, tr)
        }
    }

    pub open spec fn deferred(target: SectionRecord, src: int, tr: &Transition) -> bool {
        target.kind is Code || (exists|i: int| 0 <= i < tr.sensitive.len()
            && tr.sensitive@[i] == target.physical_base + src)
    }

    pub open spec fn resolves(sections: Seq<SectionRecord>, bases: Seq<u64>, r: Absolute64, tr: &Transition, slot: SlotPatch, tail: bool) -> bool {
        let patch = sections[r.patch_section as int];
        let target = sections[r.target_section as int];
        let src = relative(target, r.target_offset);
        &&& valid(sections, bases, r, tr)
        &&& slot.address == patch.physical_base + relative(patch, r.patch_offset)
        &&& slot.value == bases[r.target_section as int] + src
        &&& tail == deferred(target, src, tr)
    }
}

#[cfg_attr(verus_only, verus_spec(found =>
    ensures found == (exists|i: int| 0 <= i < addresses.len() && addresses@[i] == target),
))]
fn sensitive(addresses: &[u64], target: u64) -> bool {
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant i <= addresses.len(), forall|j: int| 0 <= j < i ==> addresses@[j] != target,
        decreases addresses.len() - i,
    ))]
    while i < addresses.len() {
        if matches!(addresses.get(i), Some(&address) if address == target) {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg_attr(verus_only, verus_spec(result =>
    ensures
        result.is_some() == valid(sections@, bases@, r, tr),
        result matches Some((slot, tail)) ==> resolves(sections@, bases@, r, tr, slot, tail),
))]
fn resolve(
    sections: &[SectionRecord],
    bases: &[u64],
    r: Absolute64,
    tr: &Transition,
) -> Option<(SlotPatch, bool)> {
    let patch = sections.get(r.patch_section as usize)?;
    let target = sections.get(r.target_section as usize)?;
    let dst = r.patch_offset.checked_sub(patch.image_offset)?;
    let src = r.target_offset.checked_sub(target.image_offset)?;
    if !matches!(patch.kind, SectionKind::RelocationSlots)
        || dst.checked_add(8)? > patch.byte_len
        || src >= target.byte_len
    {
        return None;
    }
    let address = patch.physical_base.checked_add(dst as u64)?;
    if address == 0 || !address.is_multiple_of(8) {
        return None;
    }
    let last = address.checked_add(7)?;
    let value = bases
        .get(r.target_section as usize)?
        .checked_add(src as u64)?;
    let physical = target.physical_base.checked_add(src as u64)?;
    let tail = matches!(target.kind, SectionKind::Code) || sensitive(tr.sensitive, physical);
    if address < tr.table_end && tr.table_start <= last && !tail {
        return None;
    }
    Some((SlotPatch { address, value }, tail))
}

#[cfg(verus_only)]
verus! {
    pub open spec fn destination(sections: Seq<SectionRecord>, r: Absolute64) -> int {
        let patch = sections[r.patch_section as int];
        patch.physical_base + relative(patch, r.patch_offset)
    }

    pub open spec fn unique_inputs(sections: Seq<SectionRecord>, records: Seq<Absolute64>) -> bool {
        forall|i: int, j: int| 0 <= i < j < records.len() ==>
            destination(sections, #[trigger] records[i]) != destination(sections, #[trigger] records[j])
    }

    pub open spec fn distinct(slots: Seq<SlotPatch>) -> bool {
        forall|i: int, j: int| 0 <= i < j < slots.len() ==>
            #[trigger] slots[i].address != #[trigger] slots[j].address
    }
}

// A slot must have a single final value, both for the CRC and for the write.
#[cfg_attr(verus_only, verus_spec(result => ensures result == distinct(slots@)))]
fn unique_destinations(slots: &[SlotPatch]) -> bool {
    let mut j = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant j <= slots.len(),
            forall|a: int, b: int| 0 <= a < b < j ==>
                #[trigger] slots@[a].address != #[trigger] slots@[b].address,
        decreases slots.len() - j,
    ))]
    while j < slots.len() {
        let Some(current) = slots.get(j) else {
            return false;
        };
        let mut i = 0;
        #[cfg_attr(verus_only, verus_spec(
            invariant i <= j < slots.len(), current.address == slots@[j as int].address,
                forall|a: int| 0 <= a < i ==> #[trigger] slots@[a].address != current.address,
            decreases j - i,
        ))]
        while i < j {
            if matches!(slots.get(i), Some(earlier) if earlier.address == current.address) {
                return false;
            }
            i += 1;
        }
        j += 1;
    }
    true
}

#[cfg(verus_only)]
verus! {
    // `order` is a ghost map from manifest indices to slots. Every filled
    // slot has exactly one source, on the right side of the phase boundary.
    pub open spec fn placed(sections: Seq<SectionRecord>, bases: Seq<u64>, records: Seq<Absolute64>,
        tr: &Transition, slots: Seq<SlotPatch>, order: Seq<int>, front: int, back: int) -> bool {
        &&& forall|i: int| 0 <= i < order.len() ==> {
            let k = #[trigger] order[i];
            &&& 0 <= k < front || back <= k < slots.len()
            &&& resolves(sections, bases, records[i], tr, slots[k], k >= back)
        }
        &&& forall|i: int, j: int| 0 <= i < j < order.len() ==> #[trigger] order[i] != #[trigger] order[j]
        &&& forall|k: int| 0 <= k < front || back <= k < slots.len() ==> order.contains(k)
    }
}

/// Project a byte of the Runtime Services table for CRC calculation without
/// installing a virtual function pointer while the image still runs physically.
#[cfg_attr(verus_only, verus_spec(byte =>
    ensures
        if exists|i: int| 0 <= i < tail.len() && #[trigger] tail@[i].address <= address < tail@[i].address + 8 {
            exists|i: int| 0 <= i < tail.len() && #[trigger] tail@[i].address <= address < tail@[i].address + 8
                && byte == (tail@[i].value >> ((address - tail@[i].address) * 8)) as u8
        } else { byte == original },
))]
pub fn projected_byte(tail: &[SlotPatch], address: u64, original: u8) -> u8 {
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant i <= tail.len(),
            forall|j: int| 0 <= j < i ==> !(#[trigger] tail@[j].address <= address < tail@[j].address + 8),
        decreases tail.len() - i,
    ))]
    while i < tail.len() {
        let Some(slot) = tail.get(i) else {
            return original;
        };
        if slot.address <= address && address - slot.address < 8 {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the CRC projection selects the low byte of the shifted slot, as specified by the Verus contract"
            )]
            let byte = (slot.value >> ((address - slot.address) * 8)) as u8;
            return byte;
        }
        i += 1;
    }
    original
}

/// Fill the immediate prefix from the front and the deferred suffix from
/// the back. Distinct slots make the order within each phase immaterial.
/// Return the split point, or discard the scratch buffer on failure.
#[cfg_attr(verus_only, verus_spec(result =>
    ensures
        result.is_some() == (old(slots).len() == records.len() && tr.table_start <= tr.table_end
            && bases.len() == sections.len() && unique_inputs(sections@, records@)
            && forall|i: int| 0 <= i < records.len() ==> valid(sections@, bases@, #[trigger] records@[i], tr)),
        result matches Some(split) ==> split <= records.len() && final(slots).len() == records.len()
            && distinct(final(slots)@) && (exists|order: Seq<int>| #[trigger] order.len() == records.len()
                && placed(sections@, bases@, records@, tr, final(slots)@, order, split as int, split as int)),
))]
pub fn plan(
    sections: &[SectionRecord],
    bases: &[u64],
    records: &[Absolute64],
    tr: &Transition,
    slots: &mut [SlotPatch],
) -> Option<usize> {
    if slots.len() != records.len()
        || bases.len() != sections.len()
        || tr.table_start > tr.table_end
    {
        return None;
    }
    let mut front = 0;
    let mut back = slots.len();
    let mut i = 0;
    #[cfg(verus_only)]
    proof_decl! { let ghost mut order = Seq::<int>::empty(); }
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= records.len(), slots.len() == records.len(), old(slots).len() == records.len(),
            bases.len() == sections.len(), tr.table_start <= tr.table_end,
            front <= back <= slots.len(), back - front == records.len() - i,
            order.len() == i,
            placed(sections@, bases@, records@, tr, slots@, order, front as int, back as int),
        decreases records.len() - i,
    ))]
    while i < records.len() {
        let (slot, tail) = resolve(sections, bases, *records.get(i)?, tr)?;
        let at = if tail { back - 1 } else { front };
        *slots.get_mut(at)? = slot;
        if tail {
            back -= 1;
        } else {
            front += 1;
        }
        #[cfg(verus_only)]
        proof! {
            let extended = order.push(at as int);
            assert forall|k: int| 0 <= k < front || back <= k < slots.len() implies extended.contains(k) by {
                if k == at { assert(extended[i as int] == k); }
                else {
                    assert(order.contains(k));
                    let j = choose|j: int| 0 <= j < order.len() && order[j] == k;
                    assert(extended[j] == k);
                }
            }
            order = extended;
        }
        i += 1;
    }
    #[cfg(verus_only)]
    proof! {
        assert forall|k: int| 0 <= k < records.len() implies valid(sections@, bases@, #[trigger] records@[k], tr) by {
            assert(0 <= order[k] < slots.len());
        }
        if unique_inputs(sections@, records@) {
            assert forall|a: int, b: int| 0 <= a < b < slots.len() implies
                #[trigger] slots@[a].address != #[trigger] slots@[b].address by {
                assert(order.contains(a) && order.contains(b));
                let x = choose|x: int| 0 <= x < order.len() && order[x] == a;
                let y = choose|y: int| 0 <= y < order.len() && order[y] == b;
                assert(destination(sections@, records@[x]) != destination(sections@, records@[y]));
            }
        } else {
            let (x, y) = choose|x: int, y: int| 0 <= x < y < records.len()
                && destination(sections@, #[trigger] records@[x]) == destination(sections@, #[trigger] records@[y]);
            assert(slots@[order[x]].address == slots@[order[y]].address);
            assert(!distinct(slots@));
        }
        assert(distinct(slots@) == unique_inputs(sections@, records@));
        assert(placed(sections@, bases@, records@, tr, slots@, order, front as int, front as int));
    }
    if unique_destinations(slots) {
        Some(front)
    } else {
        None
    }
}
