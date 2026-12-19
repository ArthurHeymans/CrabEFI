//! What the commit loops can rely on after relocation planning succeeds.
#![no_std]
#![feature(proc_macro_hygiene)]
#![verus::untrusted]

#[path = "src/relocation.rs"]
mod relocation;
use relocation::{Absolute64, SectionRecord, SlotPatch, Transition, plan};
use vstd::prelude::*;

verus! {
fn planned_writes(sections: &[SectionRecord], bases: &[u64], records: &[Absolute64],
    tr: &Transition, slots: &mut [SlotPatch], index: usize, address: u64, old_byte: u8) {
    let capacity = slots.len();
    let result = plan(sections, bases, records, tr, slots);
    proof {
        if capacity == records.len() && bases.len() == sections.len() && tr.table_start <= tr.table_end
            && relocation::unique_inputs(sections@, records@)
            && (forall|i: int| 0 <= i < records.len() ==> relocation::valid(sections@, bases@, #[trigger] records@[i], tr)) {
            assert(result.is_some());
        }
    }
    if let Some(split) = result {
        assert(split <= slots.len());
        let (_, tail) = slots.split_at_checked(split).unwrap();
        let projected = relocation::projected_byte(tail, address, old_byte);
        assert((forall|k: int| 0 <= k < tail.len() ==>
            !(#[trigger] tail@[k].address <= address < tail@[k].address + 8)) ==> projected == old_byte);
        if index < slots.len() {
            let slot = slots[index];
            proof {
                let order = choose|order: Seq<int>| #[trigger] order.len() == records.len()
                    && relocation::placed(sections@, bases@, records@, tr, slots@, order, split as int, split as int);
                assert(order.contains(index as int));
                let i = choose|i: int| 0 <= i < order.len() && order[i] == index;
                let record = records@[i];
                let patch = sections@[record.patch_section as int];
                let target = sections@[record.target_section as int];
                let base = bases@[record.target_section as int];
                assert(slot.address > 0 && slot.address % 8 == 0 && slot.address + 7 <= u64::MAX);
                assert(patch.physical_base <= slot.address && slot.address + 8 <= patch.physical_base + patch.byte_len);
                assert(slot.address - patch.physical_base == record.patch_offset - patch.image_offset);
                assert(patch.kind is RelocationSlots);
                assert(base <= slot.value < base + target.byte_len);
                assert(slot.value - base == record.target_offset - target.image_offset);
                assert(slot.address < tr.table_end && tr.table_start < slot.address + 8 ==> index >= split);
                assert(target.kind is Code ==> index >= split);
                // A table byte inside this slot must be projected from this
                // slot's value, not from a different relocation or old data.
                if tr.table_start <= address < tr.table_end && slot.address <= address < slot.address + 8 {
                    assert(index >= split);
                    assert(tail@[index - split] == slot);
                    let j = choose|j: int| 0 <= j < tail.len()
                        && #[trigger] tail@[j].address <= address < tail@[j].address + 8
                        && projected == (tail@[j].value >> ((address - tail@[j].address) * 8)) as u8;
                    assert(tail@[j] == slots@[split + j]);
                    assert(order.contains(split + j));
                    let k = choose|k: int| 0 <= k < order.len() && order[k] == split + j;
                    assert(tail@[j].address % 8 == 0);
                    assert(tail@[j].address == slot.address);
                    assert(split + j == index);
                    assert(projected == (slot.value >> ((address - slot.address) * 8)) as u8);
                }
                assert forall|j: int| 0 <= j < tr.sensitive.len() &&
                    tr.sensitive@[j] == target.physical_base + (slot.value - base) implies index >= split by {};
                assert forall|j: int| 0 <= j < slots.len() && j != index implies
                    #[trigger] slots@[j].address + 8 <= slot.address || slot.address + 8 <= slots@[j].address by {
                    assert(order.contains(j));
                    let k = choose|k: int| 0 <= k < order.len() && order[k] == j;
                    assert(slots@[j].address != slot.address);
                    assert(slots@[j].address % 8 == 0);
                }
            }
        }
    }
}
}
