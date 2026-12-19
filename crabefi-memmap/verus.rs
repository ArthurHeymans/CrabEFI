//! What callers of the ownership API can rely on, independent of the bodies.
//! Each argument is arbitrary. Keep these checks outside `page_ownership` so
//! they use the public contracts, not the private page representations.

#![no_std]
#![feature(proc_macro_hygiene)]
#![verus::untrusted]

#[path = "src/page_ownership.rs"]
mod page_ownership;

use page_ownership::{
    MemoryType, PageAddr, PageCount, PageRange, claims, coverable, exact_cover,
    fits_after_replacement, owned, split_allocation, touching,
};
use vstd::prelude::*;

type PageAllocation = page_ownership::PageAllocation<MemoryType>;

verus! {

// Verus checks the derived EFI equality implementation against this contract.
impl vstd::std_specs::cmp::PartialEqSpecImpl for MemoryType {
    open spec fn obeys_eq_spec() -> bool { true }
    open spec fn eq_spec(&self, other: &Self) -> bool { self == other }
}

fn page_units(address: u64, pages: u64, earlier: PageAddr, start: PageAddr) {
    let start_bytes = start.bytes();
    assert(start_bytes == start@ * 4096);
    let decoded = PageAddr::from_bytes(address);
    assert(decoded.is_some() == (address % 4096 == 0));
    if let Some(page) = decoded {
        let bytes = page.bytes();
        assert(bytes == address);
    }
    let count = PageCount::new(pages);
    let zero = count.is_zero();
    let bytes = count.bytes();
    let end = start.checked_add(count);
    let distance = start.pages_since(earlier).get();
    let rounded = PageCount::covering_bytes(address).get();
    assert(zero == (pages == 0));
    assert(bytes.is_some() == (pages * 4096 <= u64::MAX));
    assert(bytes matches Some(n) ==> n == pages * 4096);
    assert(end.is_some() == ((start@ + pages) * 4096 <= u64::MAX));
    assert(end matches Some(p) ==> p@ == start@ + pages);
    assert(distance == if earlier@ <= start@ { start@ - earlier@ } else { 0 });
    assert(rounded * 4096 >= address && (rounded - 1) * 4096 < address);
}

fn range_bounds(start: PageAddr, end: PageAddr, address: u64, pages: u64) {
    let span = PageRange::spanning(start, end);
    assert(span.is_some() == (start@ <= end@));
    if let Some(range) = span {
        let first = range.start();
        let limit = range.end();
        let empty = range.is_empty();
        let count = range.pages().get();
        assert(first@ == start@ && limit@ == end@);
        assert(empty == (start@ == end@));
        assert(count == end@ - start@);
    }
    let counted = PageRange::new(start, PageCount::new(pages));
    assert(counted.is_some() == ((start@ + pages) * 4096 <= u64::MAX));
    assert(counted matches Some(r) ==> r.lo() == start@ && r.hi() == start@ + pages);
    let decoded = PageRange::from_bytes(address, pages);
    assert(decoded.is_some() == (pages > 0 && address % 4096 == 0
        && address + pages * 4096 <= u64::MAX));
    if let Some(range) = decoded {
        let base = range.start_bytes();
        let limit = range.end_bytes();
        assert(base == address && limit == address + pages * 4096);
    }
}

fn range_edits(outer: PageRange, inner: PageRange, page: u64) {
    let adjacent = outer.is_adjacent_to(inner);
    let common = outer.intersection(inner);
    let overlaps = outer.overlaps(inner);
    let contains = outer.contains(inner);
    let parts = outer.split_around(inner);
    assert(adjacent == (outer.hi() == inner.lo()));
    assert(overlaps == common.is_some());
    assert(overlaps == (exists|p: int| outer.holds(p) && inner.holds(p)));
    assert(common matches Some(r) ==> r.holds(page as int)
        == (outer.holds(page as int) && inner.holds(page as int)));
    assert(contains == (outer.lo() <= inner.lo() && inner.hi() <= outer.hi()));
    assert(parts.is_some() == contains);
    if let Some(split) = parts {
        let n = split.replacement_count();
        assert(split.middle == inner);
        assert(split.head.is_some() == (outer.lo() != inner.lo()));
        assert(split.tail.is_some() == (outer.hi() != inner.hi()));
        assert(split.head matches Some(h) ==> h.lo() == outer.lo() && h.hi() == inner.lo());
        assert(split.tail matches Some(t) ==> t.lo() == inner.hi() && t.hi() == outer.hi());
        assert(n == 1 + (if inner.lo() == outer.lo() { 0int } else { 1int })
            + (if inner.hi() == outer.hi() { 0int } else { 1int }));
        assert(split.multiplicity(page as int) == if outer.holds(page as int) { 1int } else { 0int });
    }
}

fn capacity(len: usize, remove: usize, insert: usize, limit: usize) {
    let fits = fits_after_replacement(len, remove, insert, limit);
    assert(fits == (remove <= len && len + insert <= limit + remove));
}

// The multi-record branch of free_pages removes records by containment,
// whereas exact_cover counts intersections. Prove these agree for every live
// (nonempty) record, and that one restore attribute suffices for the free.
fn free_selection(owners: &[PageAllocation], range: PageRange, index: usize, page: u64) {
    reveal(vstd::laws_eq::obeys_concrete_eq);
    assert(vstd::laws_eq::obeys_concrete_eq::<MemoryType>());
    let result = exact_cover(owners, range);
    assert(result.is_some() == coverable(owners@, range));
    if let Some(cover) = result {
        assert(cover.range == range);
        proof {
            let p = page as int;
            if range.lo() <= p < range.hi() {
                let touched = touching(owners@, owners@.len() as int, range);
                assert(range.holds(p));
                assert(owned(owners@, touched, p));
                let i = choose|i: int| #[trigger] touched.contains(i) && owners@[i].range.holds(p);
                assert(0 <= i < owners.len());
                assert forall|j: int| 0 <= j < owners.len() && #[trigger] owners@[j].range.holds(p)
                    implies j == i by {
                    assert(touched.contains(j));
                }
            }
        }
        if index < owners.len() {
            let owner = owners[index];
            let selected = range.contains(owner.range);
            let overlaps = owner.range.overlaps(range);
            proof {
                let touched = touching(owners@, owners@.len() as int, range);
                assert(touched.contains(index as int) == overlaps);
                if owner.range.lo() < owner.range.hi() {
                    if selected {
                        let p = owner.range.lo();
                        assert(range.holds(p) && owner.range.holds(p));
                    }
                    assert(selected == overlaps);
                    assert(selected ==> owner.memory_type == cover.memory_type
                        && owner.restore_attribute == cover.restore_attribute);
                }
            }
        }
    }
}

fn ownership_edit(owner: PageAllocation, cut: PageRange, replacement: Option<PageAllocation>, page: u64) {
    let contained = owner.contains(cut);
    let result = split_allocation(owner, cut, replacement);
    assert(contained == (owner.range.lo() <= cut.lo() && cut.hi() <= owner.range.hi()));
    assert(result.is_ok() == (contained && (replacement matches Some(r) ==> r.range == cut)));
    if let Ok(parts) = result {
        proof {
            let p = page as int;
            let expected = if cut.holds(p) { replacement } else { Some(owner) };
            let a = parts[0];
            let b = parts[1];
            let c = parts[2];
            assert(b matches Some(y) ==> (a matches Some(x) && x.range.hi() <= y.range.lo()));
            assert(c matches Some(z) ==> (b matches Some(y) && y.range.hi() <= z.range.lo()));
            assert(replacement.is_some() ==> a == replacement || b == replacement);
            assert(claims(a, p) + claims(b, p) + claims(c, p) == claims(expected, p));
            assert forall|i: int| 0 <= i < 3 implies (#[trigger] parts[i] matches Some(o) ==>
                (Some(o) == replacement || o.range.lo() < o.range.hi())
                && (o.range.holds(p) ==> (expected matches Some(e)
                    && o.memory_type == e.memory_type && o.restore_attribute == e.restore_attribute))) by {
                assert(i == 0 || i == 1 || i == 2);
            }
        }
    }
}

}
