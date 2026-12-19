//! Page-allocation ownership primitives.
//!
//! Addresses and sizes here are counted in *pages*, never in bytes. Byte values
//! are converted at the boundary ([`PageAddr::from_bytes`], [`PageRange::from_bytes`])
//! and the conversion is where overflow and misalignment are rejected, so the
//! interior arithmetic needs no `checked_mul`/`checked_add` and no `/ PAGE_SIZE`.
//!
//! Verus checks the executable functions annotated with `verus_spec` directly.
//! Normal Rust builds and standalone tests do not depend on the verifier.

#[cfg(verus_only)]
use vstd::prelude::*;

/// Page size (4KB)
#[cfg_attr(verus_only, verus_verify)]
pub const PAGE_SIZE: u64 = 4096;

/// Largest page index whose byte address still fits in a `u64`.
#[cfg_attr(verus_only, verus_verify)]
const MAX_PAGE_INDEX: u64 = u64::MAX / PAGE_SIZE;

/// A page-aligned physical address, stored as a page index.
///
/// Constructing one proves the address is page-aligned and that its byte form
/// fits in a `u64`, so [`PageAddr::bytes`] is infallible.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(verus_only, verus_verify)]
pub struct PageAddr(u64);

#[cfg_attr(verus_only, verus_verify)]
impl PageAddr {
    /// Convert a byte address, rejecting anything not page-aligned.
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures
            r.is_some() == (address % PAGE_SIZE == 0),
            r matches Some(p) ==> p@ * PAGE_SIZE == address,
    ))]
    pub const fn from_bytes(address: u64) -> Option<Self> {
        if address.is_multiple_of(PAGE_SIZE) {
            Some(Self(address / PAGE_SIZE))
        } else {
            None
        }
    }

    /// Byte address of the start of this page.
    #[cfg_attr(verus_only, verus_spec(r => ensures r == self@ * PAGE_SIZE))]
    pub const fn bytes(self) -> u64 {
        #[cfg(verus_only)]
        proof! { use_type_invariant(&self); }
        self.0 * PAGE_SIZE
    }

    /// Advance by `count` pages, rejecting addresses beyond the `u64` byte space.
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures
            r.is_some() == ((self@ + count@) * PAGE_SIZE <= u64::MAX),
            r matches Some(p) ==> p@ == self@ + count@,
    ))]
    pub const fn checked_add(self, count: PageCount) -> Option<Self> {
        match self.0.checked_add(count.0) {
            Some(index) if index <= MAX_PAGE_INDEX => Some(Self(index)),
            _ => None,
        }
    }

    /// Pages from `earlier` to `self`, or zero when `self` is not later.
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures r@ == if self@ < earlier@ { 0 } else { self@ - earlier@ },
    ))]
    pub const fn pages_since(self, earlier: Self) -> PageCount {
        PageCount(self.0.saturating_sub(earlier.0))
    }
}

/// A number of pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(verus_only, verus_verify)]
pub struct PageCount(u64);

#[cfg_attr(verus_only, verus_verify)]
impl PageCount {
    #[cfg_attr(verus_only, verus_spec(r => ensures r@ == pages))]
    pub const fn new(pages: u64) -> Self {
        Self(pages)
    }

    #[cfg_attr(verus_only, verus_spec(r => ensures r == self@))]
    pub const fn get(self) -> u64 {
        self.0
    }

    #[cfg_attr(verus_only, verus_spec(r => ensures r == (self@ == 0)))]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Size in bytes, or `None` when it does not fit in a `u64`.
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures
            r.is_some() == (self@ * PAGE_SIZE <= u64::MAX),
            r matches Some(n) ==> n == self@ * PAGE_SIZE,
    ))]
    pub const fn bytes(self) -> Option<u64> {
        self.0.checked_mul(PAGE_SIZE)
    }

    /// Pages needed to cover `bytes`, rounding up.
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures r@ * PAGE_SIZE >= bytes, r@ * PAGE_SIZE < bytes + PAGE_SIZE,
    ))]
    pub const fn covering_bytes(bytes: u64) -> Self {
        // Verus models division and is_multiple_of but not div_ceil.
        Self(bytes / PAGE_SIZE + !bytes.is_multiple_of(PAGE_SIZE) as u64)
    }
}

/// A half-open range of pages: `start` inclusive, `end` exclusive.
///
/// Construction establishes `start <= end`, so the page count fits in `u64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub struct PageRange {
    start: PageAddr,
    end: PageAddr,
}

#[cfg_attr(verus_only, verus_verify)]
impl PageRange {
    /// Build a range from a start page and a length.
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures
            r.is_some() == ((start@ + count@) * PAGE_SIZE <= u64::MAX),
            r matches Some(a) ==> a.lo() == start@ && a.hi() == start@ + count@,
    ))]
    pub const fn new(start: PageAddr, count: PageCount) -> Option<Self> {
        match start.checked_add(count) {
            Some(end) => Some(Self { start, end }),
            None => None,
        }
    }

    /// Build a range from its bounds, rejecting an inverted pair.
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures
            r.is_some() == (start@ <= end@),
            r matches Some(a) ==> a.lo() == start@ && a.hi() == end@,
    ))]
    pub const fn spanning(start: PageAddr, end: PageAddr) -> Option<Self> {
        if start.0 <= end.0 {
            Some(Self { start, end })
        } else {
            None
        }
    }

    /// Build a range from a byte address and a page count.
    ///
    /// Rejects misaligned addresses, zero-length ranges, and ranges whose end
    /// would leave the `u64` byte space.
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures
            r.is_some() == (address % PAGE_SIZE == 0 && number_of_pages > 0
                && address + number_of_pages * PAGE_SIZE <= u64::MAX),
            r matches Some(a) ==> a.lo() * PAGE_SIZE == address
                && a.hi() * PAGE_SIZE == address + number_of_pages * PAGE_SIZE,
    ))]
    pub const fn from_bytes(address: u64, number_of_pages: u64) -> Option<Self> {
        if number_of_pages == 0 {
            return None;
        }
        match PageAddr::from_bytes(address) {
            Some(start) => Self::new(start, PageCount::new(number_of_pages)),
            None => None,
        }
    }

    #[cfg_attr(verus_only, verus_spec(r => ensures r@ == self.lo()))]
    pub const fn start(self) -> PageAddr {
        self.start
    }

    #[cfg_attr(verus_only, verus_spec(r => ensures r@ == self.hi()))]
    pub const fn end(self) -> PageAddr {
        self.end
    }

    #[cfg_attr(verus_only, verus_spec(r => ensures r@ == self.hi() - self.lo()))]
    pub const fn pages(self) -> PageCount {
        #[cfg(verus_only)]
        proof! { use_type_invariant(&self); }
        self.end.pages_since(self.start)
    }

    #[cfg_attr(verus_only, verus_spec(r => ensures r == self.lo() * PAGE_SIZE))]
    pub const fn start_bytes(self) -> u64 {
        self.start.bytes()
    }

    #[cfg_attr(verus_only, verus_spec(r => ensures r == self.hi() * PAGE_SIZE))]
    pub const fn end_bytes(self) -> u64 {
        self.end.bytes()
    }

    #[cfg_attr(verus_only, verus_spec(r => ensures r == (self.lo() == self.hi())))]
    pub const fn is_empty(self) -> bool {
        self.pages().is_zero()
    }

    /// Whether `other` lies entirely within `self`.
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures r == (self.lo() <= other.lo() && other.hi() <= self.hi()),
    ))]
    pub const fn contains(self, other: Self) -> bool {
        self.start.0 <= other.start.0 && self.end.0 >= other.end.0
    }

    /// The pages shared by both ranges, or `None` when they are disjoint.
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures
            r.is_some() == (exists|p: int| self.holds(p) && other.holds(p)),
            r matches Some(a) ==> forall|p: int| a.holds(p) == (self.holds(p) && other.holds(p)),
    ))]
    pub const fn intersection(self, other: Self) -> Option<Self> {
        let start = if self.start.0 > other.start.0 {
            self.start
        } else {
            other.start
        };
        let end = if self.end.0 < other.end.0 {
            self.end
        } else {
            other.end
        };
        if start.0 < end.0 {
            #[cfg(verus_only)]
            proof! {
                assert(self.holds(start@) && other.holds(start@));
            }
            Some(Self { start, end })
        } else {
            None
        }
    }

    /// Whether the two ranges share at least one page.
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures r == (exists|p: int| self.holds(p) && other.holds(p)),
    ))]
    pub const fn overlaps(self, other: Self) -> bool {
        self.intersection(other).is_some()
    }

    /// Whether `later` begins exactly where `self` ends.
    #[cfg_attr(verus_only, verus_spec(r => ensures r == (self.hi() == later.lo())))]
    pub const fn is_adjacent_to(self, later: Self) -> bool {
        self.end.0 == later.start.0
    }

    /// Split `self` around the contained range `inner`.
    ///
    /// Returns `None` when `inner` is not contained, so callers cannot compute
    /// a residual from ranges that do not nest.
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures
            r.is_some() == (self.lo() <= inner.lo() && inner.hi() <= self.hi()),
            r matches Some(s) ==> s.middle == inner
                && s.head.is_some() == (self.lo() != inner.lo())
                && s.tail.is_some() == (self.hi() != inner.hi())
                && (s.head matches Some(h) ==> h.lo() == self.lo() && h.hi() == inner.lo())
                && (s.tail matches Some(t) ==> t.lo() == inner.hi() && t.hi() == self.hi())
                && (forall|p: int| self.holds(p) == (s.multiplicity(p) == 1)
                    && s.multiplicity(p) <= 1),
    ))]
    pub const fn split_around(self, inner: Self) -> Option<RangeSplit> {
        #[cfg(verus_only)]
        proof! { use_type_invariant(&inner); }
        if !self.contains(inner) {
            return None;
        }
        let head = if self.start.0 < inner.start.0 {
            Some(Self {
                start: self.start,
                end: inner.start,
            })
        } else {
            None
        };
        let tail = if self.end.0 > inner.end.0 {
            Some(Self {
                start: inner.end,
                end: self.end,
            })
        } else {
            None
        };
        Some(RangeSplit {
            head,
            middle: inner,
            tail,
        })
    }
}

/// The ranges that replace a range when a contained subrange is carved out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub struct RangeSplit {
    pub head: Option<PageRange>,
    pub middle: PageRange,
    pub tail: Option<PageRange>,
}

#[cfg(verus_only)]
verus! {
    #[verifier::type_invariant]
    spec fn byte_address_fits(p: PageAddr) -> bool { p@ * PAGE_SIZE <= u64::MAX }

    #[verifier::type_invariant]
    spec fn ordered(r: PageRange) -> bool { r.lo() <= r.hi() }

    impl View for PageAddr {
        type V = int;
        closed spec fn view(&self) -> int { self.0 as int }
    }

    impl View for PageCount {
        type V = int;
        closed spec fn view(&self) -> int { self.0 as int }
    }

    impl PageRange {
        pub closed spec fn lo(self) -> int { self.start@ }
        pub closed spec fn hi(self) -> int { self.end@ }

        pub open spec fn holds(self, p: int) -> bool {
            self.lo() <= p < self.hi()
        }
    }

    impl RangeSplit {
        pub open spec fn multiplicity(self, p: int) -> int {
            (if self.head matches Some(h) && h.holds(p) { 1int } else { 0int })
            + (if self.middle.holds(p) { 1int } else { 0int })
            + (if self.tail matches Some(t) && t.holds(p) { 1int } else { 0int })
        }
    }
}

impl RangeSplit {
    /// How many ranges replace the original one.
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures r == 1 + (if self.head.is_some() { 1int } else { 0int })
            + (if self.tail.is_some() { 1int } else { 0int }),
    ))]
    pub const fn replacement_count(self) -> usize {
        1 + self.head.is_some() as usize + self.tail.is_some() as usize
    }

    /// The replacements in ascending address order.
    pub fn parts(self) -> impl Iterator<Item = PageRange> {
        self.head
            .into_iter()
            .chain(core::iter::once(self.middle))
            .chain(self.tail)
    }
}

/// Whether a fixed-capacity table still fits after a replacement.
///
/// Written as checked arithmetic so an inconsistent `removed` count can never
/// wrap the subtraction into a spuriously successful capacity check.
#[cfg_attr(verus_only, verus_spec(fits =>
    ensures fits == (removed <= len && len as int - removed + inserted <= capacity),
))]
pub const fn fits_after_replacement(
    len: usize,
    removed: usize,
    inserted: usize,
    capacity: usize,
) -> bool {
    match len.checked_sub(removed) {
        Some(remaining) => match remaining.checked_add(inserted) {
            Some(total) => total <= capacity,
            None => false,
        },
        None => false,
    }
}

/// EFI memory types shared by the allocator and the standalone Verus checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
#[cfg_attr(verus_only, verus_verify)]
pub enum MemoryType {
    ReservedMemoryType = 0,
    LoaderCode = 1,
    LoaderData = 2,
    BootServicesCode = 3,
    BootServicesData = 4,
    RuntimeServicesCode = 5,
    RuntimeServicesData = 6,
    ConventionalMemory = 7,
    UnusableMemory = 8,
    AcpiReclaimMemory = 9,
    AcpiMemoryNvs = 10,
    MemoryMappedIo = 11,
    MemoryMappedIoPortSpace = 12,
    PalCode = 13,
    PersistentMemory = 14,
}

/// One live ownership record, parameterized by memory type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub struct PageAllocation<T: Copy> {
    pub range: PageRange,
    pub memory_type: T,
    pub restore_attribute: u64,
}

impl<T: Copy> PageAllocation<T> {
    #[cfg_attr(verus_only, verus_spec(r =>
        ensures r == (self.range.lo() <= range.lo() && range.hi() <= self.range.hi()),
    ))]
    pub const fn contains(self, range: PageRange) -> bool {
        self.range.contains(range)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum SplitError {
    RangeNotContained,
    ReplacementRangeMismatch,
}

#[cfg(verus_only)]
use vstd::laws_eq::obeys_concrete_eq;

#[cfg(verus_only)]
verus! {
    // Count indices, not values: two identical records are two claims.
    pub open spec fn touching<T: Copy>(a: Seq<PageAllocation<T>>, n: int, r: PageRange) -> Set<int> {
        Set::range(0, n).filter(|i: int| exists|p: int| a[i].range.holds(p) && #[trigger] r.holds(p))
    }

    pub open spec fn owned<T: Copy>(a: Seq<PageAllocation<T>>, ids: Set<int>, p: int) -> bool {
        exists|i: int| #[trigger] ids.contains(i) && a[i].range.holds(p)
    }

    pub open spec fn tiles<T: Copy>(a: Seq<PageAllocation<T>>, ids: Set<int>, lo: int, hi: int) -> bool {
        &&& forall|i: int| ids.contains(i) ==> 0 <= i < a.len()
            && lo <= a[i].range.lo() < a[i].range.hi() <= hi
        &&& forall|p: int| lo <= p < hi ==> owned(a, ids, p)
        &&& forall|i: int, j: int| #[trigger] ids.contains(i) && #[trigger] ids.contains(j) && i != j ==>
            a[i].range.hi() <= a[j].range.lo() || a[j].range.hi() <= a[i].range.lo()
    }

    pub open spec fn uniform<T: Copy>(a: Seq<PageAllocation<T>>, ids: Set<int>, m: PageAllocation<T>) -> bool {
        forall|i: int| #[trigger] ids.contains(i) ==> a[i].memory_type == m.memory_type
            && a[i].restore_attribute == m.restore_attribute
    }

    pub open spec fn coverable<T: Copy>(a: Seq<PageAllocation<T>>, r: PageRange) -> bool {
        let all = touching(a, a.len() as int, r);
        r.lo() < r.hi() && tiles(a, all, r.lo(), r.hi())
            && exists|m: PageAllocation<T>| uniform(a, all, m)
    }

    // In a valid tiling the record holding the first uncovered page must
    // start there. Otherwise it would overlap the last record of the prefix.
    proof fn next_exists<T: Copy>(a: Seq<PageAllocation<T>>, r: PageRange, seen: Set<int>, c: int)
        requires
            r.lo() <= c < r.hi(),
            seen.subset_of(touching(a, a.len() as int, r)),
            tiles(a, seen, r.lo(), c),
            coverable(a, r),
        ensures exists|i: int| 0 <= i < a.len() && #[trigger] a[i].range.lo() == c
            && c < a[i].range.hi() <= r.hi(),
    {
        let all = touching(a, a.len() as int, r);
        assert(owned(a, all, c));
        let i = choose|i: int| #[trigger] all.contains(i) && a[i].range.holds(c);
        if c > r.lo() {
            assert(owned(a, seen, c - 1));
            let j = choose|j: int| #[trigger] seen.contains(j) && a[j].range.holds(c - 1);
            assert(all.contains(j));
        }
        assert(a[i].range.lo() == c);
    }

    // Once the prefix reaches the end, a disjoint table cannot contain
    // another touching record: its first page is already accounted for.
    proof fn all_seen<T: Copy>(a: Seq<PageAllocation<T>>, r: PageRange, seen: Set<int>)
        requires
            seen.subset_of(touching(a, a.len() as int, r)),
            tiles(a, seen, r.lo(), r.hi()),
            coverable(a, r),
        ensures seen == touching(a, a.len() as int, r),
    {
        let all = touching(a, a.len() as int, r);
        assert forall|i: int| all.contains(i) implies seen.contains(i) by {
            let p = a[i].range.lo();
            assert(owned(a, seen, p));
            let j = choose|j: int| #[trigger] seen.contains(j) && a[j].range.holds(p);
            assert(all.contains(j));
            assert(i == j);
        }
        assert(seen =~= all);
    }
}

#[cfg_attr(verus_only, verus_spec(count =>
    ensures count == touching(allocations@, allocations@.len() as int, range).len(),
))]
fn touching_count<T: Copy>(allocations: &[PageAllocation<T>], range: PageRange) -> usize {
    let mut count = 0;
    let mut i = 0;
    #[cfg(verus_only)]
    proof! {
        assert(touching(allocations@, 0, range) =~= Set::empty());
    }
    #[cfg_attr(verus_only, verus_spec(
        invariant
            count <= i <= allocations.len(),
            count == touching(allocations@, i as int, range).len(),
        decreases allocations.len() - i,
    ))]
    while i < allocations.len() {
        if allocations[i].range.overlaps(range) {
            #[cfg(verus_only)]
            proof! {
                let prev = touching(allocations@, i as int, range);
                assert(!prev.contains(i as int));
                assert(touching(allocations@, i + 1, range) =~= prev.insert(i as int));
            }
            count += 1;
        } else {
            #[cfg(verus_only)]
            proof! {
                assert(touching(allocations@, i + 1, range) =~= touching(allocations@, i as int, range));
            }
        }
        i += 1;
    }
    count
}

// A successful lookup advances the cursor by at least one page.
#[cfg_attr(verus_only, verus_spec(r =>
    ensures
        r matches Some(i) ==> i < allocations.len()
            && allocations@[i as int].range.lo() == cursor@
            && cursor@ < allocations@[i as int].range.hi() <= end@,
        r.is_none() ==> forall|i: int| 0 <= i < allocations.len()
            && #[trigger] allocations@[i].range.lo() == cursor@ ==> !(cursor@ < allocations@[i].range.hi() <= end@),
))]
fn next_tile<T: Copy>(
    allocations: &[PageAllocation<T>],
    cursor: PageAddr,
    end: PageAddr,
) -> Option<usize> {
    let mut i = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            i <= allocations.len(),
            forall|j: int| 0 <= j < i && #[trigger] allocations@[j].range.lo() == cursor@
                ==> !(cursor@ < allocations@[j].range.hi() <= end@),
        decreases allocations.len() - i,
    ))]
    while i < allocations.len() {
        let tile = allocations[i].range;
        if tile.start.0 == cursor.0 && cursor.0 < tile.end.0 && tile.end.0 <= end.0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Find records whose exact, gap-free union covers `range`.
///
/// All records in the cover must share one memory type and one set of restore
/// attributes, because the caller retypes the union through a single memory
/// map descriptor. A range spanning records that differ in either field (for
/// example a loader image holding a subclaim of a different memory type) has
/// no single descriptor to retype and is therefore not coverable.
///
/// The returned synthesized record describes the full union. Empty records
/// own no pages and are ignored. An empty request is never a cover.
///
/// Records are expected to be disjoint. That invariant is verified here rather
/// than assumed: the caller drops every record inside `range`, so an unnoticed
/// overlap would retype pages that another record still claims.
#[cfg_attr(verus_only, verus_spec(result =>
    ensures
        obeys_concrete_eq::<T>() ==> (result.is_some() == coverable(allocations@, range)),
        result matches Some(m) ==> m.range == range && range.lo() < range.hi()
            && tiles(allocations@, touching(allocations@, allocations@.len() as int, range), range.lo(), range.hi())
            && (obeys_concrete_eq::<T>() ==> uniform(allocations@, touching(allocations@, allocations@.len() as int, range), m)),
))]
pub fn exact_cover<T: Copy + Eq>(
    allocations: &[PageAllocation<T>],
    range: PageRange,
) -> Option<PageAllocation<T>> {
    #[cfg(verus_only)]
    proof! { use_type_invariant(&range); }
    if range.is_empty() {
        return None;
    }
    let start = range.start();
    #[cfg(verus_only)]
    proof_decl! {
        let ghost mut seen = Set::<int>::empty();
        let ghost all = touching(allocations@, allocations@.len() as int, range);
        if coverable(allocations@, range) {
            next_exists(allocations@, range, seen, start@);
        }
    }
    let first_index = next_tile(allocations, start, range.end())?;
    let first = allocations[first_index];
    #[cfg(verus_only)]
    proof! {
        assert(range.holds(start@) && first.range.holds(start@));
        assert(all.contains(first_index as int));
        seen = seen.insert(first_index as int);
        assert forall|p: int| range.lo() <= p < first.range.hi() implies
            owned(allocations@, seen, p) by {
            assert(seen.contains(first_index as int));
        }
        if coverable(allocations@, range) {
            let m = choose|m: PageAllocation<T>| uniform(allocations@, all, m);
            assert(uniform(allocations@, all, first));
        }
    }
    let mut cursor = first.range.end();
    let mut chain_len = 1usize;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            range.lo() < range.hi(), range.lo() <= cursor@ <= range.hi(),
            coverable(allocations@, range) ==> uniform(allocations@, all, first),
            all == touching(allocations@, allocations@.len() as int, range),
            seen.subset_of(all), seen.len() == chain_len,
            tiles(allocations@, seen, range.lo(), cursor@),
            obeys_concrete_eq::<T>() ==> uniform(allocations@, seen, first),
        decreases range.hi() - cursor@,
    ))]
    while cursor.0 < range.end.0 {
        #[cfg(verus_only)]
        proof! {
            if coverable(allocations@, range) {
                next_exists(allocations@, range, seen, cursor@);
            }
        }
        let i = next_tile(allocations, cursor, range.end())?;
        let allocation = allocations[i];
        #[cfg(verus_only)]
        proof! {
            reveal(obeys_concrete_eq);
            assert(allocation.range.holds(cursor@) && range.holds(cursor@));
            assert(all.contains(i as int));
        }
        if allocation.memory_type != first.memory_type
            || allocation.restore_attribute != first.restore_attribute
        {
            return None;
        }
        #[cfg(verus_only)]
        proof! {
            let a = allocations@;
            assert(!seen.contains(i as int));
            let extended = seen.insert(i as int);
            assert forall|p: int| range.lo() <= p < allocation.range.hi() implies
                owned(a, extended, p) by {
                if p >= cursor@ {
                    assert(extended.contains(i as int) && a[i as int].range.holds(p));
                } else {
                    assert(owned(a, seen, p));
                    let j = choose|j: int| #[trigger] seen.contains(j) && a[j].range.holds(p);
                    assert(extended.contains(j));
                }
            }
            assert(tiles(a, extended, range.lo(), allocation.range.hi()));
            assert(extended.subset_of(Set::range(0, a.len() as int)));
            vstd::set_lib::lemma_len_subset(extended, Set::range(0, a.len() as int));
            vstd::set_lib::lemma_int_range(0, a.len() as int);
            seen = extended;
        }
        cursor = allocation.range.end();
        chain_len += 1;
    }

    // A duplicate or partial overlap is a touching record outside the chain.
    if touching_count(allocations, range) != chain_len {
        #[cfg(verus_only)]
        proof! {
            if coverable(allocations@, range) {
                all_seen(allocations@, range, seen);
            }
        }
        return None;
    }
    #[cfg(verus_only)]
    proof! {
        vstd::set_lib::lemma_subset_equality(seen, all);
    }
    Some(PageAllocation { range, ..first })
}

#[cfg(verus_only)]
verus! {
    // Each present slot contributes either zero or one owner of a given page.
    pub open spec fn claims<T: Copy>(slot: Option<PageAllocation<T>>, p: int) -> int {
        if slot matches Some(o) && o.range.holds(p) { 1 } else { 0 }
    }

    pub open spec fn valid_part<T: Copy>(
        part: Option<PageAllocation<T>>, original: PageAllocation<T>,
        cut: PageRange, replacement: Option<PageAllocation<T>>,
    ) -> bool {
        part matches Some(o) ==> Some(o) == replacement || (
            o.range.lo() < o.range.hi()
            && o.memory_type == original.memory_type
            && o.restore_attribute == original.restore_attribute
            && (o.range.hi() <= cut.lo() || cut.hi() <= o.range.lo()))
    }

    pub open spec fn packed_before<T: Copy>(
        left: Option<PageAllocation<T>>, right: Option<PageAllocation<T>>,
    ) -> bool {
        right matches Some(b) ==> left matches Some(a) && a.range.hi() <= b.range.lo()
    }

    pub open spec fn correct_split<T: Copy>(
        parts: [Option<PageAllocation<T>>; 3], original: PageAllocation<T>,
        cut: PageRange, replacement: Option<PageAllocation<T>>,
    ) -> bool {
        &&& forall|p: int| #![auto] claims(parts[0], p) + claims(parts[1], p) + claims(parts[2], p)
            == if cut.holds(p) { claims(replacement, p) } else { claims(Some(original), p) }
        &&& valid_part(parts[0], original, cut, replacement)
        &&& valid_part(parts[1], original, cut, replacement)
        &&& valid_part(parts[2], original, cut, replacement)
        &&& packed_before(parts[0], parts[1]) && packed_before(parts[1], parts[2])
        &&& replacement.is_some() ==> parts[0] == replacement || parts[1] == replacement
    }
}

/// Split one ownership record around a subrange.
///
/// The output is ordered as residual prefix, optional replacement, and residual
/// suffix. Empty slots are omitted from the returned array.
#[cfg_attr(verus_only, verus_spec(result =>
    ensures
        result.is_ok() == (allocation.range.lo() <= range.lo() && range.hi() <= allocation.range.hi()
            && (replacement matches Some(o) ==> o.range == range)),
        result matches Ok(parts) ==> correct_split(parts, allocation, range, replacement),
))]
pub fn split_allocation<T: Copy>(
    allocation: PageAllocation<T>,
    range: PageRange,
    replacement: Option<PageAllocation<T>>,
) -> Result<[Option<PageAllocation<T>>; 3], SplitError> {
    // The residuals are computed around `range`, so a replacement covering
    // anything else would leave a gap or an overlap in the ownership table.
    if matches!(replacement, Some(o) if o.range.start.0 != range.start.0 || o.range.end.0 != range.end.0)
    {
        return Err(SplitError::ReplacementRangeMismatch);
    }
    let Some(split) = allocation.range.split_around(range) else {
        return Err(SplitError::RangeNotContained);
    };
    let head = match split.head {
        Some(range) => Some(PageAllocation {
            range,
            ..allocation
        }),
        None => None,
    };
    let tail = match split.tail {
        Some(range) => Some(PageAllocation {
            range,
            ..allocation
        }),
        None => None,
    };
    #[cfg(verus_only)]
    proof! { use_type_invariant(&range); }
    // Keep occupied slots contiguous, including when freeing a prefix.
    Ok(match (head, replacement) {
        (None, None) => [tail, None, None],
        (Some(first), None) | (None, Some(first)) => [Some(first), tail, None],
        (Some(_), Some(_)) => [head, replacement, tail],
    })
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::*;

    fn range(start: u64, end: u64) -> PageRange {
        PageRange::from_bytes(start, (end - start) / PAGE_SIZE).unwrap()
    }

    fn original() -> PageAllocation<u32> {
        PageAllocation {
            range: range(0x1000, 0x9000),
            memory_type: 2,
            restore_attribute: 0x8008,
        }
    }

    #[test]
    fn byte_conversion_rejects_misaligned_and_overflowing_ranges() {
        assert_eq!(PageAddr::from_bytes(0x1001), None);
        assert_eq!(PageAddr::from_bytes(0x1000).unwrap().bytes(), 0x1000);
        assert_eq!(PageRange::from_bytes(0x1000, 0), None);
        assert_eq!(PageRange::from_bytes(PAGE_SIZE, u64::MAX), None);
        assert_eq!(range(0x1000, 0x9000).pages(), PageCount::new(8));
        assert_eq!(range(0x1000, 0x9000).end_bytes(), 0x9000);
        assert_eq!(PageCount::covering_bytes(PAGE_SIZE + 1).get(), 2);
    }

    #[test]
    fn split_around_yields_residual_ranges_without_page_arithmetic() {
        let split = range(0x1000, 0x9000)
            .split_around(range(0x3000, 0x6000))
            .unwrap();
        assert_eq!(split.head, Some(range(0x1000, 0x3000)));
        assert_eq!(split.middle, range(0x3000, 0x6000));
        assert_eq!(split.tail, Some(range(0x6000, 0x9000)));
        assert_eq!(split.replacement_count(), 3);

        let whole = range(0x1000, 0x9000)
            .split_around(range(0x1000, 0x9000))
            .unwrap();
        assert_eq!((whole.head, whole.tail), (None, None));
        assert_eq!(whole.replacement_count(), 1);

        assert_eq!(range(0x1000, 0x9000).split_around(range(0, 0x2000)), None);
    }

    #[test]
    fn split_parts_are_contiguous_and_cover_the_original() {
        let split = range(0x1000, 0x9000)
            .split_around(range(0x3000, 0x6000))
            .unwrap();
        let parts: alloc::vec::Vec<_> = split.parts().collect();
        assert_eq!(parts.len(), 3);
        assert!(parts.windows(2).all(|pair| pair[0].is_adjacent_to(pair[1])));
        assert_eq!(parts[0].start(), range(0x1000, 0x9000).start());
        assert_eq!(parts[2].end(), range(0x1000, 0x9000).end());
    }

    #[test]
    fn intersection_clips_to_the_shared_pages() {
        let region = range(0x2000, 0x8000);
        assert_eq!(
            region.intersection(range(0x1000, 0x4000)),
            Some(range(0x2000, 0x4000))
        );
        assert_eq!(
            region.intersection(range(0x4000, 0x9000)),
            Some(range(0x4000, 0x8000))
        );
        assert_eq!(region.intersection(range(0x1000, 0x9000)), Some(region));
        assert_eq!(region.intersection(range(0x8000, 0x9000)), None);
        assert!(!region.overlaps(range(0x8000, 0x9000)));
        assert!(region.overlaps(range(0x7000, 0x9000)));
    }

    #[test]
    fn capacity_check_never_wraps() {
        assert!(fits_after_replacement(10, 1, 3, 12));
        assert!(!fits_after_replacement(10, 1, 4, 12));
        assert!(!fits_after_replacement(0, 1, 1, 12));
    }

    #[test]
    fn cover_rejects_records_that_overlap_the_chain() {
        // A parent plus a still-live subclaim of the same metadata: the chain
        // walk alone would accept the parent and drop both records.
        let records = [
            original(),
            PageAllocation {
                range: range(0x3000, 0x5000),
                ..original()
            },
        ];
        assert_eq!(exact_cover(&records, original().range), None);

        // Two records claiming the same start are equally untrustworthy.
        let duplicates = [original(), original()];
        assert_eq!(exact_cover(&duplicates, original().range), None);
    }

    #[test]
    fn split_rejects_a_replacement_that_does_not_cover_the_split_range() {
        for bad in [range(0x3000, 0x5000), range(0x2000, 0x6000)] {
            let replacement = PageAllocation {
                range: bad,
                ..original()
            };
            assert_eq!(
                split_allocation(original(), range(0x3000, 0x6000), Some(replacement)),
                Err(SplitError::ReplacementRangeMismatch)
            );
        }
    }

    #[test]
    fn partial_free_preserves_both_residual_records_and_metadata() {
        let parts = split_allocation(original(), range(0x3000, 0x6000), None).unwrap();
        assert_eq!(parts[0].unwrap().range, range(0x1000, 0x3000));
        assert_eq!(parts[1].unwrap().range, range(0x6000, 0x9000));
        assert_eq!(parts[0].unwrap().memory_type, original().memory_type);
        assert_eq!(
            parts[1].unwrap().restore_attribute,
            original().restore_attribute
        );
        assert!(parts[2].is_none());
    }

    #[test]
    fn whole_parent_is_freeable_after_loader_subclaim() {
        let replacement = PageAllocation {
            range: range(0x3000, 0x5000),
            ..original()
        };
        let parts = split_allocation(original(), replacement.range, Some(replacement)).unwrap();
        assert!(
            parts[0]
                .unwrap()
                .range
                .is_adjacent_to(parts[1].unwrap().range)
        );
        assert!(
            parts[1]
                .unwrap()
                .range
                .is_adjacent_to(parts[2].unwrap().range)
        );
        assert_eq!(parts[1].unwrap(), replacement);

        let records = parts.into_iter().flatten().collect::<alloc::vec::Vec<_>>();
        assert_eq!(exact_cover(&records, original().range), Some(original()));
    }

    #[test]
    fn whole_parent_cover_rejects_gaps_or_mismatched_metadata() {
        let mut records = [
            PageAllocation {
                range: range(0x1000, 0x3000),
                ..original()
            },
            PageAllocation {
                range: range(0x3000, 0x9000),
                ..original()
            },
        ];
        assert_eq!(exact_cover(&records, original().range), Some(original()));

        records[1].range = range(0x4000, 0x9000);
        assert_eq!(exact_cover(&records, original().range), None);
        records[1].range = range(0x3000, 0x9000);
        records[1].memory_type = 4;
        assert_eq!(exact_cover(&records, original().range), None);
        records[1].memory_type = original().memory_type;
        records[1].restore_attribute = 0;
        assert_eq!(exact_cover(&records, original().range), None);
    }

    #[test]
    fn cover_ignores_records_that_leave_the_requested_range() {
        let records = [
            PageAllocation {
                range: range(0x1000, 0x3000),
                ..original()
            },
            PageAllocation {
                range: range(0x3000, 0xA000),
                ..original()
            },
        ];
        assert_eq!(exact_cover(&records, original().range), None);
    }

    #[test]
    fn whole_range_free_produces_no_residual_records() {
        assert_eq!(
            split_allocation(original(), original().range, None).unwrap(),
            [None; 3]
        );
    }

    #[test]
    fn rejects_ranges_outside_the_owned_allocation() {
        assert_eq!(
            split_allocation(original(), range(0, 0x2000), None),
            Err(SplitError::RangeNotContained)
        );
    }
}
