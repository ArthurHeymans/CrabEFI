#[path = "../../src/test_allocator.rs"]
mod test_allocator;

pub fn with_budget<R>(allocations: usize, f: impl FnOnce() -> R) -> R {
    test_allocator::with_budget(allocations, f).0
}
