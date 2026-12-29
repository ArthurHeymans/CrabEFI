use core::cell::{Cell, Ref, RefCell, RefMut, UnsafeCell};
use core::ops::{Deref, DerefMut};

// Firmware runs on one hart.
#[cfg(all(
    debug_assertions,
    any(test, all(feature = "host-test-tls", any(unix, windows)))
))]
fn live_borrows(change: isize) -> usize {
    std::thread_local! {
        static LIVE_BORROWS: Cell<usize> = const { Cell::new(0) };
    }
    LIVE_BORROWS.with(|live| {
        let count = live.get().wrapping_add_signed(change);
        live.set(count);
        count
    })
}

#[cfg(all(
    debug_assertions,
    not(any(test, all(feature = "host-test-tls", any(unix, windows))))
))]
fn live_borrows(change: isize) -> usize {
    use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    static LIVE_BORROWS: AtomicUsize = AtomicUsize::new(0);
    LIVE_BORROWS
        .fetch_add(change as usize, Relaxed)
        .wrapping_add_signed(change)
}

struct Live;

impl Live {
    #[inline]
    fn new() -> Self {
        #[cfg(debug_assertions)]
        live_borrows(1);
        Self
    }
}

impl Drop for Live {
    #[inline]
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        live_borrows(-1);
    }
}

#[inline]
#[track_caller]
pub fn assert_no_live_borrows() {
    #[cfg(debug_assertions)]
    {
        let live = live_borrows(0);
        assert!(
            live == 0,
            "{live} firmware cell borrow(s) live across a foreign call"
        );
    }
}

pub struct Borrowed<'a, T> {
    value: Ref<'a, T>,
    _live: Live,
}

impl<T> Deref for Borrowed<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.value
    }
}

pub struct BorrowedMut<'a, T> {
    value: RefMut<'a, T>,
    _live: Live,
}

impl<T> Deref for BorrowedMut<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> DerefMut for BorrowedMut<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

pub struct Local<T>(RefCell<T>);

// SAFETY: CrabEFI runs on one hart and never accesses firmware state from
// interrupt context, so the `RefCell` borrow counters can never be raced.
unsafe impl<T> Sync for Local<T> {}

impl<T> Local<T> {
    pub const fn new(value: T) -> Self {
        Self(RefCell::new(value))
    }

    #[inline]
    #[track_caller]
    pub fn borrow(&self) -> Borrowed<'_, T> {
        Borrowed {
            value: self.0.borrow(),
            _live: Live::new(),
        }
    }

    #[inline]
    #[track_caller]
    pub fn borrow_mut(&self) -> BorrowedMut<'_, T> {
        BorrowedMut {
            value: self.0.borrow_mut(),
            _live: Live::new(),
        }
    }

    #[inline]
    pub fn try_borrow_mut(&self) -> Option<BorrowedMut<'_, T>> {
        Some(BorrowedMut {
            value: self.0.try_borrow_mut().ok()?,
            _live: Live::new(),
        })
    }

    #[inline]
    #[track_caller]
    pub fn with_mut<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        f(&mut self.borrow_mut())
    }
}

pub struct LocalCell<T>(Cell<T>);

// SAFETY: See `Local`.
unsafe impl<T> Sync for LocalCell<T> {}

impl<T: Copy> LocalCell<T> {
    pub const fn new(value: T) -> Self {
        Self(Cell::new(value))
    }

    #[inline]
    pub fn get(&self) -> T {
        self.0.get()
    }

    #[inline]
    pub fn set(&self, value: T) {
        self.0.set(value)
    }

    #[inline]
    pub fn update(&self, f: impl FnOnce(&mut T)) {
        let mut value = self.get();
        f(&mut value);
        self.set(value);
    }

    #[inline]
    #[must_use = "the previous value is restored immediately if the guard is dropped"]
    pub fn scoped_set(&self, value: T) -> core::mem::DropGuard<T, impl FnOnce(T) + '_> {
        let previous = self.get();
        self.set(value);
        core::mem::DropGuard::new(previous, |previous| self.set(previous))
    }

    #[inline]
    pub fn as_ptr(&self) -> *mut T {
        self.0.as_ptr()
    }
}

/// `repr(transparent)` guarantees the payload lives at offset zero: AArch64
/// assembly computes `_exc_stack_top` as `EXC_STACK + size`, which is only
/// sound if the wrapper adds no padding or reordering.
#[repr(transparent)]
pub struct StaticMut<T>(UnsafeCell<T>);

// SAFETY: same single-hart invariant as `Local`; all access is serialized by
// firmware control flow, never from interrupt context or a second hart.
unsafe impl<T> Send for StaticMut<T> {}
unsafe impl<T> Sync for StaticMut<T> {}

impl<T> StaticMut<T> {
    pub const fn new(value: T) -> Self {
        Self(UnsafeCell::new(value))
    }

    #[inline]
    pub const fn get(&self) -> *mut T {
        self.0.get()
    }
}

#[cfg(test)]
mod tests {
    use super::LocalCell;

    #[test]
    fn scoped_set_restores_previous_value_on_drop_and_nesting() {
        let cell = LocalCell::new(1u32);
        {
            let _outer = cell.scoped_set(2);
            assert_eq!(cell.get(), 2);
            {
                let _inner = cell.scoped_set(3);
                assert_eq!(cell.get(), 3);
            }
            assert_eq!(cell.get(), 2);
        }
        assert_eq!(cell.get(), 1);
    }

    #[test]
    fn scoped_set_restores_previous_value_on_unwind() {
        let cell = LocalCell::new(false);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = cell.scoped_set(true);
            assert!(cell.get());
            panic!("simulated failure");
        }));
        assert!(result.is_err());
        assert!(!cell.get());
    }
}
