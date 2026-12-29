#[cfg(target_arch = "x86_64")]
use core::cell::UnsafeCell;
#[cfg(target_arch = "x86_64")]
use core::mem::{ManuallyDrop, MaybeUninit};
#[cfg(all(target_arch = "x86_64", not(test)))]
use core::sync::atomic::{AtomicBool, Ordering};

/// Bytes of private stack on x86-64. The audit reserves explicit interrupt-frame
/// headroom below this size and fails the build if any service exceeds the
/// remaining budget.
#[cfg(target_arch = "x86_64")]
pub const PRIVATE_STACK_SIZE: usize = 32 * 1024;

#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
struct Stack(UnsafeCell<[u8; PRIVATE_STACK_SIZE]>);

// SAFETY: only the holder of `IN_USE` touches the bytes, through the stack
// pointer.
#[cfg(target_arch = "x86_64")]
unsafe impl Sync for Stack {}

#[cfg(target_arch = "x86_64")]
static STACK: Stack = Stack(UnsafeCell::new([0; PRIVATE_STACK_SIZE]));

#[cfg(all(target_arch = "x86_64", not(test)))]
static IN_USE: AtomicBool = AtomicBool::new(false);

#[cfg(all(target_arch = "x86_64", not(test)))]
fn claim() -> bool {
    !IN_USE.swap(true, Ordering::Acquire)
}

#[cfg(all(target_arch = "x86_64", not(test)))]
fn release() {
    IN_USE.store(false, Ordering::Release);
}

#[cfg(all(target_arch = "x86_64", test))]
std::thread_local! {
    static IN_USE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

#[cfg(all(target_arch = "x86_64", test))]
fn claim() -> bool {
    !IN_USE.with(|in_use| in_use.replace(true))
}

#[cfg(all(target_arch = "x86_64", test))]
fn release() {
    IN_USE.with(|in_use| in_use.set(false));
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn run<R>(service: impl FnOnce() -> R, busy: impl FnOnce() -> R) -> R {
    if !claim() {
        return busy();
    }
    let result = on_stack(service);
    release();
    result
}

/// On AArch64 and RISC-V every service fits within the 8 KiB UEFI caller
/// stack, so run directly on the caller's stack without switching.
#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
pub fn run<R>(service: impl FnOnce() -> R, _busy: impl FnOnce() -> R) -> R {
    service()
}

#[cfg(target_arch = "x86_64")]
struct Call<F, R> {
    service: ManuallyDrop<F>,
    result: MaybeUninit<R>,
}

#[cfg(target_arch = "x86_64")]
extern "C" fn trampoline<F: FnOnce() -> R, R>(call: *mut Call<F, R>) {
    // SAFETY: `on_stack` passes a valid, exclusive pointer and calls the
    // trampoline exactly once, so the service is taken exactly once.
    let call = unsafe { &mut *call };
    let service = unsafe { ManuallyDrop::take(&mut call.service) };
    call.result.write(service());
}

#[cfg(target_arch = "x86_64")]
fn with_call<F: FnOnce() -> R, R>(service: F, enter: impl FnOnce(*mut Call<F, R>)) -> R {
    let mut call = Call {
        service: ManuallyDrop::new(service),
        result: MaybeUninit::uninit(),
    };
    enter(&raw mut call);
    // SAFETY: `enter` returns only after the trampoline wrote the result.
    unsafe { call.result.assume_init() }
}

#[cfg(all(target_arch = "x86_64", not(any(test, kani, miri))))]
fn on_stack<F: FnOnce() -> R, R>(service: F) -> R {
    with_call(service, |call_pointer| switch::<F, R>(call_pointer))
}

#[cfg(all(target_arch = "x86_64", not(any(test, kani, miri))))]
#[inline(always)]
fn switch<F: FnOnce() -> R, R>(call_pointer: *mut Call<F, R>) {
    let top = STACK.0.get().cast::<u8>().wrapping_add(PRIVATE_STACK_SIZE);
    // SAFETY: `IN_USE` grants exclusive use of the 16-byte-aligned stack.
    // The assembly saves the caller's stack pointer in a callee-saved
    // register, calls the trampoline on the private stack under the C ABI,
    // and restores the stack pointer before the block ends.
    unsafe {
        core::arch::asm!(
            "mov r12, rsp",
            "mov rsp, {top}",
            "call {trampoline}",
            "mov rsp, r12",
            top = in(reg) top,
            trampoline = sym trampoline::<F, R>,
            inout("rdi") call_pointer => _,
            out("r12") _,
            clobber_abi("C"),
        );
    }
}

#[cfg(all(target_arch = "x86_64", any(test, kani, miri)))]
fn on_stack<F: FnOnce() -> R, R>(service: F) -> R {
    let _ = &STACK;
    with_call(service, |call_pointer| trampoline(call_pointer))
}
