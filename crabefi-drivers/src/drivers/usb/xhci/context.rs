//! xHCI input-context builders.

use core::ptr::{self, NonNull};
use xhci::context::{self, InputHandler};

impl super::XhciController {
    #[inline]
    pub(super) fn input_context_len(context_size: u8) -> usize {
        context_size as usize * 33 // input control + slot + 31 endpoint contexts
    }

    /// Borrow the controller-selected input context layout.
    ///
    /// # Safety
    /// `input` must point to an initialized, page-aligned input context of the
    /// selected size, exclusively available to the CPU for the returned lifetime.
    pub(super) unsafe fn input_context<'a>(
        input: *mut u8,
        context_size: u8,
    ) -> &'a mut dyn InputHandler {
        let input = NonNull::new(input).expect("input context allocation is non-null");
        // SAFETY: the caller guarantees layout, alignment, and exclusive access.
        unsafe {
            match context_size {
                32 => input.cast::<context::Input32Byte>().as_mut(),
                64 => input.cast::<context::Input64Byte>().as_mut(),
                _ => unreachable!("invalid xHCI context size"),
            }
        }
    }

    #[inline]
    pub(super) fn copy_context_payload(dst: *mut u8, src: *const u8) {
        // Only the architected first 32 bytes contain fields. The destination
        // was zeroed, so the reserved upper half of a 64-byte context stays 0.
        unsafe { ptr::copy_nonoverlapping(src, dst, 32) };
    }

    #[inline]
    pub(super) fn copy_device_slot_context(input: *mut u8, device: *const u8, context_size: u8) {
        let dst = unsafe { input.add(context_size as usize) };
        Self::copy_context_payload(dst, device);
    }

    #[inline]
    pub(super) fn copy_device_ep_context(
        input: *mut u8,
        device: *const u8,
        context_size: u8,
        ep_index: usize,
    ) {
        let dst = unsafe { input.add((ep_index + 2) * context_size as usize) };
        let src = unsafe { device.add((ep_index + 1) * context_size as usize) };
        Self::copy_context_payload(dst, src);
    }
}
