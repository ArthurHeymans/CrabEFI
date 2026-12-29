//! EFI Graphics Output Protocol (GOP)
//!
//! This module implements the UEFI Graphics Output Protocol, which provides
//! framebuffer access to the OS. We expose the framebuffer information from
//! coreboot tables.

use r_efi::efi::Status;
use r_efi::protocols::graphics_output;

use crate::efi::allocator::{MemoryType, allocate_pool};
use crate::efi::protocols::console;
use crate::efi::utils::allocate_protocol_value_with_log;
use crate::platform::FramebufferConfig;

/// Graphics Output Protocol GUID supplied by `r-efi`.
pub const GRAPHICS_OUTPUT_GUID: r_efi::efi::Guid = graphics_output::PROTOCOL_GUID;

/// Pixel format ABI supplied by `r-efi`.
pub type PixelFormat = graphics_output::GraphicsPixelFormat;
/// Pixel bitmask ABI supplied by `r-efi`.
pub type PixelBitmask = graphics_output::PixelBitmask;
/// GOP mode information ABI supplied by `r-efi`.
pub type GopModeInfo = graphics_output::ModeInformation;
/// GOP mode ABI supplied by `r-efi`.
pub type GopMode = graphics_output::Mode;
/// BLT operation ABI supplied by `r-efi`.
pub type BltOperation = graphics_output::BltOperation;
/// BLT pixel ABI supplied by `r-efi`.
pub type BltPixel = graphics_output::BltPixel;
/// Graphics Output Protocol ABI supplied by `r-efi`.
pub type GraphicsOutputProtocol = graphics_output::Protocol;

/// Query available video mode information
extern "efiapi" fn gop_query_mode(
    this: *mut GraphicsOutputProtocol,
    mode_number: u32,
    size_of_info: *mut usize,
    info: *mut *mut GopModeInfo,
) -> Status {
    log::debug!(
        "GOP.QueryMode(mode_number={}, size_of_info={:?}, info={:?})",
        mode_number,
        size_of_info,
        info
    );

    if this.is_null() || size_of_info.is_null() || info.is_null() {
        return Status::INVALID_PARAMETER;
    }

    // We only support mode 0
    if mode_number != 0 {
        return Status::INVALID_PARAMETER;
    }

    let protocol = unsafe { &*this };
    if protocol.mode.is_null() {
        return Status::DEVICE_ERROR;
    }

    let mode = unsafe { &*protocol.mode };

    // Allocate memory for the mode info copy
    let info_size = core::mem::size_of::<GopModeInfo>();
    let info_ptr = match allocate_pool(MemoryType::BootServicesData, info_size) {
        Ok(p) => p as *mut GopModeInfo,
        Err(_) => return Status::OUT_OF_RESOURCES,
    };

    // Copy mode info
    unsafe {
        core::ptr::copy_nonoverlapping(mode.info, info_ptr, 1);
        *size_of_info = info_size;
        *info = info_ptr;
    }

    log::debug!("  -> SUCCESS (info at {:?})", info_ptr);
    Status::SUCCESS
}

/// Set video mode
extern "efiapi" fn gop_set_mode(this: *mut GraphicsOutputProtocol, mode_number: u32) -> Status {
    log::debug!("GOP.SetMode(mode_number={})", mode_number);

    if this.is_null() {
        return Status::INVALID_PARAMETER;
    }

    // We only support mode 0 (the current mode from coreboot)
    if mode_number != 0 {
        return Status::UNSUPPORTED;
    }

    // Mode 0 is already set
    log::debug!("  -> SUCCESS (mode already set)");
    Status::SUCCESS
}

/// Whether the rectangle `(x, y, width, height)` lies inside a
/// `bounds_width` x `bounds_height` surface. Checked arithmetic: caller-
/// supplied coordinates near `usize::MAX` must not wrap past the test.
fn rect_within(
    x: usize,
    y: usize,
    width: usize,
    height: usize,
    bounds_width: usize,
    bounds_height: usize,
) -> bool {
    x.checked_add(width).is_some_and(|end| end <= bounds_width)
        && y.checked_add(height)
            .is_some_and(|end| end <= bounds_height)
}

/// Whether every Blt buffer index for the rectangle can be computed
/// without overflowing. The buffer itself is the caller's contract, but
/// the index arithmetic must not wrap onto unrelated memory.
fn buffer_indices_representable(
    x: usize,
    y: usize,
    width: usize,
    height: usize,
    line_length: usize,
) -> bool {
    if width == 0 || height == 0 {
        return true;
    }
    y.checked_add(height - 1)
        .and_then(|last_row| last_row.checked_mul(line_length))
        .zip(x.checked_add(width - 1))
        .and_then(|(row_start, last_col)| row_start.checked_add(last_col))
        .is_some()
}

/// Block transfer (Blt) operation
extern "efiapi" fn gop_blt(
    this: *mut GraphicsOutputProtocol,
    blt_buffer: *mut BltPixel,
    blt_operation: BltOperation,
    source_x: usize,
    source_y: usize,
    destination_x: usize,
    destination_y: usize,
    width: usize,
    height: usize,
    delta: usize,
) -> Status {
    log::trace!(
        "GOP.Blt(op={:?}, src=({},{}), dst=({},{}), size={}x{}, delta={})",
        blt_operation,
        source_x,
        source_y,
        destination_x,
        destination_y,
        width,
        height,
        delta
    );

    if this.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let Some(fb) = console::state().gop_framebuffer else {
        return Status::DEVICE_ERROR;
    };
    let fb = &fb;
    let fb_width = fb.width as usize;
    let fb_height = fb.height as usize;

    // Calculate buffer line length
    let buffer_line_length = if delta != 0 {
        delta / core::mem::size_of::<BltPixel>()
    } else {
        width
    };

    match blt_operation {
        graphics_output::BLT_VIDEO_FILL => {
            // Fill a rectangle with a single color
            if blt_buffer.is_null() {
                return Status::INVALID_PARAMETER;
            }

            if !rect_within(
                destination_x,
                destination_y,
                width,
                height,
                fb_width,
                fb_height,
            ) {
                return Status::INVALID_PARAMETER;
            }

            let pixel = unsafe { *blt_buffer };

            for y in 0..height {
                for x in 0..width {
                    let fb_x = destination_x + x;
                    let fb_y = destination_y + y;
                    unsafe {
                        write_pixel_to_fb(fb, fb_x, fb_y, &pixel);
                    }
                }
            }
        }

        graphics_output::BLT_VIDEO_TO_BLT_BUFFER => {
            // Copy from video memory to buffer
            if blt_buffer.is_null() {
                return Status::INVALID_PARAMETER;
            }

            if !rect_within(source_x, source_y, width, height, fb_width, fb_height)
                || !buffer_indices_representable(
                    destination_x,
                    destination_y,
                    width,
                    height,
                    buffer_line_length,
                )
            {
                return Status::INVALID_PARAMETER;
            }

            for y in 0..height {
                for x in 0..width {
                    let fb_x = source_x + x;
                    let fb_y = source_y + y;
                    let buf_idx = (destination_y + y) * buffer_line_length + (destination_x + x);

                    unsafe {
                        let pixel = read_pixel_from_fb(fb, fb_x, fb_y);
                        *blt_buffer.add(buf_idx) = pixel;
                    }
                }
            }
        }

        graphics_output::BLT_BUFFER_TO_VIDEO => {
            // Copy from buffer to video memory
            if blt_buffer.is_null() {
                return Status::INVALID_PARAMETER;
            }

            if !rect_within(
                destination_x,
                destination_y,
                width,
                height,
                fb_width,
                fb_height,
            ) || !buffer_indices_representable(
                source_x,
                source_y,
                width,
                height,
                buffer_line_length,
            ) {
                return Status::INVALID_PARAMETER;
            }

            for y in 0..height {
                for x in 0..width {
                    let buf_idx = (source_y + y) * buffer_line_length + (source_x + x);
                    let fb_x = destination_x + x;
                    let fb_y = destination_y + y;

                    unsafe {
                        let pixel = *blt_buffer.add(buf_idx);
                        write_pixel_to_fb(fb, fb_x, fb_y, &pixel);
                    }
                }
            }
        }

        graphics_output::BLT_VIDEO_TO_VIDEO => {
            // Copy within video memory
            if !rect_within(source_x, source_y, width, height, fb_width, fb_height) {
                return Status::INVALID_PARAMETER;
            }
            if !rect_within(
                destination_x,
                destination_y,
                width,
                height,
                fb_width,
                fb_height,
            ) {
                return Status::INVALID_PARAMETER;
            }

            // Handle overlapping regions by choosing copy direction
            let copy_forward = destination_y < source_y
                || (destination_y == source_y && destination_x <= source_x);

            if copy_forward {
                for y in 0..height {
                    for x in 0..width {
                        unsafe {
                            let pixel = read_pixel_from_fb(fb, source_x + x, source_y + y);
                            write_pixel_to_fb(fb, destination_x + x, destination_y + y, &pixel);
                        }
                    }
                }
            } else {
                for y in (0..height).rev() {
                    for x in (0..width).rev() {
                        unsafe {
                            let pixel = read_pixel_from_fb(fb, source_x + x, source_y + y);
                            write_pixel_to_fb(fb, destination_x + x, destination_y + y, &pixel);
                        }
                    }
                }
            }
        }
        _ => return Status::INVALID_PARAMETER,
    }

    Status::SUCCESS
}

/// Write a BltPixel to framebuffer at (x, y)
///
/// # Safety
///
/// The framebuffer must be mapped and (x, y) must be inside it.
unsafe fn write_pixel_to_fb(fb: &FramebufferConfig, x: usize, y: usize, pixel: &BltPixel) {
    let value = match fb.bits_per_pixel {
        // Encode based on mask positions
        32 => {
            ((pixel.red as u32) << fb.red_mask_pos)
                | ((pixel.green as u32) << fb.green_mask_pos)
                | ((pixel.blue as u32) << fb.blue_mask_pos)
        }
        // Bytes in memory order, BGR or RGB.
        24 if fb.blue_mask_pos < fb.red_mask_pos => {
            u32::from_le_bytes([pixel.blue, pixel.green, pixel.red, 0])
        }
        24 => u32::from_le_bytes([pixel.red, pixel.green, pixel.blue, 0]),
        // RGB565 typically
        16 => {
            let r = (pixel.red >> 3) as u32;
            let g = (pixel.green >> 2) as u32;
            let b = (pixel.blue >> 3) as u32;
            (r << 11) | (g << 5) | b
        }
        _ => return,
    };
    let x = u32::try_from(x).expect("Blt checked the framebuffer bounds");
    let y = u32::try_from(y).expect("Blt checked the framebuffer bounds");
    // SAFETY: the caller guarantees (x, y) is inside the mapped framebuffer.
    unsafe { fb.write_raw(x, y, value) };
}

tock_registers::register_bitfields![u32, Rgb565 [
    RED OFFSET(11) NUMBITS(5) [],
    GREEN OFFSET(5) NUMBITS(6) [],
    BLUE OFFSET(0) NUMBITS(5) []
]];

fn color_channel(value: u32, position: u8) -> u8 {
    let channel =
        tock_registers::fields::Field::<u32, ()>::new(u32::from(u8::MAX), usize::from(position));
    u8::try_from(channel.read(value)).expect("pixel channel is eight bits")
}

/// Read a BltPixel from framebuffer at (x, y)
///
/// # Safety
///
/// The framebuffer must be mapped and (x, y) must be inside it.
unsafe fn read_pixel_from_fb(fb: &FramebufferConfig, x: usize, y: usize) -> BltPixel {
    let x = u32::try_from(x).expect("Blt checked the framebuffer bounds");
    let y = u32::try_from(y).expect("Blt checked the framebuffer bounds");
    // SAFETY: the caller guarantees (x, y) is inside the mapped framebuffer.
    let value = unsafe { fb.read_raw(x, y) };
    match fb.bits_per_pixel {
        32 => BltPixel {
            red: color_channel(value, fb.red_mask_pos),
            green: color_channel(value, fb.green_mask_pos),
            blue: color_channel(value, fb.blue_mask_pos),
            reserved: 0,
        },
        24 => {
            let [b0, b1, b2, _] = value.to_le_bytes();
            if fb.blue_mask_pos < fb.red_mask_pos {
                // BGR
                BltPixel {
                    blue: b0,
                    green: b1,
                    red: b2,
                    reserved: 0,
                }
            } else {
                // RGB
                BltPixel {
                    red: b0,
                    green: b1,
                    blue: b2,
                    reserved: 0,
                }
            }
        }
        16 => {
            let rgb = tock_registers::LocalRegisterCopy::new(value);
            BltPixel {
                red: u8::try_from(rgb.read(Rgb565::RED) << 3)
                    .expect("scaled RGB565 red fits in a byte"),
                green: u8::try_from(rgb.read(Rgb565::GREEN) << 2)
                    .expect("scaled RGB565 green fits in a byte"),
                blue: u8::try_from(rgb.read(Rgb565::BLUE) << 3)
                    .expect("scaled RGB565 blue fits in a byte"),
                reserved: 0,
            }
        }
        _ => BltPixel {
            blue: 0,
            green: 0,
            red: 0,
            reserved: 0,
        },
    }
}

/// Create the Graphics Output Protocol from framebuffer configuration
///
/// # Returns
/// A pointer to the GraphicsOutputProtocol, or null on failure
pub fn create_gop(framebuffer: &FramebufferConfig) -> *mut GraphicsOutputProtocol {
    let Ok(frame_buffer_size) = usize::try_from(framebuffer.size()) else {
        return core::ptr::null_mut();
    };
    // Determine pixel format based on mask positions
    let (pixel_format, pixel_bitmask) = if framebuffer.bits_per_pixel == 32 {
        if framebuffer.red_mask_pos == 16
            && framebuffer.green_mask_pos == 8
            && framebuffer.blue_mask_pos == 0
        {
            // BGRA (most common)
            (
                graphics_output::PIXEL_BLUE_GREEN_RED_RESERVED_8_BIT_PER_COLOR,
                PixelBitmask {
                    red_mask: 0,
                    green_mask: 0,
                    blue_mask: 0,
                    reserved_mask: 0,
                },
            )
        } else if framebuffer.red_mask_pos == 0
            && framebuffer.green_mask_pos == 8
            && framebuffer.blue_mask_pos == 16
        {
            // RGBA
            (
                graphics_output::PIXEL_RED_GREEN_BLUE_RESERVED_8_BIT_PER_COLOR,
                PixelBitmask {
                    red_mask: 0,
                    green_mask: 0,
                    blue_mask: 0,
                    reserved_mask: 0,
                },
            )
        } else {
            // Custom bitmask
            let bitmask = PixelBitmask {
                red_mask: 0xFF << framebuffer.red_mask_pos,
                green_mask: 0xFF << framebuffer.green_mask_pos,
                blue_mask: 0xFF << framebuffer.blue_mask_pos,
                reserved_mask: 0,
            };
            (graphics_output::PIXEL_BIT_MASK, bitmask)
        }
    } else {
        // For non-32bpp, use bitmask
        let bitmask = PixelBitmask {
            red_mask: ((1u32 << framebuffer.red_mask_size) - 1) << framebuffer.red_mask_pos,
            green_mask: ((1u32 << framebuffer.green_mask_size) - 1) << framebuffer.green_mask_pos,
            blue_mask: ((1u32 << framebuffer.blue_mask_size) - 1) << framebuffer.blue_mask_pos,
            reserved_mask: 0,
        };
        (graphics_output::PIXEL_BIT_MASK, bitmask)
    };

    // Allocate mode info
    let mode_info_ptr = allocate_protocol_value_with_log(
        "GopModeInfo",
        GopModeInfo {
            version: 0,
            horizontal_resolution: framebuffer.width,
            vertical_resolution: framebuffer.height,
            pixel_format,
            pixel_information: pixel_bitmask,
            pixels_per_scan_line: framebuffer.stride,
        },
    );
    if mode_info_ptr.is_null() {
        return core::ptr::null_mut();
    }

    // Allocate GOP mode structure
    let mode_ptr = allocate_protocol_value_with_log(
        "GopMode",
        GopMode {
            max_mode: 1, // We support 1 mode (mode 0)
            mode: 0,
            info: mode_info_ptr,
            size_of_info: core::mem::size_of::<GopModeInfo>(),
            frame_buffer_base: framebuffer.physical_address,
            frame_buffer_size,
        },
    );
    if mode_ptr.is_null() {
        crate::efi::allocator::free_pool(mode_info_ptr as *mut u8);
        return core::ptr::null_mut();
    }

    // Allocate protocol structure
    let protocol_ptr = allocate_protocol_value_with_log(
        "GraphicsOutputProtocol",
        GraphicsOutputProtocol {
            query_mode: gop_query_mode,
            set_mode: gop_set_mode,
            blt: gop_blt,
            mode: mode_ptr,
        },
    );
    if protocol_ptr.is_null() {
        crate::efi::allocator::free_pool(mode_info_ptr as *mut u8);
        crate::efi::allocator::free_pool(mode_ptr as *mut u8);
        return core::ptr::null_mut();
    }

    // Store global state for Blt operations
    console::with_state_mut(|console| {
        console.gop_framebuffer = Some(*framebuffer);
    });

    log::info!(
        "GraphicsOutputProtocol created: {}x{} @ {:#x}, {:?}",
        framebuffer.width,
        framebuffer.height,
        framebuffer.physical_address,
        pixel_format
    );

    protocol_ptr
}

#[cfg(test)]
mod tests {
    use super::{buffer_indices_representable, rect_within};

    #[test]
    fn rect_within_checks_bounds_without_wrapping() {
        assert!(rect_within(0, 0, 800, 600, 800, 600));
        assert!(rect_within(800, 600, 0, 0, 800, 600));
        assert!(!rect_within(799, 0, 2, 10, 800, 600));
        assert!(!rect_within(0, 599, 10, 2, 800, 600));
        // Would wrap to a small end coordinate with unchecked addition.
        assert!(!rect_within(usize::MAX - 3, 0, 8, 10, 800, 600));
        assert!(!rect_within(0, usize::MAX - 3, 10, 8, 800, 600));
    }

    #[test]
    fn buffer_indices_reject_overflow() {
        assert!(buffer_indices_representable(10, 20, 100, 50, 800));
        assert!(buffer_indices_representable(0, 0, 0, 0, 0));
        assert!(!buffer_indices_representable(
            0,
            usize::MAX / 2,
            10,
            10,
            800
        ));
        assert!(!buffer_indices_representable(usize::MAX - 3, 0, 8, 10, 1));
    }
}
