/// Framebuffer configuration for the Graphics Output Protocol.
///
/// The platform provides this when a framebuffer is available. CrabEFI uses
/// it for the EFI GOP protocol and the text-mode boot menu.
#[derive(Debug, Clone, Copy)]
pub struct FramebufferConfig {
    /// Physical address of the framebuffer memory.
    pub physical_address: u64,
    /// Horizontal resolution in pixels.
    pub width: u32,
    /// Vertical resolution in pixels.
    pub height: u32,
    /// Pixels per scanline (may be wider than `width` due to alignment).
    ///
    /// To get bytes per scanline, multiply by `bits_per_pixel / 8`.
    pub stride: u32,
    /// Bits per pixel (typically 32).
    pub bits_per_pixel: u8,
    /// Bit position of the red channel.
    pub red_mask_pos: u8,
    /// Number of bits in the red channel.
    pub red_mask_size: u8,
    /// Bit position of the green channel.
    pub green_mask_pos: u8,
    /// Number of bits in the green channel.
    pub green_mask_size: u8,
    /// Bit position of the blue channel.
    pub blue_mask_pos: u8,
    /// Number of bits in the blue channel.
    pub blue_mask_size: u8,
}

impl FramebufferConfig {
    /// Framebuffer size in bytes.
    pub fn size(&self) -> u64 {
        self.bytes_per_line() as u64 * self.height as u64
    }

    /// Bytes per scanline (`stride * bytes_per_pixel`).
    pub fn bytes_per_line(&self) -> u32 {
        self.stride * (self.bits_per_pixel as u32 / 8)
    }

    /// Raw pointer to the framebuffer.
    ///
    /// Panics if the physical address cannot fit in a pointer.
    pub fn as_ptr(&self) -> *mut u8 {
        let addr =
            usize::try_from(self.physical_address).expect("framebuffer address fits in usize");
        core::ptr::with_exposed_provenance_mut(addr)
    }

    /// Byte offset for a pixel at coordinates (x, y).
    ///
    /// Panics if the offset cannot fit in `usize`.
    pub fn pixel_offset(&self, x: u32, y: u32) -> usize {
        let pixel = u64::from(y) * u64::from(self.stride) + u64::from(x);
        let bytes_per_pixel = u64::from(self.bits_per_pixel / 8);
        pixel
            .checked_mul(bytes_per_pixel)
            .and_then(|offset| usize::try_from(offset).ok())
            .expect("pixel offset fits in usize")
    }

    /// Encode a pixel value for the framebuffer's native format.
    ///
    /// For 32bpp, returns the native pixel encoding.
    /// For 16bpp, returns the 16-bit pixel zero-extended to u32.
    /// For other bpp, returns 0.
    ///
    /// crabios encodes a text cell's two colors once with it.
    pub fn encode_pixel(&self, r: u8, g: u8, b: u8) -> u32 {
        match self.bits_per_pixel {
            32 => self.encode_pixel_32(r, g, b),
            16 => self.encode_pixel_16(r, g, b) as u32,
            _ => 0,
        }
    }

    /// Load the pixel of type `T` at byte `offset` of the framebuffer.
    ///
    /// `T` is `u32` or `u16` for 32 and 16 bpp, so a pixel stays one access
    /// of its width on strict-alignment targets, and `[u8; 3]` for 24 bpp.
    ///
    /// # Safety
    ///
    /// `offset..offset + size_of::<T>()` must lie inside the mapped
    /// framebuffer and be aligned for `T`.
    unsafe fn load<T: Copy>(&self, offset: usize) -> T {
        // SAFETY: the caller guarantees the range and its alignment.
        unsafe { self.as_ptr().add(offset).cast::<T>().read() }
    }

    /// Store the pixel `value` at byte `offset` of the framebuffer.
    ///
    /// # Safety
    ///
    /// As for [`Self::load`].
    unsafe fn store<T: Copy>(&self, offset: usize, value: T) {
        // SAFETY: the caller guarantees the range and its alignment.
        unsafe { self.as_ptr().add(offset).cast::<T>().write(value) }
    }

    /// Read the native pixel value at (x, y), zero-extended to `u32`.
    ///
    /// # Safety
    ///
    /// The framebuffer must be accessible and (x, y) must be in bounds.
    pub unsafe fn read_raw(&self, x: u32, y: u32) -> u32 {
        let offset = self.pixel_offset(x, y);
        // SAFETY: the caller guarantees the pixel is inside the mapped framebuffer.
        unsafe {
            match self.bits_per_pixel {
                32 => self.load::<u32>(offset),
                24 => {
                    let [b0, b1, b2] = self.load::<[u8; 3]>(offset);
                    u32::from_le_bytes([b0, b1, b2, 0])
                }
                16 => u32::from(self.load::<u16>(offset)),
                _ => 0,
            }
        }
    }

    /// Write a native pixel value previously returned by [`Self::read_raw`].
    ///
    /// # Safety
    ///
    /// The framebuffer must be accessible and (x, y) must be in bounds.
    pub unsafe fn write_raw(&self, x: u32, y: u32, value: u32) {
        let offset = self.pixel_offset(x, y);
        let [b0, b1, b2, _] = value.to_le_bytes();
        // SAFETY: the caller guarantees the pixel is inside the mapped framebuffer.
        unsafe {
            match self.bits_per_pixel {
                32 => self.store(offset, value),
                24 => self.store(offset, [b0, b1, b2]),
                16 => self.store(offset, u16::from_le_bytes([b0, b1])),
                _ => {}
            }
        }
    }

    /// Decode a native pixel value to 8-bit RGB using the channel masks.
    pub fn decode_pixel(&self, value: u32) -> (u8, u8, u8) {
        let channel = |pos: u8, size: u8| {
            if size == 0 || pos >= 32 {
                return 0;
            }
            let max = (1u64 << size.min(32)) - 1;
            let scaled = ((u64::from(value) >> pos) & max) * 255 / max;
            u8::try_from(scaled).expect("normalized channel is at most 255")
        };
        (
            channel(self.red_mask_pos, self.red_mask_size),
            channel(self.green_mask_pos, self.green_mask_size),
            channel(self.blue_mask_pos, self.blue_mask_size),
        )
    }

    /// Write a pixel at (x, y) with the given RGB color.
    ///
    /// # Safety
    ///
    /// The framebuffer must be accessible and (x, y) must be in bounds.
    pub unsafe fn write_pixel(&self, x: u32, y: u32, r: u8, g: u8, b: u8) {
        if x >= self.width || y >= self.height {
            return;
        }
        let offset = self.pixel_offset(x, y);
        // SAFETY: (x, y) is inside the framebuffer the caller guarantees.
        unsafe {
            match self.bits_per_pixel {
                32 => self.store(offset, self.encode_pixel_32(r, g, b)),
                24 => self.store(offset, self.encode_pixel_24(r, g, b)),
                16 => self.store(offset, self.encode_pixel_16(r, g, b)),
                _ => {}
            }
        }
    }

    /// Fill a framebuffer region with a solid color.
    ///
    /// # Safety
    ///
    /// `dst` must point to `pixel_count * (bits_per_pixel/8)` writable bytes
    /// within the framebuffer.
    pub unsafe fn fill_pixels(&self, dst: *mut u8, pixel_count: usize, r: u8, g: u8, b: u8) {
        /// The `count` pixels of type `T` at `dst`, as in `load`.
        ///
        /// # Safety
        ///
        /// As for `fill_pixels`, and `dst` must be aligned for `T`.
        unsafe fn pixels<'a, T>(dst: *mut u8, count: usize) -> &'a mut [T] {
            // SAFETY: the caller guarantees the range and its alignment.
            unsafe { core::slice::from_raw_parts_mut(dst.cast::<T>(), count) }
        }
        // SAFETY: the caller guarantees `dst` covers `pixel_count` pixels.
        unsafe {
            match self.bits_per_pixel {
                32 => pixels(dst, pixel_count).fill(self.encode_pixel_32(r, g, b)),
                24 => pixels(dst, pixel_count).fill(self.encode_pixel_24(r, g, b)),
                16 => pixels(dst, pixel_count).fill(self.encode_pixel_16(r, g, b)),
                _ => core::slice::from_raw_parts_mut(
                    dst,
                    pixel_count * (self.bits_per_pixel as usize / 8),
                )
                .fill(0),
            }
        }
    }

    /// Fill the entire framebuffer with a solid color.
    ///
    /// # Safety
    ///
    /// The framebuffer must be accessible.
    pub unsafe fn fill_solid(&self, r: u8, g: u8, b: u8) {
        let bpl = self.bytes_per_line() as usize;
        let row_pixels = self.width as usize;
        let packed = bpl == row_pixels * (self.bits_per_pixel as usize / 8);
        // SAFETY: caller guarantees the framebuffer is identity-mapped.
        unsafe {
            let fb = self.as_ptr();
            if packed {
                let total = row_pixels * self.height as usize;
                self.fill_pixels(fb, total, r, g, b);
            } else {
                for y in 0..self.height {
                    let offset = (y as usize) * bpl;
                    self.fill_pixels(fb.add(offset), row_pixels, r, g, b);
                }
            }
        }
    }

    /// Clear the entire framebuffer.
    ///
    /// Unlike [`Self::fill_solid`], leaves a framebuffer with an unsupported
    /// pixel size untouched.
    ///
    /// # Safety
    ///
    /// The framebuffer must be accessible.
    pub unsafe fn clear(&self, r: u8, g: u8, b: u8) {
        if !matches!(self.bits_per_pixel, 16 | 24 | 32) {
            return;
        }
        let fb = self.as_ptr();
        let bpl = self.bytes_per_line() as usize;
        for y in 0..self.height as usize {
            // SAFETY: row `y` lies inside the framebuffer the caller guarantees.
            unsafe { self.fill_pixels(fb.add(y * bpl), self.width as usize, r, g, b) };
        }
    }

    fn encode_pixel_24(&self, r: u8, g: u8, b: u8) -> [u8; 3] {
        if self.blue_mask_pos < self.red_mask_pos {
            [b, g, r]
        } else {
            [r, g, b]
        }
    }

    fn encode_pixel_32(&self, r: u8, g: u8, b: u8) -> u32 {
        let r = ((r as u32) >> 8u32.saturating_sub(self.red_mask_size as u32)) << self.red_mask_pos;
        let g =
            ((g as u32) >> 8u32.saturating_sub(self.green_mask_size as u32)) << self.green_mask_pos;
        let b =
            ((b as u32) >> 8u32.saturating_sub(self.blue_mask_size as u32)) << self.blue_mask_pos;
        r | g | b
    }

    fn encode_pixel_16(&self, r: u8, g: u8, b: u8) -> u16 {
        let r = ((r as u16) >> 8u16.saturating_sub(self.red_mask_size as u16)) << self.red_mask_pos;
        let g =
            ((g as u16) >> 8u16.saturating_sub(self.green_mask_size as u16)) << self.green_mask_pos;
        let b =
            ((b as u16) >> 8u16.saturating_sub(self.blue_mask_size as u16)) << self.blue_mask_pos;
        r | g | b
    }
}
