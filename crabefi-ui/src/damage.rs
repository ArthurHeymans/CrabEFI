//! Tile-based damage tracking and blitting from a RAM shadow framebuffer to a
//! display framebuffer.
//!
//! Screens paint freely (including full-screen clears and alpha-blended text)
//! into a cached RAM shadow buffer. On [`DamageTracker::flush`], each tile is
//! hashed in RAM and only tiles whose pixels actually changed are copied to
//! the front framebuffer, eliminating intermediate blanking flicker and VRAM
//! reads.

use crate::FramebufferConfig;
use alloc::vec;
use alloc::vec::Vec;

/// Tile edge length in pixels. 64x64x4B = 16 KiB fits in L1 cache and needs
/// ~4 KiB of hashes at 1080p.
pub const TILE_SIZE: u32 = 64;

/// Bounding rectangle of pixels modified during a flush.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DamageRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl DamageRect {
    /// Return the smallest rectangle containing both `self` and `other`.
    pub fn union(self, other: Self) -> Self {
        let x0 = self.x.min(other.x);
        let y0 = self.y.min(other.y);
        let x1 = (self.x + self.width).max(other.x + other.width);
        let y1 = (self.y + self.height).max(other.y + other.height);
        Self {
            x: x0,
            y: y0,
            width: x1 - x0,
            height: y1 - y0,
        }
    }
}

/// Tracks per-tile hashes of the last presented frame so only changed tiles
/// are copied from the RAM shadow framebuffer to the front framebuffer.
pub struct DamageTracker {
    width: u32,
    height: u32,
    cols: u32,
    rows: u32,
    hashes: Vec<Option<u64>>,
}

impl DamageTracker {
    /// Create a tracker for a framebuffer of `width` x `height` pixels.
    /// All tiles start invalidated so the first flush presents the full frame.
    pub fn new(width: u32, height: u32) -> Self {
        let cols = width.div_ceil(TILE_SIZE);
        let rows = height.div_ceil(TILE_SIZE);
        let count = (cols as usize).saturating_mul(rows as usize);
        Self {
            width,
            height,
            cols,
            rows,
            hashes: vec![None; count],
        }
    }

    /// Create a tracker like [`Self::new`], returning `None` if the tile hash
    /// table cannot be allocated.
    pub fn try_new(width: u32, height: u32) -> Option<Self> {
        let cols = width.div_ceil(TILE_SIZE);
        let rows = height.div_ceil(TILE_SIZE);
        let count = (cols as usize).checked_mul(rows as usize)?;
        let mut hashes = Vec::new();
        hashes.try_reserve_exact(count).ok()?;
        hashes.resize(count, None);
        Some(Self {
            width,
            height,
            cols,
            rows,
            hashes,
        })
    }

    /// Byte size needed for a tightly packed (`stride == width`) shadow buffer
    /// matching `front`.
    pub fn shadow_byte_size(front: &FramebufferConfig) -> usize {
        let bpp = (front.bits_per_pixel / 8) as usize;
        (front.width as usize)
            .saturating_mul(front.height as usize)
            .saturating_mul(bpp)
    }

    /// Build a tightly packed shadow [`FramebufferConfig`] at `shadow_addr`
    /// matching `front`'s dimensions and pixel format.
    pub fn packed_shadow_config(front: &FramebufferConfig, shadow_addr: u64) -> FramebufferConfig {
        FramebufferConfig {
            physical_address: shadow_addr,
            stride: front.width,
            ..*front
        }
    }

    /// Mark every tile stale so the next [`Self::flush`] repaints the full
    /// front framebuffer (for example after another surface drew to it).
    pub fn invalidate(&mut self) {
        self.hashes.fill(None);
    }

    /// Hash each tile in `shadow` and copy changed tiles to `front`.
    ///
    /// Returns the bounding rectangle of all flushed tiles, or `None` if the
    /// shadow buffer matches the last presented frame (or if dimensions/format
    /// do not match the tracker).
    ///
    /// # Safety
    ///
    /// - Both `shadow` and `front` must reference valid, mapped framebuffers
    ///   covering at least `stride * height * (bits_per_pixel / 8)` bytes, with
    ///   `stride >= width`.
    /// - Every byte in `shadow`'s visible rows (`width * height` pixels) must
    ///   be initialized and readable as normal RAM.
    pub unsafe fn flush(
        &mut self,
        shadow: &FramebufferConfig,
        front: &FramebufferConfig,
    ) -> Option<DamageRect> {
        let bpp_bytes = (front.bits_per_pixel / 8) as usize;
        if bpp_bytes == 0
            || shadow.width != self.width
            || shadow.height != self.height
            || front.width != self.width
            || front.height != self.height
            || shadow.bits_per_pixel != front.bits_per_pixel
            || shadow.stride < self.width
            || front.stride < self.width
        {
            return None;
        }
        let shadow_bpl = (shadow.stride as usize).checked_mul(bpp_bytes)?;
        let front_bpl = (front.stride as usize).checked_mul(bpp_bytes)?;
        (self.height as usize).checked_mul(shadow_bpl)?;
        (self.height as usize).checked_mul(front_bpl)?;
        let shadow_base = shadow.as_ptr() as *const u8;
        let front_base = front.as_ptr();
        let mut dirty: Option<DamageRect> = None;

        for ty in 0..self.rows {
            let y0 = ty * TILE_SIZE;
            let th = TILE_SIZE.min(front.height - y0);
            for tx in 0..self.cols {
                let x0 = tx * TILE_SIZE;
                let tw = TILE_SIZE.min(front.width - x0);
                let row_bytes = tw as usize * bpp_bytes;
                let hash = unsafe {
                    hash_tile(
                        shadow_base,
                        shadow_bpl,
                        x0 as usize * bpp_bytes,
                        y0 as usize,
                        th as usize,
                        row_bytes,
                    )
                };
                let idx = (ty * self.cols + tx) as usize;
                if self.hashes[idx] == Some(hash) {
                    continue;
                }
                unsafe {
                    blit_tile(
                        shadow_base,
                        shadow_bpl,
                        front_base,
                        front_bpl,
                        x0 as usize * bpp_bytes,
                        y0 as usize,
                        tw as usize,
                        th as usize,
                        front.bits_per_pixel,
                    );
                }
                self.hashes[idx] = Some(hash);
                let rect = DamageRect {
                    x: x0,
                    y: y0,
                    width: tw,
                    height: th,
                };
                dirty = Some(match dirty {
                    Some(prev) => prev.union(rect),
                    None => rect,
                });
            }
        }
        dirty
    }
}

/// Fast non-cryptographic 64-bit hash over a tile's rows in cached RAM.
///
/// # Safety
///
/// `base` must be valid for reads up to `(y0 + th - 1) * bpl + x_byte + row_bytes`.
unsafe fn hash_tile(
    base: *const u8,
    bpl: usize,
    x_byte: usize,
    y0: usize,
    th: usize,
    row_bytes: usize,
) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for dy in 0..th {
        let row =
            unsafe { core::slice::from_raw_parts(base.add((y0 + dy) * bpl + x_byte), row_bytes) };
        let (chunks, rem) = row.as_chunks::<8>();
        for chunk in chunks {
            let word = u64::from_ne_bytes(*chunk);
            h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        }
        if !rem.is_empty() {
            let mut tail = [0u8; 8];
            tail[..rem.len()].copy_from_slice(rem);
            let word = u64::from_ne_bytes(tail);
            h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        }
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h
}

/// Copy one tile's rows from `shadow_base` to `front_base` using volatile writes.
///
/// # Safety
///
/// Source and destination slices for every row in `y0..y0 + th` must be valid.
#[allow(clippy::too_many_arguments)]
unsafe fn blit_tile(
    shadow_base: *const u8,
    shadow_bpl: usize,
    front_base: *mut u8,
    front_bpl: usize,
    x_byte: usize,
    y0: usize,
    tw: usize,
    th: usize,
    bpp: u8,
) {
    let row_bytes = tw * (bpp as usize / 8);
    for dy in 0..th {
        let src = unsafe { shadow_base.add((y0 + dy) * shadow_bpl + x_byte) };
        let dst = front_base.wrapping_add((y0 + dy) * front_bpl + x_byte);
        match bpp {
            32 if (dst as usize).is_multiple_of(4) => {
                let dst32 = dst as *mut u32;
                for i in 0..tw {
                    let pixel = unsafe { (src as *const u32).add(i).read_unaligned() };
                    unsafe { dst32.wrapping_add(i).write_volatile(pixel) };
                }
            }
            16 if (dst as usize).is_multiple_of(2) => {
                let dst16 = dst as *mut u16;
                for i in 0..tw {
                    let pixel = unsafe { (src as *const u16).add(i).read_unaligned() };
                    unsafe { dst16.wrapping_add(i).write_volatile(pixel) };
                }
            }
            _ => {
                for i in 0..row_bytes {
                    unsafe { dst.wrapping_add(i).write_volatile(*src.add(i)) };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fb_config(mem: *mut u8, width: u32, height: u32, stride: u32, bpp: u8) -> FramebufferConfig {
        let (r_pos, r_size, g_pos, g_size, b_pos, b_size) = if bpp == 16 {
            (11, 5, 5, 6, 0, 5)
        } else {
            (16, 8, 8, 8, 0, 8)
        };
        FramebufferConfig {
            physical_address: mem as u64,
            width,
            height,
            stride,
            bits_per_pixel: bpp,
            red_mask_pos: r_pos,
            red_mask_size: r_size,
            green_mask_pos: g_pos,
            green_mask_size: g_size,
            blue_mask_pos: b_pos,
            blue_mask_size: b_size,
        }
    }

    #[test]
    fn flushes_only_changed_tiles_with_padded_front_stride() {
        let (w, h, front_stride) = (150u32, 90u32, 160u32);
        let mut front_mem = std::vec![0u32; (front_stride * h) as usize];
        let mut shadow_mem = std::vec![0x0011_2233u32; (w * h) as usize];
        let front = fb_config(front_mem.as_mut_ptr() as *mut u8, w, h, front_stride, 32);
        let shadow = DamageTracker::packed_shadow_config(&front, shadow_mem.as_mut_ptr() as u64);
        let mut tracker = DamageTracker::new(w, h);

        // First flush presents the full surface.
        let first = unsafe { tracker.flush(&shadow, &front) };
        assert_eq!(
            first,
            Some(DamageRect {
                x: 0,
                y: 0,
                width: w,
                height: h
            })
        );
        // Second flush with no changes is a no-op.
        assert_eq!(unsafe { tracker.flush(&shadow, &front) }, None);

        // Mutate one pixel in the bottom-right partial tile (tx=2, ty=1).
        shadow_mem[(70 * w + 140) as usize] = 0x00aa_bbcc;
        let dirty = unsafe { tracker.flush(&shadow, &front) };
        assert_eq!(
            dirty,
            Some(DamageRect {
                x: 128,
                y: 64,
                width: w - 128,
                height: h - 64,
            })
        );
        assert_eq!(front_mem[(70 * front_stride + 140) as usize], 0x00aa_bbcc);
        // Padding pixels beyond `width` in front remain untouched.
        assert_eq!(front_mem[(70 * front_stride + 155) as usize], 0);

        // Invalidation forces a full flush even when shadow did not change.
        front_mem[0] = 0;
        tracker.invalidate();
        assert_eq!(
            unsafe { tracker.flush(&shadow, &front) },
            Some(DamageRect {
                x: 0,
                y: 0,
                width: w,
                height: h
            })
        );
        assert_eq!(front_mem[0], 0x0011_2233);
    }

    #[test]
    fn supports_16bpp_and_24bpp_flushes() {
        for bpp in [16u8, 24u8] {
            let (w, h) = (70u32, 70u32);
            let bpp_bytes = (bpp / 8) as usize;
            let mut front_mem = std::vec![0u8; w as usize * h as usize * bpp_bytes];
            let mut shadow_mem = std::vec![0u8; w as usize * h as usize * bpp_bytes];
            let front = fb_config(front_mem.as_mut_ptr(), w, h, w, bpp);
            let shadow =
                DamageTracker::packed_shadow_config(&front, shadow_mem.as_mut_ptr() as u64);
            let mut tracker = DamageTracker::new(w, h);
            unsafe { shadow.fill_solid(0x12, 0x34, 0x56) };
            assert!(unsafe { tracker.flush(&shadow, &front) }.is_some());
            assert_eq!(front_mem, shadow_mem);
            assert_eq!(unsafe { tracker.flush(&shadow, &front) }, None);
        }
    }

    #[test]
    fn rejects_mismatched_dimensions_without_panicking() {
        let mut front_mem = std::vec![0u32; 64 * 64];
        let mut shadow_mem = std::vec![0x0011_2233u32; 64 * 64];
        let front = fb_config(front_mem.as_mut_ptr() as *mut u8, 64, 64, 64, 32);
        let shadow = DamageTracker::packed_shadow_config(&front, shadow_mem.as_mut_ptr() as u64);
        let mut tracker = DamageTracker::new(192, 128);
        assert_eq!(unsafe { tracker.flush(&shadow, &front) }, None);
        assert_eq!(front_mem[0], 0);
    }
}
