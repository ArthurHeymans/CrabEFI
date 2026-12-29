use crate::FramebufferConfig as FramebufferInfo;

pub const CURSOR_W: usize = 12;

pub const CURSOR_H: usize = 19;

pub const HOTSPOT_X: i32 = 0;

pub const HOTSPOT_Y: i32 = 0;

#[rustfmt::skip]
static CURSOR_BITMAP: [[u8; CURSOR_W]; CURSOR_H] = [
    [1,0,0,0,0,0,0,0,0,0,0,0],
    [1,1,0,0,0,0,0,0,0,0,0,0],
    [1,2,1,0,0,0,0,0,0,0,0,0],
    [1,2,2,1,0,0,0,0,0,0,0,0],
    [1,2,2,2,1,0,0,0,0,0,0,0],
    [1,2,2,2,2,1,0,0,0,0,0,0],
    [1,2,2,2,2,2,1,0,0,0,0,0],
    [1,2,2,2,2,2,2,1,0,0,0,0],
    [1,2,2,2,2,2,2,2,1,0,0,0],
    [1,2,2,2,2,2,2,2,2,1,0,0],
    [1,2,2,2,2,2,2,2,2,2,1,0],
    [1,2,2,2,2,2,2,1,1,1,1,1],
    [1,2,2,2,1,2,2,1,0,0,0,0],
    [1,2,2,1,0,1,2,2,1,0,0,0],
    [1,2,1,0,0,1,2,2,1,0,0,0],
    [1,1,0,0,0,0,1,2,2,1,0,0],
    [1,0,0,0,0,0,1,2,2,1,0,0],
    [0,0,0,0,0,0,0,1,2,1,0,0],
    [0,0,0,0,0,0,0,1,1,0,0,0],
];

pub struct CursorRenderer {
    visible: bool,
    last_x: i32,
    last_y: i32,
    save_buffer: [[u32; CURSOR_W]; CURSOR_H],
    save_valid: [[bool; CURSOR_W]; CURSOR_H],
}

impl Default for CursorRenderer {
    fn default() -> Self {
        Self::new()
    }
}

impl CursorRenderer {
    pub const fn new() -> Self {
        Self {
            visible: false,
            last_x: 0,
            last_y: 0,
            save_buffer: [[0; CURSOR_W]; CURSOR_H],
            save_valid: [[false; CURSOR_W]; CURSOR_H],
        }
    }

    fn erase(&mut self, fb: &FramebufferInfo) {
        if !self.visible {
            return;
        }

        for row in 0..CURSOR_H {
            for col in 0..CURSOR_W {
                if self.save_valid[row][col] {
                    let px = self.last_x + col as i32;
                    let py = self.last_y + row as i32;
                    // SAFETY: x,y were bounds-checked when saved; framebuffer is memory-mapped
                    unsafe { fb.write_raw(px as u32, py as u32, self.save_buffer[row][col]) };
                }
            }
        }

        self.visible = false;
    }

    fn draw(&mut self, fb: &FramebufferInfo, x: i32, y: i32) {
        for row in &mut self.save_valid {
            row.fill(false);
        }

        for (row, bitmap_row) in CURSOR_BITMAP.iter().enumerate() {
            for (col, &pixel) in bitmap_row.iter().enumerate() {
                if pixel == 0 {
                    continue;
                }

                let px = x + col as i32;
                let py = y + row as i32;

                if px < 0 || py < 0 || px >= fb.width as i32 || py >= fb.height as i32 {
                    continue;
                }

                // SAFETY: x,y bounds are checked above; framebuffer is memory-mapped
                self.save_buffer[row][col] = unsafe { fb.read_raw(px as u32, py as u32) };
                self.save_valid[row][col] = true;

                let (r, g, b) = match pixel {
                    1 => (0, 0, 0),
                    2 => (255, 255, 255),
                    _ => continue,
                };
                // SAFETY: x,y bounds are checked above; framebuffer is memory-mapped
                unsafe { fb.write_pixel(px as u32, py as u32, r, g, b) };
            }
        }

        self.last_x = x;
        self.last_y = y;
        self.visible = true;
    }

    pub fn update(&mut self, fb: &FramebufferInfo, x: i32, y: i32) {
        if self.visible && x == self.last_x && y == self.last_y {
            return;
        }

        self.erase(fb);
        self.draw(fb, x, y);
    }

    pub fn hide(&mut self, fb: &FramebufferInfo) {
        self.erase(fb);
    }

    pub fn while_hidden<R>(&mut self, fb: &FramebufferInfo, paint: impl FnOnce() -> R) -> R {
        let was_visible = self.visible;
        self.erase(fb);
        let result = paint();
        if was_visible {
            self.draw(fb, self.last_x, self.last_y);
        }
        result
    }

    pub fn show(&mut self, fb: &FramebufferInfo, x: i32, y: i32) {
        if !self.visible {
            self.draw(fb, x, y);
        }
    }

    pub fn is_visible(&self) -> bool {
        self.visible
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hiding_restores_the_exact_pixels_on_rgbx() {
        let mut mem = [0u32; 32 * 32];
        for (i, pixel) in mem.iter_mut().enumerate() {
            *pixel = 0x0001_0203u32.wrapping_mul(i as u32 + 1);
        }
        let before = mem;
        let fb = FramebufferInfo {
            physical_address: mem.as_mut_ptr() as u64,
            width: 32,
            height: 32,
            stride: 32,
            bits_per_pixel: 32,
            red_mask_pos: 0,
            red_mask_size: 8,
            green_mask_pos: 8,
            green_mask_size: 8,
            blue_mask_pos: 16,
            blue_mask_size: 8,
        };
        let mut cursor = CursorRenderer::new();
        cursor.update(&fb, 4, 4);
        cursor.update(&fb, 9, 7);
        cursor.hide(&fb);
        assert_eq!(mem, before);
    }
}
