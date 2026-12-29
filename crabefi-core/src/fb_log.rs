use crate::cell::LocalCell;
use crate::framebuffer_console::{CHAR_HEIGHT, CHAR_WIDTH, Color, render_glyph};
use crate::platform::FramebufferConfig;
use core::fmt::Write;
use log::Level;

static LOGGER_FRAMEBUFFER: LocalCell<Option<FramebufferConfig>> = LocalCell::new(None);
static LOGGER_CURSOR: LocalCell<(u32, u32)> = LocalCell::new((0, 0));
static SUSPEND_DEPTH: LocalCell<u32> = LocalCell::new(0);

pub struct SuspendGuard(());

impl Drop for SuspendGuard {
    fn drop(&mut self) {
        SUSPEND_DEPTH.set(SUSPEND_DEPTH.get().saturating_sub(1));
    }
}

pub fn suspend() -> SuspendGuard {
    SUSPEND_DEPTH.set(SUSPEND_DEPTH.get().saturating_add(1));
    SuspendGuard(())
}

pub fn set_framebuffer(fb: FramebufferConfig) {
    unsafe {
        fb.clear(0, 0, 0);
    }
    LOGGER_FRAMEBUFFER.set(Some(fb));
    LOGGER_CURSOR.set((0, 0));
}

pub fn log_to_framebuffer(level: Level, ts: u64, args: &core::fmt::Arguments) {
    if SUSPEND_DEPTH.get() > 0 {
        return;
    }
    let Some(fb_info) = LOGGER_FRAMEBUFFER.get() else {
        return;
    };

    let (level_str_fb, level_color) = match level {
        Level::Error => ("ERROR", Color::new(255, 64, 64)),
        Level::Warn => ("WARN ", Color::new(255, 255, 0)),
        Level::Info => ("INFO ", Color::new(64, 255, 64)),
        Level::Debug => ("DEBUG", Color::new(128, 128, 255)),
        Level::Trace => ("TRACE", Color::new(192, 64, 192)),
    };

    let (mut row, mut col) = LOGGER_CURSOR.get();
    let cols = fb_info.width / CHAR_WIDTH;
    let rows = fb_info.height / CHAR_HEIGHT;

    let mut buf = FormattingBuffer::new();
    let _ = write!(buf, "{:>8} [{}] {}", ts, level_str_fb, args);

    let fg = Color::new(192, 192, 192);
    let bg = Color::new(0, 0, 0);

    clear_line(&fb_info, row, cols, bg);

    let timestamp_color = Color::new(128, 128, 128);
    for (i, c) in buf.as_str().chars().take(9).enumerate() {
        if col < cols {
            draw_char_at(&fb_info, c, col + i as u32, row, timestamp_color, bg);
        }
    }
    col += 9;

    for (i, c) in level_str_fb.chars().enumerate() {
        if col < cols {
            draw_char_at(&fb_info, c, col + 1 + i as u32, row, level_color, bg);
        }
    }
    col += 7;

    for c in buf.as_str().chars().skip(17) {
        if c == '\n' || col >= cols {
            col = 0;
            row += 1;
            if row >= rows {
                row = 0;
            }
            clear_line(&fb_info, row, cols, bg);
            if c == '\n' {
                continue;
            }
        }
        draw_char_at(&fb_info, c, col, row, fg, bg);
        col += 1;
    }

    col = 0;
    row += 1;
    if row >= rows {
        row = 0;
    }

    LOGGER_CURSOR.set((row, col));
}

fn clear_line(fb: &FramebufferConfig, row: u32, cols: u32, bg: Color) {
    let y_start = row * CHAR_HEIGHT;
    for y in y_start..(y_start + CHAR_HEIGHT) {
        for x in 0..(cols * CHAR_WIDTH) {
            unsafe {
                fb.write_pixel(x, y, bg.r, bg.g, bg.b);
            }
        }
    }
}

fn draw_char_at(fb: &FramebufferConfig, c: char, col: u32, row: u32, fg: Color, bg: Color) {
    render_glyph(fb, c, col * CHAR_WIDTH, row * CHAR_HEIGHT, fg, bg);
}

struct FormattingBuffer {
    buf: [u8; 512],
    len: usize,
}

impl FormattingBuffer {
    fn new() -> Self {
        Self {
            buf: [0; 512],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Write for FormattingBuffer {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let remaining = self.buf.len() - self.len;
        let to_copy = bytes.len().min(remaining);
        self.buf[self.len..self.len + to_copy].copy_from_slice(&bytes[..to_copy]);
        self.len += to_copy;
        Ok(())
    }
}
