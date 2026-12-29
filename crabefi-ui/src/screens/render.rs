//! Low-level framebuffer drawing primitives.
//!
//! Provides filled rectangles, borders, dots and multi-size anti-aliased
//! text rendering using the Noto Sans Mono bitmap font.

use crate::Surface as FramebufferInfo;
use noto_sans_mono_bitmap::{FontWeight, RasterHeight, get_raster, get_raster_width};

/// RGB color triple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Linearly interpolate between `self` and `other` by `t` (0..=255).
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the weights sum to 255, so each weighted average is at most 255"
    )]
    pub const fn lerp(self, other: Self, t: u8) -> Self {
        let t16 = t as u16;
        let inv = 255 - t16;
        Self {
            r: ((self.r as u16 * inv + other.r as u16 * t16) / 255) as u8,
            g: ((self.g as u16 * inv + other.g as u16 * t16) / 255) as u8,
            b: ((self.b as u16 * inv + other.b as u16 * t16) / 255) as u8,
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
//  Font sizes
// ═══════════════════════════════════════════════════════════════════════

/// Available font sizes for text rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FontSize {
    /// 16px — labels, pills, footer, secondary text
    Small,
    /// 20px — body text, card content, sidebar items
    Normal,
    /// 24px — section subheadings, card titles
    Heading,
    /// 32px — page titles, hero text
    Display,
}

impl FontSize {
    fn raster_height(self) -> RasterHeight {
        match self {
            FontSize::Small => RasterHeight::Size16,
            FontSize::Normal => RasterHeight::Size20,
            FontSize::Heading => RasterHeight::Size24,
            FontSize::Display => RasterHeight::Size32,
        }
    }
}

/// How a run of text is drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextStyle {
    pub size: FontSize,
    /// Bold is reserved for focus, titles and values that must survive dim KVMs.
    pub bold: bool,
    pub fg: Rgb,
    /// Opaque background; `None` blends antialiased edges with the framebuffer.
    pub bg: Option<Rgb>,
}

impl TextStyle {
    /// Regular weight, blended over the framebuffer.
    pub const fn new(size: FontSize, fg: Rgb) -> Self {
        Self {
            size,
            bold: false,
            fg,
            bg: None,
        }
    }

    /// The same style in bold when `bold` is set.
    pub const fn bold(self, bold: bool) -> Self {
        Self { bold, ..self }
    }

    /// The same style over background `bg`.
    pub const fn bg(self, bg: Option<Rgb>) -> Self {
        Self { bg, ..self }
    }
}

/// Height of a font in pixels.
pub fn font_height(size: FontSize) -> u32 {
    u32::try_from(size.raster_height().val()).expect("font raster height fits in u32")
}

/// Width of a single glyph in pixels (monospace — same for all chars).
pub fn font_width(size: FontSize) -> u32 {
    u32::try_from(get_raster_width(FontWeight::Regular, size.raster_height()))
        .expect("font raster width fits in u32")
}

/// Pixel width of a string at the given size.
pub fn text_width(s: &str, size: FontSize) -> u32 {
    u32::try_from(s.chars().count())
        .unwrap_or(u32::MAX)
        .saturating_mul(font_width(size))
}

/// Width-bounded labels, preserving UTF-8 boundaries and reserving an ellipsis.
pub fn ellipsize(s: &str, width: u32, size: FontSize) -> heapless::String<256> {
    let columns = (width / font_width(size)) as usize;
    let mut out = heapless::String::new();
    let truncated = s.chars().count() > columns || s.len() > out.capacity();
    // ASCII-only marker: the bitmap font has no ellipsis glyph.
    let marker = if columns >= 6 { 3 } else { 1 };
    let reserve = if truncated { marker } else { 0 };
    for ch in s.chars().take(columns.saturating_sub(reserve)) {
        if out.len() + ch.len_utf8() + reserve > out.capacity() {
            break;
        }
        let _ = out.push(ch);
    }
    if truncated && columns > 0 {
        let _ = out.push_str(if marker == 3 { "..." } else { "~" });
    }
    out
}

// ═══════════════════════════════════════════════════════════════════════
//  Rectangles
// ═══════════════════════════════════════════════════════════════════════

/// Fill a rectangle with a solid color (bounds-clipped).
pub fn fill_rect(fb: &FramebufferInfo, x: i32, y: i32, w: u32, h: u32, c: Rgb) {
    let c = super::theme::tone(fb, c);
    // What lies left of or above the screen ends at 0, not at a huge offset.
    let on_screen = |at: i32| at.max(0).cast_unsigned();
    let (x0, y0) = (on_screen(x), on_screen(y));
    let x1 = on_screen(x.saturating_add_unsigned(w)).min(fb.width);
    let y1 = on_screen(y.saturating_add_unsigned(h)).min(fb.height);
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    let rpx = (x1 - x0) as usize;
    for row in y0..y1 {
        let off = fb.pixel_offset(x0, row);
        // SAFETY: coordinates clipped to framebuffer bounds.
        unsafe { fb.fill_pixels(fb.as_ptr().add(off), rpx, c.r, c.g, c.b) };
    }
}

/// Draw a 1-pixel border.
pub fn draw_border(fb: &FramebufferInfo, x: i32, y: i32, w: u32, h: u32, c: Rgb) {
    fill_rect(fb, x, y, w, 1, c);
    fill_rect(fb, x, y + h as i32 - 1, w, 1, c);
    fill_rect(fb, x, y, 1, h, c);
    fill_rect(fb, x + w as i32 - 1, y, 1, h, c);
}

/// Draw a border with a given thickness.
pub fn draw_thick_border(fb: &FramebufferInfo, x: i32, y: i32, w: u32, h: u32, t: u32, c: Rgb) {
    fill_rect(fb, x, y, w, t, c);
    fill_rect(fb, x, y + h as i32 - t as i32, w, t, c);
    fill_rect(fb, x, y, t, h, c);
    fill_rect(fb, x + w as i32 - t as i32, y, t, h, c);
}

// ═══════════════════════════════════════════════════════════════════════
//  Widgets
// ═══════════════════════════════════════════════════════════════════════

/// Draw a small filled circle (dot indicator).
pub fn draw_dot(fb: &FramebufferInfo, cx: i32, cy: i32, r: u32, c: Rgb) {
    let r2 = (r * r) as i32;
    for dy in -(r as i32)..=(r as i32) {
        for dx in -(r as i32)..=(r as i32) {
            if dx * dx + dy * dy <= r2 {
                let px = cx + dx;
                let py = cy + dy;
                if px >= 0 && py >= 0 && px < fb.width as i32 && py < fb.height as i32 {
                    // SAFETY: bounds checked
                    let c = super::theme::tone(fb, c);
                    unsafe { fb.write_pixel(px as u32, py as u32, c.r, c.g, c.b) };
                }
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
//  Text rendering (Noto Sans Mono with alpha blending)
// ═══════════════════════════════════════════════════════════════════════

/// Read a framebuffer pixel as RGB (for alpha blending on unknown backgrounds).
fn read_fb_pixel(fb: &FramebufferInfo, x: u32, y: u32) -> Rgb {
    // SAFETY: caller ensures x,y are within bounds.
    let (r, g, b) = fb.decode_pixel(unsafe { fb.read_raw(x, y) });
    Rgb::new(r, g, b)
}

/// Draw a single character with anti-aliased alpha blending.
///
/// If `bg` is `Some(color)`, blends against that color (fast, no FB reads).
/// If `bg` is `None`, reads the framebuffer pixel to blend against (correct on gradients).
pub fn draw_char(
    fb: &FramebufferInfo,
    px: i32,
    py: i32,
    ch: char,
    size: FontSize,
    fg: Rgb,
    bg: Option<Rgb>,
) {
    draw_char_styled(fb, px, py, ch, TextStyle::new(size, fg).bg(bg));
}

/// Draw a single character in `style`.
pub fn draw_char_styled(fb: &FramebufferInfo, px: i32, py: i32, ch: char, style: TextStyle) {
    let TextStyle { size, bold, fg, bg } = style;
    let fg = super::theme::tone(fb, fg);
    let bg = bg.map(|c| super::theme::tone(fb, c));
    let weight = if bold {
        FontWeight::Bold
    } else {
        FontWeight::Regular
    };
    let raster = match get_raster(ch, weight, size.raster_height()) {
        Some(r) => r,
        None => match get_raster('?', weight, size.raster_height()) {
            Some(r) => r,
            None => return,
        },
    };

    for (row, raster_row) in (0..).zip(raster.rows()) {
        for (col, &alpha) in (0..).zip(raster_row) {
            let sx = px.saturating_add(col);
            let sy = py.saturating_add(row);
            if sx < 0 || sy < 0 || sx >= fb.width as i32 || sy >= fb.height as i32 {
                continue;
            }
            if alpha == 0 {
                // Fully transparent — write bg if given, skip otherwise.
                if let Some(b) = bg {
                    unsafe { fb.write_pixel(sx as u32, sy as u32, b.r, b.g, b.b) };
                }
                continue;
            }
            if alpha == 255 {
                // Fully opaque — just write fg.
                unsafe { fb.write_pixel(sx as u32, sy as u32, fg.r, fg.g, fg.b) };
                continue;
            }

            // Partial transparency — alpha blend.
            let bg_color = match bg {
                Some(b) => b,
                None => read_fb_pixel(fb, sx as u32, sy as u32),
            };
            let c = bg_color.lerp(fg, alpha);
            unsafe { fb.write_pixel(sx as u32, sy as u32, c.r, c.g, c.b) };
        }
    }
}

/// Draw a string. Returns pixel width.
pub fn draw_text(
    fb: &FramebufferInfo,
    px: i32,
    py: i32,
    s: &str,
    size: FontSize,
    fg: Rgb,
    bg: Option<Rgb>,
) -> u32 {
    draw_text_styled(fb, px, py, s, TextStyle::new(size, fg).bg(bg))
}

/// Draw a bold string. Returns pixel width.
pub fn draw_text_bold(
    fb: &FramebufferInfo,
    px: i32,
    py: i32,
    s: &str,
    size: FontSize,
    fg: Rgb,
    bg: Option<Rgb>,
) -> u32 {
    draw_text_styled(fb, px, py, s, TextStyle::new(size, fg).bold(true).bg(bg))
}

/// Draw a string in `style`. Returns pixel width.
pub fn draw_text_styled(fb: &FramebufferInfo, px: i32, py: i32, s: &str, style: TextStyle) -> u32 {
    let gw = font_width(style.size);
    let mut x = px;
    let mut width = 0u32;
    for ch in s.chars() {
        draw_char_styled(fb, x, py, ch, style);
        x = x.saturating_add_unsigned(gw);
        width = width.saturating_add(gw);
    }
    width
}

/// Draw text right-aligned ending at `rx + rw`.
pub fn draw_text_right(fb: &FramebufferInfo, rx: i32, ry: i32, rw: u32, s: &str, style: TextStyle) {
    let tw = text_width(s, style.size);
    let x = rx + rw as i32 - tw as i32;
    draw_text_styled(fb, x, ry, s, style);
}
