use crate::Surface as FramebufferInfo;
use noto_sans_mono_bitmap::{FontWeight, RasterHeight, get_raster, get_raster_width};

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FontSize {
    Small,
    Normal,
    Heading,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextStyle {
    pub size: FontSize,
    pub bold: bool,
    pub fg: Rgb,
    pub bg: Option<Rgb>,
}

impl TextStyle {
    pub const fn new(size: FontSize, fg: Rgb) -> Self {
        Self {
            size,
            bold: false,
            fg,
            bg: None,
        }
    }

    pub const fn bold(self, bold: bool) -> Self {
        Self { bold, ..self }
    }

    pub const fn bg(self, bg: Option<Rgb>) -> Self {
        Self { bg, ..self }
    }
}

pub fn font_height(size: FontSize) -> u32 {
    size.raster_height().val() as u32
}

pub fn font_width(size: FontSize) -> u32 {
    get_raster_width(FontWeight::Regular, size.raster_height()) as u32
}

pub fn text_width(s: &str, size: FontSize) -> u32 {
    s.chars().count() as u32 * font_width(size)
}

pub fn ellipsize(s: &str, width: u32, size: FontSize) -> heapless::String<256> {
    let columns = (width / font_width(size)) as usize;
    let mut out = heapless::String::new();
    let truncated = s.chars().count() > columns || s.len() > out.capacity();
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

pub fn fill_rect(fb: &FramebufferInfo, x: i32, y: i32, w: u32, h: u32, c: Rgb) {
    let c = super::theme::tone(fb, c);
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

pub fn draw_border(fb: &FramebufferInfo, x: i32, y: i32, w: u32, h: u32, c: Rgb) {
    fill_rect(fb, x, y, w, 1, c);
    fill_rect(fb, x, y + h as i32 - 1, w, 1, c);
    fill_rect(fb, x, y, 1, h, c);
    fill_rect(fb, x + w as i32 - 1, y, 1, h, c);
}

pub fn draw_thick_border(fb: &FramebufferInfo, x: i32, y: i32, w: u32, h: u32, t: u32, c: Rgb) {
    fill_rect(fb, x, y, w, t, c);
    fill_rect(fb, x, y + h as i32 - t as i32, w, t, c);
    fill_rect(fb, x, y, t, h, c);
    fill_rect(fb, x + w as i32 - t as i32, y, t, h, c);
}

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

fn read_fb_pixel(fb: &FramebufferInfo, x: u32, y: u32) -> Rgb {
    // SAFETY: caller ensures x,y are within bounds.
    let (r, g, b) = fb.decode_pixel(unsafe { fb.read_raw(x, y) });
    Rgb::new(r, g, b)
}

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

    for (row, raster_row) in raster.rows().enumerate() {
        for (col, &alpha) in raster_row.iter().enumerate() {
            let sx = px + col as i32;
            let sy = py + row as i32;
            if sx < 0 || sy < 0 || sx >= fb.width as i32 || sy >= fb.height as i32 {
                continue;
            }
            if alpha == 0 {
                if let Some(b) = bg {
                    unsafe { fb.write_pixel(sx as u32, sy as u32, b.r, b.g, b.b) };
                }
                continue;
            }
            if alpha == 255 {
                unsafe { fb.write_pixel(sx as u32, sy as u32, fg.r, fg.g, fg.b) };
                continue;
            }

            let bg_color = match bg {
                Some(b) => b,
                None => read_fb_pixel(fb, sx as u32, sy as u32),
            };
            let a = alpha as u16;
            let inv = 255 - a;
            let r = ((fg.r as u16 * a + bg_color.r as u16 * inv) / 255) as u8;
            let g = ((fg.g as u16 * a + bg_color.g as u16 * inv) / 255) as u8;
            let b = ((fg.b as u16 * a + bg_color.b as u16 * inv) / 255) as u8;
            unsafe { fb.write_pixel(sx as u32, sy as u32, r, g, b) };
        }
    }
}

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

pub fn draw_text_styled(fb: &FramebufferInfo, px: i32, py: i32, s: &str, style: TextStyle) -> u32 {
    let gw = font_width(style.size) as i32;
    let mut x = px;
    for ch in s.chars() {
        draw_char_styled(fb, x, py, ch, style);
        x += gw;
    }
    s.chars().count() as u32 * gw as u32
}

pub fn draw_text_right(fb: &FramebufferInfo, rx: i32, ry: i32, rw: u32, s: &str, style: TextStyle) {
    let tw = text_width(s, style.size);
    let x = rx + rw as i32 - tw as i32;
    draw_text_styled(fb, x, ry, s, style);
}
