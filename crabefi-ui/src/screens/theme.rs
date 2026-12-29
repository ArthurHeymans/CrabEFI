use super::render::Rgb;

pub const PAPER: Rgb = Rgb::new(0xef, 0xea, 0xe0);
pub const SHEET: Rgb = Rgb::new(0xfa, 0xf8, 0xf3);
pub const SIDE: Rgb = Rgb::new(0xf4, 0xf0, 0xe7);
pub const BAND: Rgb = Rgb::new(0xe7, 0xe1, 0xd3);
pub const HOVER: Rgb = Rgb::new(0xf1, 0xed, 0xe4);
pub const RULE: Rgb = Rgb::new(0xdb, 0xd3, 0xc3);
pub const RULE_STRONG: Rgb = Rgb::new(0xa8, 0x9d, 0x86);
pub const INK: Rgb = Rgb::new(0x23, 0x26, 0x2a);
pub const INK2: Rgb = Rgb::new(0x4f, 0x4d, 0x47);
pub const INK3: Rgb = Rgb::new(0x63, 0x5f, 0x56);
pub const ACCENT: Rgb = Rgb::new(0x2d, 0x5b, 0x4c);
pub const ACCENT_HOVER: Rgb = Rgb::new(0x24, 0x4a, 0x3e);
pub const SELECTED: Rgb = Rgb::new(0xdd, 0xe7, 0xde);
pub const ON_ACCENT: Rgb = Rgb::new(0xf7, 0xf4, 0xec);
pub const ON_ACCENT_DIM: Rgb = Rgb::new(0x9f, 0xbc, 0xb0);
pub const WARN: Rgb = Rgb::new(0x7a, 0x50, 0x0f);
pub const WARN_TINT: Rgb = Rgb::new(0xf3, 0xe8, 0xcc);
pub const WARN_RULE: Rgb = Rgb::new(0xd9, 0xc0, 0x8a);
pub const BAD: Rgb = Rgb::new(0x96, 0x30, 0x21);
pub const BAD_TINT: Rgb = Rgb::new(0xf4, 0xde, 0xd7);
pub const CRAB: Rgb = Rgb::new(0xb4, 0x5f, 0x3e);

pub const BG: Rgb = SHEET;
pub const TEXT: Rgb = INK;
pub const TEXT_DIM: Rgb = INK2;
pub const PRIMARY: Rgb = ACCENT;
pub const ERROR: Rgb = BAD;
pub const GREEN: Rgb = ACCENT;
pub const ORANGE: Rgb = WARN;
pub const BORDER: Rgb = RULE_STRONG;

const DIM_TARGET: Rgb = Rgb::new(30, 32, 35);
const DIM_AMOUNT: u8 = 107;

pub fn tone(fb: &crate::Surface, c: Rgb) -> Rgb {
    if fb.is_dimmed() {
        c.lerp(DIM_TARGET, DIM_AMOUNT)
    } else {
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luminance(c: Rgb) -> f64 {
        let linear = |v: u8| {
            let x = f64::from(v) / 255.0;
            if x <= 0.04045 {
                x / 12.92
            } else {
                ((x + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(c.r) + 0.7152 * linear(c.g) + 0.0722 * linear(c.b)
    }
    fn contrast(a: Rgb, b: Rgb) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn text_and_state_pairs_have_readable_contrast() {
        for bg in [PAPER, SHEET, SIDE, BAND, HOVER, SELECTED] {
            assert!(contrast(INK, bg) >= 7.0, "INK on {bg:?}");
            assert!(contrast(INK2, bg) >= 4.5, "INK2 on {bg:?}");
            assert!(contrast(INK3, bg) >= 4.5, "INK3 on {bg:?}");
            assert!(contrast(ACCENT, bg) >= 4.5, "ACCENT on {bg:?}");
            assert!(contrast(BAD, bg) >= 4.5, "BAD on {bg:?}");
            assert!(contrast(WARN, bg) >= 4.5, "WARN on {bg:?}");
        }
        assert!(contrast(WARN, WARN_TINT) >= 4.5);
        assert!(contrast(INK2, WARN_TINT) >= 4.5);
        assert!(contrast(BAD, BAD_TINT) >= 4.5);
        assert!(contrast(ON_ACCENT, ACCENT) >= 4.5);
        assert!(contrast(INK, SELECTED) >= 3.0);
        assert!(contrast(ACCENT, SELECTED) >= 3.0);
    }

    #[test]
    fn dimming_is_solid_scoped_and_restored() {
        let fb = crate::test_surface(crate::FramebufferConfig {
            physical_address: 0,
            width: 1,
            height: 1,
            stride: 1,
            bits_per_pixel: 32,
            red_mask_pos: 16,
            red_mask_size: 8,
            green_mask_pos: 8,
            green_mask_size: 8,
            blue_mask_pos: 0,
            blue_mask_size: 8,
        });
        assert_eq!(tone(&fb, SHEET), SHEET);
        let dim = fb.dimmed(|| tone(&fb, SHEET));
        assert_ne!(dim, SHEET);
        assert!(luminance(dim) < luminance(SHEET));
        assert_eq!(tone(&fb, SHEET), SHEET);
    }
}
