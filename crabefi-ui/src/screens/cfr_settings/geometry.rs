use super::{FramebufferInfo, GraphicalState, Rect, ui};
use crate::screens::controls;
use crate::screens::kit;
use crate::screens::layout::Metrics;
use crate::screens::render;

pub(super) struct FwLayout {
    pub(super) strip: Rect,
    pub(super) sections: Rect,
    pub(super) sec_rows_y: i32,
    pub(super) sec_slots: usize,
    pub(super) options: Rect,
    pub(super) rows_y: i32,
    pub(super) slots: usize,
    sections_height: u32,
    options_height: u32,
    pub(super) help: Option<Rect>,
    pub(super) marker_w: u32,
    pub(super) label_w: u32,
}
pub(super) fn fw_layout(fb: &FramebufferInfo) -> FwLayout {
    let m = Metrics::for_fb(fb);
    let (cx, cy, cw, ch) = ui::canvas(fb);
    let bottom = cy + ch as i32;
    let strip = (cx, cy, cw, kit::strip_height(fb));
    let top = cy + (strip.3 + m.gap) as i32;
    let sw = m.sections_width(cw);
    let help_w = m.help_width(cw);
    let ow = cw - sw - m.gap - help_w.map_or(0, |h| h + m.gap);
    let title_h = render::font_height(m.title) + 8;
    let head_h = render::font_height(m.small) + 12;
    let ox = cx + (sw + m.gap) as i32;
    let rows_y = top + (title_h + head_h) as i32;
    let marker_w = render::font_width(m.body) * 2 + 8;
    let label_w = (ow * 55 / 100).min(if m.large { 440 } else { 270 });
    let sec_rows_y = top + title_h as i32;
    let sec_slots = ((bottom.saturating_sub(sec_rows_y).max(0) as u32) / m.row).max(1);
    let slots = ((bottom.saturating_sub(rows_y).max(0) as u32) / m.row).max(1);
    FwLayout {
        strip,
        sections: (cx, top, sw, (bottom - top) as u32),
        sec_rows_y,
        sec_slots: sec_slots as usize,
        options: (ox, top, ow, (bottom - top) as u32),
        rows_y,
        slots: slots as usize,
        sections_height: sec_slots * m.row,
        options_height: slots * m.row,
        help: help_w.map(|h| (ox + (ow + m.gap) as i32, top, h, (bottom - top) as u32)),
        marker_w,
        label_w,
    }
}

/// Row of the `pos`-th visible section, if it is inside the viewport.
pub(super) fn section_rect(
    fb: &FramebufferInfo,
    l: &FwLayout,
    state: &GraphicalState,
    pos: usize,
    total: usize,
) -> Option<Rect> {
    let m = Metrics::for_fb(fb);
    let row = pos.checked_sub(state.section_offset)?;
    if row >= l.sec_slots {
        return None;
    }
    let gutter = if total > l.sec_slots {
        controls::SCROLL_GUTTER
    } else {
        0
    };
    Some((
        l.sections.0,
        l.sec_rows_y + (u32::try_from(row).ok()? * m.row) as i32,
        l.sections.2 - gutter,
        m.row,
    ))
}

impl FwLayout {
    pub(super) fn sections_area(&self) -> Rect {
        (
            self.sections.0,
            self.sec_rows_y,
            self.sections.2,
            self.sections_height,
        )
    }

    pub(super) fn options_area(&self) -> Rect {
        (
            self.options.0,
            self.rows_y,
            self.options.2,
            self.options_height,
        )
    }
}

pub(super) fn row_rect(
    l: &FwLayout,
    fb: &FramebufferInfo,
    pos: usize,
    offset: usize,
    total: usize,
) -> Option<Rect> {
    let m = Metrics::for_fb(fb);
    let row = pos.checked_sub(offset)?;
    if row >= l.slots {
        return None;
    }
    let gutter = if total > l.slots {
        controls::SCROLL_GUTTER
    } else {
        0
    };
    Some((
        l.options.0,
        l.rows_y + (u32::try_from(row).ok()? * m.row) as i32,
        l.options.2 - gutter,
        m.row,
    ))
}
