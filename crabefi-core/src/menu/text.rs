use super::cmdline::{EditResult, edit_cmdline};
use super::{BootCategory, BootEntry, BootMenu};
use crate::drivers::serial as serial_driver;
use crate::framebuffer_console::{
    Color, DEFAULT_BG, DEFAULT_FG, FramebufferConsole, HIGHLIGHT_BG, HIGHLIGHT_FG,
};
use crate::menu_common::{self, KeyPress, SerialWriter};
use crate::time::{Timeout, delay_ms};
use core::fmt::Write;
use heapless::String;

const MENU_TITLE: &str = "CrabEFI Boot Menu";

#[cfg(feature = "secure-boot")]
const HELP_TEXT: &str = "Enter: Boot | F: Firmware | C: Cmdline | S: Secure Boot | R: Reset";
#[cfg(not(feature = "secure-boot"))]
const HELP_TEXT: &str = "Enter: Boot | F: Firmware | C: Cmdline | R: Reset";

#[cfg(feature = "ui")]
fn update_cursor(
    cursor_renderer: &mut crate::cursor::CursorRenderer,
    fb_info: &Option<crate::FramebufferConfig>,
) {
    if let Some(fb) = fb_info
        && crate::drivers::mouse_cursor::is_initialized()
    {
        let (x, y) = crate::drivers::mouse_cursor::position();
        cursor_renderer.update(fb, x, y);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MenuAction {
    Selected(usize),
    Refresh {
        interacted: bool,
    },
    #[cfg_attr(
        not(feature = "ui"),
        expect(dead_code, reason = "only used when the ui feature is enabled")
    )]
    Exit,
}

pub fn show_menu(menu: &mut BootMenu) -> Option<usize> {
    match show_menu_for_mode::<false>(menu) {
        MenuAction::Selected(index) => Some(index),
        MenuAction::Refresh { .. } | MenuAction::Exit => None,
    }
}

pub(crate) fn show_menu_for_mode<const NATIVE: bool>(menu: &mut BootMenu) -> MenuAction {
    let draw_menu = draw_menu::<NATIVE>;
    menu.clear_edited_cmdline();
    if menu.entry_count() == 0 {
        menu.set_timeout(0);
    }

    let fb_config = crate::handoff::framebuffer();
    #[cfg(feature = "ui")]
    let fb_info = fb_config;
    #[cfg(not(feature = "ui"))]
    let _ = ();

    let mut fb_console = fb_config.as_ref().map(FramebufferConsole::new);

    menu_common::clear_screen(&mut fb_console);

    draw_menu(menu, &mut fb_console);

    let mut remaining_seconds = menu.timeout_seconds;
    let mut last_second_check = Timeout::from_ms(1000);

    if remaining_seconds > 0 {
        draw_countdown(remaining_seconds, &mut fb_console);
    }

    #[cfg(feature = "ui")]
    let mut cursor_renderer = crate::cursor::CursorRenderer::new();

    let storage_revision = crate::drivers::usb::storage_revision();
    let mut interacted = false;
    loop {
        crate::exec::poll_background();
        #[cfg(feature = "ui")]
        update_cursor(&mut cursor_renderer, &fb_info);
        let key = menu_common::read_key();
        interacted |= key.is_some();
        if storage_revision != crate::drivers::usb::storage_revision() {
            return MenuAction::Refresh { interacted };
        }
        if key.is_some() && remaining_seconds > 0 {
            remaining_seconds = 0;
            menu.set_timeout(0);
            clear_countdown(&mut fb_console);
        }

        if remaining_seconds > 0 && last_second_check.is_expired() {
            remaining_seconds -= 1;
            last_second_check = Timeout::from_ms(1000);

            draw_countdown(remaining_seconds, &mut fb_console);

            if remaining_seconds == 0 {
                return MenuAction::Selected(menu.selected);
            }
        }

        if let Some(key) = key {
            match key {
                KeyPress::Up | KeyPress::Char('k') => {
                    menu.select_previous();
                    draw_menu(menu, &mut fb_console);
                }
                KeyPress::Down | KeyPress::Char('j') => {
                    menu.select_next();
                    draw_menu(menu, &mut fb_console);
                }
                KeyPress::Enter if menu.entry_count() > 0 => {
                    if let Some(entry) = menu.entries.get(menu.selected) {
                        log::info!(
                            "Selected entry: name='{}', path='{}'",
                            entry.name,
                            entry.path
                        );
                        let mut msg: String<64> = String::new();
                        let _ = msg.push_str("Booting ");
                        let _ = msg.push_str(&entry.name);
                        let _ = msg.push_str("...");
                        draw_status(&msg, &mut fb_console);
                    } else {
                        log::error!("No entry at selected index {}", menu.selected);
                        draw_status("Error: No entry selected", &mut fb_console);
                    }
                    return MenuAction::Selected(menu.selected);
                }
                KeyPress::Escape => {
                    draw_status("File browser not yet implemented", &mut fb_console);
                }
                #[cfg(feature = "secure-boot")]
                KeyPress::Char('s') | KeyPress::Char('S') if !NATIVE => {
                    crate::secure_boot_menu::show_secure_boot_menu();
                    menu_common::clear_screen(&mut fb_console);
                    draw_menu(menu, &mut fb_console);
                }
                KeyPress::Char('f') | KeyPress::Char('F') if !NATIVE => {
                    if let Some(hooks) = crate::handoff::callbacks().hooks {
                        if !hooks.show_firmware_settings() {
                            draw_status("Firmware settings not available", &mut fb_console);
                            delay_ms(500);
                        }
                    } else {
                        draw_status("Firmware settings not available", &mut fb_console);
                        delay_ms(500);
                    }
                    menu_common::clear_screen(&mut fb_console);
                    draw_menu(menu, &mut fb_console);
                }
                KeyPress::Char('r') | KeyPress::Char('R') => {
                    draw_status("Resetting system...", &mut fb_console);
                    delay_ms(500);
                    crate::reset_system();
                }
                KeyPress::Char('c') | KeyPress::Char('C') => {
                    let selected = menu.selected;
                    let editing = menu
                        .entries
                        .get(selected)
                        .filter(|entry| entry.has_cmdline())
                        .and_then(|entry| {
                            menu.effective_cmdline(selected)
                                .map(|initial| (entry.name.clone(), initial))
                        });
                    if let Some((name, initial)) = editing {
                        match edit_cmdline(&name, initial, &mut fb_console) {
                            (EditResult::Boot, edited) => {
                                menu.set_edited_cmdline(selected, edited);
                                let mut msg: String<64> = String::new();
                                let _ = msg.push_str("Booting ");
                                let _ = msg.push_str(&name);
                                let _ = msg.push_str("...");
                                menu_common::clear_screen(&mut fb_console);
                                draw_status(&msg, &mut fb_console);
                                return MenuAction::Selected(selected);
                            }
                            (EditResult::Confirmed, edited) => {
                                menu.set_edited_cmdline(selected, edited);
                                draw_status("Command line updated", &mut fb_console);
                            }
                            (EditResult::Cancelled, _) => {
                                draw_status("Edit cancelled", &mut fb_console);
                            }
                        }
                    } else {
                        draw_status("This entry has no editable command line", &mut fb_console);
                    }
                    delay_ms(500);
                    menu_common::clear_screen(&mut fb_console);
                    draw_menu(menu, &mut fb_console);
                }
                KeyPress::Char(c) if c.is_ascii_digit() => {
                    let num = (c as u8 - b'0') as usize;
                    if num > 0 && num <= menu.entry_count() {
                        menu.selected = num - 1;
                        draw_menu(menu, &mut fb_console);
                    }
                }
                #[cfg(feature = "ui")]
                KeyPress::MouseClick { y, .. } => {
                    let row = y / crate::framebuffer_console::CHAR_HEIGHT;
                    if let Some(idx) = row_to_entry_index(
                        menu,
                        row,
                        menu_scroll_offset(menu, &fb_console),
                        menu_visible_rows(&fb_console),
                    ) {
                        menu.selected = idx;
                        draw_menu(menu, &mut fb_console);
                    }
                }
                #[cfg(feature = "ui")]
                KeyPress::MouseScroll(dz) => {
                    if dz > 0 {
                        menu.select_next();
                    } else {
                        menu.select_previous();
                    }
                    draw_menu(menu, &mut fb_console);
                }
                _ => {}
            }
        }

        delay_ms(10);
    }
}

const START_ROW: usize = 4;

#[derive(PartialEq)]
enum MenuRow {
    Category(BootCategory),
    Entry(usize),
}

fn menu_rows(menu: &BootMenu) -> impl Iterator<Item = MenuRow> {
    let mut current = None;
    menu.entries.iter().enumerate().flat_map(move |(i, entry)| {
        let first = current.replace(entry.category) != Some(entry.category);
        first
            .then_some(MenuRow::Category(entry.category))
            .into_iter()
            .chain([MenuRow::Entry(i)])
    })
}

#[cfg(feature = "ui")]
fn row_to_entry_index(
    menu: &BootMenu,
    row: u32,
    scroll_offset: usize,
    visible_rows: usize,
) -> Option<usize> {
    let row = (row as usize)
        .checked_sub(START_ROW)
        .filter(|row| *row < visible_rows)?;
    match menu_rows(menu).nth(scroll_offset + row)? {
        MenuRow::Entry(index) => Some(index),
        MenuRow::Category(_) => None,
    }
}

fn menu_visible_rows(fb_console: &Option<FramebufferConsole>) -> usize {
    let rows = fb_console.as_ref().map(|c| c.rows()).unwrap_or(25) as usize;
    rows.saturating_sub(10).max(1)
}

fn menu_scroll_offset(menu: &BootMenu, fb_console: &Option<FramebufferConsole>) -> usize {
    let visible_rows = menu_visible_rows(fb_console);
    let selected_pos = menu_rows(menu)
        .position(|row| row == MenuRow::Entry(menu.selected))
        .unwrap_or(0);
    if selected_pos >= visible_rows {
        selected_pos - visible_rows + 1
    } else {
        0
    }
}

fn draw_menu<const NATIVE: bool>(menu: &BootMenu, fb_console: &mut Option<FramebufferConsole>) {
    let cols = fb_console.as_ref().map(|c| c.cols()).unwrap_or(80) as usize;
    let rows = fb_console.as_ref().map(|c| c.rows()).unwrap_or(25) as usize;
    let visible_rows = menu_visible_rows(fb_console);
    let scroll_offset = menu_scroll_offset(menu, fb_console);
    let total_rows = menu_rows(menu).count();

    draw_header(fb_console, cols);

    let rows_shown = menu_rows(menu).skip(scroll_offset).take(visible_rows);
    for (screen_row, row) in (START_ROW..).zip(rows_shown) {
        match row {
            MenuRow::Category(category) => {
                draw_category_separator(category, screen_row, fb_console, cols);
            }
            MenuRow::Entry(i) => {
                let is_selected = i == menu.selected;
                draw_entry(
                    i,
                    &menu.entries[i],
                    is_selected,
                    screen_row,
                    fb_console,
                    cols,
                );
            }
        }
    }

    clear_scroll_indicator(START_ROW - 1, fb_console);
    clear_scroll_indicator(START_ROW + visible_rows, fb_console);
    if scroll_offset > 0 {
        draw_scroll_indicator(START_ROW - 1, "^", fb_console);
    }
    if scroll_offset + visible_rows < total_rows {
        draw_scroll_indicator(START_ROW + visible_rows, "v", fb_console);
    }

    if menu.entry_count() == 0 {
        let message = if NATIVE {
            "No bootable media"
        } else {
            "No bootable media - firmware settings are still available"
        };
        draw_status(message, fb_console);
    }

    let help_row = rows.saturating_sub(5);
    let help = if NATIVE {
        "Enter: Boot | C: Cmdline | R: Reset"
    } else {
        HELP_TEXT
    };
    menu_common::draw_help(help_row, help, fb_console, cols);
}

fn draw_category_separator(
    category: BootCategory,
    row: usize,
    fb_console: &mut Option<FramebufferConsole>,
    cols: usize,
) {
    let label = category.display_name();

    let dashes_total = cols.saturating_sub(label.len() + 2);
    let dashes_left = dashes_total / 2;
    let dashes_right = dashes_total - dashes_left;

    let ansi_row = row + 1;
    let _ = write!(SerialWriter, "\x1b[{};1H", ansi_row);
    serial_driver::write_str("\x1b[90m");

    for _ in 0..dashes_left.min(40) {
        serial_driver::write_str("-");
    }
    serial_driver::write_str(" ");
    serial_driver::write_str(label);
    serial_driver::write_str(" ");
    for _ in 0..dashes_right.min(40) {
        serial_driver::write_str("-");
    }

    serial_driver::write_str("\x1b[0m\x1b[K\r\n");

    if let Some(console) = fb_console {
        console.set_position(0, row as u32);
        console.set_fg_color(Color::new(128, 128, 128));

        for _ in 0..dashes_left.min(40) {
            let _ = console.write_str("-");
        }
        let _ = console.write_str(" ");
        let _ = console.write_str(label);
        let _ = console.write_str(" ");
        for _ in 0..dashes_right.min(40) {
            let _ = console.write_str("-");
        }

        menu_common::clear_line_remainder(console);

        console.reset_colors();
    }
}

fn draw_header(fb_console: &mut Option<FramebufferConsole>, cols: usize) {
    menu_common::draw_header(MENU_TITLE, fb_console, cols);
}

fn draw_entry(
    index: usize,
    entry: &BootEntry,
    is_selected: bool,
    row: usize,
    fb_console: &mut Option<FramebufferConsole>,
    _cols: usize,
) {
    let mut desc: String<128> = String::new();
    entry.format_description(&mut desc);

    let marker = if is_selected { "[*]" } else { "[ ]" };

    let ansi_row = row + 1;
    let _ = write!(SerialWriter, "\x1b[{};1H", ansi_row);

    if is_selected {
        serial_driver::write_str("\x1b[7m");
    }

    let _ = write!(SerialWriter, "   {}. {} {}", index + 1, marker, desc);

    if is_selected {
        serial_driver::write_str("\x1b[0m");
    }

    serial_driver::write_str("\x1b[K\r\n");

    if let Some(console) = fb_console {
        console.set_position(3, row as u32);

        if is_selected {
            console.set_colors(HIGHLIGHT_FG, HIGHLIGHT_BG);
        } else {
            console.set_colors(DEFAULT_FG, DEFAULT_BG);
        }

        let _ = write!(console, "{}. {} {}", index + 1, marker, desc);

        menu_common::clear_line_remainder(console);

        console.reset_colors();
    }
}

fn clear_scroll_indicator(row: usize, fb_console: &mut Option<FramebufferConsole>) {
    let ansi_row = row + 1;
    let _ = write!(SerialWriter, "\x1b[{};40H ", ansi_row);

    if let Some(console) = fb_console {
        let cols = console.cols();
        console.set_position(cols / 2, row as u32);
        let _ = console.write_str(" ");
    }
}

fn draw_scroll_indicator(row: usize, indicator: &str, fb_console: &mut Option<FramebufferConsole>) {
    let ansi_row = row + 1;
    let _ = write!(SerialWriter, "\x1b[{};40H{}", ansi_row, indicator);

    if let Some(console) = fb_console {
        let cols = console.cols();
        console.set_position(cols / 2, row as u32);
        console.set_fg_color(Color::new(128, 128, 128));
        let _ = console.write_str(indicator);
        console.reset_colors();
    }
}

fn draw_countdown(seconds: u32, fb_console: &mut Option<FramebufferConsole>) {
    let mut msg: String<64> = String::new();
    if seconds > 0 {
        let _ = write!(msg, "Booting in {} seconds...", seconds);
    } else {
        let _ = write!(msg, "Booting now...");
    }

    serial_driver::write_str("\x1b[20;1H");
    serial_driver::write_str("\x1b[33m");
    serial_driver::write_str(&msg);
    serial_driver::write_str("\x1b[K");
    serial_driver::write_str("\x1b[0m");

    if let Some(console) = fb_console {
        let row = console.rows().saturating_sub(3);
        console.set_fg_color(Color::new(255, 255, 0));
        console.write_centered(row, &msg);
        console.reset_colors();
    }
}

fn clear_countdown(fb_console: &mut Option<FramebufferConsole>) {
    serial_driver::write_str("\x1b[20;1H\x1b[K");
    if let Some(console) = fb_console {
        let row = console.rows().saturating_sub(3);
        console.clear_line(row);
    }
}

fn draw_status(message: &str, fb_console: &mut Option<FramebufferConsole>) {
    let row = fb_console
        .as_ref()
        .map(|c| c.rows() as usize)
        .unwrap_or(25)
        .saturating_sub(1);
    menu_common::draw_status_message(row, message, false, fb_console);
}
