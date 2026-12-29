use crate::drivers::serial as serial_driver;
use crate::efi::auth::{self, boot as secure_boot};
use crate::framebuffer_console::{
    Color, DEFAULT_BG, DEFAULT_FG, FramebufferConsole, HIGHLIGHT_BG, HIGHLIGHT_FG,
};
use crate::menu_common::{self, KeyPress, SerialWriter};
use crate::time::delay_ms;
use core::fmt::Write;
use heapless::String;

const MENU_TITLE: &str = "Secure Boot Settings";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MenuOption {
    ToggleSecureBoot,
    EnrollDefaultKeys,
    EnrollCustomPK,
    ImportDbxUpdate,
    ClearAllKeys,
    ReturnToBootMenu,
}

impl MenuOption {
    fn label(&self, secure_boot_enabled: bool, setup_mode: bool) -> &'static str {
        match self {
            MenuOption::ToggleSecureBoot => {
                if secure_boot_enabled {
                    "Disable Secure Boot"
                } else {
                    "Enable Secure Boot"
                }
            }
            MenuOption::EnrollDefaultKeys => {
                if setup_mode {
                    "Enroll Default Keys (Microsoft)"
                } else {
                    "Enroll Default Keys (requires Setup Mode)"
                }
            }
            MenuOption::EnrollCustomPK => {
                if setup_mode {
                    "Enroll Custom PK from ESP (EFI\\keys\\PK.cer)"
                } else {
                    "Enroll Custom PK (requires Setup Mode)"
                }
            }
            MenuOption::ImportDbxUpdate => "Import dbx Update from ESP (EFI\\keys\\dbxupdate.auth)",
            MenuOption::ClearAllKeys => "Clear All Keys (return to Setup Mode)",
            MenuOption::ReturnToBootMenu => "Return to Boot Menu",
        }
    }

    fn is_enabled(&self, setup_mode: bool) -> bool {
        match self {
            MenuOption::ToggleSecureBoot => true,
            MenuOption::EnrollDefaultKeys => setup_mode,
            MenuOption::EnrollCustomPK => setup_mode,
            MenuOption::ImportDbxUpdate => true,
            MenuOption::ClearAllKeys => true,
            MenuOption::ReturnToBootMenu => true,
        }
    }
}

const MENU_OPTIONS: [MenuOption; 6] = [
    MenuOption::ToggleSecureBoot,
    MenuOption::EnrollDefaultKeys,
    MenuOption::EnrollCustomPK,
    MenuOption::ImportDbxUpdate,
    MenuOption::ClearAllKeys,
    MenuOption::ReturnToBootMenu,
];

pub fn show_secure_boot_menu() {
    let fb_info = crate::handoff::framebuffer();
    let mut fb_console = fb_info.as_ref().map(FramebufferConsole::new);

    let mut selected = 0usize;
    let mut status_message: Option<(&str, bool)> = None;

    loop {
        let view = View {
            selected,
            setup_mode: auth::is_setup_mode(),
            secure_boot_enabled: auth::is_secure_boot_requested(),
            key_counts: secure_boot::get_enrollment_summary(),
        };
        view.draw(&mut fb_console, status_message.take());

        loop {
            if let Some(key) = menu_common::read_key() {
                match key {
                    KeyPress::Up | KeyPress::Char('k') => {
                        selected = selected.saturating_sub(1);
                        break;
                    }
                    KeyPress::Down | KeyPress::Char('j') => {
                        if selected + 1 < MENU_OPTIONS.len() {
                            selected += 1;
                        }
                        break;
                    }
                    KeyPress::Enter => {
                        let option = MENU_OPTIONS[selected];

                        if option == MenuOption::ReturnToBootMenu {
                            return;
                        }

                        if !option.is_enabled(view.setup_mode) {
                            status_message = Some(("Option not available in current mode", false));
                            break;
                        }

                        match option {
                            MenuOption::ToggleSecureBoot => {
                                status_message = Some(toggle_secure_boot_action());
                            }
                            MenuOption::EnrollDefaultKeys => {
                                view.draw(&mut fb_console, Some(("Enrolling keys...", true)));
                                status_message = Some(match enroll_default_keys() {
                                    Ok(()) => ("Default keys enrolled successfully!", true),
                                    Err(msg) => (msg, false),
                                });
                            }
                            MenuOption::EnrollCustomPK => {
                                view.draw(
                                    &mut fb_console,
                                    Some(("Searching for PK on ESP...", true)),
                                );
                                status_message = Some(match enroll_custom_pk() {
                                    Ok(source) => (source, true),
                                    Err(msg) => (msg, false),
                                });
                            }
                            MenuOption::ImportDbxUpdate => {
                                view.draw(
                                    &mut fb_console,
                                    Some(("Searching for dbx on ESP...", true)),
                                );
                                status_message = Some(match import_dbx_update() {
                                    Ok(msg) => (msg, true),
                                    Err(msg) => (msg, false),
                                });
                            }
                            MenuOption::ClearAllKeys => {
                                if confirm_action(&mut fb_console, "Clear ALL Secure Boot keys?") {
                                    match secure_boot::clear_all_keys() {
                                        Ok(()) => {
                                            status_message = Some(("All keys cleared", true));
                                        }
                                        Err(error) => {
                                            status_message = Some((clear_keys_error(error), false));
                                        }
                                    }
                                } else {
                                    status_message = Some(("Cancelled", true));
                                }
                            }
                            MenuOption::ReturnToBootMenu => unreachable!(),
                        }
                        break;
                    }
                    KeyPress::Char('s') | KeyPress::Char('S') => {
                        break;
                    }
                    KeyPress::Char('f') | KeyPress::Char('F') => {
                        if let Some(hooks) = crate::handoff::callbacks().hooks {
                            if !hooks.show_firmware_settings() {
                                status_message = Some(("Firmware settings not available", false));
                            }
                        } else {
                            status_message = Some(("Firmware settings not available", false));
                        }
                        break;
                    }
                    KeyPress::Char('r') | KeyPress::Char('R') => {
                        crate::reset_system();
                    }
                    KeyPress::Escape | KeyPress::Char('q') | KeyPress::Char('Q') => {
                        return;
                    }
                    _ => {}
                }
            }
            delay_ms(10);
        }
    }
}

pub(crate) fn toggle_secure_boot_action() -> (&'static str, bool) {
    match auth::toggle_secure_boot() {
        Ok(
            auth::SecureBootState::SetupMode { requested: false }
            | auth::SecureBootState::UserMode { enforcing: false },
        ) => ("Secure Boot disabled", true),
        Ok(auth::SecureBootState::UserMode { enforcing: true }) => ("Secure Boot enabled", true),
        Ok(auth::SecureBootState::SetupMode { requested: true }) => {
            ("Secure Boot enabled; awaiting PK enrollment", true)
        }
        Err(_) => ("Failed to save Secure Boot preference", false),
    }
}

pub(crate) fn secure_boot_state_label(state: auth::SecureBootState) -> &'static str {
    match state {
        auth::SecureBootState::UserMode { enforcing: true } => "ACTIVE",
        auth::SecureBootState::SetupMode { requested: true } => "AWAITING PK",
        auth::SecureBootState::SetupMode { requested: false }
        | auth::SecureBootState::UserMode { enforcing: false } => "DISABLED",
    }
}

fn enroll_default_keys() -> Result<(), &'static str> {
    secure_boot::enroll_and_persist_default_keys().map_err(|_| "Failed to enroll keys")
}

pub(crate) fn enroll_custom_pk() -> Result<&'static str, &'static str> {
    use crate::efi::auth::key_files;

    match key_files::enroll_pk_from_file() {
        Ok(source) => match source {
            "NVMe" => Ok("Custom PK enrolled from NVMe ESP!"),
            "SATA" => Ok("Custom PK enrolled from SATA ESP!"),
            "SD" => Ok("Custom PK enrolled from SD card ESP!"),
            _ => Ok("Custom PK enrolled successfully!"),
        },
        Err(error) => Err(custom_pk_error(error)),
    }
}

pub(crate) fn custom_pk_error(error: auth::AuthError) -> &'static str {
    match error {
        auth::AuthError::NoSuitableKey => "No PK file found (place PK.cer in EFI\\keys\\)",
        auth::AuthError::CertificateParseError => "Invalid certificate format",
        auth::AuthError::PartialEnrollment => {
            "Enrollment only partly applied; check the key state above, then retry or clear keys"
        }
        _ => "Failed to enroll custom PK",
    }
}

pub(crate) fn import_dbx_update() -> Result<&'static str, &'static str> {
    use crate::efi::auth::dbx_update;

    match dbx_update::enroll_dbx_from_file() {
        Ok(result) => {
            log::info!(
                "dbx update imported: {} SHA-256 hashes, {} certificates from {}",
                result.sha256_count,
                result.x509_count,
                result.source
            );

            match result.source {
                "NVMe" => Ok("dbx update imported from NVMe ESP!"),
                "SATA" => Ok("dbx update imported from SATA ESP!"),
                "SD" => Ok("dbx update imported from SD card ESP!"),
                _ => Ok("dbx update imported successfully!"),
            }
        }
        Err(error) => Err(dbx_error(error)),
    }
}

pub(crate) fn clear_keys_error(error: auth::AuthError) -> &'static str {
    if error == auth::AuthError::PartialKeyClear {
        "Keys only partly cleared; repair variable storage, then retry Clear all keys. Secure Boot is off."
    } else {
        "Failed to clear keys; check variable storage and authentication history."
    }
}

pub(crate) fn dbx_error(error: auth::AuthError) -> &'static str {
    match error {
        auth::AuthError::NoSuitableKey if auth::is_setup_mode() => {
            "No dbx found; use dbxupdate.auth, dbx.bin or dbx.esl in EFI\\keys\\"
        }
        auth::AuthError::NoSuitableKey => {
            "No signed dbx found; use EFI\\keys\\dbxupdate.auth or dbx.auth"
        }
        auth::AuthError::InvalidTimestamp => {
            "dbx timestamp is invalid or not newer; obtain a newer update"
        }
        auth::AuthError::SignatureVerificationFailed => {
            "dbx rejected; verify the update is signed by an enrolled KEK or PK"
        }
        auth::AuthError::AccessDenied => {
            "Runtime refused dbx; check authentication history, policy or variable storage"
        }
        auth::AuthError::BufferTooSmall => {
            "Not enough variable storage for dbx; free space before retrying"
        }
        auth::AuthError::InputTooLarge => {
            "dbx input exceeds the supported file, certificate or variable size limit"
        }
        auth::AuthError::InvalidHeader => "Invalid dbx file format",
        _ => "Failed to import dbx update",
    }
}

fn confirm_action(fb_console: &mut Option<FramebufferConsole>, message: &str) -> bool {
    menu_common::confirm_dialog(fb_console, message, "Press Y to confirm, N to cancel")
}

struct View {
    selected: usize,
    setup_mode: bool,
    secure_boot_enabled: bool,
    key_counts: (usize, usize, usize, usize),
}

impl View {
    fn draw(&self, fb_console: &mut Option<FramebufferConsole>, status: Option<(&str, bool)>) {
        menu_common::clear_screen(fb_console);
        let cols = fb_console.as_ref().map(|c| c.cols()).unwrap_or(80) as usize;

        draw_header(fb_console, cols);

        let status_start_row = 4;
        draw_status(
            fb_console,
            status_start_row,
            self.setup_mode,
            self.key_counts,
        );

        let options_start_row = status_start_row + 8;
        draw_options(
            fb_console,
            options_start_row,
            self.selected,
            self.setup_mode,
            self.secure_boot_enabled,
        );

        let help_row = options_start_row + MENU_OPTIONS.len() + 2;
        draw_help(fb_console, help_row, cols);

        if let Some((msg, is_success)) = status {
            draw_status_message(fb_console, help_row + 2, msg, is_success);
        }
    }
}

fn draw_header(fb_console: &mut Option<FramebufferConsole>, cols: usize) {
    menu_common::draw_header(MENU_TITLE, fb_console, cols);
}

fn draw_status(
    fb_console: &mut Option<FramebufferConsole>,
    start_row: usize,
    setup_mode: bool,
    (pk_count, kek_count, db_count, dbx_count): (usize, usize, usize, usize),
) {
    let state = auth::secure_boot_state();
    let mode_str = if setup_mode {
        "Setup Mode"
    } else {
        "User Mode"
    };
    let sb_str = secure_boot_state_label(state);

    let mode_color = if setup_mode {
        Color::new(255, 255, 0)
    } else {
        Color::new(0, 255, 0)
    };

    let sb_color = match state {
        auth::SecureBootState::UserMode { enforcing: true } => Color::new(0, 255, 0),
        auth::SecureBootState::SetupMode { requested: true } => Color::new(255, 190, 0),
        auth::SecureBootState::SetupMode { requested: false }
        | auth::SecureBootState::UserMode { enforcing: false } => Color::new(255, 100, 100),
    };

    let _ = write!(SerialWriter, "\x1b[{};1H", start_row + 1);
    serial_driver::write_str("\x1b[1m  Current Status:\x1b[0m\r\n\r\n");

    serial_driver::write_str("    Mode:        ");
    if setup_mode {
        serial_driver::write_str("\x1b[33m");
    } else {
        serial_driver::write_str("\x1b[32m");
    }
    serial_driver::write_str(mode_str);
    serial_driver::write_str("\x1b[0m\r\n");

    serial_driver::write_str("    Secure Boot: ");
    match state {
        auth::SecureBootState::UserMode { enforcing: true } => {
            serial_driver::write_str("\x1b[32m");
        }
        auth::SecureBootState::SetupMode { requested: true } => {
            serial_driver::write_str("\x1b[33m");
        }
        auth::SecureBootState::SetupMode { requested: false }
        | auth::SecureBootState::UserMode { enforcing: false } => {
            serial_driver::write_str("\x1b[31m");
        }
    }
    serial_driver::write_str(sb_str);
    serial_driver::write_str("\x1b[0m\r\n\r\n");

    let _ = write!(
        SerialWriter,
        "    Enrolled Keys: PK={}, KEK={}, db={}, dbx={}\r\n",
        pk_count, kek_count, db_count, dbx_count
    );

    if let Some(console) = fb_console {
        console.set_position(2, start_row as u32);
        console.set_fg_color(Color::new(255, 255, 255));
        let _ = console.write_str("Current Status:");

        console.set_position(4, (start_row + 2) as u32);
        console.reset_colors();
        let _ = console.write_str("Mode:        ");
        console.set_fg_color(mode_color);
        let _ = console.write_str(mode_str);

        console.set_position(4, (start_row + 3) as u32);
        console.reset_colors();
        let _ = console.write_str("Secure Boot: ");
        console.set_fg_color(sb_color);
        let _ = console.write_str(sb_str);

        console.set_position(4, (start_row + 5) as u32);
        console.reset_colors();
        let mut key_info: String<64> = String::new();
        let _ = write!(
            key_info,
            "Enrolled Keys: PK={}, KEK={}, db={}, dbx={}",
            pk_count, kek_count, db_count, dbx_count
        );
        let _ = console.write_str(&key_info);
    }
}

fn draw_options(
    fb_console: &mut Option<FramebufferConsole>,
    start_row: usize,
    selected: usize,
    setup_mode: bool,
    secure_boot_enabled: bool,
) {
    let _ = write!(SerialWriter, "\x1b[{};1H", start_row + 1);
    serial_driver::write_str("\x1b[1m  Actions:\x1b[0m\r\n\r\n");

    for (i, option) in MENU_OPTIONS.iter().enumerate() {
        let is_selected = i == selected;
        let is_enabled = option.is_enabled(setup_mode);
        let label = option.label(secure_boot_enabled, setup_mode);

        if is_selected {
            serial_driver::write_str("\x1b[7m");
        }
        if !is_enabled {
            serial_driver::write_str("\x1b[90m");
        }

        let marker = if is_selected { " > " } else { "   " };
        let _ = write!(SerialWriter, "  {} {}", marker, label);

        serial_driver::write_str("\x1b[0m");
        serial_driver::write_str("\x1b[K\r\n");

        if let Some(console) = fb_console {
            let row = (start_row + 2 + i) as u32;
            console.set_position(2, row);

            if is_selected {
                console.set_colors(HIGHLIGHT_FG, HIGHLIGHT_BG);
            } else if !is_enabled {
                console.set_fg_color(Color::new(128, 128, 128));
            } else {
                console.set_colors(DEFAULT_FG, DEFAULT_BG);
            }

            let _ = write!(console, " {} {} ", marker, label);

            let (col, _) = console.position();
            let cols = console.cols();
            for _ in col..cols.saturating_sub(2) {
                let _ = console.write_str(" ");
            }

            console.reset_colors();
        }
    }
}

fn draw_help(fb_console: &mut Option<FramebufferConsole>, row: usize, cols: usize) {
    menu_common::draw_help(
        row,
        "Up/Down: Navigate | Enter: Select | S: Secure | F: Firmware | R: Reset | Esc/Q: Back",
        fb_console,
        cols,
    );
}

fn draw_status_message(
    fb_console: &mut Option<FramebufferConsole>,
    row: usize,
    message: &str,
    is_success: bool,
) {
    menu_common::draw_status_message(row, message, is_success, fb_console);
}
