//! Firmware services for the shared setup UI in `crabefi-ui`.
//!
//! The screens are portable; this module supplies firmware input, time,
//! Secure Boot actions and platform settings, and runs the screens to
//! completion. Reset outcomes restart the machine here.
use crate::FramebufferConfig;
#[cfg(feature = "secure-boot")]
use alloc::boxed::Box;
#[cfg(feature = "secure-boot")]
use alloc::vec::Vec;
#[cfg(feature = "secure-boot")]
use core::any::Any;
use core::sync::atomic::{AtomicU8, Ordering};
use core::task::{Context, Poll};
use crabefi_ui::screens::{self as shared, layout::TextSize};
use crabefi_ui::{Backend, DamageTracker, Outcome, Surface};

pub use shared::{NavItem, ScreenNav, supports_framebuffer};

#[cfg(feature = "secure-boot")]
mod security_backend;

#[cfg(feature = "secure-boot")]
pub mod secure_boot {
    /// The Security page, for menus outside the shared Boot page.
    pub fn show(fb: &crate::FramebufferConfig) -> super::ScreenNav {
        let surface = super::surface(fb);
        super::finish(embassy_futures::block_on(super::shared::secure_boot::show(
            &surface,
        )))
    }
}

/// The F8 text size outlives each page's surface.
static TEXT_SIZE: AtomicU8 = AtomicU8::new(0);

/// Page-allocated RAM backbuffer with tile-based damage flushing to VRAM.
struct ShadowBuffer {
    front: FramebufferConfig,
    shadow: FramebufferConfig,
    pages: u64,
    damage: DamageTracker,
}

impl ShadowBuffer {
    fn try_new(front: FramebufferConfig) -> Option<Self> {
        use crate::efi::allocator::{MemoryType, PAGE_SIZE, Placement, allocate_pages_in_range};
        let bytes = DamageTracker::shadow_byte_size(&front);
        if bytes == 0 {
            return None;
        }
        let damage = DamageTracker::try_new(front.width, front.height)?;
        let page_size = usize::try_from(PAGE_SIZE).ok()?;
        let pages = bytes.div_ceil(page_size) as u64;
        let addr = allocate_pages_in_range(
            MemoryType::LoaderData,
            pages,
            PAGE_SIZE..=u64::MAX,
            PAGE_SIZE,
            Placement::Highest,
        )
        .ok()?;
        // SAFETY: `allocate_pages_in_range` succeeded and returned a non-null
        // `pages * PAGE_SIZE >= bytes` writable region at `addr`. Zero through
        // a raw pointer before exposing the buffer so even an unpainted drop
        // never reads uninitialized bytes.
        unsafe {
            core::ptr::write_bytes(
                core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(addr).ok()?),
                0,
                bytes,
            );
        }
        let shadow = DamageTracker::packed_shadow_config(&front, addr);
        Some(Self {
            front,
            shadow,
            pages,
            damage,
        })
    }

    fn present(&mut self) {
        // SAFETY: `shadow` is our page-allocated RAM buffer and `front` is the
        // identity-mapped hardware framebuffer of identical dimensions/format.
        unsafe {
            self.damage.flush(&self.shadow, &self.front);
        }
    }

    fn invalidate(&mut self) {
        self.damage.invalidate();
    }
}

impl Drop for ShadowBuffer {
    fn drop(&mut self) {
        let _ = crate::efi::allocator::free_pages(self.shadow.physical_address, self.pages);
    }
}

struct FirmwareBackend {
    entries_revision: u32,
    shadow: Option<ShadowBuffer>,
    #[cfg(feature = "fb-log")]
    _fb_log_guard: crate::fb_log::SuspendGuard,
}
impl FirmwareBackend {
    fn new(shadow: Option<ShadowBuffer>) -> Self {
        Self {
            entries_revision: crate::drivers::usb::storage_revision(),
            shadow,
            #[cfg(feature = "fb-log")]
            _fb_log_guard: crate::fb_log::suspend(),
        }
    }
}
impl Backend for FirmwareBackend {
    fn poll_pointer(&mut self) -> (i32, i32) {
        crate::drivers::mouse_cursor::poll();
        crate::drivers::mouse_cursor::position()
    }
    fn read_key(&mut self) -> Option<crabefi_ui::KeyPress> {
        crate::menu_common::read_key()
    }
    fn now_ms(&self) -> u64 {
        u64::try_from(
            u128::from(crate::time::read_counter()) * 1000
                / u128::from(crate::time::counter_frequency().max(1)),
        )
        .unwrap_or(u64::MAX)
    }
    fn poll_frame(&mut self, _: &mut Context<'_>) -> Poll<()> {
        crate::exec::poll_background();
        crate::time::delay_ms(8);
        Poll::Ready(())
    }
    fn present(&mut self) {
        if let Some(shadow) = &mut self.shadow {
            shadow.present();
        }
    }
    fn invalidate_damage(&mut self) {
        if let Some(shadow) = &mut self.shadow {
            shadow.invalidate();
        }
    }
    fn boot_entries_stale(&self) -> bool {
        self.entries_revision != crate::drivers::usb::storage_revision()
    }

    fn text_size(&self) -> TextSize {
        match TEXT_SIZE.load(Ordering::Relaxed) {
            1 => TextSize::Large,
            2 => TextSize::Compact,
            _ => TextSize::Auto,
        }
    }
    fn set_text_size(&mut self, size: TextSize) {
        let value = match size {
            TextSize::Auto => 0,
            TextSize::Large => 1,
            TextSize::Compact => 2,
        };
        TEXT_SIZE.store(value, Ordering::Relaxed);
    }
    fn firmware_page(&mut self) -> Option<crabefi_ui::FirmwarePage> {
        let hooks = crate::handoff::callbacks().hooks?;
        hooks.firmware_settings_available().then(|| {
            crabefi_ui::FirmwarePage::Platform(alloc::boxed::Box::new(move || {
                hooks.show_graphical_firmware_settings()
            }))
        })
    }
    #[cfg(feature = "secure-boot")]
    fn security_state(&self) -> crabefi_ui::SecurityState {
        let state = crate::efi::auth::secure_boot_state();
        let keys = crate::efi::auth::enrollment::get_enrollment_status();
        crabefi_ui::SecurityState {
            requested: state.is_requested(),
            setup_mode: state.is_setup_mode(),
            enforcing: state.is_enforcing(),
            keys: crabefi_ui::KeyCounts {
                pk: keys.pk_count,
                kek: keys.kek_count,
                db: keys.db_count,
                dbx: keys.dbx_count,
            },
            has_stored_keys: crate::efi::auth::boot::has_stored_keys(),
            keys_incomplete: !crate::efi::auth::boot::key_inventory_complete(),
        }
    }
    #[cfg(feature = "secure-boot")]
    fn security_action(&mut self, action: crabefi_ui::SecurityAction) -> (&'static str, bool) {
        use crate::efi::auth;
        use crabefi_ui::SecurityAction;
        match action {
            SecurityAction::Toggle => crate::secure_boot_menu::toggle_secure_boot_action(),
            SecurityAction::EnrollDefaults if !auth::is_setup_mode() => {
                ("Keys already enrolled", false)
            }
            SecurityAction::EnrollDefaults => match auth::boot::enroll_and_persist_default_keys() {
                Ok(_) => ("Default keys enrolled.", true),
                Err(_) => ("Failed to enroll keys; check variable storage.", false),
            },
            SecurityAction::ClearKeys => match auth::boot::clear_all_keys() {
                Ok(_) => ("All keys cleared; Setup Mode restored.", true),
                Err(error) => (crate::secure_boot_menu::clear_keys_error(error), false),
            },
            _ => ("Use the reviewed import", false),
        }
    }
    #[cfg(feature = "secure-boot")]
    fn prepare_import(
        &mut self,
        action: crabefi_ui::SecurityAction,
    ) -> Result<crabefi_ui::ImportReview, &'static str> {
        security_backend::prepare(action)
    }
    #[cfg(feature = "secure-boot")]
    fn commit_import(&mut self, payload: Box<dyn Any>) -> Result<&'static str, &'static str> {
        security_backend::commit(payload)
    }
    #[cfg(feature = "secure-boot")]
    fn enrolled_keys(&self) -> Vec<shared::dialog::ReviewSection> {
        security_backend::enrolled_key_sections()
    }
}

pub(crate) fn surface(fb: &FramebufferConfig) -> Surface {
    let shadow = ShadowBuffer::try_new(*fb);
    let draw_fb = shadow.as_ref().map_or(*fb, |s| s.shadow);
    let surface = Surface::new(draw_fb, FirmwareBackend::new(shadow));
    surface.set_pointer(crate::drivers::mouse_cursor::position());
    surface
}

/// A page's result; a confirmed restart resets here.
#[cfg(any(feature = "secure-boot", feature = "cfr"))]
pub(crate) fn finish(result: ScreenNav) -> ScreenNav {
    if matches!(result, ScreenNav::Reset) {
        crate::reset_system();
    }
    result
}

/// Show the graphical boot menu; returns the selected entry index. Boot
/// [`BootMenu::entry_for_boot`](crabefi_ui::BootMenu::entry_for_boot) for
/// that index so a one-shot command-line edit made in the menu applies to
/// this boot attempt.
pub fn show_graphical_menu(menu: &mut crate::menu::BootMenu) -> Option<usize> {
    match show_graphical_menu_action(menu) {
        crate::menu::MenuAction::Selected(index) => Some(index),
        crate::menu::MenuAction::Refresh { .. } | crate::menu::MenuAction::Exit => None,
    }
}

pub(crate) fn show_graphical_menu_action(
    menu: &mut crate::menu::BootMenu,
) -> crate::menu::MenuAction {
    menu.clear_edited_cmdline();
    let Some(fb) = crate::handoff::framebuffer() else {
        return crate::menu::MenuAction::Exit;
    };
    if !supports_framebuffer(&fb) {
        return crate::menu::show_menu_for_mode::<false>(menu);
    }
    let surface = surface(&fb);
    match embassy_futures::block_on(shared::show_graphical_menu(&surface, &mut menu.menu)) {
        Outcome::Boot(index) => crate::menu::MenuAction::Selected(index),
        Outcome::Refresh => crate::menu::MenuAction::Refresh {
            interacted: surface.interacted(),
        },
        Outcome::Reset => crate::reset_system(),
        Outcome::Exit => crate::menu::MenuAction::Exit,
    }
}

/// Show the no-media screen until the user leaves or the entry list changes.
pub(crate) fn show_no_media_screen() -> crate::menu::MenuAction {
    use crate::menu::MenuAction;
    let Some(fb) = crate::handoff::framebuffer() else {
        return MenuAction::Exit;
    };
    if !supports_framebuffer(&fb) {
        return no_media_text(&fb);
    }
    let surface = surface(&fb);
    match embassy_futures::block_on(shared::show_no_media_screen(&surface)) {
        Outcome::Reset => crate::reset_system(),
        Outcome::Refresh => MenuAction::Refresh {
            interacted: surface.interacted(),
        },
        Outcome::Boot(_) | Outcome::Exit => MenuAction::Exit,
    }
}

fn no_media_text(fb: &FramebufferConfig) -> crate::menu::MenuAction {
    use crate::menu::MenuAction;
    use crate::menu_common::{self, KeyPress};
    let mut console = Some(crate::framebuffer_console::FramebufferConsole::new(fb));
    let mut redraw = true;
    let storage_revision = crate::drivers::usb::storage_revision();
    let mut interacted = false;
    loop {
        crate::exec::poll_background();
        if redraw {
            menu_common::clear_screen(&mut console);
            menu_common::draw_header("No bootable media", &mut console, 80);
            menu_common::draw_help(
                5,
                if cfg!(feature = "secure-boot") {
                    "R Restart   F Settings   S Security   Esc Halt"
                } else {
                    "R Restart   F Settings   Esc Halt"
                },
                &mut console,
                80,
            );
            redraw = false;
        }
        let key = menu_common::read_key();
        interacted |= key.is_some();
        if storage_revision != crate::drivers::usb::storage_revision() {
            return MenuAction::Refresh { interacted };
        }
        match key {
            Some(KeyPress::Escape) => return MenuAction::Exit,
            Some(KeyPress::Char('r' | 'R')) => crate::reset_system(),
            #[cfg(feature = "secure-boot")]
            Some(KeyPress::Char('s' | 'S')) => {
                crate::secure_boot_menu::show_secure_boot_menu();
                redraw = true;
            }
            Some(KeyPress::Char('f' | 'F')) => {
                if let Some(hooks) = crate::handoff::callbacks().hooks {
                    hooks.show_firmware_settings();
                }
                redraw = true;
            }
            _ => {}
        }
        crate::time::delay_ms(10);
    }
}
