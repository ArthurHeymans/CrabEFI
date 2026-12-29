use spin::Mutex;

const DEFAULT_ACCELERATION_THRESHOLD: u32 = 16;

const DEFAULT_SPEED: u32 = 0x299;

const BASE_SPEED: u32 = 256;

struct CursorState {
    initialized: bool,
    abs_x: i32,
    abs_y: i32,
    screen_w: u32,
    screen_h: u32,
    acceleration: u32,
    speed: u32,
    buttons: u32,
    prev_buttons: u32,
    click_pending: u32,
    scroll: i32,
}

impl CursorState {
    const fn new() -> Self {
        Self {
            initialized: false,
            abs_x: 0,
            abs_y: 0,
            screen_w: 0,
            screen_h: 0,
            acceleration: DEFAULT_ACCELERATION_THRESHOLD,
            speed: DEFAULT_SPEED,
            buttons: 0,
            prev_buttons: 0,
            click_pending: 0,
            scroll: 0,
        }
    }
}

static CURSOR: Mutex<CursorState> = Mutex::new(CursorState::new());

pub fn init(screen_width: u32, screen_height: u32) {
    let mut cursor = CURSOR.lock();
    cursor.screen_w = screen_width;
    cursor.screen_h = screen_height;
    cursor.abs_x = screen_width as i32 / 2;
    cursor.abs_y = screen_height as i32 / 2;
    cursor.initialized = true;

    #[cfg(target_arch = "x86_64")]
    super::mouse::init();

    log::info!(
        "Mouse cursor initialized ({}x{}, start at {}, {})",
        screen_width,
        screen_height,
        cursor.abs_x,
        cursor.abs_y
    );
}

pub fn poll() {
    if !CURSOR.lock().initialized {
        return;
    }
    super::pointer::poll();
    let super::pointer::PointerReport {
        dx: total_dx,
        dy: total_dy,
        dz: total_dz,
        buttons: combined_buttons,
        absolute,
    } = super::pointer::take();
    let mut cursor = CURSOR.lock();

    if absolute.is_none()
        && total_dx == 0
        && total_dy == 0
        && total_dz == 0
        && combined_buttons == cursor.buttons
    {
        return;
    }

    let distance_sq =
        u64::from(total_dx.unsigned_abs()).pow(2) + u64::from(total_dy.unsigned_abs()).pow(2);
    let threshold_sq = u64::from(cursor.acceleration).pow(2);
    let multiplier = if distance_sq > threshold_sq {
        cursor.speed
    } else {
        BASE_SPEED
    };

    if let Some((x, y)) = absolute {
        cursor.abs_x = absolute_pixel(x, cursor.screen_w);
        cursor.abs_y = absolute_pixel(y, cursor.screen_h);
    } else {
        cursor.abs_x = relative_pixel(cursor.abs_x, total_dx, multiplier, cursor.screen_w);
        cursor.abs_y = relative_pixel(cursor.abs_y, total_dy, multiplier, cursor.screen_h);
    }

    let rising = combined_buttons & !cursor.prev_buttons;
    cursor.click_pending |= rising;
    cursor.prev_buttons = combined_buttons;
    cursor.buttons = combined_buttons;
    cursor.scroll = cursor.scroll.saturating_add(total_dz);
}

fn relative_pixel(position: i32, delta: i32, multiplier: u32, extent: u32) -> i32 {
    let scaled = i64::from(delta) * i64::from(multiplier) / i64::from(BASE_SPEED);
    (i64::from(position) + scaled).clamp(0, i64::from(extent.saturating_sub(1))) as i32
}

pub(crate) fn absolute_pixel(value: u16, extent: u32) -> i32 {
    ((u64::from(value) * u64::from(extent.saturating_sub(1)) + u64::from(u16::MAX / 2))
        / u64::from(u16::MAX)) as i32
}

pub fn position() -> (i32, i32) {
    let cursor = CURSOR.lock();
    (cursor.abs_x, cursor.abs_y)
}

pub fn get_scroll() -> i32 {
    let mut cursor = CURSOR.lock();
    let dz = cursor.scroll;
    cursor.scroll = 0;
    dz
}

/// Bit 0=left, 1=right, 2=middle, 3=btn4, 4=btn5.
pub fn buttons() -> u32 {
    CURSOR.lock().buttons
}

pub fn left_clicked() -> bool {
    let mut cursor = CURSOR.lock();
    let clicked = (cursor.click_pending & 1) != 0;
    cursor.click_pending &= !1;
    clicked
}

pub fn is_initialized() -> bool {
    CURSOR.lock().initialized
}

pub fn set_speed(speed: u32) {
    CURSOR.lock().speed = speed;
}

pub fn set_position(x: i32, y: i32) {
    let mut cursor = CURSOR.lock();
    cursor.abs_x = x.clamp(0, cursor.screen_w as i32 - 1);
    cursor.abs_y = y.clamp(0, cursor.screen_h as i32 - 1);
}

pub fn screen_size() -> (u32, u32) {
    let cursor = CURSOR.lock();
    (cursor.screen_w, cursor.screen_h)
}

#[cfg(test)]
mod absolute_tests {
    use super::{absolute_pixel, relative_pixel};

    #[test]
    fn full_width_relative_reports_cannot_overflow_cursor_scaling() {
        assert_eq!(relative_pixel(10, i32::MAX, u32::MAX, 1920), 1919);
        assert_eq!(relative_pixel(10, i32::MIN, u32::MAX, 1920), 0);
        assert_eq!(relative_pixel(10, 4, 512, 1920), 18);
    }

    #[test]
    fn absolute_coordinates_map_edges_and_center_without_acceleration() {
        for extent in [1, 640, 768, 800, 1024, 1280, 1365, 1920, 3840] {
            assert_eq!(absolute_pixel(0, extent), 0);
            assert_eq!(absolute_pixel(u16::MAX, extent), extent as i32 - 1);
            assert_eq!(absolute_pixel(32768, extent), extent as i32 / 2);
        }
        assert_eq!(absolute_pixel(u16::MAX, 0), 0);
    }
}
