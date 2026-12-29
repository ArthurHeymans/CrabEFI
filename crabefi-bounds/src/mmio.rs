pub fn checked_access(
    region_base: u64,
    region_size: usize,
    offset: u64,
    width: usize,
    alignment: usize,
) -> Option<usize> {
    if width == 0 || alignment == 0 || !alignment.is_power_of_two() {
        return None;
    }
    let Ok(offset) = usize::try_from(offset) else {
        return None;
    };
    let address = region_base.checked_add(offset as u64)?;
    if !address.is_multiple_of(alignment as u64) {
        return None;
    }
    match offset.checked_add(width) {
        Some(end) if end <= region_size => Some(offset),
        _ => None,
    }
}

pub fn checked_region(base: u64, size: usize) -> Option<u64> {
    if base == 0 || size == 0 {
        return None;
    }
    base.checked_add(size as u64)
}
