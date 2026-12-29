pub fn checked_absolute_lba(
    start_lba: u64,
    lba: u64,
    num_blocks: u64,
    total_blocks: u64,
) -> Option<u64> {
    let end_lba = lba.checked_add(num_blocks)?;
    if end_lba > total_blocks {
        return None;
    }
    let absolute = start_lba.checked_add(lba)?;
    if num_blocks > 0 {
        absolute.checked_add(num_blocks - 1)?;
    }
    Some(absolute)
}
