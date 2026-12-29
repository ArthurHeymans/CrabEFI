pub const MAX_TRACKED_COMMANDS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingCommand {
    pub cid: u16,
    pub timed_out: bool,
}

#[derive(Debug)]
pub struct QueueState {
    pub depth: u16,
    pub sq_head: u16,
    pub sq_tail: u16,
    pub cq_head: u16,
    pub cq_phase: bool,
    next_cid: u16,
    pending: [Option<PendingCommand>; MAX_TRACKED_COMMANDS],
}

impl QueueState {
    pub const fn new(depth: u16) -> Self {
        Self {
            depth,
            sq_head: 0,
            sq_tail: 0,
            cq_head: 0,
            cq_phase: true,
            next_cid: 0,
            pending: [None; MAX_TRACKED_COMMANDS],
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending.iter().flatten().count()
    }

    pub fn pending(&self) -> impl Iterator<Item = PendingCommand> + '_ {
        self.pending.iter().flatten().copied()
    }

    pub fn reserve(&mut self) -> Option<(u16, u16)> {
        if self.depth < 2
            || self.depth as usize > MAX_TRACKED_COMMANDS
            || self.pending_count() >= self.depth as usize - 1
            || advance_index(self.sq_tail, self.depth) == self.sq_head
        {
            return None;
        }
        let cid = (0..=u16::MAX).find_map(|_| {
            let candidate = self.next_cid;
            self.next_cid = self.next_cid.wrapping_add(1);
            (!self
                .pending
                .iter()
                .flatten()
                .any(|entry| entry.cid == candidate))
            .then_some(candidate)
        })?;
        let pending = self.pending.iter_mut().find(|entry| entry.is_none())?;
        *pending = Some(PendingCommand {
            cid,
            timed_out: false,
        });
        let slot = self.sq_tail;
        self.sq_tail = advance_index(self.sq_tail, self.depth);
        Some((cid, slot))
    }

    pub fn mark_timed_out(&mut self, cid: u16) -> bool {
        if let Some(entry) = self
            .pending
            .iter_mut()
            .flatten()
            .find(|entry| entry.cid == cid)
        {
            entry.timed_out = true;
            true
        } else {
            false
        }
    }

    pub fn accepts_completion(&self, cid: u16, sq_head: u16) -> bool {
        sq_head < self.depth
            && self
                .pending
                .iter()
                .flatten()
                .any(|pending| pending.cid == cid)
    }

    pub fn retire(&mut self, cid: u16, sq_head: u16) -> Option<PendingCommand> {
        if !self.accepts_completion(cid, sq_head) {
            return None;
        }
        self.sq_head = sq_head;
        let entry = self
            .pending
            .iter_mut()
            .find(|entry| entry.is_some_and(|pending| pending.cid == cid))?;
        entry.take()
    }

    pub fn advance_cq(&mut self) {
        self.cq_head = advance_index(self.cq_head, self.depth);
        if self.cq_head == 0 {
            self.cq_phase = !self.cq_phase;
        }
    }
}

pub const fn supports_4k_page(mps_min: u8, mps_max: u8) -> bool {
    mps_min == 0 && mps_min <= mps_max
}

pub const fn effective_queue_depth(driver_limit: u16, mqes_zero_based: u16) -> u16 {
    let controller_limit = mqes_zero_based.saturating_add(1);
    let limit = if driver_limit < controller_limit {
        driver_limit
    } else {
        controller_limit
    };
    if limit < MAX_TRACKED_COMMANDS as u16 {
        limit
    } else {
        MAX_TRACKED_COMMANDS as u16
    }
}

pub const fn advance_index(index: u16, depth: u16) -> u16 {
    if index + 1 == depth { 0 } else { index + 1 }
}

pub const fn decode_lba_size(flbas: u8, nlbaf: u8, formats: &[u32; 16]) -> Option<u32> {
    let index = (flbas & 0x0f) as usize;
    // This IdentifyNamespace representation contains only LBAF 0..15. Reject
    // the NVMe 2.x upper format-index bits rather than aliasing formats 16..63.
    if index > nlbaf as usize || index >= formats.len() || flbas & 0x70 != 0 {
        return None;
    }
    let format = formats[index];
    let metadata_size = format as u16;
    let exponent = (format >> 16) & 0xff;
    if metadata_size != 0 || exponent < 9 || exponent > 31 {
        return None;
    }
    1u32.checked_shl(exponent)
}

pub const fn max_prp_transfer(page_size: usize) -> Option<usize> {
    page_size.checked_mul(1 + page_size / 8)
}

/// Decode Identify Controller `MDTS` into a maximum data transfer size in bytes.
///
/// `MDTS == 0` indicates no controller-imposed limit (`None`). Otherwise the
/// limit is `2^mdts * min_page_size` (NVMe Base Spec §5.15.2.2), saturated to
/// `usize::MAX` if the product overflows `usize`.
pub const fn max_data_transfer_bytes(mdts: u8, min_page_size: usize) -> Option<usize> {
    if mdts == 0 || min_page_size == 0 {
        return None;
    }
    let Some(multiplier) = 1usize.checked_shl(mdts as u32) else {
        return Some(usize::MAX);
    };
    Some(min_page_size.saturating_mul(multiplier))
}

pub const fn sectors_per_chunk(block_size: usize, staging_len: usize) -> Option<u32> {
    if block_size == 0 || staging_len < block_size {
        return None;
    }
    let sectors = staging_len / block_size;
    Some(if sectors > 65536 {
        65536
    } else {
        sectors as u32
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrpPointers {
    pub prp1: u64,
    pub prp2: u64,
    pub list_entries: usize,
}

pub fn build_prps(
    data_address: u64,
    transfer_len: usize,
    page_size: usize,
    prp_list_address: u64,
    prp_list: &mut [u64],
) -> Option<PrpPointers> {
    if transfer_len == 0
        || page_size == 0
        || !page_size.is_power_of_two()
        || !data_address.is_multiple_of(page_size as u64)
        || !prp_list_address.is_multiple_of(page_size as u64)
    {
        return None;
    }
    prp_list.fill(0);
    let pages = transfer_len.checked_add(page_size - 1)? / page_size;
    if pages == 1 {
        return Some(PrpPointers {
            prp1: data_address,
            prp2: 0,
            list_entries: 0,
        });
    }
    let second = data_address.checked_add(page_size as u64)?;
    if pages == 2 {
        return Some(PrpPointers {
            prp1: data_address,
            prp2: second,
            list_entries: 0,
        });
    }
    let entries = pages - 1;
    if entries > prp_list.len() {
        return None;
    }
    for (index, entry) in prp_list[..entries].iter_mut().enumerate() {
        let offset = index.checked_mul(page_size)?;
        *entry = second.checked_add(offset as u64)?;
    }
    Some(PrpPointers {
        prp1: data_address,
        prp2: prp_list_address,
        list_entries: entries,
    })
}

pub const fn cap_timeout_ms(cap_to: u64) -> u64 {
    if cap_to == 0 { 500 } else { cap_to * 500 }
}

pub const fn ready_timeout_ms(cap_to: u64, crto: Option<u64>) -> u64 {
    let cap = cap_timeout_ms(cap_to);
    match crto {
        Some(units) if units != 0 && units.saturating_mul(500) > cap => units.saturating_mul(500),
        _ => cap,
    }
}

/// CDW10 of Security Send and Security Receive: the Security Protocol in bits
/// 31:24 and the SP Specific field in bits 23:8. Bits 7:0 (NVMe Security
/// Specific Field) stay zero.
pub const fn security_cdw10(protocol_id: u8, sp_specific: u16) -> u32 {
    ((protocol_id as u32) << 24) | ((sp_specific as u32) << 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_wrap_phase_timeout_and_collision_safety() {
        let mut queue = QueueState::new(4);
        let (late, _) = queue.reserve().expect("test fixture should be valid");
        let (requested, _) = queue.reserve().expect("test fixture should be valid");
        let (other, _) = queue.reserve().expect("test fixture should be valid");
        assert!(queue.reserve().is_none());
        assert!(queue.mark_timed_out(late));
        let original_head = queue.sq_head;
        assert!(!queue.accepts_completion(u16::MAX, 1));
        assert!(!queue.accepts_completion(late, queue.depth));
        assert!(queue.retire(u16::MAX, 1).is_none());
        assert!(queue.retire(late, queue.depth).is_none());
        assert_eq!(queue.sq_head, original_head);

        let completions = [(late, 1), (requested, 2), (other, 3)];
        let mut found_requested = false;
        for (cid, sq_head) in completions {
            let retired = queue
                .retire(cid, sq_head)
                .expect("test fixture should be valid");
            found_requested |= retired.cid == requested;
            queue.advance_cq();
        }
        assert!(found_requested);
        assert_eq!(queue.pending_count(), 0);
        assert_eq!((queue.cq_head, queue.cq_phase), (3, true));
        queue.advance_cq();
        assert_eq!((queue.cq_head, queue.cq_phase), (0, false));
    }

    #[test]
    fn prps_cover_4_to_16k_and_reject_overflow() {
        let mut list = [0u64; 512];
        let base = 0x1000_0000;
        let list_base = 0x2000_0000;
        assert_eq!(
            build_prps(base, 4096, 4096, list_base, &mut list)
                .expect("test fixture should be valid"),
            PrpPointers {
                prp1: base,
                prp2: 0,
                list_entries: 0
            }
        );
        assert_eq!(
            build_prps(base, 8192, 4096, list_base, &mut list)
                .expect("test fixture should be valid")
                .prp2,
            base + 4096
        );
        let twelve = build_prps(base, 12288, 4096, list_base, &mut list)
            .expect("test fixture should be valid");
        assert_eq!(
            (twelve.prp2, twelve.list_entries, list[0], list[1]),
            (list_base, 2, base + 4096, base + 8192)
        );
        let sixteen = build_prps(base, 16384, 4096, list_base, &mut list)
            .expect("test fixture should be valid");
        assert_eq!((sixteen.list_entries, list[2]), (3, base + 12288));
        assert!(build_prps(u64::MAX - 4095, 8192, 4096, list_base, &mut list).is_none());
        assert!(build_prps(base, 12288, 4096, list_base, &mut list[..1]).is_none());
        assert_eq!(sectors_per_chunk(8192, 8192), Some(1));
    }

    #[test]
    fn mdts_decoding_handles_zero_small_and_huge_exponents() {
        assert_eq!(max_data_transfer_bytes(0, 4096), None);
        assert_eq!(max_data_transfer_bytes(1, 0), None);
        assert_eq!(max_data_transfer_bytes(1, 4096), Some(8192));
        assert_eq!(max_data_transfer_bytes(5, 4096), Some(131072));
        // On 64-bit targets, 4096usize.checked_shl(52) would yield Some(0).
        // Huge MDTS values must saturate rather than wrap or zero out.
        assert_eq!(max_data_transfer_bytes(52, 4096), Some(usize::MAX));
        assert_eq!(max_data_transfer_bytes(255, 4096), Some(usize::MAX));
    }
}
