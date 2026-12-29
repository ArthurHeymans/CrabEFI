pub const ATA_CMD_READ_DMA: u8 = 0xc8;

pub const ATA_CMD_READ_DMA_EXT: u8 = 0x25;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureKind {
    Sata,
    Satapi,
    Semb,
    PortMultiplier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtaAddressing {
    Lba28,
    Lba48,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtaGeometry {
    pub addressing: AtaAddressing,
    pub sector_count: u64,
    pub sector_size: u32,
}

pub const fn classify_signature(signature: u32) -> Option<SignatureKind> {
    match signature {
        0x0000_0101 => Some(SignatureKind::Sata),
        0xeb14_0101 => Some(SignatureKind::Satapi),
        0xc33c_0101 => Some(SignatureKind::Semb),
        0x9669_0101 => Some(SignatureKind::PortMultiplier),
        _ => None,
    }
}

pub fn identify_geometry(words: &[u16; 256]) -> Option<AtaGeometry> {
    // ATA word 49 bit 9: LBA supported.
    if words[49] & (1 << 9) == 0 {
        return None;
    }
    let lba28 = u64::from(words[60]) | (u64::from(words[61]) << 16);
    if lba28 == 0 {
        return None;
    }
    // Linux ata_id_has_lba48(): validity bits 15:14 must be 01 and bit 10 set.
    let word83 = words[83];
    let lba48_supported = word83 & 0xc000 == 0x4000 && word83 & (1 << 10) != 0;
    let lba48 = u64::from(words[100])
        | (u64::from(words[101]) << 16)
        | (u64::from(words[102]) << 32)
        | (u64::from(words[103]) << 48);
    let (addressing, sector_count) = if lba48_supported && lba48 != 0 {
        (AtaAddressing::Lba48, lba48)
    } else {
        (AtaAddressing::Lba28, lba28.min(1 << 28))
    };

    // Word 106 is valid only when bits 15:14 are 01. Bit 12 then selects the
    // words 117-118 logical-sector word count.
    let word106 = words[106];
    let sector_size = if word106 & 0xd000 == 0x5000 {
        let words_per_sector = u32::from(words[117]) | (u32::from(words[118]) << 16);
        words_per_sector
            .checked_mul(2)
            .filter(|size| *size >= 512)?
    } else {
        512
    };
    Some(AtaGeometry {
        addressing,
        sector_count,
        sector_size,
    })
}

pub const fn read_range_valid(
    addressing: AtaAddressing,
    sector_count: u64,
    start_lba: u64,
    count: u32,
) -> bool {
    if count == 0 {
        return false;
    }
    let command_limit = match addressing {
        AtaAddressing::Lba28 => 256,
        AtaAddressing::Lba48 => 65536,
    };
    if count > command_limit {
        return false;
    }
    let Some(end) = start_lba.checked_add(count as u64) else {
        return false;
    };
    end <= sector_count
        && match addressing {
            AtaAddressing::Lba28 => end <= 1 << 28,
            AtaAddressing::Lba48 => end <= 1 << 48,
        }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadFis {
    pub command: u8,
    pub lba: [u8; 6],
    pub device: u8,
    pub count_low: u8,
    pub count_high: u8,
}

pub const fn encode_read_fis(addressing: AtaAddressing, lba: u64, count: u32) -> Option<ReadFis> {
    let limit = match addressing {
        AtaAddressing::Lba28 => 1 << 28,
        AtaAddressing::Lba48 => 1 << 48,
    };
    if lba >= limit || count == 0 {
        return None;
    }
    match addressing {
        AtaAddressing::Lba28 if count <= 256 => Some(ReadFis {
            command: ATA_CMD_READ_DMA,
            lba: [lba as u8, (lba >> 8) as u8, (lba >> 16) as u8, 0, 0, 0],
            device: 0x40 | ((lba >> 24) as u8 & 0x0f),
            count_low: if count == 256 { 0 } else { count as u8 },
            count_high: 0,
        }),
        AtaAddressing::Lba48 if count <= 65536 => Some(ReadFis {
            command: ATA_CMD_READ_DMA_EXT,
            lba: [
                lba as u8,
                (lba >> 8) as u8,
                (lba >> 16) as u8,
                (lba >> 24) as u8,
                (lba >> 32) as u8,
                (lba >> 40) as u8,
            ],
            device: 0x40,
            count_low: count as u8,
            count_high: (count >> 8) as u8,
        }),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedFis {
    pub feature: u8,
    /// Transfer length bits 15:8, then the SP Specific field, low byte first.
    pub lba: [u8; 3],
    pub count: u8,
}

/// Encode the TRUSTED SEND/RECEIVE fields, with the transfer length in
/// 512-byte blocks. Linux: `ata_scsi_security_inout_xlat()`.
pub const fn encode_trusted_fis(protocol_id: u8, sp_specific: u16, blocks: u16) -> TrustedFis {
    let [sp_low, sp_high] = sp_specific.to_le_bytes();
    let [blocks_low, blocks_high] = blocks.to_le_bytes();
    TrustedFis {
        feature: protocol_id,
        lba: [blocks_high, sp_low, sp_high],
        count: blocks_low,
    }
}

/// Return whether an ATAPI task-file error (`PxTFD`) reports a `CHECK CONDITION`
/// whose high error nibble warrants issuing SCSI `REQUEST SENSE`
/// (`0x02` = NOT READY, `0x06` = UNIT ATTENTION).
pub const fn atapi_tfd_needs_request_sense(tfd: u32) -> bool {
    let sts_err = (tfd & 0x01) != 0;
    let sense_key = (tfd >> 12) & 0x0f;
    sts_err && matches!(sense_key, 0x02 | 0x06)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtapiSense {
    /// SCSI Sense Key (low 4 bits).
    pub sense_key: u8,
    pub asc: u8,
    pub ascq: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtapiSenseDisposition {
    RetryImmediate,
    RetryAfterDelay,
    Fail,
}

impl AtapiSense {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 3 {
            return None;
        }
        match data[0] & 0x7f {
            0x70 | 0x71 => {
                let valid_len = if data.len() >= 8 {
                    data.len().min(usize::from(data[7]) + 8)
                } else {
                    data.len()
                };
                let asc = if valid_len >= 13 { data[12] } else { 0 };
                let ascq = if valid_len >= 14 { data[13] } else { 0 };
                Some(Self {
                    sense_key: data[2] & 0x0f,
                    asc,
                    ascq,
                })
            }
            0x72 | 0x73 => {
                let asc = data.get(2).copied().unwrap_or(0);
                let ascq = data.get(3).copied().unwrap_or(0);
                Some(Self {
                    sense_key: data[1] & 0x0f,
                    asc,
                    ascq,
                })
            }
            _ => None,
        }
    }

    pub const fn disposition(self) -> AtapiSenseDisposition {
        match (self.sense_key, self.asc, self.ascq) {
            // UNIT ATTENTION (cleared by REQUEST SENSE)
            (0x06, _, _) => AtapiSenseDisposition::RetryImmediate,
            // NOT READY - Logical unit is in process of becoming ready.
            (0x02, 0x04, 0x01) => AtapiSenseDisposition::RetryAfterDelay,
            _ => AtapiSenseDisposition::Fail,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_fis_matches_the_linux_layout() {
        assert_eq!(
            encode_trusted_fis(0x01, 0x07fe, 0x0204),
            TrustedFis {
                feature: 0x01,
                lba: [0x02, 0xfe, 0x07],
                count: 0x04,
            }
        );
    }
}
