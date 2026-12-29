mod range;
pub use range::{BlockRange, BlockWriteError};

use crate::dma::{DmaBuffer, DmaDirection, DmaError};

pub(super) enum Transfer<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

impl Transfer<'_> {
    pub fn len(&self) -> usize {
        match self {
            Self::Read(data) => data.len(),
            Self::Write(data) => data.len(),
        }
    }

    pub fn is_write(&self) -> bool {
        matches!(self, Self::Write(_))
    }

    fn direction(&self) -> DmaDirection {
        match self {
            Self::Read(_) => DmaDirection::FromDevice,
            Self::Write(_) => DmaDirection::ToDevice,
        }
    }

    pub fn chunks<E>(
        self,
        mut lba: u64,
        block_size: usize,
        limit: u32,
        mut issue: impl FnMut(u64, u32, Transfer<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        let bytes = block_size * limit as usize;
        let mut next = |chunk: Transfer<'_>| {
            let count = (chunk.len() / block_size) as u32;
            issue(lba, count, chunk)?;
            lba += u64::from(count);
            Ok(())
        };
        match self {
            Self::Read(data) => data
                .chunks_mut(bytes)
                .try_for_each(|part| next(Transfer::Read(part))),
            Self::Write(data) => data
                .chunks(bytes)
                .try_for_each(|part| next(Transfer::Write(part))),
        }
    }

    pub fn prepare(&self, dma: &mut DmaBuffer) -> Result<(), DmaError> {
        let len = self.len();
        if let Self::Write(data) = self {
            dma.range_mut(0..len)?.copy_from_slice(data);
        }
        let sync_len = dma.align_sync_len(len)?;
        dma.sync_for_device(0..sync_len, self.direction())
    }

    pub fn complete(self, dma: &mut DmaBuffer) -> Result<(), DmaError> {
        let len = self.len();
        let sync_len = dma.align_sync_len(len)?;
        dma.sync_for_cpu(0..sync_len, self.direction())?;
        if let Self::Read(data) = self {
            data.copy_from_slice(dma.as_slice().get(..len).ok_or(DmaError::InvalidRange)?);
        }
        Ok(())
    }
}

/// Maps closely to `EFI_BLOCK_IO_MEDIA` from the UEFI specification.
#[derive(Clone, Copy, Debug)]
pub struct BlockDeviceInfo {
    pub num_blocks: u64,
    pub block_size: u32,
    pub media_id: u32,
    pub removable: bool,
    pub read_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlockError {
    DeviceError,
    InvalidParameter,
    OutOfRange,
    NoMedia,
    MediaChanged,
    WriteProtected,
}

impl core::fmt::Display for BlockError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BlockError::DeviceError => write!(f, "device error"),
            BlockError::InvalidParameter => write!(f, "invalid parameter"),
            BlockError::OutOfRange => write!(f, "LBA out of range"),
            BlockError::NoMedia => write!(f, "no media present"),
            BlockError::MediaChanged => write!(f, "media changed"),
            BlockError::WriteProtected => write!(f, "write protected"),
        }
    }
}

impl core::error::Error for BlockError {}

pub trait BlockDevice {
    fn info(&self) -> BlockDeviceInfo;

    fn read_blocks(&mut self, lba: u64, count: u32, buffer: &mut [u8]) -> Result<(), BlockError>;

    fn write_blocks(&mut self, _lba: u64, _count: u32, _buffer: &[u8]) -> Result<(), BlockError> {
        Err(BlockError::WriteProtected)
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        Ok(())
    }

    fn name(&self) -> &str {
        "Block Device"
    }

    fn validate_io(&self, lba: u64, count: u32, buffer: &[u8]) -> Result<(), BlockError> {
        let info = self.info();
        if count == 0 {
            return Ok(());
        }
        let end_lba = lba
            .checked_add(count as u64)
            .ok_or(BlockError::OutOfRange)?;
        if end_lba > info.num_blocks {
            return Err(BlockError::OutOfRange);
        }
        let required = (count as usize)
            .checked_mul(info.block_size as usize)
            .ok_or(BlockError::InvalidParameter)?;
        if buffer.len() < required {
            return Err(BlockError::InvalidParameter);
        }
        Ok(())
    }

    fn validate_read(&self, lba: u64, count: u32, buffer: &[u8]) -> Result<(), BlockError> {
        self.validate_io(lba, count, buffer)
    }

    fn read_block(&mut self, lba: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
        self.read_blocks(lba, 1, buffer)
    }

    fn write_block(&mut self, lba: u64, buffer: &[u8]) -> Result<(), BlockError> {
        self.write_blocks(lba, 1, buffer)
    }
}
