use super::types::{
    CryptoAgileEvent, SHA1_DIGEST_SIZE, SpecIdEvent, TaggedDigest, TcgError, TcgPcrEventHdr,
    digest_size_for_algorithm,
};
use zerocopy::{
    FromBytes, Immutable, KnownLayout, Unaligned,
    little_endian::{U16, U32},
};

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct LegacyEventHeader {
    pcr_index: U32,
    event_type: U32,
    digest: [u8; SHA1_DIGEST_SIZE],
    event_data_size: U32,
}

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct CryptoAgileEventPrefix {
    pcr_index: U32,
    event_type: U32,
    digest_count: U32,
}

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct SpecIdHeader {
    signature: [u8; 16],
    platform_class: U32,
    spec_version_minor: u8,
    spec_version_major: u8,
    spec_errata: u8,
    uintn_size: u8,
    algorithm_count: U32,
}

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct SpecIdAlgorithm {
    id: U16,
    digest_size: U16,
}

impl SpecIdEvent {
    pub(crate) fn read_algorithms(log: &[u8]) -> Option<heapless::Vec<u16, 5>> {
        let (event, tail) = LegacyEventHeader::ref_from_prefix(log).ok()?;
        let spec_id = tail.get(..event.event_data_size.get() as usize)?;
        let (header, tail) = SpecIdHeader::ref_from_prefix(spec_id).ok()?;
        if header.signature != *Self::SIGNATURE {
            return None;
        }
        let count = header.algorithm_count.get() as usize;
        let (algorithms, vendor_info) =
            <[SpecIdAlgorithm]>::ref_from_prefix_with_elems(tail, count).ok()?;
        vendor_info.first()?;

        let mut ids = heapless::Vec::new();
        for algorithm in algorithms {
            let (id, declared) = (algorithm.id.get(), algorithm.digest_size.get());
            if digest_size_for_algorithm(id).is_some_and(|size| size != usize::from(declared)) {
                log::error!("TCG2 log declares {declared} byte digests for algorithm {id:#06x}");
                return None;
            }
            ids.push(id).ok()?;
        }
        Some(ids)
    }
}

fn after_legacy_event(data: &[u8]) -> Option<&[u8]> {
    let (header, tail) = LegacyEventHeader::ref_from_prefix(data).ok()?;
    tail.get(header.event_data_size.get() as usize..)
}

fn parse_sha1_last_entry_offset(data: &[u8]) -> Result<Option<usize>, ()> {
    let mut remaining = data;
    let mut last_entry = None;
    while !remaining.is_empty() {
        last_entry = Some(data.len() - remaining.len());
        remaining = after_legacy_event(remaining).ok_or(())?;
    }

    Ok(last_entry)
}

fn after_crypto_agile_event(data: &[u8]) -> Option<&[u8]> {
    let (header, mut tail) = CryptoAgileEventPrefix::ref_from_prefix(data).ok()?;
    for _ in 0..header.digest_count.get() {
        let (algorithm, digest) = U16::ref_from_prefix(tail).ok()?;
        tail = digest.get(digest_size_for_algorithm(algorithm.get())?..)?;
    }
    let (event_size, event) = U32::ref_from_prefix(tail).ok()?;
    event.get(event_size.get() as usize..)
}

fn parse_crypto_agile_last_entry_offset(data: &[u8]) -> Result<Option<usize>, ()> {
    if data.is_empty() {
        return Ok(None);
    }

    let mut remaining = after_legacy_event(data).ok_or(())?;
    let mut last_entry = None;
    while !remaining.is_empty() {
        last_entry = Some(data.len() - remaining.len());
        remaining = after_crypto_agile_event(remaining).ok_or(())?;
    }

    Ok(last_entry)
}

fn is_blank(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0) || bytes.iter().all(|byte| *byte == 0xff)
}

fn after_events<Header>(mut remaining: &[u8], next: fn(&[u8]) -> Option<&[u8]>) -> Option<&[u8]> {
    while let Some(header) = remaining.get(..core::mem::size_of::<Header>()) {
        if is_blank(header) {
            break;
        }
        remaining = next(remaining)?;
    }
    Some(remaining)
}

pub fn sha1_log_used_length(area: &[u8]) -> Option<usize> {
    let rest = after_events::<LegacyEventHeader>(area, after_legacy_event)?;
    Some(area.len() - rest.len()).filter(|used| *used != 0)
}

pub fn crypto_agile_log_used_length(area: &[u8]) -> Option<usize> {
    let spec_id = area.get(..core::mem::size_of::<LegacyEventHeader>())?;
    if is_blank(spec_id) {
        return None;
    }
    let events = after_legacy_event(area)?;
    let rest = after_events::<CryptoAgileEventPrefix>(events, after_crypto_agile_event)?;
    Some(area.len() - rest.len())
}

pub const DEFAULT_EVENT_LOG_SIZE: usize = 64 * 1024;

pub struct CryptoAgileEventLog {
    buffer: &'static mut [u8],
    used: usize,
    last_entry: Option<usize>,
    truncated: bool,
    algorithms: [u16; 5],
    num_algorithms: usize,
}

impl CryptoAgileEventLog {
    pub fn new(buffer: &'static mut [u8], algorithms: &[u16]) -> Result<Self, TcgError> {
        let num_algorithms = algorithms.len().min(5);
        let mut algs = [0u16; 5];
        algs[..num_algorithms].copy_from_slice(&algorithms[..num_algorithms]);

        let mut log = Self {
            buffer,
            used: 0,
            last_entry: None,
            truncated: false,
            algorithms: algs,
            num_algorithms,
        };

        log.write_spec_id_event()?;

        Ok(log)
    }

    pub fn from_existing(
        buffer: &'static mut [u8],
        existing_data: &[u8],
        algorithms: &[u16],
    ) -> Result<Self, TcgError> {
        if existing_data.len() >= buffer.len() {
            return Err(TcgError::LogFull);
        }
        let last_entry = parse_crypto_agile_last_entry_offset(existing_data)
            .map_err(|()| TcgError::InternalError)?;

        buffer[..existing_data.len()].copy_from_slice(existing_data);

        let num_algorithms = algorithms.len().min(5);
        let mut algs = [0u16; 5];
        algs[..num_algorithms].copy_from_slice(&algorithms[..num_algorithms]);

        Ok(Self {
            buffer,
            used: existing_data.len(),
            last_entry,
            truncated: false,
            algorithms: algs,
            num_algorithms,
        })
    }

    fn write_spec_id_event(&mut self) -> Result<(), TcgError> {
        let mut spec_id = SpecIdEvent {
            num_algorithms: self.num_algorithms as u32,
            digest_sizes: [(0, 0); 5],
        };
        for i in 0..self.num_algorithms {
            let alg = self.algorithms[i];
            let size = digest_size_for_algorithm(alg).ok_or(TcgError::UnsupportedAlgorithm)?;
            spec_id.digest_sizes[i] = (alg, size as u16);
        }

        let mut spec_data = [0u8; 128];
        let spec_len = spec_id
            .serialize(&mut spec_data)
            .ok_or(TcgError::InternalError)?;

        let header = TcgPcrEventHdr {
            pcr_index: 0,
            event_type: super::types::EV_NO_ACTION,
            digest: [0u8; SHA1_DIGEST_SIZE],
            event_data_size: spec_len as u32,
        };

        let header_size = core::mem::size_of::<TcgPcrEventHdr>();
        let total = header_size + spec_len;

        if self.used + total > self.buffer.len() {
            return Err(TcgError::LogFull);
        }

        // SAFETY: TcgPcrEventHdr is repr(C, packed) and Copy.
        let header_bytes = unsafe {
            core::slice::from_raw_parts(&header as *const TcgPcrEventHdr as *const u8, header_size)
        };
        self.buffer[self.used..self.used + header_size].copy_from_slice(header_bytes);
        self.used += header_size;

        self.buffer[self.used..self.used + spec_len].copy_from_slice(&spec_data[..spec_len]);
        self.used += spec_len;

        Ok(())
    }

    pub fn algorithms(&self) -> &[u16] {
        &self.algorithms[..self.num_algorithms]
    }
}

impl CryptoAgileEventLog {
    fn check_event(&mut self, digests: &[TaggedDigest], event_data: &[u8]) -> Result<(), TcgError> {
        u32::try_from(event_data.len()).map_err(|_| TcgError::EventTooLarge)?;
        u32::try_from(digests.len()).map_err(|_| TcgError::EventTooLarge)?;
        let mut needed = 16usize;
        for digest in digests {
            let size = digest_size_for_algorithm(digest.algorithm)
                .ok_or(TcgError::UnsupportedAlgorithm)?;
            needed = needed
                .checked_add(2 + size)
                .ok_or(TcgError::EventTooLarge)?;
        }
        needed = needed
            .checked_add(event_data.len())
            .ok_or(TcgError::EventTooLarge)?;
        if needed > self.buffer.len() - self.used {
            self.truncated = true;
            return Err(TcgError::LogFull);
        }
        Ok(())
    }

    pub fn log_data(&self) -> &[u8] {
        &self.buffer[..self.used]
    }

    pub fn capacity(&self) -> usize {
        self.buffer.len()
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub fn last_entry_offset(&self) -> Option<usize> {
        self.last_entry
    }

    pub fn log_event(
        &mut self,
        pcr_index: u32,
        event_type: u32,
        digests: &[TaggedDigest],
        event_data: &[u8],
    ) -> Result<(), TcgError> {
        self.check_event(digests, event_data)?;
        let event = CryptoAgileEvent {
            pcr_index,
            event_type,
            digests,
            event_data,
        };

        self.last_entry = Some(self.used);

        let written = event
            .serialize(&mut self.buffer[self.used..])
            .ok_or(TcgError::InternalError)?;
        self.used += written;

        Ok(())
    }
}

pub struct Sha1EventLog {
    buffer: &'static mut [u8],
    used: usize,
    last_entry: Option<usize>,
    truncated: bool,
}

impl Sha1EventLog {
    pub fn new(buffer: &'static mut [u8]) -> Self {
        Self {
            buffer,
            used: 0,
            last_entry: None,
            truncated: false,
        }
    }

    pub fn from_existing(
        buffer: &'static mut [u8],
        existing_data: &[u8],
    ) -> Result<Self, TcgError> {
        if existing_data.len() >= buffer.len() {
            return Err(TcgError::LogFull);
        }
        let last_entry =
            parse_sha1_last_entry_offset(existing_data).map_err(|()| TcgError::InternalError)?;
        buffer[..existing_data.len()].copy_from_slice(existing_data);
        Ok(Self {
            buffer,
            used: existing_data.len(),
            last_entry,
            truncated: false,
        })
    }
}

impl Sha1EventLog {
    fn check_event(&mut self, digests: &[TaggedDigest], event_data: &[u8]) -> Result<(), TcgError> {
        if !digests
            .iter()
            .any(|digest| digest.algorithm == super::types::TPM_ALG_SHA1)
        {
            return Err(TcgError::UnsupportedAlgorithm);
        }
        u32::try_from(event_data.len()).map_err(|_| TcgError::EventTooLarge)?;
        let needed = core::mem::size_of::<TcgPcrEventHdr>()
            .checked_add(event_data.len())
            .ok_or(TcgError::EventTooLarge)?;
        if needed > self.buffer.len() - self.used {
            self.truncated = true;
            return Err(TcgError::LogFull);
        }
        Ok(())
    }

    pub fn log_data(&self) -> &[u8] {
        &self.buffer[..self.used]
    }

    pub fn capacity(&self) -> usize {
        self.buffer.len()
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub fn last_entry_offset(&self) -> Option<usize> {
        self.last_entry
    }

    pub fn log_event(
        &mut self,
        pcr_index: u32,
        event_type: u32,
        digests: &[TaggedDigest],
        event_data: &[u8],
    ) -> Result<(), TcgError> {
        self.check_event(digests, event_data)?;
        let sha1_digest = digests
            .iter()
            .find(|h| h.algorithm == super::types::TPM_ALG_SHA1)
            .map(|d| {
                let mut out = [0u8; SHA1_DIGEST_SIZE];
                out.copy_from_slice(&d.digest[..SHA1_DIGEST_SIZE]);
                out
            })
            .ok_or(TcgError::UnsupportedAlgorithm)?;

        let header = TcgPcrEventHdr {
            pcr_index,
            event_type,
            digest: sha1_digest,
            event_data_size: event_data.len() as u32,
        };

        let header_size = core::mem::size_of::<TcgPcrEventHdr>();
        self.last_entry = Some(self.used);

        // SAFETY: TcgPcrEventHdr is repr(C, packed) and Copy.
        let header_bytes = unsafe {
            core::slice::from_raw_parts(&header as *const TcgPcrEventHdr as *const u8, header_size)
        };
        self.buffer[self.used..self.used + header_size].copy_from_slice(header_bytes);
        self.used += header_size;

        self.buffer[self.used..self.used + event_data.len()].copy_from_slice(event_data);
        self.used += event_data.len();

        Ok(())
    }
}
