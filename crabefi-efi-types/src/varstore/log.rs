use zerocopy::IntoBytes;
use zerocopy::little_endian::{U16, U32, U64};

use super::{
    AUTH_VAR_HEADER_SIZE, AuthenticatedVariableHeader, EFI_SYSTEM_NV_DATA_FV_GUID,
    FirmwareVolumeHeader, FvStoreHeaders, HEADER_ALIGNMENT, VAR_ADDED, VAR_DELETED,
    VAR_HEADER_VALID_ONLY, VARIABLE_DATA, VARIABLE_DATA_OFFSET, checked_align_up, is_added,
    validate,
};
use crate::authentication::EfiTime;

const HEADERS: usize = VARIABLE_DATA_OFFSET as usize;
const CHUNK: usize = 256;

pub trait Media {
    type Error;

    fn read(&mut self, offset: u32, buffer: &mut [u8]) -> Result<(), Self::Error>;
    /// Program erased bytes, or zeros over any, and verify them.
    fn program(&mut self, offset: u32, data: &[u8]) -> Result<(), Self::Error>;
    /// Clear the bits of a programmed byte that are clear in `value`, without an
    /// erase, and verify that they are. Its other bits may be clear already.
    fn clear_bits(&mut self, offset: u32, value: u8) -> Result<(), Self::Error>;
    /// Erase whole blocks to `0xff`.
    fn erase(&mut self, offset: u32, len: u32) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error<E> {
    Media(E),
    Full,
    Invalid,
    Corrupt,
    Unauthenticated,
}

impl<E> From<E> for Error<E> {
    fn from(error: E) -> Self {
        Self::Media(error)
    }
}

#[derive(Clone, Copy)]
pub struct NewRecord<'a> {
    pub guid: &'a [u8; 16],
    pub name: &'a [u16],
    pub attributes: u32,
    pub data: &'a [u8],
    pub timestamp: EfiTime,
}

impl NewRecord<'_> {
    pub fn size(&self) -> Option<u32> {
        let (0, characters) = self.name.split_last()? else {
            return None;
        };
        if characters.is_empty() || characters.contains(&0) {
            return None;
        }
        record_size(self.name, self.data)
    }

    fn header(&self) -> AuthenticatedVariableHeader {
        AuthenticatedVariableHeader {
            start_id: U16::new(VARIABLE_DATA),
            state: 0xff,
            reserved: 0,
            attributes: U32::new(self.attributes),
            monotonic_count: U64::new(0),
            timestamp: self.timestamp,
            pub_key_index: U32::new(0),
            name_size: U32::new(size_of_val(self.name) as u32),
            data_size: U32::new(self.data.len() as u32),
            vendor_guid: *self.guid,
        }
    }
}

pub fn record_size(name: &[u16], data: &[u8]) -> Option<u32> {
    let size = AUTH_VAR_HEADER_SIZE
        .checked_add(size_of_val(name))?
        .checked_add(data.len())?;
    checked_align_up(u32::try_from(size).ok()?, HEADER_ALIGNMENT)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overflow {
    Refuse,
    Allow,
}

#[derive(Clone, Copy)]
pub struct Record {
    offset: u32,
    next: u32,
    pub is_added: bool,
    pub attributes: u32,
    pub timestamp: EfiTime,
    pub guid: [u8; 16],
    pub name_size: u32,
    pub data_size: u32,
}

impl Record {
    pub fn name_offset(&self) -> u32 {
        self.offset + AUTH_VAR_HEADER_SIZE as u32
    }

    pub fn data_offset(&self) -> u32 {
        self.name_offset() + self.name_size
    }

    fn size(&self) -> u32 {
        self.next - self.offset
    }
}

#[derive(Clone, Copy)]
enum Source {
    Primary {
        data_end: u32,
        survey: Option<Survey>,
    },
    Spare {
        start: u32,
    },
}

#[derive(Clone, Copy)]
struct Survey {
    end: u32,
    live: u32,
    blank: bool,
}

pub struct VariableLog<M> {
    media: M,
    size: u32,
    block: u32,
    half: Option<u32>,
    source: Source,
}

fn chunks(len: u32) -> impl Iterator<Item = (u32, usize)> {
    (0..len)
        .step_by(CHUNK)
        .map(move |at| (at, CHUNK.min((len - at) as usize)))
}

fn headers_at<M: Media>(
    media: &mut M,
    base: u32,
    size: u32,
) -> Result<Option<u32>, Error<M::Error>> {
    let mut headers = [0u8; HEADERS];
    media.read(base, &mut headers)?;
    match validate(&headers, size) {
        Some(store) if store.auth_format => Ok(Some(VARIABLE_DATA_OFFSET + store.data_size)),
        Some(_) => Err(Error::Unauthenticated),
        None => Ok(None),
    }
}

fn is_blank<M: Media>(media: &mut M, offset: u32, len: u32) -> Result<bool, M::Error> {
    let mut buffer = [0u8; CHUNK];
    for (at, len) in chunks(len) {
        let part = buffer.get_mut(..len).unwrap_or_default();
        media.read(offset + at, part)?;
        if !part.iter().all(|&byte| byte == 0xff) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn copy<M: Media>(media: &mut M, from: u32, to: u32, len: u32) -> Result<(), M::Error> {
    let mut buffer = [0u8; CHUNK];
    for (at, len) in chunks(len) {
        let part = buffer.get_mut(..len).unwrap_or_default();
        media.read(from + at, part)?;
        media.program(to + at, part)?;
    }
    Ok(())
}

fn write_headers<M: Media>(media: &mut M, base: u32, size: u32) -> Result<(), M::Error> {
    media.program(base, FvStoreHeaders::new(size).as_bytes())
}

fn discard<M: Media>(media: &mut M, base: u32, len: u32) -> Result<(), M::Error> {
    media.program(base, &[0; HEADERS])?;
    media.erase(base, len)
}

impl<M: Media> VariableLog<M> {
    pub fn open(mut media: M, size: u32, block: u32) -> Result<Self, Error<M::Error>> {
        if size < VARIABLE_DATA_OFFSET || block == 0 {
            return Err(Error::Invalid);
        }
        let half = Some(size / 2 / block * block)
            .filter(|&half| half != 0 && size.is_multiple_of(block))
            .filter(|_| block > VARIABLE_DATA_OFFSET && block.is_multiple_of(HEADER_ALIGNMENT));
        let primary = headers_at(&mut media, 0, size)?;
        let mut log = Self {
            media,
            size,
            block,
            half,
            source: Source::Primary {
                data_end: primary.unwrap_or(size),
                survey: None,
            },
        };
        if primary.is_none() {
            if let Some(start) = log.find_spare(size)? {
                log.source = Source::Spare { start };
            } else if log.is_unformatted()? {
                write_headers(&mut log.media, 0, size)?;
            } else {
                return Err(Error::Corrupt);
            }
        }
        if let (Some(end), Some(half)) = (primary, half)
            && end <= half
            && log.find_spare(half + block)?.is_some()
        {
            log.source = Source::Spare { start: half };
        }
        let _ = log.survey();
        Ok(log)
    }

    fn is_unformatted(&mut self) -> Result<bool, M::Error> {
        let mut found = [0u8; HEADERS];
        self.media.read(0, &mut found)?;
        let headers = FvStoreHeaders::new(self.size);
        let mut bytes = found.iter().zip(headers.as_bytes());
        let records = VARIABLE_DATA_OFFSET;
        Ok(bytes.all(|(found, header)| found & header == *header)
            && is_blank(&mut self.media, records, self.size - records)?)
    }

    pub fn check(&mut self) -> Result<(), Error<M::Error>> {
        self.log_end().map(|_| ())
    }

    pub fn media(&mut self) -> &mut M {
        &mut self.media
    }

    pub fn into_media(self) -> M {
        self.media
    }

    pub fn is_spare(&self) -> bool {
        matches!(self.source, Source::Spare { .. })
    }

    pub fn read(&mut self, offset: u32, buffer: &mut [u8]) -> Result<(), M::Error> {
        self.media.read(self.base() + offset, buffer)
    }

    fn base(&self) -> u32 {
        match self.source {
            Source::Primary { .. } => 0,
            Source::Spare { start } => start,
        }
    }

    fn data_end(&self) -> u32 {
        match self.source {
            Source::Primary { data_end, .. } => data_end,
            Source::Spare { start } => self.size - start,
        }
    }

    fn known(&self) -> Option<Survey> {
        match self.source {
            Source::Primary { survey, .. } => survey,
            Source::Spare { .. } => None,
        }
    }

    fn set_known(&mut self, known: Option<Survey>) {
        if let Source::Primary { survey, .. } = &mut self.source {
            *survey = known;
        }
    }

    fn spare_behind(&self, end: u32, data_end: u32) -> Option<u32> {
        let end = end.checked_add(u32::from(end != data_end))?;
        let start = end.checked_next_multiple_of(self.block)?;
        Some(start.max(self.half?)).filter(|&start| start < self.size)
    }

    fn spare_fits(&self, end: u32, data_end: u32, live: u32) -> bool {
        self.spare_behind(end, data_end)
            .is_some_and(|start| live <= self.size - start)
    }

    pub fn passes_for_spare(&self, new: &NewRecord, at: u32) -> bool {
        let Some(half) = self.half else {
            return false;
        };
        let header = new.header();
        let bytes = || {
            let name = new.name.iter().flat_map(|unit| unit.to_le_bytes());
            let header = header.as_bytes().iter().copied();
            header.chain(name).chain(new.data.iter().copied())
        };
        let guid = core::mem::offset_of!(FirmwareVolumeHeader, file_system_guid) as u32;
        core::iter::successors(Some(half), |start| start.checked_add(self.block))
            .take_while(|&start| start < self.size)
            .filter_map(|start| (start + guid).checked_sub(at))
            .any(|before| {
                let found = bytes().skip(before as usize);
                found.take(16).eq(EFI_SYSTEM_NV_DATA_FV_GUID)
            })
    }

    fn find_spare(&mut self, to: u32) -> Result<Option<u32>, Error<M::Error>> {
        let Some(mut start) = self.half else {
            return Ok(None);
        };
        while start < to.min(self.size) {
            match headers_at(&mut self.media, start, self.size - start) {
                Ok(Some(_)) => return Ok(Some(start)),
                Ok(None) | Err(Error::Unauthenticated) => start += self.block,
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    pub fn next_record(
        &mut self,
        previous: Option<&Record>,
    ) -> Result<Option<Record>, Error<M::Error>> {
        let offset = previous.map_or(VARIABLE_DATA_OFFSET, |record| record.next);
        let data_end = self.data_end();
        let fits = |end: u32| end <= data_end;
        let name_offset = offset.checked_add(AUTH_VAR_HEADER_SIZE as u32);
        let Some(name_offset) = name_offset.filter(|&end| fits(end)) else {
            return Ok(None);
        };
        let mut bytes = [0u8; AUTH_VAR_HEADER_SIZE];
        self.read(offset, &mut bytes)?;
        let header: &AuthenticatedVariableHeader = zerocopy::transmute_ref!(&bytes);
        if header.state == 0xff {
            return Ok(None);
        }
        if header.start_id.get() != VARIABLE_DATA {
            return Err(Error::Corrupt);
        }
        let (name_size, data_size) = (header.name_size.get(), header.data_size.get());
        let next = name_offset
            .checked_add(name_size)
            .and_then(|data_offset| data_offset.checked_add(data_size))
            .and_then(|end| checked_align_up(end, HEADER_ALIGNMENT))
            .filter(|&end| fits(end))
            .ok_or(Error::Corrupt)?;
        Ok(Some(Record {
            offset,
            next,
            is_added: is_added(header.state),
            attributes: header.attributes.get(),
            timestamp: header.timestamp,
            guid: header.vendor_guid,
            name_size,
            data_size,
        }))
    }

    pub fn next_live(
        &mut self,
        previous: Option<&Record>,
    ) -> Result<Option<Record>, Error<M::Error>> {
        let mut record = self.next_record(previous)?;
        while let Some(found) = record {
            if found.is_added && (self.known().is_some() || !self.is_superseded(&found)?) {
                break;
            }
            record = self.next_record(Some(&found))?;
        }
        Ok(record)
    }

    fn is_superseded(&mut self, record: &Record) -> Result<bool, Error<M::Error>> {
        let mut later = self.next_record(Some(record))?;
        while let Some(other) = later {
            if other.is_added
                && other.guid == record.guid
                && other.name_size == record.name_size
                && self.same_name(record, &other)?
            {
                return Ok(true);
            }
            later = self.next_record(Some(&other))?;
        }
        Ok(false)
    }

    fn same_name(&mut self, a: &Record, b: &Record) -> Result<bool, M::Error> {
        let (mut buffer_a, mut buffer_b) = ([0u8; CHUNK], [0u8; CHUNK]);
        for (at, len) in chunks(a.name_size) {
            let part_a = buffer_a.get_mut(..len).unwrap_or_default();
            let part_b = buffer_b.get_mut(..len).unwrap_or_default();
            self.read(a.name_offset() + at, part_a)?;
            self.read(b.name_offset() + at, part_b)?;
            if part_a != part_b {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn find(&mut self, guid: &[u8; 16], name: &[u16]) -> Result<Option<Record>, Error<M::Error>> {
        let mut record = self.next_live(None)?;
        while let Some(found) = record {
            if found.guid == *guid && self.has_name(&found, name)? {
                break;
            }
            record = self.next_live(Some(&found))?;
        }
        Ok(record)
    }

    fn has_name(&mut self, record: &Record, name: &[u16]) -> Result<bool, M::Error> {
        if record.name_size as usize != size_of_val(name) {
            return Ok(false);
        }
        let mut buffer = [0u8; CHUNK];
        for ((at, len), units) in chunks(record.name_size).zip(name.chunks(CHUNK / 2)) {
            let stored = buffer.get_mut(..len).unwrap_or_default();
            self.read(record.name_offset() + at, stored)?;
            let stored = stored.as_chunks().0.iter().copied();
            if !stored.map(u16::from_le_bytes).eq(units.iter().copied()) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn log_end(&mut self) -> Result<u32, Error<M::Error>> {
        let mut end = VARIABLE_DATA_OFFSET;
        let mut record = self.next_record(None)?;
        while let Some(found) = record {
            end = found.next;
            record = self.next_record(Some(&found))?;
        }
        Ok(end)
    }

    fn survey(&mut self) -> Result<Survey, Error<M::Error>> {
        if let Some(survey) = self.known() {
            return Ok(survey);
        }
        let end = self.log_end()?;
        if let Source::Spare { start } = self.source {
            if end > start {
                return Err(Error::Corrupt);
            }
            let records = VARIABLE_DATA_OFFSET;
            discard(&mut self.media, 0, start)?;
            copy(&mut self.media, start + records, records, end - records)?;
            let data_end = if end == start { start } else { self.size };
            write_headers(&mut self.media, 0, data_end)?;
            self.source = Source::Primary {
                data_end,
                survey: None,
            };
        }

        let mut live = VARIABLE_DATA_OFFSET;
        let mut record = self.next_record(None)?;
        while let Some(found) = record {
            if found.is_added {
                if self.is_superseded(&found)? {
                    self.set_state(found.offset, VAR_DELETED)?;
                } else {
                    live += found.size();
                }
            }
            record = self.next_record(Some(&found))?;
        }

        let leftovers = self.spare_behind(end, self.data_end()).unwrap_or(self.size);
        let len = self.size - leftovers;
        if !is_blank(&mut self.media, leftovers, len)? {
            discard(&mut self.media, leftovers, len)?;
        }
        let blank = is_blank(&mut self.media, end, leftovers - end)?;
        let survey = Survey { end, live, blank };
        self.set_known(Some(survey));
        Ok(survey)
    }

    pub fn append(&mut self, new: &NewRecord, overflow: Overflow) -> Result<(), Error<M::Error>> {
        let len = new.size().ok_or(Error::Invalid)?;
        let mut survey = self.survey()?;
        let mut old = self.find(new.guid, new.name)?;
        let after = (survey.live - old.map_or(0, |old| old.size())).saturating_add(len);
        let largest = survey.live.max(after);

        let end = survey.end.saturating_add(len);
        let data_end = self.data_end();
        let has_room = survey.blank && end <= data_end;
        let stays_compactable = self.half.is_none_or(|half| {
            self.spare_fits(end, data_end, largest)
                || !self.spare_fits(survey.end, data_end, survey.live) && after < half
        });
        if !(has_room && stays_compactable) {
            let packed = survey.live.saturating_add(len);
            let stays_compactable = self.spare_fits(packed, self.size, largest);
            let wanted = stays_compactable || overflow == Overflow::Allow && !has_room;
            match self.compaction(&survey)? {
                Some(spare) if packed <= self.size && wanted => {
                    self.compact(spare)?;
                    survey = self.survey()?;
                    old = self.find(new.guid, new.name)?;
                }
                _ if overflow == Overflow::Allow && has_room => {}
                _ => return Err(Error::Full),
            }
        }

        let at = survey.end;
        if self.passes_for_spare(new, at) {
            return Err(Error::Invalid);
        }
        self.set_known(None);
        self.program_record(at, new)?;
        self.set_state(at, VAR_HEADER_VALID_ONLY)?;
        self.set_state(at, VAR_ADDED)?;
        if old.is_none_or(|old| self.set_state(old.offset, VAR_DELETED).is_ok()) {
            self.set_known(Some(Survey {
                end: at + len,
                live: after,
                blank: true,
            }));
        }
        Ok(())
    }

    fn program_record(&mut self, at: u32, new: &NewRecord) -> Result<(), M::Error> {
        self.media.program(at, new.header().as_bytes())?;
        let mut offset = at + AUTH_VAR_HEADER_SIZE as u32;
        for units in new.name.chunks(CHUNK / 2) {
            let mut buffer = [U16::ZERO; CHUNK / 2];
            for (unit, &character) in buffer.iter_mut().zip(units) {
                unit.set(character);
            }
            let bytes = buffer.get(..units.len()).unwrap_or_default().as_bytes();
            self.media.program(offset, bytes)?;
            offset += bytes.len() as u32;
        }
        if new.data.is_empty() {
            return Ok(());
        }
        self.media.program(offset, new.data)
    }

    pub fn retire(&mut self, guid: &[u8; 16], name: &[u16]) -> Result<(), Error<M::Error>> {
        let survey = self.survey()?;
        if let Some(old) = self.find(guid, name)? {
            self.set_known(None);
            self.set_state(old.offset, VAR_DELETED)?;
            self.set_known(Some(Survey {
                live: survey.live - old.size(),
                ..survey
            }));
        }
        Ok(())
    }

    fn set_state(&mut self, record: u32, state: u8) -> Result<(), Error<M::Error>> {
        let offset = record + core::mem::offset_of!(AuthenticatedVariableHeader, state) as u32;
        let Err(error) = self.media.clear_bits(offset, state) else {
            return Ok(());
        };
        let mut actual = [0xff];
        let seen = (0..3).any(|_| self.media.read(offset, &mut actual).is_ok());
        if seen && actual[0] & !state == 0 {
            Ok(())
        } else {
            Err(error.into())
        }
    }

    fn compaction(&mut self, survey: &Survey) -> Result<Option<u32>, Error<M::Error>> {
        let Some(spare) = self
            .spare_behind(survey.end, self.data_end())
            .filter(|&start| survey.live < start && survey.live <= self.size - start)
        else {
            return Ok(None);
        };
        Ok(self.find_spare(spare)?.is_none().then_some(spare))
    }

    fn compact(&mut self, spare: u32) -> Result<(), Error<M::Error>> {
        let copied = self.copy_live(spare);
        self.set_known(None);
        copied?;
        write_headers(&mut self.media, spare, self.size - spare)?;
        self.source = Source::Spare { start: spare };
        Ok(())
    }

    fn copy_live(&mut self, spare: u32) -> Result<(), Error<M::Error>> {
        let mut to = spare + VARIABLE_DATA_OFFSET;
        let mut record = self.next_live(None)?;
        while let Some(found) = record {
            copy(&mut self.media, found.offset, to, found.size())?;
            to += found.size();
            record = self.next_live(Some(&found))?;
        }
        Ok(())
    }

    pub fn clear(&mut self) -> Result<(), Error<M::Error>> {
        if !self.size.is_multiple_of(self.block) {
            return Err(Error::Full);
        }
        while let Some(planted) = self.find_spare(self.size)? {
            self.media.program(planted, &[0; HEADERS])?;
        }
        discard(&mut self.media, 0, self.size)?;
        write_headers(&mut self.media, 0, self.size)?;
        self.source = Source::Primary {
            data_end: self.size,
            survey: None,
        };
        Ok(())
    }
}
