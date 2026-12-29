#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError;

pub type Result<T> = core::result::Result<T, DecodeError>;

pub mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const NULL: u8 = 0x05;
    pub const OID: u8 = 0x06;
    pub const ENUMERATED: u8 = 0x0a;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;

    const CONSTRUCTED: u8 = 0x20;

    pub const fn context(number: u8) -> u8 {
        0x80 | number
    }

    pub const fn context_constructed(number: u8) -> u8 {
        context(number) | CONSTRUCTED
    }

    pub const fn is_constructed(tag: u8) -> bool {
        tag & CONSTRUCTED != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub encoded: &'a [u8],
}

impl<'a> Tlv<'a> {
    pub fn read(input: &'a [u8]) -> Result<(Self, &'a [u8])> {
        let (&tag, rest) = input.split_first().ok_or(DecodeError)?;
        if tag & 0x1f == 0x1f {
            return Err(DecodeError);
        }
        let (&first, rest) = rest.split_first().ok_or(DecodeError)?;
        let (length, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7f);
            let (bytes, rest) = rest.split_at_checked(count).ok_or(DecodeError)?;
            if !(1..=4).contains(&count) || bytes.first() == Some(&0) {
                return Err(DecodeError);
            }
            let length = bytes
                .iter()
                .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
            if length < 0x80 {
                return Err(DecodeError);
            }
            (length, rest)
        };
        let (value, remaining) = rest.split_at_checked(length).ok_or(DecodeError)?;
        let header = input.len() - rest.len();
        let encoded = input.get(..header + length).ok_or(DecodeError)?;
        Ok((
            Self {
                tag,
                value,
                encoded,
            },
            remaining,
        ))
    }

    pub fn parse(input: &'a [u8]) -> Result<Self> {
        match Self::read(input)? {
            (tlv, []) => Ok(tlv),
            _ => Err(DecodeError),
        }
    }

    pub fn expect(self, tag: u8) -> Result<Self> {
        if self.tag == tag {
            Ok(self)
        } else {
            Err(DecodeError)
        }
    }

    pub fn contents(self, tag: u8) -> Result<Reader<'a>> {
        self.expect(tag).map(|tlv| Reader::new(tlv.value))
    }

    pub fn inner(self) -> Result<Tlv<'a>> {
        Tlv::parse(self.value)
    }

    pub fn unsigned_integer(self) -> Result<&'a [u8]> {
        match self.expect(tag::INTEGER)?.value {
            [] => Err(DecodeError),
            [first, ..] if first & 0x80 != 0 => Err(DecodeError),
            [0, second, ..] if second & 0x80 == 0 => Err(DecodeError),
            [0, rest @ ..] if !rest.is_empty() => Ok(rest),
            value => Ok(value),
        }
    }

    pub fn bit_string_octets(self) -> Result<&'a [u8]> {
        match self.expect(tag::BIT_STRING)?.value {
            [0, octets @ ..] => Ok(octets),
            _ => Err(DecodeError),
        }
    }

    pub fn octet_string(self) -> Result<&'a [u8]> {
        self.expect(tag::OCTET_STRING).map(|tlv| tlv.value)
    }

    pub fn oid(self) -> Result<&'a [u8]> {
        self.expect(tag::OID).map(|tlv| tlv.value)
    }

    pub fn boolean(self) -> Result<bool> {
        match self.expect(tag::BOOLEAN)?.value {
            [0x00] => Ok(false),
            [0xff] => Ok(true),
            _ => Err(DecodeError),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    remaining: &'a [u8],
}

impl<'a> Reader<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    pub const fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.remaining.first().copied()
    }

    pub fn read(&mut self) -> Result<Tlv<'a>> {
        let (tlv, remaining) = Tlv::read(self.remaining)?;
        self.remaining = remaining;
        Ok(tlv)
    }

    pub fn read_tag(&mut self, tag: u8) -> Result<Tlv<'a>> {
        self.read()?.expect(tag)
    }

    pub fn read_optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>> {
        if self.peek_tag() == Some(tag) {
            self.read().map(Some)
        } else {
            Ok(None)
        }
    }

    pub fn finish(self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(DecodeError)
        }
    }
}

impl<'a> Iterator for Reader<'a> {
    type Item = Result<Tlv<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.is_empty() {
            return None;
        }
        let next = self.read();
        if next.is_err() {
            self.remaining = &[];
        }
        Some(next)
    }
}
