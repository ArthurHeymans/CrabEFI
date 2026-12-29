//! Translate hub-local SuperSpeedPlus sublink IDs into controller speed IDs.

use super::XhciError;
use alloc::vec::Vec;
use tock_registers::{LocalRegisterCopy, register_bitfields};
use zerocopy::byteorder::{LittleEndian, U16, U32};
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};

pub(super) const BOS_DESCRIPTOR_TYPE: u8 = 0x0f;

register_bitfields![u32,
    /// USB 3.2 Extended Port Status (GET_PORT_STATUS).
    EXTENDED_PORT_STATUS [
        RX_ID OFFSET(0) NUMBITS(4) [],
        TX_ID OFFSET(4) NUMBITS(4) [],
        RX_LANES OFFSET(8) NUMBITS(4) [],
        TX_LANES OFFSET(12) NUMBITS(4) [],
    ],
    /// USB 3.2 SuperSpeedPlus sublink speed attribute.
    SUBLINK_SPEED [
        ID OFFSET(0) NUMBITS(4) [],
        EXPONENT OFFSET(4) NUMBITS(2) [],
        TRANSMIT OFFSET(7) NUMBITS(1) [],
        PROTOCOL OFFSET(14) NUMBITS(2) [],
        MANTISSA OFFSET(16) NUMBITS(16) [],
    ],
    /// Protocol Speed ID (xHCI 1.2, 7.2.1). `ProtocolSpeedId` of the `xhci`
    /// crate cannot be made from a dword, and panics on the reserved type.
    SPEED_ID [
        ID OFFSET(0) NUMBITS(4) [],
        /// The rate is the mantissa times 1000 to this power, in bit/s.
        EXPONENT OFFSET(4) NUMBITS(2) [],
        TYPE OFFSET(6) NUMBITS(2) [
            Symmetric = 0,
            Receive = 2,
            Transmit = 3,
        ],
        MANTISSA OFFSET(16) NUMBITS(16) [],
    ],
];

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
pub(super) struct BosHeader {
    length: u8,
    descriptor_type: u8,
    total_length: U16<LittleEndian>,
    capabilities: u8,
}

impl BosHeader {
    pub fn total_length(bytes: &[u8]) -> Result<usize, XhciError> {
        let header = Self::ref_from_bytes(bytes).map_err(|_| XhciError::InvalidParameter)?;
        let length = usize::from(header.total_length.get());
        if header.length != 5 || header.descriptor_type != BOS_DESCRIPTOR_TYPE || length < 5 {
            return Err(XhciError::InvalidParameter);
        }
        Ok(length)
    }
}

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct SspHeader {
    length: u8,
    descriptor_type: u8,
    capability_type: u8,
    reserved: u8,
    attributes: U32<LittleEndian>,
    functionality: U16<LittleEndian>,
    reserved2: U16<LittleEndian>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LinkSpeed {
    rx_lane_bps: u64,
    tx_lane_bps: u64,
    rx_lanes: u8,
    tx_lanes: u8,
}

impl LinkSpeed {
    pub const SUPER: Self = Self {
        rx_lane_bps: 5_000_000_000,
        tx_lane_bps: 5_000_000_000,
        rx_lanes: 1,
        tx_lanes: 1,
    };

    fn default_id(self) -> Option<u8> {
        if self.rx_lane_bps != self.tx_lane_bps || self.rx_lanes != self.tx_lanes {
            return None;
        }
        match (self.rx_lane_bps, self.rx_lanes) {
            (5_000_000_000, 1) => Some(4),
            (10_000_000_000, 1) => Some(5),
            (5_000_000_000, 2) => Some(6),
            (10_000_000_000, 2) => Some(7),
            _ => None,
        }
    }
}

/// Entries from a hub's BOS, whose IDs need not match xHCI PSI IDs.
pub(super) struct SublinkSpeeds(Vec<u32>);

impl SublinkSpeeds {
    pub fn from_bos(bytes: &[u8]) -> Result<Option<Self>, XhciError> {
        let header = bytes.get(..5).ok_or(XhciError::InvalidParameter)?;
        let total = BosHeader::total_length(header)?;
        let mut descriptors = bytes.get(5..total).ok_or(XhciError::InvalidParameter)?;
        for _ in 0..header[4] {
            let length = usize::from(*descriptors.first().ok_or(XhciError::InvalidParameter)?);
            if length < 3 {
                return Err(XhciError::InvalidParameter);
            }
            let descriptor = descriptors
                .get(..length)
                .ok_or(XhciError::InvalidParameter)?;
            descriptors = &descriptors[length..];
            if descriptor[1] != 0x10 || descriptor[2] != 0x0a {
                continue;
            }
            let (ssp, attributes) =
                SspHeader::ref_from_prefix(descriptor).map_err(|_| XhciError::InvalidParameter)?;
            let count = ((ssp.attributes.get() & 0x1f) + 1) as usize;
            let attributes = attributes
                .get(..count * 4)
                .ok_or(XhciError::InvalidParameter)?;
            return Ok(Some(Self(
                attributes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|bytes| U32::<LittleEndian>::read_from_bytes(bytes).unwrap().get())
                    .collect(),
            )));
        }
        Ok(None)
    }

    pub fn port_speed(&self, status: u32) -> Option<LinkSpeed> {
        let rate = |id: u32, transmit: bool| {
            self.0.iter().find_map(|&attribute| {
                let attribute = LocalRegisterCopy::<u32, SUBLINK_SPEED::Register>::new(attribute);
                if attribute.read(SUBLINK_SPEED::ID) != id
                    || attribute.is_set(SUBLINK_SPEED::TRANSMIT) != transmit
                {
                    return None;
                }
                let exponent = attribute.read(SUBLINK_SPEED::EXPONENT);
                let mantissa = attribute.read(SUBLINK_SPEED::MANTISSA);
                let rate = u64::from(mantissa) * 1000u64.pow(exponent);
                (rate != 0 && attribute.read(SUBLINK_SPEED::PROTOCOL) <= 1).then_some(rate)
            })
        };
        let status = LocalRegisterCopy::<u32, EXTENDED_PORT_STATUS::Register>::new(status);
        Some(LinkSpeed {
            rx_lane_bps: rate(status.read(EXTENDED_PORT_STATUS::RX_ID), false)?,
            tx_lane_bps: rate(status.read(EXTENDED_PORT_STATUS::TX_ID), true)?,
            rx_lanes: u8::try_from(status.read(EXTENDED_PORT_STATUS::RX_LANES)).ok()? + 1,
            tx_lanes: u8::try_from(status.read(EXTENDED_PORT_STATUS::TX_LANES)).ok()? + 1,
        })
    }
}

#[derive(Default)]
struct SpeedId {
    id: u8,
    rx_bps: u64,
    tx_bps: u64,
}

/// One USB3 Supported Protocol capability and its optional speed table.
pub(super) struct Usb3Protocol {
    pub first_port: u8,
    pub port_count: u8,
    pub minor_revision: u8,
    speeds: Vec<SpeedId>,
}

impl Usb3Protocol {
    pub fn new(first_port: u8, port_count: u8, minor_revision: u8) -> Self {
        Self {
            first_port,
            port_count,
            minor_revision,
            speeds: Vec::new(),
        }
    }

    pub fn contains(&self, port: u8) -> bool {
        port >= self.first_port && port - self.first_port < self.port_count
    }

    /// Add a Protocol Speed ID dword of the controller.
    pub fn add_speed_id(&mut self, dword: u32) {
        let speed_id = LocalRegisterCopy::<u32, SPEED_ID::Register>::new(dword);
        let id = u8::try_from(speed_id.read(SPEED_ID::ID)).expect("speed ID is a four-bit field");
        let rate = u64::from(speed_id.read(SPEED_ID::MANTISSA))
            * 1000u64.pow(speed_id.read(SPEED_ID::EXPONENT));
        let index = self
            .speeds
            .iter()
            .position(|speed| speed.id == id)
            .unwrap_or_else(|| {
                self.speeds.push(SpeedId {
                    id,
                    ..SpeedId::default()
                });
                self.speeds.len() - 1
            });
        let speed = &mut self.speeds[index];
        match speed_id.read_as_enum(SPEED_ID::TYPE) {
            Some(SPEED_ID::TYPE::Value::Symmetric) => {
                speed.rx_bps = rate;
                speed.tx_bps = rate;
            }
            Some(SPEED_ID::TYPE::Value::Receive) => speed.rx_bps = rate,
            Some(SPEED_ID::TYPE::Value::Transmit) => speed.tx_bps = rate,
            // Reserved
            None => {}
        }
    }

    pub fn speed_id(&self, link: LinkSpeed) -> Option<u8> {
        let default = link.default_id();
        if self.speeds.is_empty() {
            return default.filter(|id| match id {
                4 => true,
                5 => self.minor_revision >= 0x10,
                6 | 7 => self.minor_revision >= 0x20,
                _ => false,
            });
        }
        let matches = |speed: &&SpeedId| {
            speed.id != 0
                && speed.rx_bps == link.rx_lane_bps * u64::from(link.rx_lanes)
                && speed.tx_bps == link.tx_lane_bps * u64::from(link.tx_lanes)
        };
        self.speeds
            .iter()
            .filter(matches)
            .find(|speed| Some(speed.id) == default)
            .or_else(|| self.speeds.iter().find(matches))
            .map(|speed| speed.id)
    }
}
