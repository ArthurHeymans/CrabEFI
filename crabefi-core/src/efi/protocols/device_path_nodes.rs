//! The device path nodes CrabEFI builds, formats and parses from text.
//!
//! Each node is one struct with its type, sub-type and layout.

use alloc::vec::Vec;

use r_efi::efi::Guid;
use r_efi::protocols::device_path::{
    End, Hardware, Media, TYPE_ACPI, TYPE_END, TYPE_HARDWARE, TYPE_MEDIA, TYPE_MESSAGING,
};
use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::fs::gpt::PartitionSignature;

/// `EFI_DEVICE_PATH_PROTOCOL`, the header of every node.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct Header {
    pub(crate) r#type: u8,
    pub(crate) sub_type: u8,
    pub(crate) length: U16,
}

const fn node_length<T>() -> U16 {
    let size = size_of::<T>();
    assert!(size <= u16::MAX as usize);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the assertion checks the node size fits u16"
    )]
    let size = size as u16;
    U16::new(size)
}

impl Header {
    /// The header of a node of the fixed-size type `T`.
    const fn of<T: NodeType>() -> Self {
        Self {
            r#type: T::TYPE,
            sub_type: T::SUBTYPE,
            length: node_length::<T>(),
        }
    }
}

/// A node with a fixed layout, header included.
pub(crate) trait NodeType:
    FromBytes + IntoBytes + Immutable + KnownLayout + Unaligned
{
    const TYPE: u8;
    const SUBTYPE: u8;
}

macro_rules! nodes {
    ($(
        $(#[$doc:meta])*
        $name:ident = ($type:expr, $sub_type:expr) { $($(#[$field_doc:meta])* $field:ident: $ty:ty,)* }
    )*) => {$(
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
        #[repr(C)]
        pub(crate) struct $name {
            header: Header,
            $($(#[$field_doc])* pub(crate) $field: $ty,)*
        }

        impl NodeType for $name {
            const TYPE: u8 = $type;
            const SUBTYPE: u8 = $sub_type;
        }
    )*};
}

nodes! {
    /// `Pci(Device,Function)`
    PciNode = (TYPE_HARDWARE, Hardware::SUBTYPE_PCI) {
        function: u8,
        device: u8,
    }

    /// `MemoryMapped(Type,First,Last)`
    MemoryMappedNode = (TYPE_HARDWARE, Hardware::SUBTYPE_MMAP) {
        memory_type: U32,
        first: U64,
        last: U64,
    }

    /// `VenHw(GUID,Data)` with four bytes of data
    VendorHardwareNode = (TYPE_HARDWARE, Hardware::SUBTYPE_VENDOR) {
        guid: [u8; 16],
        data: U32,
    }

    /// `Acpi(HID,UID)`, or `PciRoot(UID)` and `PcieRoot(UID)`
    AcpiNode = (TYPE_ACPI, 0x01) {
        hid: U32,
        uid: U32,
    }

    /// `Scsi(Target,LUN)`
    ScsiNode = (TYPE_MESSAGING, 0x02) {
        target: U16,
        lun: U16,
    }

    /// `USB(Port,Interface)`
    UsbNode = (TYPE_MESSAGING, 0x05) {
        port: u8,
        interface: u8,
    }

    /// `MAC(Address,IfType)`
    MacAddressNode = (TYPE_MESSAGING, 0x0b) {
        address: [u8; 32],
        if_type: u8,
    }

    /// `Sata(Port,PortMultiplierPort,LUN)`
    SataNode = (TYPE_MESSAGING, 0x12) {
        port: U16,
        port_multiplier_port: U16,
        lun: U16,
    }

    /// `NVMe(NamespaceId,EUI-64)`
    NvmeNode = (TYPE_MESSAGING, 0x17) {
        namespace_id: U32,
        /// Zero when unknown.
        eui64: [u8; 8],
    }

    /// `HD(Partition,Type,Signature,Start,Size)`
    HardDriveNode = (TYPE_MEDIA, Media::SUBTYPE_HARDDRIVE) {
        partition_number: U32,
        partition_start: U64,
        partition_size: U64,
        partition_signature: [u8; 16],
        partition_format: u8,
        signature_type: u8,
    }

    /// `CDROM(Entry,Start,Size)`, a boot entry of the El Torito catalog
    CdromNode = (TYPE_MEDIA, Media::SUBTYPE_CDROM) {
        boot_entry: U32,
        partition_start: U64,
        partition_size: U64,
    }

    /// `VenMedia(GUID)`, without the optional data
    VendorMediaNode = (TYPE_MEDIA, Media::SUBTYPE_VENDOR) {
        guid: [u8; 16],
    }
}

/// An End node. It has no payload, so it is only a header.
pub(crate) struct EndNode;

impl EndNode {
    pub(crate) const ENTIRE: Header = Self::header(End::SUBTYPE_ENTIRE);
    pub(crate) const INSTANCE: Header = Self::header(End::SUBTYPE_INSTANCE);

    const fn header(sub_type: u8) -> Header {
        Header {
            r#type: TYPE_END,
            sub_type,
            length: node_length::<Header>(),
        }
    }
}

impl PciNode {
    pub(crate) fn new(device: u8, function: u8) -> Self {
        Self {
            header: Header::of::<Self>(),
            function,
            device,
        }
    }
}

impl MemoryMappedNode {
    pub(crate) fn new(memory_type: u32, first: u64, last: u64) -> Self {
        Self {
            header: Header::of::<Self>(),
            memory_type: memory_type.into(),
            first: first.into(),
            last: last.into(),
        }
    }
}

impl VendorHardwareNode {
    pub(crate) fn new(guid: &Guid, data: u32) -> Self {
        Self {
            header: Header::of::<Self>(),
            guid: *guid.as_bytes(),
            data: data.into(),
        }
    }
}

/// The compressed EISA ID of `PNPxxxx`.
const fn pnp(id: u32) -> u32 {
    id << 16 | AcpiNode::PNP_VENDOR
}

impl AcpiNode {
    /// The low half of every `PNPxxxx` ID.
    pub(crate) const PNP_VENDOR: u32 = 0x41d0;
    pub(crate) const PCI_ROOT_HID: u32 = pnp(0x0a03);
    pub(crate) const PCIE_ROOT_HID: u32 = pnp(0x0a08);

    pub(crate) fn new(hid: u32, uid: u32) -> Self {
        Self {
            header: Header::of::<Self>(),
            hid: hid.into(),
            uid: uid.into(),
        }
    }

    pub(crate) fn pci_root(uid: u32) -> Self {
        Self::new(Self::PCI_ROOT_HID, uid)
    }

    /// The HID that `text` names if it is `PNPxxxx`.
    pub(crate) fn pnp_hid(text: &str) -> Option<u32> {
        let (vendor, id) = text.split_at_checked(3)?;
        if !vendor.eq_ignore_ascii_case("PNP") || id.len() != 4 {
            return None;
        }
        u32::try_from(hex_u64(id)?).ok().map(pnp)
    }
}

impl ScsiNode {
    pub(crate) fn new(target: u16, lun: u16) -> Self {
        Self {
            header: Header::of::<Self>(),
            target: target.into(),
            lun: lun.into(),
        }
    }
}

impl UsbNode {
    pub(crate) fn new(port: u8, interface: u8) -> Self {
        Self {
            header: Header::of::<Self>(),
            port,
            interface,
        }
    }
}

impl MacAddressNode {
    /// RFC 3232 interface type for Ethernet
    const IF_TYPE_ETHERNET: u8 = 0x01;

    pub(crate) fn new_ethernet(mac: [u8; 6]) -> Self {
        let mut address = [0; 32];
        address[..6].copy_from_slice(&mac);
        Self {
            header: Header::of::<Self>(),
            address,
            if_type: Self::IF_TYPE_ETHERNET,
        }
    }
}

impl SataNode {
    /// The port multiplier port of a drive that is not behind one.
    pub(crate) const NO_PORT_MULTIPLIER: u16 = 0xffff;

    pub(crate) fn new(port: u16, port_multiplier_port: u16, lun: u16) -> Self {
        Self {
            header: Header::of::<Self>(),
            port: port.into(),
            port_multiplier_port: port_multiplier_port.into(),
            lun: lun.into(),
        }
    }

    /// A drive attached directly to `port`.
    pub(crate) fn direct(port: u16) -> Self {
        Self::new(port, Self::NO_PORT_MULTIPLIER, 0)
    }
}

impl NvmeNode {
    pub(crate) fn new(namespace_id: u32, eui64: [u8; 8]) -> Self {
        Self {
            header: Header::of::<Self>(),
            namespace_id: namespace_id.into(),
            eui64,
        }
    }
}

impl HardDriveNode {
    pub(crate) const SIGNATURE_MBR: u8 = 0x01;
    pub(crate) const SIGNATURE_GUID: u8 = 0x02;
    const FORMAT_MBR: u8 = 0x01;
    const FORMAT_GPT: u8 = 0x02;

    pub(crate) fn new(number: u32, start: u64, size: u64, signature: PartitionSignature) -> Self {
        let mut partition_signature = [0; 16];
        let (signature_type, partition_format) = match signature {
            PartitionSignature::Gpt(guid) => {
                partition_signature = guid;
                (Self::SIGNATURE_GUID, Self::FORMAT_GPT)
            }
            PartitionSignature::Mbr(disk) => {
                partition_signature[..4].copy_from_slice(U32::new(disk).as_bytes());
                (Self::SIGNATURE_MBR, Self::FORMAT_MBR)
            }
            // For example El Torito synthetic partitions.
            PartitionSignature::None => (0, 0),
        };
        Self {
            header: Header::of::<Self>(),
            partition_number: number.into(),
            partition_start: start.into(),
            partition_size: size.into(),
            partition_signature,
            partition_format,
            signature_type,
        }
    }

    /// The disk signature, if this node has one of type MBR.
    pub(crate) fn mbr_signature(&self) -> u32 {
        let [disk, ..] = <[U32; 4]>::read_from_bytes(&self.partition_signature).unwrap_or_default();
        disk.get()
    }
}

impl CdromNode {
    pub(crate) fn new(boot_entry: u32, partition_start: u64, partition_size: u64) -> Self {
        Self {
            header: Header::of::<Self>(),
            boot_entry: boot_entry.into(),
            partition_start: partition_start.into(),
            partition_size: partition_size.into(),
        }
    }
}

impl VendorMediaNode {
    pub(crate) fn new(guid: [u8; 16]) -> Self {
        Self {
            header: Header::of::<Self>(),
            guid,
        }
    }
}

/// Parse an unsigned hexadecimal integer with ASCII hex digits only.
pub(crate) fn hex_u64(digits: &str) -> Option<u64> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

/// Append a Media/FilePath node (`path` as NUL-terminated UTF-16, with `/` as `\`)
/// to `out`.
///
/// `None` when it is too long for the length field, would exceed `max_total`,
/// or the heap cannot hold it.
pub(crate) fn push_file_path_node(out: &mut Vec<u8>, path: &str, max_total: usize) -> Option<()> {
    let units = path.encode_utf16().chain([0]);
    let length =
        size_of::<Header>().checked_add(units.clone().count().checked_mul(size_of::<U16>())?)?;
    let header = Header {
        r#type: TYPE_MEDIA,
        sub_type: Media::SUBTYPE_FILE_PATH,
        length: u16::try_from(length).ok()?.into(),
    };
    if out.len().checked_add(length)? > max_total {
        return None;
    }
    out.try_reserve(length).ok()?;
    out.extend_from_slice(header.as_bytes());
    for unit in units {
        let unit = if unit == u16::from(b'/') {
            u16::from(b'\\')
        } else {
            unit
        };
        out.extend_from_slice(U16::new(unit).as_bytes());
    }
    Some(())
}

/// A Media/FilePath node: `path` as NUL-terminated UTF-16, with `/` as `\`.
///
/// `None` when it is too long for the length field or the heap cannot hold it.
pub(crate) fn file_path_node(path: &str) -> Option<Vec<u8>> {
    let mut node = Vec::new();
    push_file_path_node(&mut node, path, usize::MAX)?;
    Some(node)
}
