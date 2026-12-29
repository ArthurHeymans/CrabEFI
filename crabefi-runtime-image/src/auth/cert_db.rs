//! Signer bindings of private authenticated variables, kept like EDK2's
//! AuthVariableLib: "certdb" (NV|BS|RT|AT) for non-volatile and "certdbv"
//! (BS|RT|AT) for volatile variables, under gEfiCertDbGuid.
//!
//! Layout: UINT32 total size, then per variable a [`NodeHeader`], CHAR16
//! Name[], UINT8 CertData[]. CertData is the 32-byte
//! [`PrivateSigner`](super::crypto::PrivateSigner) digest; EDK2's older
//! whole-certificate entries never match one.

use crabefi_efi_types::secure_boot::name_matches;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, little_endian::U32};

use crate::{
    efi::{Status, VariableAttributes},
    store::VariableTransaction,
};

/// gEfiCertDbGuid {d9bee56e-75dc-49d9-b4d7-b534210f637a}.
pub const GUID: [u8; 16] = [
    0x6e, 0xe5, 0xbe, 0xd9, 0xdc, 0x75, 0xd9, 0x49, 0xb4, 0xd7, 0xb5, 0x34, 0x21, 0x0f, 0x63, 0x7a,
];
const NAME: &[u16] = &[
    b'c' as u16,
    b'e' as u16,
    b'r' as u16,
    b't' as u16,
    b'd' as u16,
    b'b' as u16,
];
const VOLATILE_NAME: &[u16] = &[
    b'c' as u16,
    b'e' as u16,
    b'r' as u16,
    b't' as u16,
    b'd' as u16,
    b'b' as u16,
    b'v' as u16,
];
pub const DIGEST_SIZE: usize = 32;

/// `AUTH_CERT_DB_DATA`
#[repr(C)]
#[derive(FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
struct NodeHeader {
    guid: [u8; 16],
    /// Size of the node with its name and data.
    size: U32,
    /// UTF-16 units, without a terminator.
    name_len: U32,
    data_size: U32,
}

/// Whether a variable is one of the binding databases.
pub fn is_cert_db(guid: &[u8; 16], name: &[u16]) -> bool {
    *guid == GUID && (name_matches(name, NAME) || name_matches(name, VOLATILE_NAME))
}

/// The database holding bindings of (non-)volatile variables.
pub fn name(nonvolatile: bool) -> &'static [u16] {
    if nonvolatile { NAME } else { VOLATILE_NAME }
}

pub fn attributes(nonvolatile: bool) -> VariableAttributes {
    let attributes = VariableAttributes::BOOTSERVICE_ACCESS
        | VariableAttributes::RUNTIME_ACCESS
        | VariableAttributes::TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
    if nonvolatile {
        attributes | VariableAttributes::NON_VOLATILE
    } else {
        attributes
    }
}

struct Node<'a> {
    guid: &'a [u8; 16],
    /// UTF-16LE name bytes.
    name: &'a [u8],
    data: &'a [u8],
    size: usize,
}

impl Node<'_> {
    fn matches(&self, guid: &[u8; 16], name: &[u16]) -> bool {
        self.guid == guid
            && self.name.len() == name.len().saturating_mul(2)
            && self
                .name
                .as_chunks::<2>()
                .0
                .iter()
                .zip(name)
                .all(|(bytes, unit)| *bytes == unit.to_le_bytes())
    }
}

/// The nodes of `db`, or `None` when its list size does not match.
fn nodes(db: &[u8]) -> Option<&[u8]> {
    if db.is_empty() {
        return Some(&[]);
    }
    let (size, nodes) = U32::ref_from_prefix(db).ok()?;
    (size.get() as usize == db.len()).then_some(nodes)
}

/// The node at the start of `nodes`, `None` when malformed.
fn node(nodes: &[u8]) -> Option<Node<'_>> {
    let (header, tail) = NodeHeader::ref_from_prefix(nodes).ok()?;
    let size = header.size.get() as usize;
    let name_size = (header.name_len.get() as usize).checked_mul(2)?;
    let (name, tail) = tail.split_at_checked(name_size)?;
    let data = tail.get(..header.data_size.get() as usize)?;
    if size_of::<NodeHeader>() + name.len() + data.len() != size {
        return None;
    }
    Some(Node {
        guid: &header.guid,
        name,
        data,
        size,
    })
}

/// The binding of (`guid`, `name`) in `db`. A malformed database binds
/// nothing, so updates of private variables fail closed.
pub fn find<'a>(db: &'a [u8], guid: &[u8; 16], name: &[u16]) -> Option<&'a [u8]> {
    let mut rest = nodes(db)?;
    while !rest.is_empty() {
        let node = node(rest)?;
        if node.matches(guid, name) {
            return Some(node.data);
        }
        rest = rest.get(node.size..)?;
    }
    None
}

/// Stage `db` without the node of (`guid`, `name`), plus one binding it to
/// `digest` when given. Returns the staged length.
pub fn stage(
    transaction: &mut VariableTransaction,
    db: &[u8],
    guid: &[u8; 16],
    name: &[u16],
    digest: Option<&[u8; DIGEST_SIZE]>,
) -> Result<usize, Status> {
    let mut rest = nodes(db).ok_or(Status::DEVICE_ERROR)?;
    let mut length = size_of::<U32>();
    while !rest.is_empty() {
        let node = node(rest).ok_or(Status::DEVICE_ERROR)?;
        if !node.matches(guid, name) {
            length =
                transaction.push(length, rest.get(..node.size).ok_or(Status::DEVICE_ERROR)?)?;
        }
        rest = rest.get(node.size..).ok_or(Status::DEVICE_ERROR)?;
    }
    if let Some(digest) = digest {
        let name_units = u32::try_from(name.len()).map_err(|_| Status::INVALID_PARAMETER)?;
        let overhead = u32::try_from(size_of::<NodeHeader>() + DIGEST_SIZE)
            .map_err(|_| Status::INVALID_PARAMETER)?;
        let data_size = u32::try_from(DIGEST_SIZE).map_err(|_| Status::INVALID_PARAMETER)?;
        let node_size = name_units
            .checked_mul(2)
            .and_then(|size| size.checked_add(overhead))
            .ok_or(Status::INVALID_PARAMETER)?;
        let header = NodeHeader {
            guid: *guid,
            size: node_size.into(),
            name_len: name_units.into(),
            data_size: U32::new(data_size),
        };
        length = transaction.push(length, header.as_bytes())?;
        for unit in name {
            length = transaction.push(length, &unit.to_le_bytes())?;
        }
        length = transaction.push(length, digest)?;
    }
    let list_size = u32::try_from(length).map_err(|_| Status::OUT_OF_RESOURCES)?;
    transaction.push(0, &list_size.to_le_bytes())?;
    Ok(length)
}
