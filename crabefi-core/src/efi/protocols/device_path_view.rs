//! Bounded, checked views of caller-supplied device paths.
//!
//! A device path reaches firmware as a raw pointer to a chain of
//! variable-length nodes whose lengths the caller controls. [`DevicePath`]
//! and [`Node`] are built from such a pointer in one place, after the chain
//! has been walked under [`MAX_DEVICE_PATH_SIZE`]; after that, every walker
//! and formatter reads the bytes through checked slice indexing. A malformed
//! node can produce an error or a generic rendering, never a read outside the
//! path.

use alloc::vec::Vec;
use r_efi::protocols::device_path::{End, Protocol, TYPE_END};
use zerocopy::IntoBytes;

use super::device_path::{MAX_DEVICE_PATH_SIZE, MIN_NODE_LENGTH, device_path_size};
use super::device_path_nodes::{EndNode, NodeType};

const HEADER: usize = MIN_NODE_LENGTH as usize;

/// A well-formed device path: nodes of at least four bytes, ending in exactly
/// one End-Entire node, with End-Instance separators allowed in between.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DevicePath<'a> {
    bytes: &'a [u8],
}

impl<'a> DevicePath<'a> {
    /// The device path at the start of `bytes`, if one ends within them and
    /// within [`MAX_DEVICE_PATH_SIZE`]. Bytes after its End-Entire node are
    /// not part of it.
    pub(crate) fn parse(bytes: &'a [u8]) -> Option<Self> {
        let bytes = &bytes[..bytes.len().min(MAX_DEVICE_PATH_SIZE)];
        let mut offset = 0;
        loop {
            let node = Node::parse(bytes.get(offset..)?)?;
            offset += node.len();
            if node.kind() == TYPE_END {
                if node.len() != HEADER {
                    return None;
                }
                match node.subtype() {
                    End::SUBTYPE_ENTIRE => {
                        return Some(Self {
                            bytes: &bytes[..offset],
                        });
                    }
                    End::SUBTYPE_INSTANCE => {}
                    _ => return None,
                }
            }
        }
    }

    /// View the device path a caller passed by pointer.
    ///
    /// # Safety
    /// `path` must be null or point to one live, initialized allocation that
    /// holds a complete device path, ending in End-Entire, and stays
    /// unmodified for `'a`. The walk is bounded by [`MAX_DEVICE_PATH_SIZE`]
    /// and rejects malformed node chains, but it trusts each header's length
    /// to stay inside that allocation: no walk can make a truncated buffer or
    /// an arbitrary pointer safe to read.
    pub(crate) unsafe fn from_raw(path: *const Protocol) -> Option<Self> {
        // SAFETY: forwarded from the caller. A nonzero size means the bounded
        // walk read exactly this many bytes and found End-Entire at the end.
        let size = unsafe { device_path_size(path) };
        if size == 0 {
            return None;
        }
        // SAFETY: the walk above read every one of these bytes.
        Self::parse(unsafe { core::slice::from_raw_parts(path.cast::<u8>(), size) })
    }

    /// The whole path, including its End-Entire node.
    pub(crate) fn as_bytes(self) -> &'a [u8] {
        self.bytes
    }

    /// The path without its End-Entire node.
    pub(crate) fn body(self) -> &'a [u8] {
        &self.bytes[..self.bytes.len() - HEADER]
    }

    /// Every node before End-Entire, End-Instance separators included.
    pub(crate) fn nodes(self) -> impl Iterator<Item = Node<'a>> {
        let mut rest = self.body();
        core::iter::from_fn(move || {
            // `parse` checked that the body is a whole number of nodes.
            let node = Node::parse(rest)?;
            rest = &rest[node.len()..];
            Some(node)
        })
    }

    /// Whether the path has more than one instance.
    pub(crate) fn is_multi_instance(self) -> bool {
        self.nodes().any(|node| node.is_end_instance())
    }

    /// The first instance, without its terminator, and the remaining path
    /// after an End-Instance separator, if there is one.
    pub(crate) fn split_first_instance(self) -> (&'a [u8], Option<DevicePath<'a>>) {
        let mut offset = 0;
        for node in self.nodes() {
            if node.is_end_instance() {
                let rest = Self {
                    bytes: &self.bytes[offset + HEADER..],
                };
                return (&self.bytes[..offset], Some(rest));
            }
            offset += node.len();
        }
        (self.body(), None)
    }

    /// If `prefix`'s nodes start this path's first instance, the offset just
    /// past them. This is the match LocateDevicePath performs: it never
    /// consumes an instance separator.
    pub(crate) fn strip_prefix(self, prefix: DevicePath<'_>) -> Option<usize> {
        let (first, _) = self.split_first_instance();
        first
            .starts_with(prefix.body())
            .then_some(prefix.body().len())
    }
}

/// One device path node: a four-byte header and its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Node<'a> {
    bytes: &'a [u8],
}

impl<'a> Node<'a> {
    /// The node at the start of `bytes`, if its length field is at least the
    /// header size and fits within `bytes`.
    pub(crate) fn parse(bytes: &'a [u8]) -> Option<Self> {
        let header = bytes.get(..HEADER)?;
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if len < HEADER {
            return None;
        }
        Some(Self {
            bytes: bytes.get(..len)?,
        })
    }

    /// View a single node a caller passed by pointer.
    ///
    /// # Safety
    /// `node` must be null or point to one live, initialized allocation that
    /// holds a node header followed by as many bytes as the header's length
    /// field claims, unmodified for `'a`.
    pub(crate) unsafe fn from_raw(node: *const Protocol) -> Option<Self> {
        if node.is_null() {
            return None;
        }
        // SAFETY: the caller guarantees a readable header.
        let header = unsafe { core::slice::from_raw_parts(node.cast::<u8>(), HEADER) };
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if len < HEADER {
            return None;
        }
        // SAFETY: the caller guarantees the node's claimed length is readable.
        Self::parse(unsafe { core::slice::from_raw_parts(node.cast::<u8>(), len) })
    }

    pub(crate) fn kind(self) -> u8 {
        self.bytes[0]
    }

    pub(crate) fn subtype(self) -> u8 {
        self.bytes[1]
    }

    /// Length including the header.
    pub(crate) fn len(self) -> usize {
        self.bytes.len()
    }

    pub(crate) fn as_bytes(self) -> &'a [u8] {
        self.bytes
    }

    /// Bytes after the header.
    pub(crate) fn payload(self) -> &'a [u8] {
        &self.bytes[HEADER..]
    }

    pub(crate) fn is_end_instance(self) -> bool {
        self.kind() == TYPE_END && self.subtype() == End::SUBTYPE_INSTANCE
    }

    /// This node as a `T`, if it has that type and is long enough.
    pub(crate) fn get<T: NodeType>(self) -> Option<&'a T> {
        if (self.kind(), self.subtype()) != (T::TYPE, T::SUBTYPE) {
            return None;
        }
        T::ref_from_prefix(self.bytes).ok().map(|(node, _)| node)
    }

    /// This node as a `T`, if it has that type and exactly its length.
    pub(crate) fn get_exact<T: NodeType>(self) -> Option<&'a T> {
        self.get().filter(|_| self.len() == size_of::<T>())
    }
}

/// Build `body` followed by an End-Entire node, or `None` when the result
/// would exceed [`MAX_DEVICE_PATH_SIZE`] or the heap cannot hold it.
pub(crate) fn terminated(body: &[&[u8]]) -> Option<Vec<u8>> {
    let len = body
        .iter()
        .try_fold(HEADER, |len, part| len.checked_add(part.len()))
        // Never build a path this firmware would then refuse to read.
        .filter(|&len| len <= MAX_DEVICE_PATH_SIZE)?;
    let mut path = Vec::new();
    path.try_reserve_exact(len).ok()?;
    for part in body {
        path.extend_from_slice(part);
    }
    path.extend_from_slice(EndNode::ENTIRE.as_bytes());
    Some(path)
}
