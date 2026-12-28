//! Filesystem support
//!
//! FAT for EFI System Partitions and El Torito boot images, and optional
//! read-only ext2/ext3/ext4 for direct Linux boot.

pub mod boot;
#[cfg(all(feature = "ext4", target_arch = "x86_64"))]
mod ext;
pub mod fat;
pub mod gpt;
pub mod iso9660;
#[cfg(all(test, not(miri)))]
mod test_disk;

/// Convert a Linux-style path (forward slashes) to FAT-style path (backslashes)
///
/// - Strips leading slash
/// - Converts forward slashes to backslashes
/// - Rejects paths containing ".." (directory traversal)
///
/// # Arguments
///
/// * `path` - Linux-style path (e.g., "/boot/vmlinuz-linux")
///
/// # Returns
///
/// FAT-style path (e.g., "boot\\vmlinuz-linux") or an error if the path is invalid
pub fn linux_path_to_fat(path: &str) -> Result<heapless::String<128>, PathConversionError> {
    // Reject directory traversal attempts (check each path component, accepting
    // both Linux and FAT separators because callers may pass mixed paths).
    if path.split(['/', '\\']).any(|component| component == "..") {
        return Err(PathConversionError::DirectoryTraversal);
    }

    let mut fat_path: heapless::String<128> = heapless::String::new();

    // Strip leading slash
    let path = path.trim_start_matches('/');

    // Convert forward slashes to backslashes
    for c in path.chars() {
        let ch = if c == '/' { '\\' } else { c };
        fat_path
            .push(ch)
            .map_err(|_| PathConversionError::PathTooLong)?;
    }

    Ok(fat_path)
}

/// Errors that can occur during path conversion
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathConversionError {
    /// Path contains ".." which could be a directory traversal attack
    DirectoryTraversal,
    /// Path is too long (exceeds 128 characters)
    PathTooLong,
}

impl core::fmt::Display for PathConversionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PathConversionError::DirectoryTraversal => write!(f, "directory traversal rejected"),
            PathConversionError::PathTooLong => write!(f, "path too long"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_cannot_go_up() {
        for path in ["/EFI/BOOT/../a.efi", "\\EFI\\BOOT\\..\\a.efi"] {
            assert_eq!(
                linux_path_to_fat(path),
                Err(PathConversionError::DirectoryTraversal)
            );
        }
    }
}
