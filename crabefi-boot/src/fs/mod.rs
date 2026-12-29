pub mod boot;
#[cfg(all(feature = "ext4", target_arch = "x86_64"))]
mod ext;
pub mod fat;
pub mod gpt;
pub mod iso9660;
#[cfg(all(test, not(miri)))]
mod test_disk;

pub fn linux_path_to_fat(path: &str) -> Result<heapless::String<128>, PathConversionError> {
    if path.split(['/', '\\']).any(|component| component == "..") {
        return Err(PathConversionError::DirectoryTraversal);
    }

    let mut fat_path: heapless::String<128> = heapless::String::new();

    let path = path.trim_start_matches('/');

    for c in path.chars() {
        let ch = if c == '/' { '\\' } else { c };
        fat_path
            .push(ch)
            .map_err(|_| PathConversionError::PathTooLong)?;
    }

    Ok(fat_path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathConversionError {
    DirectoryTraversal,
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
