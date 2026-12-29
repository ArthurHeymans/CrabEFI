use alloc::string::String;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

pub const MAX_INITRDS: usize = 8;
pub const MAX_CMDLINE_LEN: usize = 4096;
pub type Initrds = Vec<String>;

#[derive(Debug, Clone, Default)]
pub enum BootEntryKind {
    #[default]
    Uefi,
    BlsLinux {
        linux_path: String,
        initrd_paths: Initrds,
        cmdline: String,
    },
    BlsUki,
    GrubLinux {
        linux_path: String,
        initrd_paths: Initrds,
        cmdline: String,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BootCategory {
    #[default]
    Uefi,
    Bls,
    Grub,
}

impl BootCategory {
    pub fn display_name(&self) -> &'static str {
        match self {
            BootCategory::Uefi => "UEFI Boot",
            BootCategory::Bls => "Boot Loader Spec",
            BootCategory::Grub => "GRUB Entries",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct BootEntry {
    pub name: String,
    pub path: String,
    pub partition_num: u32,
    pub kind: BootEntryKind,
    pub category: BootCategory,
}

impl BootEntry {
    pub fn new(
        name: &str,
        path: &str,
        partition_num: u32,
        kind: BootEntryKind,
        category: BootCategory,
    ) -> Self {
        Self {
            name: String::from(name),
            path: String::from(path),
            partition_num,
            kind,
            category,
        }
    }

    pub fn is_linux_boot(&self) -> bool {
        matches!(
            self.kind,
            BootEntryKind::BlsLinux { .. } | BootEntryKind::GrubLinux { .. }
        )
    }

    pub fn has_cmdline(&self) -> bool {
        self.is_linux_boot()
    }

    pub fn get_cmdline(&self) -> Option<&String> {
        match &self.kind {
            BootEntryKind::BlsLinux { cmdline, .. } | BootEntryKind::GrubLinux { cmdline, .. } => {
                Some(cmdline)
            }
            _ => None,
        }
    }

    pub fn get_cmdline_mut(&mut self) -> Option<&mut String> {
        match &mut self.kind {
            BootEntryKind::BlsLinux { cmdline, .. } | BootEntryKind::GrubLinux { cmdline, .. } => {
                Some(cmdline)
            }
            _ => None,
        }
    }
}

pub trait MenuEntry: Deref<Target = BootEntry> + DerefMut {
    fn disk_name(&self) -> String;
    fn disk_detail(&self) -> String {
        self.disk_name()
    }
    fn same_disk(&self, other: &Self) -> bool;
}

#[derive(Debug, Clone)]
pub struct DiskEntry {
    pub entry: BootEntry,
    pub disk: usize,
    pub disk_name: String,
}
impl Deref for DiskEntry {
    type Target = BootEntry;
    fn deref(&self) -> &BootEntry {
        &self.entry
    }
}
impl DerefMut for DiskEntry {
    fn deref_mut(&mut self) -> &mut BootEntry {
        &mut self.entry
    }
}
impl MenuEntry for DiskEntry {
    fn disk_name(&self) -> String {
        self.disk_name.clone()
    }
    fn same_disk(&self, other: &Self) -> bool {
        self.disk == other.disk
    }
}

#[derive(Debug, Clone)]
pub struct BootMenu<E> {
    pub entries: alloc::vec::Vec<E>,
    pub selected: usize,
    pub timeout_seconds: u32,
    edited_cmdline: Option<(usize, String)>,
}

impl<E> Default for BootMenu<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E> BootMenu<E> {
    pub const fn new() -> Self {
        Self {
            entries: alloc::vec::Vec::new(),
            selected: 0,
            timeout_seconds: 0,
            edited_cmdline: None,
        }
    }

    pub fn add_entry(&mut self, entry: E) -> bool {
        if self.entries.try_reserve(1).is_err() {
            return false;
        }
        self.entries.push(entry);
        true
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn get_entry(&self, index: usize) -> Option<&E> {
        self.entries.get(index)
    }

    pub fn set_edited_cmdline(&mut self, index: usize, cmdline: String) {
        self.edited_cmdline = Some((index, cmdline));
    }

    pub fn edited_cmdline(&self, index: usize) -> Option<&str> {
        self.edited_cmdline
            .as_ref()
            .filter(|(edited, _)| *edited == index)
            .map(|(_, cmdline)| cmdline.as_str())
    }

    pub fn clear_edited_cmdline(&mut self) {
        self.edited_cmdline = None;
    }

    pub fn select_previous(&mut self) {
        if self.selected > 0 {
            self.selected -= 1;
        }
    }

    pub fn select_next(&mut self) {
        if self.selected + 1 < self.entries.len() {
            self.selected += 1;
        }
    }

    pub fn set_timeout(&mut self, seconds: u32) {
        self.timeout_seconds = seconds;
    }
}

impl<E: MenuEntry> BootMenu<E> {
    pub fn effective_cmdline(&self, index: usize) -> Option<&str> {
        self.edited_cmdline(index).or_else(|| {
            self.entries
                .get(index)
                .and_then(|entry| entry.get_cmdline())
                .map(|cmdline| cmdline.as_str())
        })
    }

    pub fn entry_for_boot(&self, index: usize) -> Option<E>
    where
        E: Clone,
    {
        let mut entry = self.entries.get(index)?.clone();
        if let Some(edited) = self.edited_cmdline(index)
            && let Some(cmdline) = entry.get_cmdline_mut()
        {
            cmdline.clear();
            cmdline.push_str(edited);
        }
        Some(entry)
    }
}

#[cfg(test)]
mod one_shot_cmdline_tests {
    use super::*;

    fn linux_menu() -> BootMenu<DiskEntry> {
        let mut menu = BootMenu::new();
        assert!(menu.add_entry(DiskEntry {
            entry: BootEntry::new(
                "Linux",
                "",
                1,
                BootEntryKind::BlsLinux {
                    linux_path: String::new(),
                    initrd_paths: Initrds::new(),
                    cmdline: String::from("quiet"),
                },
                BootCategory::Bls,
            ),
            disk: 0,
            disk_name: "NVMe 0".into(),
        }));
        menu
    }

    fn discovered(menu: &BootMenu<DiskEntry>) -> Option<&str> {
        menu.get_entry(0)?
            .get_cmdline()
            .map(|cmdline| cmdline.as_str())
    }

    #[test]
    fn menu_holds_every_discovered_entry() {
        let mut menu = BootMenu::new();
        for disk in 0..64 {
            assert!(menu.add_entry(DiskEntry {
                entry: BootEntry::new("Linux", "", 1, BootEntryKind::Uefi, BootCategory::Uefi),
                disk,
                disk_name: "NVMe".into(),
            }));
        }
        assert_eq!(menu.entry_count(), 64);
        assert_eq!(menu.get_entry(63).map(|entry| entry.disk), Some(63));
    }

    #[test]
    fn edited_cmdline_applies_only_to_the_boot_clone() {
        let mut menu = linux_menu();
        menu.set_edited_cmdline(0, String::from("quiet debug"));
        assert_eq!(discovered(&menu), Some("quiet"));
        assert_eq!(menu.effective_cmdline(0), Some("quiet debug"));
        let boot_entry = menu.entry_for_boot(0).expect("entry 0 exists");
        assert_eq!(
            boot_entry.get_cmdline().map(|cmdline| cmdline.as_str()),
            Some("quiet debug")
        );
        assert_eq!(discovered(&menu), Some("quiet"));
        menu.clear_edited_cmdline();
        assert_eq!(menu.edited_cmdline(0), None);
        assert_eq!(menu.effective_cmdline(0), Some("quiet"));
    }
}
