//! The Secure Boot keys CrabEFI enrolls on a store without a Platform Key.
//!
//! The firmware enrolls them on first boot (`init_secure_boot`); a host tool
//! that provisions an image's variable store writes the same databases, so an
//! image provisioned with "the defaults" and one CrabEFI enrolled itself hold
//! the same keys. A build's `CRABEFI_SB_*` certificates are not included.
//!
//! - KEK: Microsoft Corporation KEK CA 2011
//! - db: Microsoft Windows Production PCA 2011, Microsoft Corporation UEFI CA 2011
//! - PK: Microsoft Corporation KEK CA 2011 as a placeholder, owned by CrabEFI

/// Microsoft's owner GUID of signature entries
/// {77fa9abd-0359-4d32-bd60-28f4e78f784b}
pub const MICROSOFT_OWNER_GUID: [u8; 16] = [
    0xbd, 0x9a, 0xfa, 0x77, 0x59, 0x03, 0x32, 0x4d, 0xbd, 0x60, 0x28, 0xf4, 0xe7, 0x8f, 0x78, 0x4b,
];

/// CrabEFI's owner GUID of the default PK and of keys a user enrolls
/// {a0b7e8f2-4c5d-4e6f-8091-a1b2c3d4e5f6}
pub const CRABEFI_OWNER_GUID: [u8; 16] = [
    0xf2, 0xe8, 0xb7, 0xa0, 0x5d, 0x4c, 0x6f, 0x4e, 0x80, 0x91, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6,
];

/// Microsoft Corporation KEK CA 2011
/// Subject: CN=Microsoft Corporation KEK CA 2011
/// Issuer: CN=Microsoft Corporation Third Party Marketplace Root
/// Valid: 2011-06-24 to 2026-06-24
/// SHA1 Fingerprint: 31:59:0b:fd:89:c9:d7:4e:d0:87:df:ac:66:33:4b:39:31:25:4b:30
pub const MICROSOFT_KEK_CA_2011: &[u8] = include_bytes!("certs/microsoft-kek-ca-2011.der");

/// Microsoft Windows Production PCA 2011
/// Subject: CN=Microsoft Windows Production PCA 2011
/// Issuer: CN=Microsoft Root Certificate Authority 2010
/// Valid: 2011-10-19 to 2026-10-19
/// SHA1 Fingerprint: 58:0a:6f:4c:c4:e4:b6:69:b9:eb:dc:1b:2b:3e:08:7b:80:d0:67:8d
pub const MICROSOFT_WINDOWS_PRODUCTION_PCA_2011: &[u8] =
    include_bytes!("certs/microsoft-windows-production-pca-2011.der");

/// Microsoft Corporation UEFI CA 2011
/// Subject: CN=Microsoft Corporation UEFI CA 2011
/// Issuer: CN=Microsoft Corporation Third Party Marketplace Root
/// Valid: 2011-06-27 to 2026-06-27
/// SHA1 Fingerprint: 46:de:f6:3b:5c:e6:1c:f8:ba:0d:e2:e6:63:9c:10:19:d0:ed:14:f3
pub const MICROSOFT_UEFI_CA_2011: &[u8] = include_bytes!("certs/microsoft-uefi-ca-2011.der");

/// A certificate in a default database and its owner.
pub type Entry = (&'static [u8], [u8; 16]);

/// The default PK.
pub const PK: Entry = (MICROSOFT_KEK_CA_2011, CRABEFI_OWNER_GUID);

/// The default KEK database.
pub const KEK: &[Entry] = &[(MICROSOFT_KEK_CA_2011, MICROSOFT_OWNER_GUID)];

/// The default db.
pub const DB: &[Entry] = &[
    (MICROSOFT_WINDOWS_PRODUCTION_PCA_2011, MICROSOFT_OWNER_GUID),
    (MICROSOFT_UEFI_CA_2011, MICROSOFT_OWNER_GUID),
];
