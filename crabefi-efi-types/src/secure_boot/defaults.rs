pub const MICROSOFT_OWNER_GUID: [u8; 16] = [
    0xbd, 0x9a, 0xfa, 0x77, 0x59, 0x03, 0x32, 0x4d, 0xbd, 0x60, 0x28, 0xf4, 0xe7, 0x8f, 0x78, 0x4b,
];

pub const CRABEFI_OWNER_GUID: [u8; 16] = [
    0xf2, 0xe8, 0xb7, 0xa0, 0x5d, 0x4c, 0x6f, 0x4e, 0x80, 0x91, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6,
];

pub const MICROSOFT_KEK_CA_2011: &[u8] = include_bytes!("certs/microsoft-kek-ca-2011.der");

pub const MICROSOFT_WINDOWS_PRODUCTION_PCA_2011: &[u8] =
    include_bytes!("certs/microsoft-windows-production-pca-2011.der");

pub const MICROSOFT_UEFI_CA_2011: &[u8] = include_bytes!("certs/microsoft-uefi-ca-2011.der");

pub type Entry = (&'static [u8], [u8; 16]);

pub const PK: Entry = (MICROSOFT_KEK_CA_2011, CRABEFI_OWNER_GUID);

pub const KEK: &[Entry] = &[(MICROSOFT_KEK_CA_2011, MICROSOFT_OWNER_GUID)];

pub const DB: &[Entry] = &[
    (MICROSOFT_WINDOWS_PRODUCTION_PCA_2011, MICROSOFT_OWNER_GUID),
    (MICROSOFT_UEFI_CA_2011, MICROSOFT_OWNER_GUID),
];
