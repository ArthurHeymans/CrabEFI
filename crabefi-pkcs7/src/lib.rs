#![cfg_attr(not(test), no_std)]

mod bigint;
pub mod cms;
pub mod der;
pub mod oid;
pub mod rsa;
pub mod time;
pub mod x509;

#[cfg(test)]
mod testdata {
    pub const CA: &[u8] = include_bytes!("../testdata/ca.der");
    pub const LEAF: &[u8] = include_bytes!("../testdata/leaf.der");
    pub const FORGED_CA: &[u8] = include_bytes!("../testdata/forged_ca.der");
    pub const DATA: &[u8] = include_bytes!("../testdata/data.bin");
    pub const CMS_ATTRS: &[u8] = include_bytes!("../testdata/cms_attrs.der");
    pub const CMS_NOATTR: &[u8] = include_bytes!("../testdata/cms_noattr.der");
    pub const CMS_KEYID: &[u8] = include_bytes!("../testdata/cms_keyid.der");
}
