//! Build signed FMP capsules with CrabEFI's trailing RMAP manifest.
//!
//! Produces a UEFI capsule accepted by CrabEFI without depending on EDK2's
//! Python `GenerateCapsule`. Note: this uses CrabEFI's trailing newline-list
//! RMAP format (see `crabefi-core/src/efi/capsule/rmap.rs`), not the EDK2
//! PR #12053 `RMAP` trailer format.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use crabefi_efi_types::capsule::{
    RawCapsuleHeader, RawFirmwareImageAuth, RawFmpCapsuleHeader, RawFmpImageHeaderV2,
    RawFmpPayloadHeader,
};
use zerocopy::IntoBytes;
use zerocopy::little_endian::{U16, U32, U64};

use crate::fmap::Fmap;

pub(crate) const FMP_CAPSULE_ID: [u8; 16] = guid(
    0x6dcb_d5ed,
    0xe82d,
    0x4c44,
    [0xbd, 0xa1, 0x71, 0x94, 0x19, 0x9a, 0xd9, 0x2a],
);
pub(crate) const CERT_TYPE_PKCS7: [u8; 16] = guid(
    0x4aaf_d29d,
    0x68df,
    0x49ee,
    [0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7],
);
const CAPSULE_FLAGS_PERSIST_ACROSS_RESET: u32 = 0x0001_0000;
const CAPSULE_FLAGS_INITIATE_RESET: u32 = 0x0004_0000;
const WIN_CERT_REVISION_2_0: u16 = 0x0200;
const WIN_CERT_TYPE_EFI_GUID: u16 = 0x0ef1;

pub(crate) const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

/// Parse a canonical hyphenated UUID string into EFI mixed-endian bytes.
fn parse_guid(text: &str) -> Result<[u8; 16], String> {
    let parts: Vec<&str> = text.split('-').collect();
    if parts.len() != 5 {
        return Err(format!(
            "invalid GUID '{text}': expected 8-4-4-4-12 hex format"
        ));
    }
    let expected = [8, 4, 4, 4, 12];
    for (part, len) in parts.iter().zip(expected) {
        if part.len() != len || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid GUID '{text}': expected 8-4-4-4-12 hex format"
            ));
        }
    }
    let d1 = u32::from_str_radix(parts[0], 16).map_err(|e| e.to_string())?;
    let d2 = u16::from_str_radix(parts[1], 16).map_err(|e| e.to_string())?;
    let d3 = u16::from_str_radix(parts[2], 16).map_err(|e| e.to_string())?;
    let tail = format!("{}{}", parts[3], parts[4]);
    let mut d4 = [0u8; 8];
    for (slot, chunk) in d4.iter_mut().zip(tail.as_bytes().as_chunks::<2>().0) {
        let pair = std::str::from_utf8(chunk).map_err(|e| e.to_string())?;
        *slot = u8::from_str_radix(pair, 16).map_err(|e| e.to_string())?;
    }
    Ok(guid(d1, d2, d3, d4))
}

fn parse_u64_auto(text: &str) -> Result<u64, String> {
    if text.starts_with('+') {
        return Err(format!("invalid integer '{text}'"));
    }
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if hex.starts_with('+') || hex.is_empty() {
            return Err(format!("invalid hex integer '{text}'"));
        }
        u64::from_str_radix(hex, 16).map_err(|err| format!("invalid hex integer '{text}': {err}"))
    } else {
        text.parse::<u64>()
            .map_err(|err| format!("invalid integer '{text}': {err}"))
    }
}

fn parse_u32_auto(text: &str) -> Result<u32, String> {
    let value = parse_u64_auto(text)?;
    u32::try_from(value).map_err(|_| format!("value '{text}' does not fit in u32"))
}

pub(crate) fn openssl(args: impl IntoIterator<Item = impl AsRef<OsStr>>, what: &str) -> Result<()> {
    let output = Command::new("openssl")
        .args(args)
        .output()
        .context("failed to run openssl (install the openssl CLI)")?;
    if !output.status.success() {
        bail!(
            "openssl {what} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// Ensure the signer leaf certificate uses RSA, which CrabEFI's PKCS#7
/// verifier requires (`crabefi-core/src/efi/auth/crypto.rs`).
fn require_rsa_signer(cert: &Path) -> Result<()> {
    let output = Command::new("openssl")
        .args([
            OsStr::new("x509"),
            OsStr::new("-in"),
            cert.as_os_str(),
            OsStr::new("-noout"),
            OsStr::new("-text"),
        ])
        .output()
        .context("failed to run openssl (install the openssl CLI)")?;
    if !output.status.success() {
        bail!(
            "openssl x509 failed for {}: {}",
            cert.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&output.stdout);
    ensure!(
        text.contains("Public Key Algorithm: rsaEncryption"),
        "signer certificate {} is not RSA (CrabEFI only verifies RSA PKCS#7 signatures)",
        cert.display()
    );
    Ok(())
}

pub(crate) struct Region<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
}

pub(crate) struct CapsuleSpec<'a> {
    pub fw_class: [u8; 16],
    pub fw_version: u32,
    pub lsv: u32,
    pub monotonic_count: u64,
    pub initiate_reset: bool,
    pub regions: &'a [Region<'a>],
    pub signer_cert: &'a Path,
    pub signer_key: &'a Path,
    pub other_cert: Option<&'a Path>,
    pub passin: Option<&'a OsStr>,
}

fn build_payload(regions: &[Region<'_>], fw_version: u32, lsv: u32) -> Result<Vec<u8>> {
    ensure!(
        !regions.is_empty(),
        "capsule must include at least one FMAP region"
    );
    let manifest: String = regions.iter().map(|r| format!("{}\n", r.name)).collect();
    let manifest_len = u32::try_from(manifest.len()).context("RMAP manifest exceeds u32 length")?;

    let header = RawFmpPayloadHeader {
        signature: *b"MSS1",
        header_size: U32::new(16),
        firmware_version: U32::new(fw_version),
        lowest_supported_version: U32::new(lsv),
    };
    let mut payload = Vec::new();
    payload.extend_from_slice(header.as_bytes());
    for region in regions {
        payload.extend_from_slice(region.data);
    }
    payload.extend_from_slice(manifest.as_bytes());
    payload.extend_from_slice(&manifest_len.to_le_bytes());
    Ok(payload)
}

fn sign_payload(
    payload: &[u8],
    monotonic_count: u64,
    signer_cert: &Path,
    signer_key: &Path,
    other_cert: Option<&Path>,
    passin: Option<&OsStr>,
) -> Result<Vec<u8>> {
    require_rsa_signer(signer_cert)?;
    if let Some(source) = passin {
        ensure!(
            !source.as_encoded_bytes().starts_with(b"pass:"),
            "refusing literal passphrase in --passin; use env:VAR, file:PATH, or fd:N"
        );
    }

    // UEFI 23.1: the signature covers the payload followed by MonotonicCount.
    let work = tempfile::tempdir().context("create temp dir for capsule signing")?;
    let to_sign = work.path().join("payload.tbs");
    let signature = work.path().join("payload.p7");
    let mut message = Vec::with_capacity(payload.len() + 8);
    message.extend_from_slice(payload);
    message.extend_from_slice(&monotonic_count.to_le_bytes());
    fs::write(&to_sign, &message)?;

    let mut args: Vec<&OsStr> = vec![
        OsStr::new("cms"),
        OsStr::new("-sign"),
        OsStr::new("-binary"),
        OsStr::new("-noattr"),
        OsStr::new("-md"),
        OsStr::new("sha256"),
        OsStr::new("-outform"),
        OsStr::new("DER"),
        OsStr::new("-signer"),
        signer_cert.as_os_str(),
        OsStr::new("-inkey"),
        signer_key.as_os_str(),
        OsStr::new("-in"),
        to_sign.as_os_str(),
        OsStr::new("-out"),
        signature.as_os_str(),
    ];
    if let Some(other) = other_cert {
        args.push(OsStr::new("-certfile"));
        args.push(other.as_os_str());
    }
    if let Some(source) = passin {
        args.push(OsStr::new("-passin"));
        args.push(source);
    }
    openssl(args, "cms -sign (capsule)")?;
    Ok(fs::read(&signature)?)
}

fn wrap_capsule(spec: &CapsuleSpec<'_>, payload: &[u8], pkcs7: &[u8]) -> Result<Vec<u8>> {
    let pkcs7_len = u32::try_from(pkcs7.len()).context("PKCS#7 signature exceeds u32 length")?;
    let auth_header_tail =
        u32::try_from(std::mem::size_of::<RawFirmwareImageAuth>() - std::mem::size_of::<U64>())
            .context("WIN_CERTIFICATE prefix length overflow")?;
    let dw_length = auth_header_tail
        .checked_add(pkcs7_len)
        .context("WIN_CERTIFICATE length overflow")?;
    let auth = RawFirmwareImageAuth {
        monotonic_count: U64::new(spec.monotonic_count),
        dw_length: U32::new(dw_length),
        w_revision: U16::new(WIN_CERT_REVISION_2_0),
        w_certificate_type: U16::new(WIN_CERT_TYPE_EFI_GUID),
        cert_type: CERT_TYPE_PKCS7,
    };

    let update_image_len = u32::try_from(
        auth.as_bytes()
            .len()
            .checked_add(pkcs7.len())
            .and_then(|n| n.checked_add(payload.len()))
            .context("FMP update image length overflow")?,
    )
    .context("FMP update image exceeds u32 length")?;

    let image_hdr = RawFmpImageHeaderV2 {
        v1: crabefi_efi_types::capsule::RawFmpImageHeaderV1 {
            version: U32::new(2),
            update_image_type_id: spec.fw_class,
            update_image_index: 1,
            reserved: [0; 3],
            update_image_size: U32::new(update_image_len),
            update_vendor_code_size: U32::new(0),
        },
        update_hardware_instance: U64::new(0),
    };

    let fmp_hdr = RawFmpCapsuleHeader {
        version: U32::new(1),
        embedded_driver_count: U16::new(0),
        payload_item_count: U16::new(1),
    };
    let item_offset = U64::new(16); // sizeof(RawFmpCapsuleHeader) + sizeof(u64)

    let fmp_len = u32::try_from(
        fmp_hdr.as_bytes().len()
            + item_offset.as_bytes().len()
            + image_hdr.as_bytes().len()
            + update_image_len as usize,
    )
    .context("FMP capsule body exceeds u32 length")?;
    let capsule_hdr_len = u32::try_from(std::mem::size_of::<RawCapsuleHeader>())
        .context("capsule header length overflow")?;
    let image_size = capsule_hdr_len
        .checked_add(fmp_len)
        .context("capsule image size overflow")?;

    let mut flags = CAPSULE_FLAGS_PERSIST_ACROSS_RESET;
    if spec.initiate_reset {
        flags |= CAPSULE_FLAGS_INITIATE_RESET;
    }
    let capsule_hdr = RawCapsuleHeader {
        capsule_guid: FMP_CAPSULE_ID,
        header_size: U32::new(capsule_hdr_len),
        flags: U32::new(flags),
        capsule_image_size: U32::new(image_size),
    };

    let mut capsule = Vec::with_capacity(image_size as usize);
    capsule.extend_from_slice(capsule_hdr.as_bytes());
    capsule.extend_from_slice(fmp_hdr.as_bytes());
    capsule.extend_from_slice(item_offset.as_bytes());
    capsule.extend_from_slice(image_hdr.as_bytes());
    capsule.extend_from_slice(auth.as_bytes());
    capsule.extend_from_slice(pkcs7);
    capsule.extend_from_slice(payload);
    Ok(capsule)
}

/// Build and RSA-PKCS#7-sign an FMP capsule carrying `spec.regions` in order
/// with CrabEFI's trailing RMAP manifest.
pub(crate) fn build_fmp_capsule(spec: &CapsuleSpec<'_>) -> Result<Vec<u8>> {
    ensure!(
        spec.lsv <= spec.fw_version,
        "LSV ({:#x}) exceeds firmware version ({:#x})",
        spec.lsv,
        spec.fw_version
    );
    let payload = build_payload(spec.regions, spec.fw_version, spec.lsv)?;
    let pkcs7 = sign_payload(
        &payload,
        spec.monotonic_count,
        spec.signer_cert,
        spec.signer_key,
        spec.other_cert,
        spec.passin,
    )?;
    wrap_capsule(spec, &payload, &pkcs7)
}

#[derive(Args)]
pub(crate) struct MkcapsuleArgs {
    /// Input coreboot ROM image containing an FMAP
    #[arg(long)]
    rom: PathBuf,

    /// FMAP region to include (repeatable; defaults to COREBOOT)
    #[arg(long = "region")]
    regions: Vec<String>,

    /// Firmware class GUID (8-4-4-4-12 format, matching LB_TAG_EFI_FW_INFO)
    #[arg(long, value_parser = parse_guid)]
    guid: [u8; 16],

    /// Firmware version (decimal or 0x-prefixed hex)
    #[arg(long, value_parser = parse_u32_auto)]
    fw_version: u32,

    /// Lowest supported firmware version (defaults to --fw-version)
    #[arg(long, value_parser = parse_u32_auto)]
    lsv: Option<u32>,

    /// Monotonic count included in the signed payload (defaults to --fw-version; not checked against a stored value by CrabEFI)
    #[arg(long, value_parser = parse_u64_auto)]
    monotonic_count: Option<u64>,

    /// Set CAPSULE_FLAGS_INITIATE_RESET (rejected by Linux /dev/efi_capsule_loader)
    #[arg(long)]
    initiate_reset: bool,

    /// RSA signer leaf certificate (PEM)
    #[arg(long)]
    signer_cert: PathBuf,

    /// RSA signer private key (PEM)
    #[arg(long)]
    signer_key: PathBuf,

    /// Optional intermediate certificate chain file (PEM)
    #[arg(long)]
    other_cert: Option<PathBuf>,

    /// OpenSSL -passin source for encrypted signer keys (env:VAR, file:PATH, or fd:N)
    #[arg(long)]
    passin: Option<std::ffi::OsString>,

    /// Output capsule path
    #[arg(long)]
    out: PathBuf,
}

pub(crate) fn run(args: MkcapsuleArgs) -> Result<()> {
    let rom = fs::read(&args.rom).with_context(|| format!("read {}", args.rom.display()))?;
    let fmap =
        Fmap::parse(&rom).with_context(|| format!("parse FMAP in {}", args.rom.display()))?;
    let region_names: Vec<String> = if args.regions.is_empty() {
        vec!["COREBOOT".to_owned()]
    } else {
        args.regions
    };

    let mut ranges = Vec::with_capacity(region_names.len());
    let mut regions = Vec::with_capacity(region_names.len());
    for name in &region_names {
        let (offset, size) = fmap.require_area(name)?;
        let end = offset
            .checked_add(size)
            .context("FMAP area range overflow")?;
        let data = rom
            .get(offset..end)
            .with_context(|| format!("FMAP area '{name}' extends beyond {}", args.rom.display()))?;
        ranges.push((offset, end, name.as_str()));
        regions.push(Region { name, data });
    }
    ranges.sort_unstable_by_key(|&(offset, end, _)| (offset, end));
    for pair in ranges.windows(2) {
        let (_, prev_end, prev_name) = pair[0];
        let (next_start, _, next_name) = pair[1];
        ensure!(
            prev_end <= next_start,
            "FMAP regions '{prev_name}' and '{next_name}' overlap or are duplicated"
        );
    }

    let capsule = build_fmp_capsule(&CapsuleSpec {
        fw_class: args.guid,
        fw_version: args.fw_version,
        lsv: args.lsv.unwrap_or(args.fw_version),
        monotonic_count: args.monotonic_count.unwrap_or(u64::from(args.fw_version)),
        initiate_reset: args.initiate_reset,
        regions: &regions,
        signer_cert: &args.signer_cert,
        signer_key: &args.signer_key,
        other_cert: args.other_cert.as_deref(),
        passin: args.passin.as_deref(),
    })?;
    fs::write(&args.out, &capsule).with_context(|| format!("write {}", args.out.display()))?;
    println!(
        "Wrote {} ({} bytes, {} region(s))",
        args.out.display(),
        capsule.len(),
        regions.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mixed_endian_guid_and_rejects_bad_integers() {
        assert_eq!(
            parse_guid("6dcbd5ed-e82d-4c44-bda1-7194199ad92a").unwrap(),
            FMP_CAPSULE_ID
        );
        assert!(parse_guid("not-a-guid").is_err());
        assert_eq!(parse_u32_auto("0x10002").unwrap(), 0x10002);
        assert!(parse_u64_auto("0x+5").is_err());
        assert!(parse_u64_auto("+5").is_err());
        assert!(parse_u32_auto("0x1_0000_0000").is_err());
    }
}
