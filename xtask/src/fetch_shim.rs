//! Fetch Ubuntu 24.04's signed shim for `secure-boot-auth-test`'s opt-in steps.
//!
//! Downloads `shim-signed` 1.58+15.8-0ubuntu1 (noble), verifies its SHA-256,
//! and extracts only the signed shim binaries without running package scripts.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use object::read::archive::ArchiveFile;
use sha2::{Digest, Sha256};

const URL: &str = "https://archive.ubuntu.com/ubuntu/pool/main/s/shim-signed/shim-signed_1.58+15.8-0ubuntu1_amd64.deb";
const SHA256: &str = "ba9b5d80e5d886c30664f2bebfb5c2fcce3b9b40f16fc46cba49c19a91c8059c";
const WANTED: &[&str] = &["shimx64.efi.signed.latest", "shimx64.efi.dualsigned"];

fn find_data_tar(deb: &[u8]) -> Result<(String, &[u8])> {
    let archive = ArchiveFile::parse(deb).context("not a valid .deb (ar) archive")?;
    for member in archive.members() {
        let member = member.context("invalid ar member")?;
        let name = std::str::from_utf8(member.name())
            .context("invalid ar member name")?
            .trim_end_matches('/');
        if name.starts_with("data.tar") && !name.contains('/') {
            let data = member
                .data(deb)
                .with_context(|| format!("truncated ar member '{name}'"))?;
            return Ok((name.to_owned(), data));
        }
    }
    bail!("no data.tar member found in .deb archive");
}

pub(crate) fn run(out: &Path) -> Result<()> {
    fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
    let deb_file = tempfile::NamedTempFile::new().context("create temp file for .deb")?;
    let status = Command::new("curl")
        .args(["-fsSL", "--max-time", "120", URL, "-o"])
        .arg(deb_file.path())
        .status()
        .context("failed to run curl")?;
    if !status.success() {
        bail!("curl failed to download {URL}");
    }
    let deb = fs::read(deb_file.path()).context("read downloaded .deb")?;
    let actual = crate::runtime::hex(&Sha256::digest(&deb));
    if actual != SHA256 {
        bail!("shim-signed checksum mismatch: expected {SHA256}, got {actual}");
    }

    let (tar_name, tar_bytes) = find_data_tar(&deb)?;
    let work = tempfile::tempdir().context("create temp dir for data archive")?;
    let tar_path = work.path().join(&tar_name);
    fs::write(&tar_path, tar_bytes).with_context(|| format!("write {}", tar_path.display()))?;

    for name in WANTED {
        let member = format!("./usr/lib/shim/{name}");
        let output = Command::new("tar")
            .args(["-xOf"])
            .arg(&tar_path)
            .arg(&member)
            .output()
            .context("failed to run tar")?;
        if !output.status.success() {
            bail!(
                "tar failed to extract {member} from {tar_name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        ensure!(!output.stdout.is_empty(), "empty member {member}");

        let dest = out.join(name);
        let mut temp = tempfile::NamedTempFile::new_in(out)
            .with_context(|| format!("create temp file in {}", out.display()))?;
        temp.write_all(&output.stdout)
            .with_context(|| format!("write {}", dest.display()))?;
        temp.persist(&dest)
            .map_err(|err| err.error)
            .with_context(|| format!("replace {}", dest.display()))?;
        println!("{}", dest.display());
    }
    Ok(())
}
