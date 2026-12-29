use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let epoch = env::var("SOURCE_DATE_EPOCH").map_or(0, |value| {
        value
            .trim()
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("SOURCE_DATE_EPOCH is not a Unix timestamp: {value:?}"))
    });
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"));
    fs::write(
        out_dir.join("source_date_epoch.rs"),
        format!("pub(crate) const SOURCE_DATE_EPOCH: u64 = {epoch};\n"),
    )
    .expect("write source_date_epoch.rs");

    println!("cargo:rerun-if-env-changed=CRABEFI_BUILD_ID");
    let build_id = env::var("CRABEFI_BUILD_ID")
        .ok()
        .map(|id| id.trim().to_owned())
        .filter(|id| !id.is_empty())
        .unwrap_or_else(|| {
            env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION is set by cargo")
        });
    println!("cargo:rustc-env=CRABEFI_SCRTM_VERSION={build_id}");

    embed_secure_boot_keys(&out_dir);
}

fn certificates(var: &str) -> Vec<String> {
    println!("cargo:rerun-if-env-changed={var}");
    env::var(var)
        .unwrap_or_default()
        .split(':')
        .filter(|path| !path.is_empty())
        .map(|path| {
            let path = fs::canonicalize(path).unwrap_or_else(|_| panic!("{var}: {path} not found"));
            let der = fs::read(&path).expect("read certificate");
            let certificate =
                crabefi_pkcs7::x509::Certificate::parse(&der).unwrap_or_else(|error| {
                    panic!(
                        "{var}: {} is not a DER X.509 certificate: {error:?}",
                        path.display()
                    )
                });
            let usable =
                crabefi_pkcs7::x509::AlgorithmIdentifier::parse(certificate.signature_algorithm)
                    .is_ok_and(|algorithm| {
                        algorithm.is(crabefi_pkcs7::oid::SHA256_WITH_RSA_ENCRYPTION)
                    });
            assert!(
                usable,
                "{var}: {} is not signed with sha256WithRSAEncryption, which CrabEFI requires",
                path.display()
            );
            let key = certificate.rsa_public_key().unwrap_or_else(|error| {
                panic!(
                    "{var}: {} does not hold an RSA key CrabEFI can verify with: {error:?}",
                    path.display()
                )
            });
            assert!(
                key.modulus.len() <= 512
                    && key.exponent().is_some_and(|e| e <= u64::from(u32::MAX)),
                "{var}: {} holds an RSA key larger than 4096 bits or with an unusable exponent",
                path.display()
            );
            println!("cargo:rerun-if-changed={}", path.display());
            format!("include_bytes!({:?})", path.display().to_string())
        })
        .collect()
}

fn embed_secure_boot_keys(out_dir: &std::path::Path) {
    let pk = certificates("CRABEFI_SB_PK");
    assert!(pk.len() <= 1, "CRABEFI_SB_PK takes one certificate");
    let list = |var| format!("&[{}]", certificates(var).join(", "));
    let source = format!(
        "pub(crate) static SB_PK: Option<&[u8]> = {};\n\
         pub(crate) static SB_KEK: &[&[u8]] = {};\n\
         pub(crate) static SB_DB: &[&[u8]] = {};\n\
         pub(crate) static SB_MS_KEK: &[&[u8]] = {};\n\
         pub(crate) static SB_MS_DB: &[&[u8]] = {};\n",
        pk.first()
            .map_or_else(|| "None".to_string(), |cert| format!("Some({cert})")),
        list("CRABEFI_SB_KEK"),
        list("CRABEFI_SB_DB"),
        list("CRABEFI_SB_MS_KEK"),
        list("CRABEFI_SB_MS_DB"),
    );
    fs::write(out_dir.join("secure_boot_keys.rs"), source).expect("write secure_boot_keys.rs");
}
