#[cfg(all(
    target_arch = "aarch64",
    target_endian = "little",
    any(target_os = "none", all(test, target_os = "linux"))
))]
mod aarch64;

pub(crate) fn boot_sha256<'a>(chunks: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    #[cfg(all(target_arch = "aarch64", target_endian = "little", target_os = "none"))]
    if aarch64::available() {
        // SAFETY: SHA-256 and SIMD are usable on this CPU at the current EL.
        return unsafe { aarch64::digest(chunks) };
    }

    let mut hasher = Sha256::new();
    for chunk in chunks {
        hasher.update(chunk);
    }
    hasher.finalize().into()
}

pub const TPM_ALG_SHA1: u16 = 0x0004;
pub const TPM_ALG_SHA256: u16 = 0x000B;
pub const TPM_ALG_SHA384: u16 = 0x000C;
pub const TPM_ALG_SHA512: u16 = 0x000D;
pub const TPM_ALG_SM3_256: u16 = 0x0012;

pub const SHA1_DIGEST_SIZE: usize = 20;
pub const SHA256_DIGEST_SIZE: usize = 32;
pub const SHA384_DIGEST_SIZE: usize = 48;
pub const SHA512_DIGEST_SIZE: usize = 64;
pub const SM3_256_DIGEST_SIZE: usize = 32;

pub fn digest_size_for_algorithm(alg: u16) -> Option<usize> {
    match alg {
        TPM_ALG_SHA1 => Some(SHA1_DIGEST_SIZE),
        TPM_ALG_SHA256 => Some(SHA256_DIGEST_SIZE),
        TPM_ALG_SHA384 => Some(SHA384_DIGEST_SIZE),
        TPM_ALG_SHA512 => Some(SHA512_DIGEST_SIZE),
        TPM_ALG_SM3_256 => Some(SM3_256_DIGEST_SIZE),
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub struct TaggedDigest {
    pub algorithm: u16,
    pub digest: [u8; SHA512_DIGEST_SIZE],
}

impl TaggedDigest {
    pub const fn zeroed(algorithm: u16) -> Self {
        Self {
            algorithm,
            digest: [0u8; SHA512_DIGEST_SIZE],
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        let size = digest_size_for_algorithm(self.algorithm).unwrap_or(0);
        &self.digest[..size]
    }
}
