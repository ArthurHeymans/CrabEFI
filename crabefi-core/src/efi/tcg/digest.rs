//! Event data digests for the active PCR banks.

use sha1::Sha1;
use sha2::{Digest as _, Sha384, Sha512};

use crate::efi::digest::boot_sha256;

use super::types::{
    SHA1_DIGEST_SIZE, SHA256_DIGEST_SIZE, SHA384_DIGEST_SIZE, SHA512_DIGEST_SIZE, TPM_ALG_SHA1,
    TPM_ALG_SHA256, TPM_ALG_SHA384, TPM_ALG_SHA512, TaggedDigest,
};

fn hash_data_for_algorithm(algorithm: u16, data: &[u8]) -> Option<TaggedDigest> {
    let mut digest = TaggedDigest::zeroed(algorithm);
    match algorithm {
        TPM_ALG_SHA1 => digest.digest[..SHA1_DIGEST_SIZE].copy_from_slice(&Sha1::digest(data)),
        TPM_ALG_SHA256 => digest.digest[..SHA256_DIGEST_SIZE].copy_from_slice(&boot_sha256([data])),
        TPM_ALG_SHA384 => {
            digest.digest[..SHA384_DIGEST_SIZE].copy_from_slice(&Sha384::digest(data))
        }
        TPM_ALG_SHA512 => {
            digest.digest[..SHA512_DIGEST_SIZE].copy_from_slice(&Sha512::digest(data))
        }
        _ => return None,
    }
    Some(digest)
}

/// Hash `data` once for each algorithm in `algorithms`, the active PCR banks.
///
/// Expects the algorithms of an event log, which holds at most five.
pub(crate) fn hash_data(algorithms: &[u16], data: &[u8]) -> (usize, [TaggedDigest; 5]) {
    let mut digests = [TaggedDigest::zeroed(0); 5];
    let mut count = 0;
    for &algorithm in algorithms {
        if let Some(digest) = hash_data_for_algorithm(algorithm, data) {
            digests[count] = digest;
            count += 1;
        }
    }
    (count, digests)
}
