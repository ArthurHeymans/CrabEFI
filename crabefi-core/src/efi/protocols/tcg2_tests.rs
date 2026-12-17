use super::*;
use crate::efi::tcg::event_log::Sha1EventLog;
use crate::efi::tcg::measured_boot::EV_S_CRTM_VERSION;
use alloc::{boxed::Box, vec, vec::Vec};

fn buffer(size: usize) -> &'static mut [u8] {
    Box::leak(vec![0xa5; size].into_boxed_slice())
}

fn prior_log() -> Vec<u8> {
    let mut log = CryptoAgileEventLog::new(buffer(1024), &[TPM_ALG_SHA256]).unwrap();
    log.log_event(
        0,
        EV_S_CRTM_VERSION,
        &[TaggedDigest::zeroed(TPM_ALG_SHA256)],
        b"fstart",
    )
    .unwrap();
    log.log_data().to_vec()
}

#[test]
fn full_existing_logs_are_rejected() {
    let prior = prior_log();
    assert!(matches!(
        CryptoAgileEventLog::from_existing(buffer(prior.len()), &prior, &[TPM_ALG_SHA256]),
        Err(TcgError::LogFull)
    ));
    let mut sha1 = Sha1EventLog::new(buffer(128));
    sha1.log_event(
        0,
        EV_S_CRTM_VERSION,
        &[TaggedDigest::zeroed(TPM_ALG_SHA1)],
        b"fstart",
    )
    .unwrap();
    let prior = sha1.log_data();
    assert!(matches!(
        Sha1EventLog::from_existing(buffer(prior.len()), prior),
        Err(TcgError::LogFull)
    ));
}

#[test]
fn sha1_preflight_accounts_for_the_header_and_preserves_bytes() {
    let digests = [TaggedDigest::zeroed(TPM_ALG_SHA1)];
    let mut log = Sha1EventLog::new(buffer(core::mem::size_of::<TcgPcrEventHdr>() + 3));
    assert_eq!(log.check_event(&digests, b"four"), Err(TcgError::LogFull));
    assert!(log.log_data().is_empty());
    assert_eq!(log.log_event(0, EV_SEPARATOR, &digests, b"fit"), Ok(()));
    assert_eq!(log.log_data().len(), log.capacity());
}
