use super::*;
use crate::efi::tcg::event_log::Sha1EventLog;
use crate::efi::tcg::measured_boot::EV_S_CRTM_VERSION;
use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};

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

/// A log whose Spec ID event declares `size` for SHA-256 digests. Like any
/// Spec ID event it is wrapped in a legacy event.
fn log_declaring_sha256_size(size: u16) -> Vec<u8> {
    let mut spec_id = SpecIdEvent::sha256_only();
    spec_id.digest_sizes[0].1 = size;
    let mut event = [0; 64];
    let len = spec_id.serialize(&mut event).unwrap();
    let mut log = Sha1EventLog::new(buffer(128));
    let digest = [TaggedDigest::zeroed(TPM_ALG_SHA1)];
    log.log_event(0, EV_NO_ACTION, &digest, &event[..len])
        .unwrap();
    log.log_data().to_vec()
}

/// The OS skips digests by the declared sizes, so events added to such a log
/// would be unreadable.
#[test]
fn logs_declaring_a_wrong_digest_size_are_not_continued() {
    let banks = [TPM_ALG_SHA256];
    let good = log_declaring_sha256_size(u16::try_from(SHA256_DIGEST_SIZE).unwrap());
    let selected = hardware_log_selection(Some(&good), &banks).unwrap();
    assert_eq!(selected.2, Some(&good[..]));
    assert_eq!(
        software_log_selection(Some(&good), false).2,
        Some(&good[..])
    );

    for size in [0, SHA1_DIGEST_SIZE, SHA384_DIGEST_SIZE] {
        let bad = log_declaring_sha256_size(u16::try_from(size).unwrap());
        assert_eq!(
            hardware_log_selection(Some(&bad), &banks),
            Err(TcgError::InternalError),
            "{size}"
        );
        assert_eq!(software_log_selection(Some(&bad), false).2, None, "{size}");
    }
}

#[test]
fn a_sha1_event_that_does_not_fit_leaves_the_log_unchanged() {
    let digests = [TaggedDigest::zeroed(TPM_ALG_SHA1)];
    let mut log = Sha1EventLog::new(buffer(core::mem::size_of::<TcgPcrEventHdr>() + 3));
    assert_eq!(
        log.log_event(0, EV_SEPARATOR, &digests, b"four"),
        Err(TcgError::LogFull)
    );
    assert!(log.log_data().is_empty());
    assert_eq!(log.log_event(0, EV_SEPARATOR, &digests, b"fit"), Ok(()));
    assert_eq!(log.log_data().len(), log.capacity());
}

/// Counts the extends that reach the TPM.
struct CountingTpm(Arc<AtomicUsize>);

impl Tpm2Device for CountingTpm {
    fn active_pcr_banks(&self) -> TpmPcrBanks {
        TpmPcrBanks::new(&[TPM_ALG_SHA256, TPM_ALG_SHA384])
    }

    fn pcr_extend(&mut self, _pcr: u32, _digests: &[TpmDigest<'_>]) -> Result<(), TpmError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn submit_command(&mut self, _: &[u8], _: &mut [u8]) -> Result<usize, TpmError> {
        Err(TpmError::Unsupported)
    }
}

#[test]
fn a_missing_digest_blocks_the_extend_but_a_full_log_does_not() {
    let extends = Arc::new(AtomicUsize::new(0));
    let tpm = Box::leak(Box::new(CountingTpm(extends.clone())));
    // Room for one event with both digests.
    init_state_with_platform_tpm(buffer(256), None, tpm).unwrap();
    let mut guard = TCG2_STATE.lock();
    let state = guard.as_mut().unwrap();

    let both = [TPM_ALG_SHA384, TPM_ALG_SHA256].map(TaggedDigest::zeroed);
    let logged = state.event_log.log_data().len();
    assert_eq!(
        extend_and_maybe_log(state, 0, EV_SEPARATOR, &both[..1], b"", true),
        Err(TcgError::UnsupportedAlgorithm)
    );
    assert_eq!(state.event_log.log_data().len(), logged);
    assert_eq!(extends.load(Ordering::Relaxed), 0);

    extend_and_maybe_log(state, 0, EV_SEPARATOR, &both, b"", true).unwrap();
    let logged_both = state.event_log.log_data().len();
    assert!(logged_both > logged);
    assert_eq!(extends.load(Ordering::Relaxed), 1);

    // The second one does not fit, but still reaches the TPM.
    assert_eq!(
        extend_and_maybe_log(state, 0, EV_SEPARATOR, &both, b"", true),
        Err(TcgError::LogFull)
    );
    assert_eq!(state.event_log.log_data().len(), logged_both);
    assert_eq!(extends.load(Ordering::Relaxed), 2);
    *guard = None;
}
