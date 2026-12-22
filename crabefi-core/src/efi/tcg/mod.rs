//! TCG (Trusted Computing Group) measured boot infrastructure.
//!
//! This module provides the TCG types, event data digests and event log
//! management used by the `EFI_TCG_PROTOCOL` (TPM 1.2) and
//! `EFI_TCG2_PROTOCOL` (TPM 2.0) implementations in `efi/protocols`. PCR
//! values live in the TPM only.
//!
//! # Event Log Abstraction
//!
//! The [`EventLog`](event_log::EventLog) trait abstracts over the two
//! standard log formats:
//!
//! - **SHA1-only** (TPM 1.2): `TCG_PCClientPCREvent` entries with a fixed
//!   20-byte SHA-1 digest per event.
//! - **Crypto-agile** (TPM 2.0): `TCG_PCR_EVENT2` entries with algorithm-tagged
//!   digests, one for each active SHA-1, SHA-256, SHA-384 or SHA-512 bank.
//!
//! Both formats can be initialized from existing data, enabling CrabEFI
//! to append to a coreboot-provided TPM event log in CBMEM.
//!
//! # Portability
//!
//! This module keeps event-log management separate from TPM transport.
//! Attestable measured boot requires the built-in TIS or
//! CRB MMIO driver for x86/coreboot and QEMU+swtpm, a Google security chip on a
//! platform-described I2C bus, or a platform-provided TPM 2.0 driver through
//! [`crate::platform::Tpm2Device`]. Without a TPM backend,
//! CrabEFI may expose existing logs for discovery, but it does not present
//! software-only PCR state as hardware-backed evidence.

pub(crate) mod digest;
pub mod event_log;
pub mod gsc_i2c;
pub mod measured_boot;
pub mod tpm_crb;
pub mod tpm_tis;
pub mod types;

pub use event_log::{CryptoAgileEventLog, EventLog, EventLogFormat, Sha1EventLog};
pub use tpm_tis::{Tpm2, Tpm12Tis, TpmFamily, TpmTis, TpmTransport};
pub use types::*;
