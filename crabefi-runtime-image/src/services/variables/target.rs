//! Where a write that has to outlast a reset goes.

use super::{
    DeferredSink, VariableRequest, bridge::persist_through_bridge, journal::queue_deferred,
};
use crate::{efi, state::Phase, store::PreparedWrite};
use crabefi_runtime_abi::VariableTimestamp;

pub(super) enum Target<'a> {
    /// The boot firmware, called at this address.
    Firmware(u64),
    /// Memory that the next boot replays into flash.
    Journal(DeferredSink<'a>),
    /// No write can last.
    Nothing,
}

/// Timestamps of an authenticated write.
#[derive(Clone, Copy, Default)]
pub(super) struct Timestamps {
    /// Of the request.
    pub sent: Option<VariableTimestamp>,
    /// The one to store with the variable.
    pub recorded: Option<VariableTimestamp>,
}

impl<'a> Target<'a> {
    pub fn new(phase: Phase, bridge: u64, journal: Option<DeferredSink<'a>>) -> Self {
        match journal {
            _ if phase.boot_services() => Self::Firmware(bridge),
            Some(journal) => Self::Journal(journal),
            None => Self::Nothing,
        }
    }

    pub fn check(&self) -> Result<(), efi::Status> {
        match self {
            Self::Firmware(_) => Ok(()),
            Self::Journal(journal) => journal.region.validate_profile(),
            Self::Nothing => Err(efi::Status::UNSUPPORTED),
        }
    }

    pub fn persist(
        &mut self,
        request: &VariableRequest<'_>,
        prepared: &PreparedWrite,
        staged: &[u8],
        timestamps: Timestamps,
    ) -> Result<(), efi::Status> {
        match self {
            Self::Firmware(bridge) => {
                persist_through_bridge(*bridge, request, prepared, staged, timestamps.recorded)
            }
            Self::Journal(journal) => {
                queue_deferred(journal, request, prepared, staged, timestamps.sent)
            }
            Self::Nothing => Err(efi::Status::UNSUPPORTED),
        }
    }

    /// Whether what the image derives from a write is stored with it. The
    /// journal has the write itself, from which its replay derives it again.
    #[cfg(feature = "secure-boot")]
    pub fn stores_derived(&self) -> bool {
        matches!(self, Self::Firmware(_))
    }
}
