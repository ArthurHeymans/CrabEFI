use super::super::capsule::{CAPSULE_UPDATE_GUID, CAPSULE_UPDATE_NAME};
use super::{
    DeferredSink, Keeper, VariableContext, VariableRequest, apply_variable, check_runtime_access,
    timestamp_is_after,
};
use crate::{
    deferred,
    efi::{self, VariableAttributes},
    state,
    store::{PreparedWrite, VariableStore, VariableTransaction},
};
use crabefi_efi_types::secure_boot;
use crabefi_runtime_abi::{MAX_VARIABLE_NAME_LEN, VariableTimestamp};

pub(super) fn queue_deferred(
    sink: &mut DeferredSink<'_>,
    request: &VariableRequest<'_>,
    prepared: &PreparedWrite,
    staged: &[u8],
    timestamp: Option<VariableTimestamp>,
) -> Result<(), efi::Status> {
    let (attributes, data) = if request.authenticated() {
        (request.attributes, request.data)
    } else if prepared.delete {
        (VariableAttributes::empty(), staged)
    } else {
        (prepared.attributes, staged)
    };
    let result_digest = if request.authenticated() && request.append() && !prepared.delete {
        append_result_digest(staged)
    } else {
        0
    };
    sink.region.queue_write(
        sink.transaction,
        deferred::DeferredWrite {
            guid: request.guid,
            name: request.name,
            attributes,
            data,
            timestamp: timestamp.unwrap_or_default(),
            authenticated: request.authenticated(),
            deletion: prepared.delete,
            result_digest,
        },
    )
}

#[cfg(feature = "secure-boot")]
fn append_result_digest(data: &[u8]) -> u64 {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(data);
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(prefix).max(1)
}

#[cfg(not(feature = "secure-boot"))]
fn append_result_digest(_data: &[u8]) -> u64 {
    0
}

pub fn prepare_retained_staging(lease: &mut state::Lease) -> Result<(), efi::Status> {
    let (runtime, variables) = lease.parts_mut();
    let bridge = runtime.boot_bridge;
    let mut region = runtime.deferred_region().ok_or(efi::Status::UNSUPPORTED)?;
    if bridge == 0 {
        return Err(efi::Status::WRITE_PROTECTED);
    }
    let data = region.prepare_retained()?.to_le_bytes();
    let guid = *CAPSULE_UPDATE_GUID.as_bytes();
    let state::RuntimeStore {
        store,
        transaction,
        keeper,
        ..
    } = variables;
    if store
        .find(&guid, CAPSULE_UPDATE_NAME, false)
        .and_then(|slot| store.data(slot))
        == Some(data.as_slice())
    {
        return Ok(());
    }
    apply_variable(
        VariableContext::boot(store, transaction, bridge, keeper),
        VariableRequest {
            guid,
            name: CAPSULE_UPDATE_NAME,
            attributes: VariableAttributes::NON_VOLATILE
                | VariableAttributes::BOOTSERVICE_ACCESS
                | VariableAttributes::RUNTIME_ACCESS,
            data: &data,
        },
    )
}

pub fn replay_deferred(lease: &mut state::Lease) -> Result<usize, efi::Status> {
    let (runtime, variables) = lease.parts_mut();
    let bridge = runtime.boot_bridge;
    let mut region = runtime.deferred_region().ok_or(efi::Status::UNSUPPORTED)?;
    if bridge == 0 {
        return Err(efi::Status::WRITE_PROTECTED);
    }
    let state::RuntimeStore {
        store,
        transaction,
        keeper,
        ..
    } = variables;
    region.replay(|record, authenticated, deletion| {
        replay_record(
            store,
            transaction,
            bridge,
            keeper,
            record,
            authenticated,
            deletion,
        )
    })
}

pub(super) fn replay_record(
    store: &mut VariableStore,
    transaction: &mut VariableTransaction,
    bridge: u64,
    keeper: &mut Keeper,
    record: &deferred::VariableRecord<'_>,
    authenticated: bool,
    deletion: bool,
) -> Result<(), efi::Status> {
    if authenticated
        != (record.attributes & efi::VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS != 0)
        || (!authenticated && deletion != record.deleted())
    {
        return Err(efi::Status::DEVICE_ERROR);
    }
    let name_len = record
        .name
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(record.name.len());
    if name_len == 0 || name_len > MAX_VARIABLE_NAME_LEN {
        return Err(efi::Status::DEVICE_ERROR);
    }
    let name = &record.name[..name_len];
    if secure_boot::is_secure_boot_enable(&record.guid.bytes, name) {
        return Ok(());
    }
    let secure_variable = secure_boot::identify_key_database(&record.guid.bytes, name);
    let replayable = record.attributes & efi::VARIABLE_APPEND_WRITE != 0;
    if authenticated
        && replayable
        && record.result_digest != 0
        && store
            .find(&record.guid.bytes, name, false)
            .and_then(|slot| store.data(slot))
            .is_some_and(|data| append_result_digest(data) == record.result_digest)
        && store
            .auth_history_timestamp(&record.guid.bytes, name)
            .is_some_and(|stored| !timestamp_is_after(record.timestamp, stored))
    {
        return Ok(());
    }
    if authenticated && !replayable {
        let secure_floor = secure_variable.map(|variable| store.auth_timestamp(variable));
        let already_applied = secure_floor == Some(record.timestamp)
            || store.auth_history_timestamp(&record.guid.bytes, name) == Some(record.timestamp);
        if already_applied {
            return Ok(());
        }
    }
    let Some(attributes) = VariableAttributes::from_bits(record.attributes) else {
        return replay_apply_result(Err(efi::Status::INVALID_PARAMETER), authenticated, deletion);
    };
    let request = VariableRequest {
        guid: record.guid.bytes,
        name,
        attributes,
        data: record.data,
    };
    if check_runtime_access(store, &request, deletion).is_err() {
        return Ok(());
    }
    if !authenticated && !deletion && record.data.is_empty() {
        return Ok(());
    }
    let result = apply_variable(
        VariableContext::boot(store, transaction, bridge, keeper),
        request,
    );
    replay_apply_result(result, authenticated, deletion)
}

pub(super) fn replay_apply_result(
    result: Result<(), efi::Status>,
    authenticated: bool,
    deletion: bool,
) -> Result<(), efi::Status> {
    match result {
        Err(status) if status == efi::Status::NOT_FOUND && !authenticated && deletion => Ok(()),
        result => result,
    }
}
