mod bridge;
mod io;
mod journal;
mod target;

pub use io::{get_next_variable_name, get_variable, query_variable_info, set_variable};
pub use journal::{prepare_retained_staging, replay_deferred};

use bridge::{setup_pk_delete_authorized, setup_secure_boot_enable_authorized};
pub use target::{Keeper, flash_ranges, open_store, write_firmware_variable};
use target::{Target, Timestamps};

use crabefi_efi_types::{
    authentication::validate_signature_database,
    secure_boot::{self, SecureBootVariable},
};

#[cfg(feature = "mm")]
use crate::state;
use crate::{
    deferred::{self, DeferredRegion},
    efi::{self, VariableAttributes},
    state::Phase,
    store::{VariableStore, VariableTransaction},
};
use crabefi_runtime_abi::{MAX_VARIABLE_DATA_SIZE, VariableTimestamp, capsule, event_log};

#[cfg(feature = "secure-boot")]
use crate::auth;

const KEY_DATABASE_ATTRIBUTES: VariableAttributes = VariableAttributes::NON_VOLATILE
    .union(VariableAttributes::BOOTSERVICE_ACCESS)
    .union(VariableAttributes::RUNTIME_ACCESS)
    .union(VariableAttributes::TIME_BASED_AUTHENTICATED_WRITE_ACCESS);

fn validate_set_arguments(
    attributes: VariableAttributes,
    data_size: usize,
) -> Result<(), efi::Status> {
    let boot_access = attributes.contains(VariableAttributes::BOOTSERVICE_ACCESS);
    if !attributes.is_empty()
        && (data_size != 0 || attributes.contains(VariableAttributes::RUNTIME_ACCESS))
        && !boot_access
    {
        return Err(efi::Status::INVALID_PARAMETER);
    }
    let time_based = attributes.contains(VariableAttributes::TIME_BASED_AUTHENTICATED_WRITE_ACCESS);
    if attributes.contains(VariableAttributes::AUTHENTICATED_WRITE_ACCESS)
        || (!cfg!(feature = "secure-boot") && time_based)
    {
        return Err(efi::Status::UNSUPPORTED);
    }
    #[cfg(feature = "secure-boot")]
    let maximum = if time_based {
        auth::MAX_AUTHENTICATED_ENVELOPE_SIZE
    } else {
        MAX_VARIABLE_DATA_SIZE
    };
    #[cfg(not(feature = "secure-boot"))]
    let maximum = MAX_VARIABLE_DATA_SIZE;
    if data_size > maximum {
        return Err(efi::Status::OUT_OF_RESOURCES);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct VariableRequest<'a> {
    guid: [u8; 16],
    name: &'a [u16],
    attributes: VariableAttributes,
    data: &'a [u8],
}

impl VariableRequest<'_> {
    fn authenticated(&self) -> bool {
        self.attributes
            .contains(VariableAttributes::TIME_BASED_AUTHENTICATED_WRITE_ACCESS)
    }

    fn append(&self) -> bool {
        self.attributes.contains(VariableAttributes::APPEND_WRITE)
    }

    fn raw_delete(&self) -> bool {
        self.attributes.is_empty() || (self.data.is_empty() && !self.append())
    }

    fn nonvolatile(&self, store: &VariableStore) -> bool {
        self.attributes.contains(VariableAttributes::NON_VOLATILE)
            || (self.data.is_empty()
                && store
                    .find(&self.guid, self.name, false)
                    .is_some_and(|slot| slot.attributes.contains(VariableAttributes::NON_VOLATILE)))
    }
}

struct DeferredSink<'a> {
    transaction: &'a mut deferred::DeferredTransaction,
    region: DeferredRegion<'a>,
}

struct VariableContext<'a> {
    store: &'a mut VariableStore,
    transaction: &'a mut VariableTransaction,
    phase: Phase,
    /// Asks the boot firmware whether it opened a setup action.
    bridge: u64,
    target: Target<'a>,
}

impl<'a> VariableContext<'a> {
    /// Context of a write by the firmware itself.
    fn boot(
        store: &'a mut VariableStore,
        transaction: &'a mut VariableTransaction,
        bridge: u64,
        keeper: &'a mut Keeper,
    ) -> Self {
        let phase = Phase::BootActive;
        Self {
            store,
            transaction,
            phase,
            bridge,
            target: Target::new(keeper, phase, bridge, None),
        }
    }
}

struct Verified<'a> {
    payload: &'a [u8],
    timestamp: Option<VariableTimestamp>,
    secure_variable: Option<SecureBootVariable>,
    #[cfg(feature = "secure-boot")]
    private_signer: Option<[u8; auth::cert_db::DIGEST_SIZE]>,
}

fn apply_variable(
    context: VariableContext<'_>,
    request: VariableRequest<'_>,
) -> Result<(), efi::Status> {
    let VariableContext {
        store,
        transaction,
        phase,
        bridge,
        mut target,
    } = context;
    validate_set_arguments(request.attributes, request.data.len())?;
    let request = if request.attributes.is_empty() {
        VariableRequest {
            data: &[],
            ..request
        }
    } else {
        request
    };
    if phase.runtime() {
        check_runtime_target(store, &request)?;
    }
    if request.nonvolatile(store) {
        target.check()?;
    }
    let (secure_variable, verified) = if setup_pk_delete_authorized(store, &request, phase, bridge)
    {
        (
            Some(SecureBootVariable::PK),
            Verified {
                payload: &[],
                timestamp: store.auth_history_timestamp(&request.guid, request.name),
                secure_variable: Some(SecureBootVariable::PK),
                #[cfg(feature = "secure-boot")]
                private_signer: None,
            },
        )
    } else {
        (
            check_write_policy(store, &request, phase, bridge)?,
            verify(store, &request)?,
        )
    };
    if verified.payload.len() > MAX_VARIABLE_DATA_SIZE {
        return Err(efi::Status::OUT_OF_RESOURCES);
    }
    #[cfg(feature = "secure-boot")]
    let delete = verified.payload.is_empty() && !request.append();
    if phase.runtime() {
        check_runtime_access(store, &request, verified.payload.is_empty())?;
    }
    #[cfg(feature = "secure-boot")]
    let unbind = match verified.private_signer {
        Some(signer) => match store
            .find(&request.guid, request.name, false)
            .map(|slot| slot.attributes.contains(VariableAttributes::NON_VOLATILE))
        {
            None if verified.payload.is_empty() && request.append() => return Ok(()),
            None if !delete => {
                let nonvolatile = request
                    .attributes
                    .contains(VariableAttributes::NON_VOLATILE);
                bind_signer(
                    store,
                    transaction,
                    &mut target,
                    nonvolatile,
                    &request,
                    Some(&signer),
                )?;
                Some((nonvolatile, true))
            }
            Some(nonvolatile) if delete => Some((nonvolatile, false)),
            _ => None,
        },
        None => None,
    };

    let result = (|| -> Result<(), efi::Status> {
        if request.append()
            && verified.payload.is_empty()
            && store.find(&request.guid, request.name, false).is_none()
        {
            return Ok(());
        }
        let mut prepared = store.prepare(
            request.guid,
            request.name,
            request.attributes,
            verified.payload.len(),
        )?;
        let recorded = verified.timestamp.map(|timestamp| {
            recorded_timestamp(store, &request, verified.secure_variable, timestamp)
        });
        prepared.timestamp = recorded.unwrap_or_default();
        let staged_len = store
            .stage(
                transaction,
                &mut prepared,
                verified.payload,
                request.append(),
            )?
            .len();
        let staged = transaction
            .data(staged_len)
            .ok_or(efi::Status::DEVICE_ERROR)?;
        if secure_variable.is_some() && !prepared.delete && !validate_signature_database(staged) {
            return Err(efi::Status::INVALID_PARAMETER);
        }
        if request.append()
            && store
                .find(&request.guid, request.name, false)
                .is_some_and(|slot| {
                    usize::from(slot.data_len) == staged_len && slot.timestamp == prepared.timestamp
                })
        {
            return Ok(());
        }

        if prepared
            .attributes
            .contains(VariableAttributes::NON_VOLATILE)
        {
            let timestamps = Timestamps {
                sent: verified.timestamp,
                recorded,
            };
            target.persist(&request, &prepared, staged, timestamps)?;
        }

        store.commit(transaction, prepared, request.name)?;
        if let (Some(variable), Some(timestamp)) = (verified.secure_variable, recorded) {
            store.commit_auth_timestamp(variable, timestamp);
        }
        store.refresh_policy();
        Ok(())
    })();
    #[cfg(feature = "secure-boot")]
    if let Some((nonvolatile, created)) = unbind
        && (created != result.is_ok())
    {
        let _ = bind_signer(store, transaction, &mut target, nonvolatile, &request, None);
    }
    result
}

/// The signer database is written like any variable, but never journalled:
/// replaying the variable's envelope rebuilds it.
#[cfg(feature = "secure-boot")]
fn bind_signer(
    store: &mut VariableStore,
    transaction: &mut VariableTransaction,
    target: &mut Target<'_>,
    nonvolatile: bool,
    owner: &VariableRequest<'_>,
    signer: Option<&[u8; auth::cert_db::DIGEST_SIZE]>,
) -> Result<(), efi::Status> {
    let name = auth::cert_db::name(nonvolatile);
    let attributes = auth::cert_db::attributes(nonvolatile);
    let current = store
        .find(&auth::cert_db::GUID, name, false)
        .and_then(|slot| store.data(slot))
        .unwrap_or_default();
    let length = auth::cert_db::stage(transaction, current, &owner.guid, owner.name, signer)?;
    let mut prepared = store.prepare(auth::cert_db::GUID, name, attributes, length)?;
    store.accept_staged(&mut prepared, length)?;
    if nonvolatile && target.stores_derived() {
        let request = VariableRequest {
            guid: auth::cert_db::GUID,
            name,
            attributes,
            data: &[],
        };
        let staged = transaction.data(length).ok_or(efi::Status::DEVICE_ERROR)?;
        target.persist(&request, &prepared, staged, Timestamps::default())?;
    }
    store.commit(transaction, prepared, name)
}

#[cfg(feature = "mm")]
pub fn auth_timestamp_floor(
    guid: &[u8; 16],
    name: &[u16],
) -> Result<Option<VariableTimestamp>, efi::Status> {
    let variable =
        secure_boot::identify_key_database(guid, name).ok_or(efi::Status::INVALID_PARAMETER)?;
    let lease = state::lease()?;
    let store = lease.variables();
    let secure = Some(store.auth_timestamp(variable))
        .filter(|timestamp| *timestamp != VariableTimestamp::default());
    Ok([secure, store.auth_history_timestamp(guid, name)]
        .into_iter()
        .flatten()
        .reduce(|newest, floor| {
            if timestamp_is_after(floor, newest) {
                floor
            } else {
                newest
            }
        }))
}

fn recorded_timestamp(
    store: &VariableStore,
    request: &VariableRequest<'_>,
    secure_variable: Option<SecureBootVariable>,
    timestamp: VariableTimestamp,
) -> VariableTimestamp {
    let history = store.auth_history_timestamp(&request.guid, request.name);
    [
        secure_variable.map(|variable| store.auth_timestamp(variable)),
        history,
    ]
    .into_iter()
    .flatten()
    .fold(timestamp, |newest, floor| {
        if timestamp_is_after(floor, newest) {
            floor
        } else {
            newest
        }
    })
}

#[cfg(feature = "secure-boot")]
fn timestamp_is_after(timestamp: VariableTimestamp, other: VariableTimestamp) -> bool {
    efi::efi_time_from_timestamp(timestamp).is_after(&efi::efi_time_from_timestamp(other))
}

#[cfg(not(feature = "secure-boot"))]
fn timestamp_is_after(_timestamp: VariableTimestamp, _other: VariableTimestamp) -> bool {
    false
}

fn check_secure_boot_enable(
    store: &VariableStore,
    request: &VariableRequest<'_>,
    phase: Phase,
    bridge: u64,
) -> Result<(), efi::Status> {
    if phase.runtime() || !phase.boot_services() {
        Err(efi::Status::WRITE_PROTECTED)
    } else if store.setup_mode() || setup_secure_boot_enable_authorized(request, phase, bridge) {
        Ok(())
    } else {
        Err(efi::Status::SECURITY_VIOLATION)
    }
}

fn is_signer_database(guid: &[u8; 16], name: &[u16]) -> bool {
    #[cfg(feature = "secure-boot")]
    return auth::cert_db::is_cert_db(guid, name);
    #[cfg(not(feature = "secure-boot"))]
    {
        let _ = (guid, name);
        false
    }
}

fn check_write_policy(
    store: &VariableStore,
    request: &VariableRequest<'_>,
    phase: Phase,
    bridge: u64,
) -> Result<Option<SecureBootVariable>, efi::Status> {
    let (guid, name) = (&request.guid, request.name);
    if secure_boot::is_status_variable(guid, name)
        || capsule::is_esrt_last_attempt_variable(guid, name)
        || event_log::is_event_log_variable(guid, name)
        || is_signer_database(guid, name)
    {
        return Err(efi::Status::WRITE_PROTECTED);
    }
    let secure_variable = secure_boot::identify_key_database(guid, name);
    #[cfg(not(feature = "secure-boot"))]
    if secure_variable.is_some() || secure_boot::is_secure_boot_enable(guid, name) {
        return Err(efi::Status::UNSUPPORTED);
    }
    if secure_boot::is_secure_boot_enable(guid, name) {
        check_secure_boot_enable(store, request, phase, bridge)?;
    }
    if secure_variable.is_some() && !request.authenticated() && !store.setup_mode() {
        return Err(efi::Status::SECURITY_VIOLATION);
    }
    if !request.authenticated() && store.auth_history_timestamp(guid, name).is_some() {
        return Err(efi::Status::WRITE_PROTECTED);
    }
    if secure_variable.is_some()
        && !request.raw_delete()
        && request
            .attributes
            .difference(VariableAttributes::APPEND_WRITE)
            != KEY_DATABASE_ATTRIBUTES
    {
        return Err(efi::Status::INVALID_PARAMETER);
    }
    Ok(secure_variable)
}

#[cfg(feature = "secure-boot")]
fn verify<'a>(
    store: &VariableStore,
    request: &VariableRequest<'a>,
) -> Result<Verified<'a>, efi::Status> {
    if !request.authenticated() {
        return Ok(Verified {
            payload: request.data,
            timestamp: None,
            secure_variable: None,
            private_signer: None,
        });
    }
    let verified = auth::verify_authenticated_variable(
        store,
        request.name,
        &request.guid,
        request.attributes.bits(),
        request.data,
    )?;
    Ok(Verified {
        payload: verified.payload,
        timestamp: Some(efi::timestamp_from_efi_time(verified.timestamp)),
        secure_variable: verified.secure_variable,
        private_signer: verified.private_signer,
    })
}

#[cfg(not(feature = "secure-boot"))]
fn verify<'a>(
    _store: &VariableStore,
    request: &VariableRequest<'a>,
) -> Result<Verified<'a>, efi::Status> {
    Ok(Verified {
        payload: request.data,
        timestamp: None,
        secure_variable: None,
    })
}

const RUNTIME_WRITABLE: VariableAttributes =
    VariableAttributes::NON_VOLATILE.union(VariableAttributes::RUNTIME_ACCESS);

fn check_runtime_target(
    store: &VariableStore,
    request: &VariableRequest<'_>,
) -> Result<(), efi::Status> {
    if crabefi_runtime_abi::settings::is_boot_only_setting(&request.guid, request.name) {
        return Err(efi::Status::WRITE_PROTECTED);
    }
    if store
        .find(&request.guid, request.name, false)
        .is_some_and(|slot| !slot.attributes.contains(RUNTIME_WRITABLE))
    {
        return Err(efi::Status::WRITE_PROTECTED);
    }
    Ok(())
}

fn check_runtime_access(
    store: &VariableStore,
    request: &VariableRequest<'_>,
    payload_empty: bool,
) -> Result<(), efi::Status> {
    check_runtime_target(store, request)?;
    if payload_empty && store.find(&request.guid, request.name, false).is_none() {
        return if request.append() {
            Ok(())
        } else {
            Err(efi::Status::NOT_FOUND)
        };
    }
    if !request.attributes.is_empty() && !request.attributes.contains(RUNTIME_WRITABLE) {
        return Err(efi::Status::INVALID_PARAMETER);
    }
    Ok(())
}

#[cfg(all(test, not(feature = "secure-boot")))]
mod basic_tests;
#[cfg(all(test, feature = "secure-boot"))]
mod tests;
