//! Fixture-only persistence boundary for the device registry aggregate.
//! No verifier or identity is derived from request UUIDs. The independent
//! expected binding comes from the private dev fixture verifier; real proof
//! and authority resolution remain fail-closed until approved.
use crate::StoreError;
use duovault_domain::{
    device_registry::{
        AccountDeviceRegistry, AccountDeviceRegistryRecord, DeviceEntry, DeviceLastOperation,
        DeviceOperationFingerprint as Fingerprint, DeviceRecordedOutcome, DeviceStatus,
        EnrollmentMethod, ExpectedDeviceBinding, LegacyPendingProvenance, PendingDeviceBinding,
        PendingDeviceEnrollment, PendingDeviceStatus, PrimaryTransferPath,
    },
    ids::{
        DeviceId, DeviceOperationId, PendingDeviceEnrollmentId, VaultBackupOperationId,
        VaultSnapshotId,
    },
    invite::UnixSeconds,
    sensitive_action::ReauthenticationMethod,
};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;

fn unsigned(n: i64) -> Result<u64, StoreError> {
    u64::try_from(n).map_err(|_| INVALID)
}
fn id<T>(n: Uuid, convert: impl FnOnce(Uuid) -> Option<T>) -> Result<T, StoreError> {
    convert(n).ok_or(INVALID)
}
fn opt_id<T>(
    n: Option<Uuid>,
    convert: impl FnOnce(Uuid) -> Option<T>,
) -> Result<Option<T>, StoreError> {
    n.map(|v| id(v, convert)).transpose()
}
fn time(n: i64) -> UnixSeconds {
    UnixSeconds::new(n)
}
fn opt_time(n: Option<i64>) -> Option<UnixSeconds> {
    n.map(time)
}
fn digest(n: Vec<u8>) -> Result<[u8; 32], StoreError> {
    n.try_into().map_err(|_| INVALID)
}
fn binding(
    fp: Vec<u8>,
    platform: Vec<u8>,
    version: i64,
) -> Result<PendingDeviceBinding, StoreError> {
    Ok(PendingDeviceBinding {
        fingerprint_digest: digest(fp)?,
        platform_digest: digest(platform)?,
        digest_version: u16::try_from(version).map_err(|_| INVALID)?,
    })
}
fn enrollment(n: &str) -> Result<EnrollmentMethod, StoreError> {
    match n {
        "trusted_device_approval" => Ok(EnrollmentMethod::PrimaryDeviceApproval),
        "recovery_key" => Ok(EnrollmentMethod::RecoveryKey),
        _ => Err(INVALID),
    }
}
fn method(n: &str) -> Result<ReauthenticationMethod, StoreError> {
    match n {
        "vault_password" => Ok(ReauthenticationMethod::VaultPassword),
        "biometric_current_set" => Ok(ReauthenticationMethod::BiometricCurrentSet),
        "recovery_key" => Ok(ReauthenticationMethod::RecoveryKey),
        _ => Err(INVALID),
    }
}
fn path(n: &str) -> Result<PrimaryTransferPath, StoreError> {
    match n {
        "direct_transfer" => Ok(PrimaryTransferPath::DirectTransfer),
        "backup_restore" => Ok(PrimaryTransferPath::BackupRestore),
        _ => Err(INVALID),
    }
}

/// Registry head acquired before dependent rows. Every registry mutation
/// also takes this lock; append-only begin refs are not row-locked (app has
/// no UPDATE on refs). The history is the actual latest ten generations and
/// the first begin provenance is read independently of the current slot.
/// Do not construct `expected` from `record` below: fixture verifier owns it.
pub(crate) async fn load_locked(
    conn: &mut PgConnection,
    expected: &ExpectedDeviceBinding,
    now: UnixSeconds,
) -> Result<AccountDeviceRegistry, StoreError> {
    let a = expected.account_id.as_uuid();
    let h=sqlx::query("SELECT *,extract(epoch FROM created_at)::bigint AS created_s,extract(epoch FROM last_event_at)::bigint AS event_s,extract(epoch FROM last_operation_recorded_at)::bigint AS recorded_s,extract(epoch FROM pending_created_at)::bigint AS pending_created_s,extract(epoch FROM pending_expires_at)::bigint AS pending_expires_s,extract(epoch FROM pending_terminal_at)::bigint AS pending_terminal_s,extract(epoch FROM last_operation_restore_completed_at)::bigint AS restore_completed_s FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE").bind(a).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let generation = unsigned(h.try_get("generation")?)?;
    let primary = id(h.try_get("primary_device_id")?, DeviceId::from_uuid)?;
    let created = time(h.try_get("created_s")?);
    let event = time(h.try_get("event_s")?);
    let rows=sqlx::query("SELECT device_id,status,extract(epoch FROM enrolled_at)::bigint AS enrolled_s,extract(epoch FROM revoked_at)::bigint AS revoked_s FROM app.account_devices WHERE account_id=$1 ORDER BY device_id FOR SHARE").bind(a).fetch_all(&mut *conn).await?;
    let mut devices = Vec::with_capacity(rows.len());
    for r in rows {
        let status = match r.try_get::<String, _>("status")?.as_str() {
            "active" => DeviceStatus::Active,
            "revoked" => DeviceStatus::Revoked,
            _ => return Err(INVALID),
        };
        devices.push(DeviceEntry {
            device_id: id(r.try_get("device_id")?, DeviceId::from_uuid)?,
            status,
            enrolled_at: time(r.try_get("enrolled_s")?),
            revoked_at: opt_time(r.try_get("revoked_s")?),
        });
    }
    // A system-cut slot is reconstructed only from a matching immutable
    // account-lock source. The legacy actor remains absent.
    let system_cut = opt_id(
        h.try_get("pending_cancelled_by_account_lock_operation_id")?,
        duovault_domain::ids::AccountLockOperationId::from_uuid,
    )?;
    if let Some(source) = system_cut {
        let valid: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM app.account_lock_operations WHERE account_id=$1 AND operation_id=$2 AND operation_kind='locked' AND resulting_state_kind='locked' AND occurred_at=to_timestamp($3))")
            .bind(a).bind(source.as_uuid()).bind(h.try_get::<i64,_>("pending_terminal_s")?).fetch_one(&mut *conn).await?;
        if !valid {
            return Err(INVALID);
        }
    }
    let pending = opt_id(
        h.try_get("pending_id")?,
        PendingDeviceEnrollmentId::from_uuid,
    )?
    .map(
        |pending_id| -> Result<PendingDeviceEnrollment, StoreError> {
            let status = match h.try_get::<String, _>("pending_status")?.as_str() {
                "pending" => PendingDeviceStatus::Pending,
                "consumed" => PendingDeviceStatus::Consumed,
                "cancelled" => PendingDeviceStatus::Cancelled,
                _ => return Err(INVALID),
            };
            Ok(PendingDeviceEnrollment {
                pending_id,
                candidate_device_id: id(
                    h.try_get("pending_candidate_device_id")?,
                    DeviceId::from_uuid,
                )?,
                binding: binding(
                    h.try_get("pending_fingerprint_digest")?,
                    h.try_get("pending_platform_digest")?,
                    h.try_get("pending_digest_version")?,
                )?,
                status,
                created_at: time(h.try_get("pending_created_s")?),
                expires_at: time(h.try_get("pending_expires_s")?),
                terminal_at: opt_time(h.try_get("pending_terminal_s")?),
                cancelled_by_device_id: opt_id(
                    h.try_get("pending_cancelled_by_device_id")?,
                    DeviceId::from_uuid,
                )?,
                cancelled_by_account_lock_operation_id: system_cut,
            })
        },
    )
    .transpose()?;
    let last = opt_id(
        h.try_get("last_operation_id")?,
        DeviceOperationId::from_uuid,
    )?
    .map(|op| -> Result<DeviceLastOperation, StoreError> {
        let target = id(
            h.try_get("last_operation_target_device_id")?,
            DeviceId::from_uuid,
        )?;
        let actor = opt_id(
            h.try_get("last_operation_actor_device_id")?,
            DeviceId::from_uuid,
        )?;
        let reauth = h
            .try_get::<Option<String>, _>("last_operation_reauth_method")?
            .as_deref()
            .map(method)
            .transpose()?;
        let (fingerprint, outcome) = match h.try_get::<String, _>("last_operation_kind")?.as_str() {
            "enroll" => {
                let m = enrollment(&h.try_get::<String, _>("last_operation_enrollment_method")?)?;
                let f = if let Some(pending_id) = opt_id(
                    h.try_get("last_operation_pending_id")?,
                    PendingDeviceEnrollmentId::from_uuid,
                )? {
                    Fingerprint::Enroll {
                        candidate_device_id: target,
                        pending_id,
                        binding: binding(
                            h.try_get("last_operation_pending_fingerprint_digest")?,
                            h.try_get("last_operation_pending_platform_digest")?,
                            h.try_get("last_operation_pending_digest_version")?,
                        )?,
                        method: m,
                        approver_device_id: actor,
                        reauth_method: reauth,
                    }
                } else {
                    Fingerprint::LegacyEnroll {
                        candidate_device_id: target,
                        method: m,
                        approver_device_id: actor,
                    }
                };
                (f, DeviceRecordedOutcome::Enrolled)
            }
            "revoke" => (
                Fingerprint::Revoke {
                    target_device_id: target,
                    actor_device_id: actor,
                    method: reauth.ok_or(INVALID)?,
                    was_primary: h.try_get("last_operation_was_primary")?,
                },
                DeviceRecordedOutcome::Revoked,
            ),
            "promote" => (
                Fingerprint::Promote {
                    from_device_id: id(
                        h.try_get("last_operation_from_device_id")?,
                        DeviceId::from_uuid,
                    )?,
                    to_device_id: target,
                    path: path(&h.try_get::<String, _>("last_operation_transfer_path")?)?,
                    vault_snapshot_id: id(
                        h.try_get("last_operation_vault_snapshot_id")?,
                        VaultSnapshotId::from_uuid,
                    )?,
                    actor_device_id: actor,
                    method: reauth.ok_or(INVALID)?,
                    snapshot_sequence: h
                        .try_get::<Option<i64>, _>("last_operation_snapshot_sequence")?
                        .map(unsigned)
                        .transpose()?,
                    begin_operation_id: opt_id(
                        h.try_get("last_operation_begin_operation_id")?,
                        VaultBackupOperationId::from_uuid,
                    )?,
                    complete_operation_id: opt_id(
                        h.try_get("last_operation_complete_operation_id")?,
                        VaultBackupOperationId::from_uuid,
                    )?,
                    manifest_digest: h
                        .try_get::<Option<Vec<u8>>, _>("last_operation_manifest_digest")?
                        .map(digest)
                        .transpose()?,
                    restore_completed_at: opt_time(h.try_get("restore_completed_s")?),
                    latest_complete_sequence: h
                        .try_get::<Option<i64>, _>("last_operation_latest_complete_sequence")?
                        .map(unsigned)
                        .transpose()?,
                    writing_present: h.try_get("last_operation_writing_present")?,
                    newer_complete_all_unusable: h
                        .try_get("last_operation_newer_complete_all_unusable")?,
                },
                DeviceRecordedOutcome::Promoted,
            ),
            _ => return Err(INVALID),
        };
        Ok(DeviceLastOperation {
            id: op,
            fingerprint,
            outcome,
            recorded_at: time(h.try_get("recorded_s")?),
            resulting_primary_device_id: id(
                h.try_get("last_operation_resulting_primary_device_id")?,
                DeviceId::from_uuid,
            )?,
        })
    })
    .transpose()?;
    let first:Option<i64>=sqlx::query_scalar("SELECT extract(epoch FROM begun_at)::bigint FROM app.account_pending_device_begin_refs WHERE account_id=$1 ORDER BY resulting_generation LIMIT 1").bind(a).fetch_optional(&mut *conn).await?;
    let mut history:Vec<i64>=sqlx::query_scalar("SELECT extract(epoch FROM begun_at)::bigint FROM app.account_pending_device_begin_refs WHERE account_id=$1 ORDER BY resulting_generation DESC LIMIT 10").bind(a).fetch_all(&mut *conn).await?;
    history.reverse();
    let legacy_count = if first.is_some_and(|t| t <= created.get()) {
        // A non-legacy account can begin in the same whole second as genesis.
        0
    } else {
        devices
            .iter()
            .filter(|d| first.is_none_or(|t| d.enrolled_at.get() < t))
            .count()
            .checked_sub(1)
            .ok_or(INVALID)?
    };
    let record = AccountDeviceRegistryRecord::from_storage(
        expected.account_id,
        primary,
        devices,
        generation,
        created,
        event,
        last,
        pending,
        history.into_iter().map(time).collect(),
    );
    // Legacy provenance is exactly the first immutable begin ref and count
    // of enrolled device entries before it, minus the genesis entry.
    if legacy_count > 0 {
        let provenance = LegacyPendingProvenance::from_persistence_bundle(
            first.map(time),
            u64::try_from(legacy_count).map_err(|_| INVALID)?,
        );
        AccountDeviceRegistry::rehydrate_with_legacy_provenance(record, expected, now, provenance)
            .map_err(|_| INVALID)
    } else {
        AccountDeviceRegistry::rehydrate(record, expected, now).map_err(|_| INVALID)
    }
}
