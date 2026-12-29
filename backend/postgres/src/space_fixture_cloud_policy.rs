//! Synthetic provider-full observation only. No public route, security unlock,
//! or production capacity interpretation. Capacity proof comes from the actual
//! authenticated fixture verifier response; no caller-provided lock boolean.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::db_now,
    space_fixture_ledger::space_ledger,
    space_fixture_lifecycle::{
        FixtureLifecycleMutation, facts, lock_lifecycle_participants, persist_transition,
    },
    space_fixture_membership_read::load,
};
use duovault_domain::{
    ids::{AccountId, LifecycleOperationId, SpaceId},
    invite::UnixSeconds,
    lifecycle::{CloudPolicyEvidence, CloudPolicyState, TransitionOutcome},
    operation_ledger::OperationIntentFingerprint,
    space_operation_ledger::LifecycleSpaceOperationKind,
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
// Exact synthetic provider/transport maximum, not a production quota.
const MAX_FIXTURE_CAPACITY: u64 = 128 * 1024 * 1024;
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FixtureCloudPolicyScope {
    pub space: SpaceId,
    pub owner: AccountId,
    pub cloud: Uuid,
    storage: Uuid,
    connection_generation: i64,
    storage_generation: i64,
    space_state_version: i64,
}
#[derive(Clone, Copy)]
pub struct FixtureCloudPolicyCapacityProof {
    scope: FixtureCloudPolicyScope,
    operation: LifecycleOperationId,
    available: u64,
    observed: UnixSeconds,
    valid_until: UnixSeconds,
}
impl FixtureCloudPolicyCapacityProof {
    /// Injected server verification fixture only, after independently verified
    /// exact connection capacity response. No normal executable proof minting.
    #[must_use]
    pub fn from_server_verification(
        scope: FixtureCloudPolicyScope,
        operation: LifecycleOperationId,
        available_bytes: u64,
        observed: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            scope,
            operation,
            available: available_bytes,
            observed,
            valid_until,
        }
    }
}
async fn current_scope(
    conn: &mut PgConnection,
    space: SpaceId,
) -> Result<FixtureCloudPolicyScope, StoreError> {
    let r=sqlx::query("SELECT s.owner_account_id,c.cloud_connection_id,c.storage_connection_id,c.generation AS connection_generation,t.generation AS storage_generation,s.upload_state_version FROM app.spaces s JOIN app.space_cloud_storages t USING(space_id) JOIN app.account_cloud_connections c ON c.cloud_connection_id=t.destination_cloud_connection_id AND c.storage_connection_id=t.destination_storage_connection_id WHERE s.space_id=$1 AND t.owner_account_id=s.owner_account_id AND t.phase='idle' AND c.owner_account_id=s.owner_account_id AND c.state_kind='connected' FOR SHARE OF t,c").bind(space.as_uuid()).fetch_optional(conn).await?.ok_or(INVALID)?;
    Ok(FixtureCloudPolicyScope {
        space,
        owner: AccountId::from_uuid(r.try_get("owner_account_id")?).ok_or(INVALID)?,
        cloud: r.try_get("cloud_connection_id")?,
        storage: r.try_get("storage_connection_id")?,
        connection_generation: r.try_get("connection_generation")?,
        storage_generation: r.try_get("storage_generation")?,
        space_state_version: r.try_get("upload_state_version")?,
    })
}
impl PgStore {
    /// Current independently derived synthetic provider scope. Internal test
    /// transport obtains capacity, then rechecks scope under canonical locks.
    /// # Errors
    /// Unsupported or stale storage route / DB refusal.
    pub async fn fake_cloud_policy_scope(
        &self,
        space: SpaceId,
    ) -> Result<FixtureCloudPolicyScope, StoreError> {
        let mut tx = self.begin().await?;
        let scope = tx
            .run(async |conn| {
                lock_lifecycle_participants(conn, space).await?;
                current_scope(conn, space).await
            })
            .await?;
        tx.commit().await?;
        Ok(scope)
    }
    /// Apply only actual domain set/clear from the fixture's provider-full
    /// evidence. Positive free bytes do not bypass separate upload admission.
    /// # Errors
    /// Stale/mismatched scope or evidence, domain/ledger/audit/DB refusal.
    pub async fn apply_fake_cloud_policy_capacity(
        &self,
        proof: FixtureCloudPolicyCapacityProof,
    ) -> Result<FixtureLifecycleMutation, StoreError> {
        let mut tx = self.begin().await?;
        let result = tx
            .run(async |conn| {
                if proof.available > MAX_FIXTURE_CAPACITY {
                    return Err(INVALID);
                }
                let row = lock_lifecycle_participants(conn, proof.scope.space).await?;
                if row.owner != proof.scope.owner
                    || current_scope(conn, proof.scope.space).await? != proof.scope
                {
                    return Err(INVALID);
                }
                let now = db_now(conn).await?;
                let mut rows = load(conn, proof.scope.space, row.owner, now).await?;
                let mut ledger = space_ledger(conn, proof.scope.space, row.owner).await?;
                let (kind, state) = if proof.available == 0 {
                    (
                        LifecycleSpaceOperationKind::SetCloudLock,
                        CloudPolicyState::Locked,
                    )
                } else {
                    (
                        LifecycleSpaceOperationKind::ClearCloudLock,
                        CloudPolicyState::Restored,
                    )
                };
                let evidence = CloudPolicyEvidence {
                    space_id: proof.scope.space,
                    owner: row.owner,
                    state,
                    observed_at: proof.observed,
                    valid_until: proof.valid_until,
                };
                let transition = if proof.available == 0 {
                    rows.lifecycle
                        .set_cloud_quota_policy_lock(proof.operation, &evidence, now)
                } else {
                    rows.lifecycle.clear_cloud_quota_policy_lock_by_system(
                        proof.operation,
                        &evidence,
                        now,
                    )
                }
                .map_err(|_| INVALID)?;
                let mut h = Sha256::new();
                h.update(b"dev-cloud-full-policy-v1\0");
                h.update(proof.scope.space.as_uuid().as_bytes());
                h.update(row.owner.as_uuid().as_bytes());
                h.update(proof.scope.cloud.as_bytes());
                h.update(proof.scope.storage.as_bytes());
                h.update(proof.operation.as_uuid().as_bytes());
                h.update([u8::from(proof.available == 0)]);
                let fp = OperationIntentFingerprint::from_bytes(h.finalize().into());
                if matches!(transition, TransitionOutcome::AlreadyApplied) {
                    let e = ledger
                        .to_record()
                        .entries
                        .into_iter()
                        .find(|e| e.operation_uuid == proof.operation.as_uuid())
                        .ok_or(INVALID)?;
                    if e.fingerprint != fp {
                        return Err(INVALID);
                    }
                    return Ok(facts(&rows.lifecycle));
                }
                if !matches!(transition, TransitionOutcome::Applied { .. }) {
                    return Err(INVALID);
                }
                persist_transition(
                    conn,
                    &row,
                    &mut rows,
                    &mut ledger,
                    proof.operation,
                    kind,
                    fp,
                    &transition,
                    now,
                )
                .await?;
                Ok(facts(&rows.lifecycle))
            })
            .await?;
        tx.commit().await?;
        Ok(result)
    }
}
