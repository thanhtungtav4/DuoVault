//! Fixture-only, real PG17 Space genesis. Only a locked, fully bound device
//! may access this adapter. No request-derived authority or production provider.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::{
        FixtureVerifiedDevice, account_snapshot, current_bound_session, db_now,
        lock_operation_heads,
    },
};
use duovault_domain::{
    account_closure::ExpectedAccountClosureBinding,
    cloud_connection::{
        AccountCloudConnection, CloudConnectionLastOperation, CloudConnectionOperationFingerprint,
        CloudConnectionRecordedOutcome, CloudConnectionState, CloudProvider,
        ExpectedCloudConnectionBinding,
    },
    cto_policy::{FREE_OWNED_SPACES, SPACE_AUDIT_MAX_ENTRIES, SPACE_OPERATION_LEDGER_MAX_ENTRIES},
    email_change::ExpectedEmailChangeBinding,
    ids::{
        CloudConnectionId, CloudConnectionOperationId, DeviceId, EmailIdentityId,
        OAuthScopeBindingId, ProviderAccountRefId, SpaceCloudMigrationOperationId,
        SpaceConfigOperationId, SpaceCreationOperationId, SpaceId, StorageConnectionId,
    },
    invite::UnixSeconds,
    lease::{AccessMode, AccountState, CoOnlineRequirement},
    lifecycle::{DeleteMode, ExpiryBehavior},
    operation_ledger::OperationIntentFingerprint,
    pg17_space_fixture::{
        ordinary_account_ledger_room, rehydrate_active_genesis, rehydrate_connected_genesis,
        rehydrate_idle_email_genesis,
    },
    sensitive_action::{AccountRestriction, DeviceTrustState},
    space_audit_log::SpaceAuditLogPolicy,
    space_config::{ExpiryStart, SpaceConfig, UnknownDevicePolicy},
    space_creation::{
        SpaceCreationAuthority, SpaceCreationBundle, SpaceCreationError, SpaceCreationRequest,
        plan_production_space_creation,
    },
    space_operation_ledger::SpaceOperationLedgerPolicy,
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;

#[derive(Clone, Copy)]
pub struct FixtureSpaceCreate {
    pub space_id: SpaceId,
    pub operation_id: SpaceCreationOperationId,
    pub config_operation_id: SpaceConfigOperationId,
    pub storage_operation_id: SpaceCloudMigrationOperationId,
    pub cloud_connection_id: CloudConnectionId,
    pub config: SpaceConfig,
    pub delete_mode: DeleteMode,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureSpaceCreateOutcome {
    Created,
    AlreadyCreated,
    OwnedLimitReached,
}

#[derive(Clone, Copy)]
struct ConfigColumns {
    mode: &'static str,
    duration: Option<i64>,
    start: Option<&'static str>,
    behavior: Option<&'static str>,
    unknown: &'static str,
}
fn config_columns(c: SpaceConfig) -> ConfigColumns {
    let mode = match c.access_mode() {
        AccessMode::Free => "free",
        AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline) => "co_online_both_apps_online",
        AccessMode::CoOnline(CoOnlineRequirement::BothInSpace) => "co_online_both_in_space",
        AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession) => {
            "co_online_owner_approved_session"
        }
        AccessMode::TimeLimited => "time_limited",
    };
    let unknown = match c.unknown_device_policy() {
        UnknownDevicePolicy::Block => "block",
        UnknownDevicePolicy::WarnAndAllow => "warn_and_allow",
    };
    let (duration, start, behavior) = c.expiry().map_or((None, None, None), |e| {
        (
            Some(e.duration_secs()),
            Some(match e.start() {
                ExpiryStart::FromJoin => "from_join",
                ExpiryStart::FromCreation => "from_creation",
            }),
            Some(match e.behavior() {
                ExpiryBehavior::CeaseAccess => "cease_access",
                ExpiryBehavior::DeleteSpace => "delete_space",
            }),
        )
    });
    ConfigColumns {
        mode,
        duration,
        start,
        behavior,
        unknown,
    }
}
fn delete_mode(mode: DeleteMode) -> &'static str {
    match mode {
        DeleteMode::Immediate => "immediate",
        DeleteMode::Recovery24h => "recovery_24h",
    }
}
fn fixture_tag(label: &[u8], id: Uuid) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(b"dev-space-rate-fixture-v1\0");
    d.update(label);
    d.update(id.as_bytes());
    d.finalize().into()
}
struct Intent {
    overall: [u8; 32],
    config: OperationIntentFingerprint,
    storage: OperationIntentFingerprint,
}
fn intent(
    actor: FixtureVerifiedDevice,
    input: FixtureSpaceCreate,
    cloud: &AccountCloudConnection,
) -> Intent {
    let c = config_columns(input.config);
    let p = input.config.member_permissions();
    let mut d = Sha256::new();
    d.update(b"dev-space-intent-fixture-v1\0");
    for id in [
        actor.expected.account_id.as_uuid(),
        actor.device_id.as_uuid(),
        input.space_id.as_uuid(),
        input.operation_id.as_uuid(),
        input.config_operation_id.as_uuid(),
        input.storage_operation_id.as_uuid(),
        cloud.cloud_connection_id().as_uuid(),
        cloud.storage_connection_id().as_uuid(),
    ] {
        d.update(id.as_bytes());
    }
    for field in [
        c.mode,
        c.start.unwrap_or("none"),
        c.behavior.unwrap_or("none"),
        c.unknown,
        delete_mode(input.delete_mode),
    ] {
        d.update(field.as_bytes());
        d.update([0]);
    }
    d.update(c.duration.unwrap_or(0).to_be_bytes());
    d.update([
        p.can_view as u8,
        p.can_add as u8,
        p.can_delete_own_items as u8,
        p.can_delete_space as u8,
        input.config.watermark_enabled() as u8,
        input.config.cache_enabled() as u8,
    ]);
    let base: [u8; 32] = d.finalize().into();
    let child = |label: &[u8]| {
        let mut h = Sha256::new();
        h.update(label);
        h.update(base);
        <[u8; 32]>::from(h.finalize())
    };
    let cf = child(b"fixture-config\0");
    let sf = child(b"fixture-storage\0");
    let mut full = Sha256::new();
    full.update(base);
    full.update(cf);
    full.update(sf);
    Intent {
        overall: full.finalize().into(),
        config: OperationIntentFingerprint::from_bytes(cf),
        storage: OperationIntentFingerprint::from_bytes(sf),
    }
}
fn id<T>(v: Uuid, ctor: impl FnOnce(Uuid) -> Option<T>) -> Result<T, StoreError> {
    ctor(v).ok_or(INVALID)
}
fn unix(v: i64) -> UnixSeconds {
    UnixSeconds::new(v)
}
struct GenesisAuthority {
    registry: duovault_domain::device_registry::AccountDeviceRegistry,
    closure: duovault_domain::account_closure::AccountClosure,
    email: duovault_domain::email_change::AccountEmailChange,
    cloud: AccountCloudConnection,
}
async fn locked_authority(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    cloud_id: CloudConnectionId,
) -> Result<GenesisAuthority, StoreError> {
    let a = actor.expected.account_id.as_uuid();
    let now = db_now(conn).await?;
    let registry = crate::device_registry_read::load_locked(conn, &actor.expected, now).await?;
    lock_operation_heads(conn, actor.expected.account_id).await?;
    let (snapshot, identity) = account_snapshot(conn, &actor.expected).await?;
    if snapshot.account_state != AccountState::Active
        || snapshot.restriction != AccountRestriction::None
        || registry.trust_state(Some(actor.device_id)) != DeviceTrustState::TrustedPrimary
    {
        return Err(INVALID);
    }
    let (_, now) = current_bound_session(conn, &registry, actor, identity).await?;
    // Narrow persistence scope: exact unchanged active/idle genesis. Later
    // email history is not available in schema 0012; never invent it.
    let(c,e):(i64,i64)=sqlx::query_as("SELECT extract(epoch FROM created_at)::bigint,extract(epoch FROM last_event_at)::bigint FROM app.account_closures WHERE account_id=$1 AND generation=1 AND state_kind='active' AND task_kind='not_required' AND num_nonnulls(closure_id,closed_at,deletion_deadline,contact_identity_id,finished_at,task_outcome,last_operation_id,last_operation_kind,last_operation_device_id,last_operation_method,last_operation_contact_identity_id,last_operation_obligation_kind,last_operation_target_space_id,last_operation_target_backup,last_operation_connection_id)=0 AND NOT EXISTS(SELECT 1 FROM app.account_closure_obligations o WHERE o.account_id=$1) AND NOT EXISTS(SELECT 1 FROM app.account_closure_connections c WHERE c.account_id=$1) FOR SHARE").bind(a).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let closure = rehydrate_active_genesis(
        &ExpectedAccountClosureBinding {
            account_id: actor.expected.account_id,
            generation: 1,
            closure_id: None,
            contact_email: None,
        },
        unix(c),
        unix(e),
    )
    .map_err(|_| INVALID)?;
    let(c,e):(i64,i64)=sqlx::query_as("SELECT extract(epoch FROM created_at)::bigint,extract(epoch FROM last_event_at)::bigint FROM app.account_email_changes WHERE account_id=$1 AND current_identity_id=$2 AND generation=1 AND state_kind='idle' AND num_nonnulls(pending_change_id,pending_to_identity_id,pending_effective_at,pending_safety_wait_secs,pending_initiated_by_device_id,pending_initiation_method,last_operation_id,last_operation_kind,last_operation_outcome,last_operation_recorded_at,last_operation_device_id,last_operation_method,last_operation_change_id,last_operation_cancellation_channel,last_operation_from_identity_id,last_operation_to_identity_id)=0 FOR SHARE").bind(a).bind(identity).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let email = rehydrate_idle_email_genesis(
        &ExpectedEmailChangeBinding {
            account_id: actor.expected.account_id,
            current_email: id(identity, EmailIdentityId::from_uuid)?,
            generation: 1,
        },
        unix(c),
        unix(e),
        now,
    )
    .map_err(|_| INVALID)?;
    let row=sqlx::query("SELECT storage_connection_id,provider,provider_account_ref_id,oauth_scope_binding_id,last_operation_id,last_operation_device_id,extract(epoch FROM created_at)::bigint AS created,extract(epoch FROM last_event_at)::bigint AS event,extract(epoch FROM last_operation_recorded_at)::bigint AS recorded FROM app.account_cloud_connections WHERE owner_account_id=$1 AND cloud_connection_id=$2 AND generation=1 AND state_kind='connected' AND last_operation_kind='create' AND last_operation_outcome='applied' AND last_operation_base_generation=0 AND last_operation_resulting_generation=1 AND last_operation_resulting_state_kind='connected' AND num_nonnulls(state_since,authorization_lost_cause,last_operation_method,last_operation_health_conclusion,last_operation_resulting_state_since,last_operation_resulting_authorization_lost_cause)=0 FOR SHARE").bind(a).bind(cloud_id.as_uuid()).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    let expected = ExpectedCloudConnectionBinding {
        account_id: actor.expected.account_id,
        cloud_connection_id: cloud_id,
        storage_connection_id: id(
            row.try_get("storage_connection_id")?,
            StorageConnectionId::from_uuid,
        )?,
        provider: match row.try_get::<String, _>("provider")?.as_str() {
            "google_drive" => CloudProvider::GoogleDrive,
            "one_drive" => CloudProvider::OneDrive,
            _ => return Err(INVALID),
        },
        provider_account_ref: id(
            row.try_get("provider_account_ref_id")?,
            ProviderAccountRefId::from_uuid,
        )?,
        oauth_scope_binding: id(
            row.try_get("oauth_scope_binding_id")?,
            OAuthScopeBindingId::from_uuid,
        )?,
        generation: 1,
    };
    let recorded = unix(row.try_get("recorded")?);
    let op = CloudConnectionLastOperation {
        id: id(
            row.try_get("last_operation_id")?,
            CloudConnectionOperationId::from_uuid,
        )?,
        fingerprint: CloudConnectionOperationFingerprint::Create {
            owner: expected.account_id,
            device_id: id(
                row.try_get("last_operation_device_id")?,
                DeviceId::from_uuid,
            )?,
            cloud_connection_id: expected.cloud_connection_id,
            storage_connection_id: expected.storage_connection_id,
            provider: expected.provider,
            provider_account_ref: expected.provider_account_ref,
            oauth_scope_binding: expected.oauth_scope_binding,
            base_generation: 0,
            resulting_generation: 1,
            resulting_state: CloudConnectionState::Connected,
        },
        outcome: CloudConnectionRecordedOutcome::Applied,
        recorded_at: recorded,
    };
    let cloud = rehydrate_connected_genesis(
        &expected,
        unix(row.try_get("created")?),
        unix(row.try_get("event")?),
        op,
    )
    .map_err(|_| INVALID)?;
    let (_, now) = current_bound_session(conn, &registry, actor, identity).await?;
    if recorded > now {
        return Err(INVALID);
    }
    Ok(GenesisAuthority {
        registry,
        closure,
        email,
        cloud,
    })
}
async fn exact_retry(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    input: FixtureSpaceCreate,
    intent: &Intent,
) -> Result<Option<bool>, StoreError> {
    let a = actor.expected.account_id.as_uuid();
    type StoredIntentAxes = (Vec<u8>, String, String, String, Option<i64>);
    let row:Option<StoredIntentAxes>=sqlx::query_as("SELECT fingerprint,family,kind,outcome,resulting_generation FROM app.account_operation_ledger_entries WHERE account_id=$1 AND operation_id=$2").bind(a).bind(input.operation_id.as_uuid()).fetch_optional(&mut *conn).await?;
    let Some((fp, family, kind, outcome, generation)) = row else {
        return Ok(None);
    };
    if fp != intent.overall
        || family != "space_creation"
        || kind != "create"
        || outcome != "created"
        || generation.is_some()
    {
        return Ok(Some(false));
    }
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.spaces s JOIN app.space_lifecycles l USING(space_id) JOIN app.space_configurations c USING(space_id) JOIN app.space_memberships m USING(space_id) JOIN app.space_invite_slots i USING(space_id) JOIN app.space_cloud_storages d USING(space_id) JOIN app.space_audit_logs al USING(space_id) JOIN app.space_operation_ledgers ol USING(space_id) WHERE s.space_id=$1 AND s.owner_account_id=$2 AND l.owner_account_id=$2 AND c.owner_account_id=$2 AND i.owner_account_id=$2 AND d.owner_account_id=$2 AND c.generation=1 AND d.generation=1 AND EXISTS(SELECT 1 FROM app.space_operation_ledger_entries e WHERE e.space_id=s.space_id AND e.operation_id=$3 AND e.fingerprint=$4 AND e.sequence=1) AND EXISTS(SELECT 1 FROM app.space_operation_ledger_entries e WHERE e.space_id=s.space_id AND e.operation_id=$5 AND e.fingerprint=$6 AND e.sequence=2))").bind(input.space_id.as_uuid()).bind(a).bind(input.config_operation_id.as_uuid()).bind(intent.config.as_bytes().as_slice()).bind(input.storage_operation_id.as_uuid()).bind(intent.storage.as_bytes().as_slice()).fetch_one(conn).await?;
    Ok(Some(exists))
}
async fn persist_genesis(
    conn: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    input: FixtureSpaceCreate,
    intent: &Intent,
    bundle: SpaceCreationBundle,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let a = actor.expected.account_id.as_uuid();
    let s = input.space_id.as_uuid();
    let t = now.get();
    let c = bundle.configuration().config();
    let p = c.member_permissions();
    let cols = config_columns(c);
    let cloud = bundle.fingerprint().cloud_connection_id().as_uuid();
    let storage = bundle.fingerprint().storage_connection_id().as_uuid();
    let cfg = input.config_operation_id.as_uuid();
    let st = input.storage_operation_id.as_uuid();
    let ledger = bundle.space_operation_ledger().to_record();
    if ledger.entries.len() != 2
        || ledger.generation != 3
        || bundle.audit_log().generation() != 2
        || bundle.audit_log().last_sequence() != 1
    {
        return Err(INVALID);
    }
    sqlx::query("INSERT INTO app.spaces(space_id,owner_account_id,generation,epoch,policy_version,membership_version,manifest_version,created_at,updated_at) VALUES($1,$2,1,1,1,1,1,to_timestamp($3),to_timestamp($3))").bind(s).bind(a).bind(t).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_invite_slots(space_id,owner_account_id,generation,created_at,updated_at) VALUES($1,$2,1,to_timestamp($3),to_timestamp($3))").bind(s).bind(a).bind(t).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_operation_ledgers(space_id,generation,entry_count,next_sequence,max_tracked_entries,created_at,updated_at) VALUES($1,3,2,3,$2,to_timestamp($3),to_timestamp($3))").bind(s).bind(i64::try_from(ledger.policy.max_tracked_entries).map_err(|_|INVALID)?).bind(t).execute(&mut *conn).await?;
    for e in ledger.entries {
        let (family, kind, outcome) = if e.operation_uuid == cfg {
            ("space_config", "genesis", "genesis")
        } else if e.operation_uuid == st {
            ("space_cloud_migration", "genesis", "genesis")
        } else {
            return Err(INVALID);
        };
        sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,to_timestamp($9))").bind(s).bind(e.operation_uuid).bind(i64::try_from(e.sequence).map_err(|_|INVALID)?).bind(e.fingerprint.as_bytes().as_slice()).bind(family).bind(kind).bind(outcome).bind(i64::try_from(e.resulting_generation).map_err(|_|INVALID)?).bind(e.recorded_at.get()).execute(&mut *conn).await?;
    }
    sqlx::query("INSERT INTO app.space_memberships(space_id,generation,last_event_at) VALUES($1,1,to_timestamp($2))").bind(s).bind(t).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_lifecycles(space_id,owner_account_id,delete_mode,phase_kind,security_lock,cloud_quota_policy_lock,expired_awaiting_extension,epoch,policy_version,generation,last_event_at) VALUES($1,$2,$3,'open',false,false,false,1,1,0,to_timestamp($4))").bind(s).bind(a).bind(delete_mode(input.delete_mode)).bind(t).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_configurations(space_id,owner_account_id,generation,created_at,last_event_at,member_can_view,member_can_add,member_can_delete_own_items,member_can_delete_space,access_mode,expiry_duration_secs,expiry_start,expiry_behavior,watermark_enabled,cache_enabled,unknown_device_policy) VALUES($1,$2,1,to_timestamp($3),to_timestamp($3),$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)").bind(s).bind(a).bind(t).bind(p.can_view).bind(p.can_add).bind(p.can_delete_own_items).bind(p.can_delete_space).bind(cols.mode).bind(cols.duration).bind(cols.start).bind(cols.behavior).bind(c.watermark_enabled()).bind(c.cache_enabled()).bind(cols.unknown).execute(&mut *conn).await?;
    use duovault_domain::{
        cloud_connection::CloudServingState,
        space_cloud_migration::SpaceCloudMigrationFingerprintKind,
    };
    let SpaceCloudMigrationFingerprintKind::Genesis {
        provider,
        provider_account_ref,
        oauth_scope_binding,
        serving,
        ..
    } = &bundle.cloud_storage().last_operation().fingerprint.kind
    else {
        return Err(INVALID);
    };
    let provider = match provider {
        CloudProvider::GoogleDrive => "google_drive",
        CloudProvider::OneDrive => "one_drive",
        CloudProvider::Unknown => return Err(INVALID),
    };
    let serving = match serving {
        CloudServingState::Usable => "usable",
        CloudServingState::UsableDegraded => "usable_degraded",
        CloudServingState::LockedCloud => return Err(INVALID),
    };
    sqlx::query("INSERT INTO app.space_cloud_storages(space_id,owner_account_id,destination_cloud_connection_id,destination_storage_connection_id,phase,created_at,generation,last_event_at,last_operation_id,last_operation_kind,base_generation,resulting_generation,resulting_phase,resulting_destination_cloud_connection_id,resulting_destination_storage_connection_id,resulting_copied_objects,resulting_copied_bytes,destination_provider,destination_provider_account_ref_id,destination_oauth_scope_binding_id,destination_serving) VALUES($1,$2,$3,$4,'idle',to_timestamp($5),1,to_timestamp($5),$6,'genesis',0,1,'idle',$3,$4,0,0,$7,$8,$9,$10)").bind(s).bind(a).bind(cloud).bind(storage).bind(t).bind(st).bind(provider).bind(provider_account_ref.as_uuid()).bind(oauth_scope_binding.as_uuid()).bind(serving).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_audit_logs(space_id,phase,max_tracked_entries,generation,first_sequence,last_sequence,purged_count,created_at,last_occurred_at,last_operation_kind,last_operation_id,last_operation_recorded_at,last_operation_source_kind,last_operation_entry_kind,last_operation_actor_kind,last_operation_actor_account_id,last_operation_sequence) VALUES($1,'open',$2,2,1,1,0,to_timestamp($3),to_timestamp($3),'append',$4,to_timestamp($3),'config','space_created','account',$5,1)").bind(s).bind(i64::try_from(bundle.audit_log().policy().max_tracked_entries).map_err(|_|INVALID)?).bind(t).bind(cfg).bind(a).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_account_id,occurred_at) VALUES($1,1,'config',$2,'space_created','account',$3,to_timestamp($4))").bind(s).bind(cfg).bind(a).bind(t).execute(&mut *conn).await?;
    let (seq,used,cap):(i64,i64,i64)=sqlx::query_as("SELECT next_sequence,entry_count,max_tracked_entries FROM app.account_operation_ledgers WHERE account_id=$1 FOR UPDATE").bind(a).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;
    if !ordinary_account_ledger_room(
        u64::try_from(cap).map_err(|_| INVALID)?,
        u64::try_from(used).map_err(|_| INVALID)?,
    ) {
        return Err(INVALID);
    }
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'space_creation','create','created',NULL,to_timestamp($5))").bind(a).bind(input.operation_id.as_uuid()).bind(seq).bind(intent.overall.as_slice()).bind(t).execute(&mut *conn).await?;
    sqlx::query("INSERT INTO app.space_creation_operation_refs(account_id,operation_id,space_id) VALUES($1,$2,$3)").bind(a).bind(input.operation_id.as_uuid()).bind(s).execute(&mut *conn).await?;
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1").bind(a).bind(t).execute(conn).await?;
    Ok(())
}
impl PgStore {
    /// Fixture-only create with real domain plan, exact read-only retry and
    /// transactionally serialized account quota. No real secrets/providers.
    /// # Errors
    /// Authority, conflict, failed admission, invalid persisted data or DB error.
    pub async fn create_fake_space(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureSpaceCreate,
    ) -> Result<FixtureSpaceCreateOutcome, StoreError> {
        self.create_fake_space_with_server_ledger_policy(
            actor,
            input,
            SPACE_OPERATION_LEDGER_MAX_ENTRIES,
        )
        .await
    }

    /// Native PG17 regression only: exact production genesis planner and
    /// immutable minimum legal ledger capacity (one genuine emergency slot).
    /// No HTTP control, arbitrary cap parameter or post-genesis mutation.
    /// # Errors
    /// Same as create_fake_space.
    pub async fn create_fake_space_minimum_ledger_capacity_fixture(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureSpaceCreate,
    ) -> Result<FixtureSpaceCreateOutcome, StoreError> {
        self.create_fake_space_with_server_ledger_policy(actor, input, 20)
            .await
    }

    async fn create_fake_space_with_server_ledger_policy(
        &self,
        actor: FixtureVerifiedDevice,
        input: FixtureSpaceCreate,
        ledger_cap: u64,
    ) -> Result<FixtureSpaceCreateOutcome, StoreError> {
        let mut tx = self.begin().await?;
        let retry = tx
            .run(async |conn| {
                let auth = locked_authority(conn, actor, input.cloud_connection_id).await?;
                let f = intent(actor, input, &auth.cloud);
                exact_retry(conn, actor, input, &f).await
            })
            .await?;
        tx.commit().await?;
        if retry == Some(true) {
            return Ok(FixtureSpaceCreateOutcome::AlreadyCreated);
        }
        if !self
            .admit_fixture_space_create(fixture_tag(
                b"creation",
                actor.expected.account_id.as_uuid(),
            ))
            .await?
        {
            return Err(INVALID);
        }
        let mut tx = self.begin().await?;
        let result=tx.run(async|conn|{
            let auth=locked_authority(conn,actor,input.cloud_connection_id).await?;let f=intent(actor,input,&auth.cloud);if let Some(exact)=exact_retry(conn,actor,input,&f).await?{return if exact{Ok(FixtureSpaceCreateOutcome::AlreadyCreated)}else{Err(INVALID)}}
            // Registry head locks serialize all routes allocating slots. Also
            // hold the account quota head; conservatively count missing lifecycle
            // and transfer reservations until their supported domain transition.
            let a=actor.expected.account_id.as_uuid();let phase:String=sqlx::query_scalar("SELECT phase FROM app.account_quota_ledgers WHERE account_id=$1 FOR UPDATE").bind(a).fetch_optional(&mut *conn).await?.ok_or(INVALID)?;if phase!="open"{return Err(INVALID)}
            let owned:i64=sqlx::query_scalar("SELECT count(*) FROM app.spaces s LEFT JOIN app.space_lifecycles l USING(space_id) WHERE (s.owner_account_id=$1 AND l.phase_kind IS DISTINCT FROM 'deleted') OR (l.transfer_to_member_account_id=$1 AND l.phase_kind IN ('transfer_waiting','transfer_copying','transfer_pending_closure'))").bind(a).fetch_one(&mut *conn).await?;
            let (_,now)=current_bound_session(conn,&auth.registry,actor,auth.email.current_email_identity().as_uuid()).await?;
            let request=SpaceCreationRequest{operation_id:input.operation_id,space_id:input.space_id,owner:actor.expected.account_id,device_id:actor.device_id,config:input.config,delete_mode:input.delete_mode,owned_spaces:u32::try_from(owned).map_err(|_|INVALID)?,max_owned_spaces:FREE_OWNED_SPACES,audit_policy:SpaceAuditLogPolicy{max_tracked_entries:SPACE_AUDIT_MAX_ENTRIES},storage_operation_id:input.storage_operation_id,config_operation_id:input.config_operation_id,space_operation_ledger_policy:SpaceOperationLedgerPolicy{max_tracked_entries:ledger_cap},config_genesis_fingerprint:f.config,storage_genesis_fingerprint:f.storage,now};
            let bundle=match plan_production_space_creation(request,SpaceCreationAuthority{device_registry:&auth.registry,account_closure:&auth.closure,email_change:&auth.email,cloud_connection:&auth.cloud}){Ok(b)=>b,Err(SpaceCreationError::OwnedSpaceLimitReached)=>return Ok(FixtureSpaceCreateOutcome::OwnedLimitReached),Err(_)=>return Err(INVALID)};
            persist_genesis(conn,actor,input,&f,bundle,now).await?;Ok(FixtureSpaceCreateOutcome::Created)
        }).await?;
        tx.commit().await?;
        Ok(result)
    }
}
