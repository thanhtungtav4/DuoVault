//! Raw native negative controls only. Provisional forged lifecycle/source
//! rows are confined to rollback transactions; positive extension uses the
//! actual fixture-native domain operation with fresh server-verified proof.
use super::{
    admin,
    space_fixture::{
        bound_candidate, confirm, confirm_input, create_input, issue, new_space, seed_actor,
    },
    store,
};
use duovault_domain::{
    ids::{InviteId, LifecycleOperationId, MembershipOperationId, SpaceId},
    invite::UnixSeconds,
    lease::{AccessMode, PolicyVersion},
    lifecycle::ExpiryBehavior,
    permission::MemberPermissions,
    sensitive_action::ReauthenticationMethod,
    space::Epoch,
    space_config::{ExpiryStart, SpaceConfig, SpaceExpiry, UnknownDevicePolicy},
};
use duovault_postgres::{
    FixtureInviteIssue, FixtureLifecycleExtendProof, FixtureLifecycleOperation,
    FixtureMemberDeparture, FixtureVerifiedDevice, PgStore,
};
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

async fn db_now(conn: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT floor(extract(epoch FROM pg_catalog.clock_timestamp()))::bigint")
        .fetch_one(conn)
        .await
        .unwrap()
}
async fn projection(
    conn: &mut PgConnection,
    space: SpaceId,
) -> (bool, Option<i64>, Option<String>, Option<Uuid>) {
    sqlx::query_as("SELECT known,extract(epoch FROM deadline)::bigint,behavior,extension_operation_id FROM app.space_fixture_expiry_deadline($1)").bind(space.as_uuid()).fetch_one(conn).await.unwrap()
}
async fn time_space(
    pg: &PgStore,
    duration: i64,
    start: ExpiryStart,
) -> (FixtureVerifiedDevice, SpaceId) {
    let (owner, cloud) = seed_actor(pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut input = create_input(cloud);
    input.config = SpaceConfig::new(
        MemberPermissions {
            can_view: true,
            can_add: false,
            can_delete_own_items: false,
            can_delete_space: false,
        },
        AccessMode::TimeLimited,
        Some(SpaceExpiry::new(duration, start, ExpiryBehavior::CeaseAccess).unwrap()),
        true,
        false,
        UnknownDevicePolicy::Block,
    )
    .unwrap();
    pg.create_fake_space(owner, input).await.unwrap();
    (owner, input.space_id)
}
fn denied(e: &sqlx::Error) {
    assert_eq!(
        e.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    )
}
async fn bump(conn: &mut PgConnection, space: SpaceId, at: i64) {
    sqlx::query("UPDATE app.spaces SET generation=generation+1,policy_version=policy_version+1,updated_at=to_timestamp($2) WHERE space_id=$1")
        .bind(space.as_uuid()).bind(at).execute(conn).await.unwrap();
}
async fn actual_input(
    conn: &mut PgConnection,
    space: SpaceId,
    operation: LifecycleOperationId,
) -> FixtureLifecycleOperation {
    let (epoch, policy): (i64, i64) =
        sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(conn)
            .await
            .unwrap();
    FixtureLifecycleOperation {
        space,
        operation,
        epoch: Epoch::from_raw(u32::try_from(epoch).unwrap()).unwrap(),
        policy_version: PolicyVersion::new(u64::try_from(policy).unwrap()),
    }
}
#[tokio::test]
async fn raw_expiry_extension_provenance_deadline_and_one_use_proof_fail_closed() {
    let pg = store().await;
    let (owner, space) = time_space(&pg, 6, ExpiryStart::FromCreation).await;
    let mut conn = admin().await;
    let initial = projection(&mut conn, space).await;
    assert!(initial.0);
    let deadline = initial.1.unwrap();
    assert_eq!(initial.2.as_deref(), Some("cease_access"));
    assert!(initial.3.is_none());
    // Raw system observer cannot claim an invented early deadline even
    // with an otherwise valid real independent Space head bump.
    let at = db_now(&mut conn).await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    bump(&mut tx, space, at).await;
    let bad=sqlx::query("UPDATE app.space_lifecycles SET expired_awaiting_extension=true,policy_version=policy_version+1,generation=generation+1,last_event_at=to_timestamp($2),last_operation_id=$3,last_operation_kind='observe_space_expiry',last_operation_actor_account_id=NULL,last_operation_outcome='applied',last_operation_resulting_policy_version=policy_version+1,last_param_expiry_deadline=to_timestamp($4),last_param_expiry_behavior='cease_access' WHERE space_id=$1")
        .bind(space.as_uuid()).bind(at).bind(Uuid::new_v4()).bind(deadline-100).execute(&mut *tx).await.unwrap_err();
    denied(&bad);
    tx.rollback().await.unwrap();
    // Actual DB time; no altered timestamps/trigger bypass. Memberless
    // fixture does not need a read ticket or fabricated expiry audit.
    loop {
        let at = db_now(&mut conn).await;
        if at >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(
            u64::try_from(deadline - at).unwrap(),
        ))
        .await;
    }
    assert!(pg.observe_due_fake_space_expiry().await.unwrap());
    let (expiry,generation,at,expired):(Uuid,i64,i64,bool)=sqlx::query_as("SELECT o.operation_id,o.lifecycle_generation,extract(epoch FROM o.recorded_at)::bigint,l.expired_awaiting_extension FROM app.space_fixture_expiry_observations o JOIN app.space_lifecycles l USING(space_id) WHERE o.space_id=$1").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert!(expired && at >= deadline);
    // Native lifecycle genesis is zero; first expiry is generation one.
    assert_eq!(generation, 1);
    let prior_event_at = at;
    // App direct mint of observation/ref is not a trusted source trigger.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    denied(&sqlx::query("INSERT INTO app.space_fixture_expiry_observations(space_id,operation_id,deadline,behavior,lifecycle_generation,recorded_at,source_txid) VALUES($1,$2,to_timestamp($3),'cease_access',$4,to_timestamp($5),pg_current_xact_id())")
        .bind(space.as_uuid()).bind(expiry).bind(deadline).bind(generation).bind(at).execute(&mut *tx).await.unwrap_err());
    tx.rollback().await.unwrap();
    let old_cut_owner: i64 =
        sqlx::query_scalar("SELECT app.space_fixture_lifecycle_read_cut_generation($1,$2)")
            .bind(space.as_uuid())
            .bind(owner.expected.account_id.as_uuid())
            .fetch_one(&mut conn)
            .await
            .unwrap();
    let other = bound_candidate(&pg).await;
    let old_cut_other: i64 =
        sqlx::query_scalar("SELECT app.space_fixture_lifecycle_read_cut_generation($1,$2)")
            .bind(space.as_uuid())
            .bind(other.expected.account_id.as_uuid())
            .fetch_one(&mut conn)
            .await
            .unwrap();
    let forged = LifecycleOperationId::new();
    let forged_input = actual_input(&mut conn, space, forged).await;
    let at = db_now(&mut conn).await;
    let target = at + 300;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    bump(&mut tx, space, at).await;
    // Valid-shaped adversarial raw lifecycle head and journal/audit rows
    // are not native authorization. Missing exact one-use proof must
    // prevent commit even if the other typed axes are syntactically valid.
    let forged_generation:i64=sqlx::query_scalar("UPDATE app.space_lifecycles SET expired_awaiting_extension=false,policy_version=policy_version+1,generation=generation+1,last_event_at=to_timestamp($2),last_operation_id=$3,last_operation_kind='extend_space',last_operation_actor_account_id=$4,last_operation_outcome='applied',last_operation_resulting_policy_version=policy_version+1,last_param_expiry_deadline=NULL,last_param_expiry_behavior=NULL,last_param_new_deadline=to_timestamp($5) WHERE space_id=$1 RETURNING generation")
        .bind(space.as_uuid()).bind(at).bind(forged.as_uuid()).bind(owner.expected.account_id.as_uuid()).bind(target).fetch_one(&mut *tx).await.unwrap();
    let fp: [u8; 32] = Sha256::digest(forged.as_uuid().as_bytes()).into();
    sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) SELECT $1,$2,next_sequence,$3,'lifecycle','extend_space','applied',$4,to_timestamp($5) FROM app.space_operation_ledgers WHERE space_id=$1")
        .bind(space.as_uuid()).bind(forged.as_uuid()).bind(fp.as_slice()).bind(forged_generation).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE space_id=$1")
        .bind(space.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.space_fixture_lifecycle_refs(space_id,operation_id,actor_account_id,kind) VALUES($1,$2,$3,'extend_space')")
        .bind(space.as_uuid()).bind(forged.as_uuid()).bind(owner.expected.account_id.as_uuid()).execute(&mut *tx).await.unwrap();
    let seq:i64=sqlx::query_scalar("UPDATE app.space_audit_logs SET generation=generation+1,last_sequence=last_sequence+1,last_occurred_at=to_timestamp($2),last_operation_id=$3,last_operation_recorded_at=to_timestamp($2),last_operation_source_kind='lifecycle',last_operation_entry_kind='space_extended',last_operation_actor_kind='account',last_operation_actor_account_id=$4,last_operation_item_id=NULL,last_operation_recovery_deadline=NULL,last_operation_sequence=last_sequence+1 WHERE space_id=$1 RETURNING last_sequence")
        .bind(space.as_uuid()).bind(at).bind(forged.as_uuid()).bind(owner.expected.account_id.as_uuid()).fetch_one(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.space_audit_log_entries(space_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_account_id,occurred_at) VALUES($1,$2,'lifecycle',$3,'space_extended','account',$4,to_timestamp($5))")
        .bind(space.as_uuid()).bind(seq).bind(forged.as_uuid()).bind(owner.expected.account_id.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    // A valid-shaped proof aliased to an observation BEFORE the actual
    // old lifecycle event must deny, even inside the same source tx.
    sqlx::query("SAVEPOINT stale_extension_proof")
        .execute(&mut *tx)
        .await
        .unwrap();
    denied(&sqlx::query("INSERT INTO app.space_fixture_extension_proof_uses(proof_id,space_id,operation_id,actor_account_id,device_id,session_id,new_deadline,method,observed_at,valid_until,recorded_at,source_kind,expected_epoch,expected_policy_version) VALUES($1,$2,$3,$4,$5,$6,to_timestamp($7),'vault_password',to_timestamp($8),to_timestamp($9),to_timestamp($10),'applied',$11,$12)")
        .bind(Uuid::new_v4()).bind(space.as_uuid()).bind(forged.as_uuid()).bind(owner.expected.account_id.as_uuid()).bind(owner.device_id.as_uuid()).bind(owner.session_id).bind(target).bind(prior_event_at-1).bind(at+60).bind(at).bind(i64::from(forged_input.epoch.get())).bind(i64::try_from(forged_input.policy_version.get()).unwrap()).execute(&mut *tx).await.unwrap_err());
    sqlx::query("ROLLBACK TO SAVEPOINT stale_extension_proof")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("RELEASE SAVEPOINT stale_extension_proof")
        .execute(&mut *tx)
        .await
        .unwrap();
    denied(
        &sqlx::query("SET CONSTRAINTS ALL IMMEDIATE")
            .execute(&mut *tx)
            .await
            .unwrap_err(),
    );
    tx.rollback().await.unwrap();
    assert_eq!(projection(&mut conn, space).await, initial);
    let expired: bool = sqlx::query_scalar(
        "SELECT expired_awaiting_extension FROM app.space_lifecycles WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert!(expired);
    // The true native fixture operation creates one exact durable extension
    // with no member notice requirement. Current proof is independently
    // fixture-verified, not a production PoP/password verification claim.
    let op = LifecycleOperationId::new();
    let input = actual_input(&mut conn, space, op).await;
    let at = UnixSeconds::new(db_now(&mut conn).await);
    let next = UnixSeconds::new(at.get() + 300);
    let proof = Uuid::new_v4();
    pg.extend_fake_space(
        owner,
        input,
        next,
        Some(FixtureLifecycleExtendProof::from_server_verification(
            owner,
            input,
            next,
            ReauthenticationMethod::VaultPassword,
            proof,
            at,
            UnixSeconds::new(at.get() + 60),
        )),
    )
    .await
    .unwrap();
    let after = projection(&mut conn, space).await;
    assert_eq!(
        after,
        (
            true,
            Some(next.get()),
            Some("cease_access".into()),
            Some(op.as_uuid())
        )
    );
    let current = actual_input(&mut conn, space, op).await;
    let (cut_owner,cut_other):(i64,i64)=sqlx::query_as("SELECT app.space_fixture_lifecycle_read_cut_generation($1,$2),app.space_fixture_lifecycle_read_cut_generation($1,$3)")
        .bind(space.as_uuid()).bind(owner.expected.account_id.as_uuid()).bind(other.expected.account_id.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert!(cut_owner > old_cut_owner && cut_other > old_cut_other);
    assert_eq!(cut_owner, cut_other);
    // Cross-session, changed deadline, stale fence, old applied source and
    // expired proof each deny. Exact duplicate UUID also fails unique key.
    let at = db_now(&mut conn).await;
    let extension_at:i64=sqlx::query_scalar("SELECT extract(epoch FROM recorded_at)::bigint FROM app.space_fixture_expiry_extensions WHERE space_id=$1 AND operation_id=$2").bind(space.as_uuid()).bind(op.as_uuid()).fetch_one(&mut conn).await.unwrap();
    for (proof_id, session, nd, observed, valid, policy, kind, duplicate) in [
        (
            Uuid::new_v4(),
            owner.session_id,
            next.get(),
            extension_at - 1,
            at + 60,
            current.policy_version.get(),
            "exact_retry",
            false,
        ),
        (
            Uuid::new_v4(),
            other.session_id,
            next.get(),
            at,
            at + 60,
            current.policy_version.get(),
            "exact_retry",
            false,
        ),
        (
            Uuid::new_v4(),
            owner.session_id,
            next.get() + 1,
            at,
            at + 60,
            current.policy_version.get(),
            "exact_retry",
            false,
        ),
        (
            Uuid::new_v4(),
            owner.session_id,
            next.get(),
            at,
            at + 60,
            input.policy_version.get(),
            "exact_retry",
            false,
        ),
        (
            Uuid::new_v4(),
            owner.session_id,
            next.get(),
            at,
            at + 60,
            input.policy_version.get(),
            "applied",
            false,
        ),
        (
            Uuid::new_v4(),
            owner.session_id,
            next.get(),
            at - 301,
            at - 1,
            current.policy_version.get(),
            "exact_retry",
            false,
        ),
        (
            proof,
            owner.session_id,
            next.get(),
            at,
            at + 60,
            current.policy_version.get(),
            "exact_retry",
            true,
        ),
    ] {
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        let err=sqlx::query("INSERT INTO app.space_fixture_extension_proof_uses(proof_id,space_id,operation_id,actor_account_id,device_id,session_id,new_deadline,method,observed_at,valid_until,recorded_at,source_kind,expected_epoch,expected_policy_version) VALUES($1,$2,$3,$4,$5,$6,to_timestamp($7),'vault_password',to_timestamp($8),to_timestamp($9),to_timestamp($10),$11,$12,$13)")
            .bind(proof_id).bind(space.as_uuid()).bind(op.as_uuid()).bind(owner.expected.account_id.as_uuid()).bind(owner.device_id.as_uuid()).bind(session).bind(nd).bind(observed).bind(valid).bind(at).bind(kind).bind(i64::from(current.epoch.get())).bind(i64::try_from(policy).unwrap()).execute(&mut *tx).await.unwrap_err();
        if duplicate {
            assert_eq!(
                err.as_database_error().and_then(|e| e.code()).as_deref(),
                Some("23505")
            )
        } else {
            denied(&err)
        }
        tx.rollback().await.unwrap();
    }
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    denied(&sqlx::query("INSERT INTO app.space_fixture_expiry_extensions(space_id,operation_id,actor_account_id,expiry_operation_id,prior_deadline,prior_lifecycle_event_at,new_deadline,behavior,lifecycle_generation,recorded_at,source_txid) VALUES($1,$2,$3,$4,to_timestamp($5),to_timestamp($8),to_timestamp($6),'cease_access',$7,to_timestamp($8),pg_current_xact_id())")
        .bind(space.as_uuid()).bind(Uuid::new_v4()).bind(owner.expected.account_id.as_uuid()).bind(expiry).bind(deadline).bind(next.get()+1).bind(forged_generation).bind(at).execute(&mut *tx).await.unwrap_err());
    tx.rollback().await.unwrap();
    for q in [
        "UPDATE app.space_fixture_expiry_extensions SET new_deadline=new_deadline+interval '1 day' WHERE space_id=$1",
        "DELETE FROM app.space_fixture_expiry_extensions WHERE space_id=$1",
        "DELETE FROM app.space_fixture_extension_proof_uses WHERE space_id=$1",
    ] {
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(
            sqlx::query(q)
                .bind(space.as_uuid())
                .execute(&mut *tx)
                .await
                .is_err()
        );
        tx.rollback().await.unwrap();
    }
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_worker")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(
        sqlx::query("SELECT proof_id FROM app.space_fixture_extension_proof_uses")
            .execute(&mut *tx)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
    assert_eq!(projection(&mut conn, space).await, after);
    let (extensions,proofs):(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.space_fixture_expiry_extensions WHERE space_id=$1),(SELECT count(*) FROM app.space_fixture_extension_proof_uses WHERE space_id=$1)").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!((extensions, proofs), (1, 1));
}
#[tokio::test]
async fn effective_expiry_preserves_no_expiry_first_join_and_unknown_departure() {
    let pg = store().await;
    let (_, free) = new_space(&pg).await;
    let (owner, space) = time_space(&pg, 600, ExpiryStart::FromJoin).await;
    let mut conn = admin().await;
    assert_eq!(projection(&mut conn, free).await, (true, None, None, None));
    assert_eq!(
        projection(&mut conn, space).await,
        (true, None, Some("cease_access".into()), None)
    );
    // A caller cannot label an unjoined TimeLimited Space as Free to
    // manufacture an active lease with no deadline. Exact actual config
    // mode is required independently of the nullable date projection.
    let at = db_now(&mut conn).await;
    let fence = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    denied(&sqlx::query("INSERT INTO app.leases(lease_id,session_id,space_id,account_id,device_id,generation,state,access_mode,issued_at,expires_at,renew_after,absolute_deadline,epoch,policy_version,created_at,updated_at) VALUES($1,$2,$3,$4,$5,1,'active','free',to_timestamp($6),to_timestamp($6+300),to_timestamp($6+150),to_timestamp($6+300),$7,$8,to_timestamp($6),to_timestamp($6))")
        .bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(space.as_uuid()).bind(owner.expected.account_id.as_uuid()).bind(owner.device_id.as_uuid()).bind(at).bind(i64::from(fence.epoch.get())).bind(i64::try_from(fence.policy_version.get()).unwrap()).execute(&mut *tx).await.unwrap_err());
    tx.rollback().await.unwrap();
    let member = bound_candidate(&pg).await;
    let invite = issue(&pg, owner, space).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(&pg, owner, confirm_input(invite, member))
        .await
        .unwrap();
    let joined:i64=sqlx::query_scalar("SELECT extract(epoch FROM current_joined_at)::bigint FROM app.space_memberships WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(
        projection(&mut conn, space).await,
        (true, Some(joined + 600), Some("cease_access".into()), None)
    );
    let input = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
    pg.depart_fake_space_member(
        member,
        FixtureMemberDeparture {
            space,
            owner: owner.expected.account_id,
            member: member.expected.account_id,
            membership_operation: MembershipOperationId::new(),
            lifecycle_operation: input.operation,
            epoch: input.epoch,
            policy_version: input.policy_version,
        },
        None,
    )
    .await
    .unwrap();
    let unknown = projection(&mut conn, space).await;
    assert!(!unknown.0);
    assert!(unknown.1.is_none());
    // Legitimate earlier join/departure history, not trigger-disabled or
    // backdated fixture. Unknown first-join history must not regrant invite
    // or content authority, while actual member departure itself committed.
    let generation = pg.fake_invite_generation(owner, space).await.unwrap();
    assert!(
        pg.issue_fake_invite(
            owner,
            FixtureInviteIssue {
                space,
                invite: InviteId::new(),
                digest: [7; 32],
                expected_generation: generation
            }
        )
        .await
        .is_err()
    );
    assert!(pg.issue_fake_read_lease(owner, space).await.is_err());
}
