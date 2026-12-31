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
    ids::{LifecycleOperationId, MembershipOperationId, SpaceId},
    invite::UnixSeconds,
    lease::{AccessMode, PolicyVersion},
    lifecycle::ExpiryBehavior,
    permission::MemberPermissions,
    sensitive_action::ReauthenticationMethod,
    space::Epoch,
    space_config::{ExpiryStart, SpaceConfig, SpaceExpiry, UnknownDevicePolicy},
};
use duovault_postgres::{
    FixtureLifecycleExtendProof, FixtureLifecycleOperation, FixtureMemberDeparture,
    FixtureVerifiedDevice, PgStore,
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
    time_space_behavior(pg, duration, start, ExpiryBehavior::CeaseAccess).await
}
async fn time_space_behavior(
    pg: &PgStore,
    duration: i64,
    start: ExpiryStart,
    behavior: ExpiryBehavior,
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
        Some(SpaceExpiry::new(duration, start, behavior).unwrap()),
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
async fn effective_expiry_preserves_no_expiry_and_restarts_after_live_departure() {
    let pg = store().await;
    let (_, free) = new_space(&pg).await;
    let (owner, space) = time_space(&pg, 600, ExpiryStart::FromJoin).await;
    let mut conn = admin().await;
    assert_eq!(projection(&mut conn, free).await, (true, None, None, None));
    assert_eq!(
        projection(&mut conn, space).await,
        (true, None, Some("cease_access".into()), None)
    );
    // Only the current owner may use the paused effective lease mode.
    // A nonowner cannot use it even while the clock is paused.
    let outsider = bound_candidate(&pg).await;
    let at = db_now(&mut conn).await;
    let fence = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    denied(&sqlx::query("INSERT INTO app.leases(lease_id,session_id,space_id,account_id,device_id,generation,state,access_mode,issued_at,expires_at,renew_after,absolute_deadline,epoch,policy_version,created_at,updated_at) VALUES($1,$2,$3,$4,$5,1,'active','free',to_timestamp($6),to_timestamp($6+300),to_timestamp($6+150),to_timestamp($6+300),$7,$8,to_timestamp($6),to_timestamp($6))")
        .bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(space.as_uuid()).bind(outsider.expected.account_id.as_uuid()).bind(outsider.device_id.as_uuid()).bind(at).bind(i64::from(fence.epoch.get())).bind(i64::try_from(fence.policy_version.get()).unwrap()).execute(&mut *tx).await.unwrap_err());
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
    assert_eq!(
        projection(&mut conn, space).await,
        (true, None, Some("cease_access".into()), None)
    );
    let lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    assert!(pg.issue_fake_read_lease(member, space).await.is_err());
    super::space_upload_fixture::reserve_and_fake_verify(&pg, owner, space).await;
    // A live departure resets the current join origin, not the configuration.
    let next = bound_candidate(&pg).await;
    let invite = issue(&pg, owner, space).await;
    pg.consume_fake_invite(next, invite).await.unwrap();
    let fence = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
    confirm(
        &pg,
        owner,
        duovault_postgres::FixtureConfirmMember {
            epoch: fence.epoch,
            policy_version: fence.policy_version,
            ..confirm_input(invite, next)
        },
    )
    .await
    .unwrap();
    let old_policy_current:bool=sqlx::query_scalar("SELECT l.policy_version=s.policy_version AND l.state='active' FROM app.leases l JOIN app.spaces s USING(space_id) WHERE l.lease_id=$1").bind(lease.lease_id.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert!(!old_policy_current);
    let next_joined:i64=sqlx::query_scalar("SELECT extract(epoch FROM current_joined_at)::bigint FROM app.space_memberships WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(
        projection(&mut conn, space).await,
        (
            true,
            Some(next_joined + 600),
            Some("cease_access".into()),
            None
        )
    );
}

#[tokio::test]
async fn w_departure_at_deadline_keeps_cease_or_delete() {
    use duovault_domain::ids::InviteId;
    use duovault_postgres::FixtureInviteIssue;
    let pg = store().await;
    let mut conn = admin().await;
    for behavior in [ExpiryBehavior::CeaseAccess, ExpiryBehavior::DeleteSpace] {
        for offset in [-1, 0, 1] {
            let (owner, space) = time_space_behavior(&pg, 5, ExpiryStart::FromJoin, behavior).await;
            let member = bound_candidate(&pg).await;
            let invite = issue(&pg, owner, space).await;
            pg.consume_fake_invite(member, invite).await.unwrap();
            confirm(&pg, owner, confirm_input(invite, member))
                .await
                .unwrap();
            let until = projection(&mut conn, space).await.1.unwrap();
            while db_now(&mut conn).await < until + offset {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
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
            let departed:i64=sqlx::query_scalar("SELECT extract(epoch FROM last_departure_at)::bigint FROM app.space_memberships WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
            assert_eq!(departed, until + offset, "actual database boundary");
            let row = projection(&mut conn, space).await;
            assert!(row.0);
            assert_eq!(row.1, if offset < 0 { None } else { Some(until) });
            if offset < 0 {
                assert!(pg.issue_fake_read_lease(owner, space).await.is_ok());
                let _ = issue(&pg, owner, space).await;
            } else {
                assert!(pg.issue_fake_read_lease(owner, space).await.is_err());
                let generation = pg.fake_invite_generation(owner, space).await.unwrap();
                assert!(
                    pg.issue_fake_invite(
                        owner,
                        FixtureInviteIssue {
                            space,
                            invite: InviteId::new(),
                            digest: [42; 32],
                            expected_generation: generation
                        }
                    )
                    .await
                    .is_err()
                );
                observe_all_due(&pg).await;
                let state:(String,bool,Option<String>)=sqlx::query_as("SELECT phase_kind,expired_awaiting_extension,delete_cause FROM app.space_lifecycles WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
                match behavior {
                    ExpiryBehavior::CeaseAccess => assert!(state.1),
                    ExpiryBehavior::DeleteSpace => {
                        assert_eq!(state.2.as_deref(), Some("space_expiry"))
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn w_departure_observer_race_and_absolute_extension_rejoin() {
    let pg = store().await;
    let mut conn = admin().await;
    let (owner, space) = time_space(&pg, 5, ExpiryStart::FromJoin).await;
    let member = bound_candidate(&pg).await;
    let invite = issue(&pg, owner, space).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(&pg, owner, confirm_input(invite, member))
        .await
        .unwrap();
    let until = projection(&mut conn, space).await.1.unwrap();
    let input = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
    let departure = FixtureMemberDeparture {
        space,
        owner: owner.expected.account_id,
        member: member.expected.account_id,
        membership_operation: MembershipOperationId::new(),
        lifecycle_operation: input.operation,
        epoch: input.epoch,
        policy_version: input.policy_version,
    };
    while db_now(&mut conn).await < until {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    // Two independently acquired native transactions; either commit order is lawful.
    let (left, observed) = tokio::join!(
        pg.depart_fake_space_member(member, departure, None),
        pg.observe_due_fake_space_expiry()
    );
    assert!(left.is_ok() || observed.as_ref().is_ok_and(|v| *v));
    assert_eq!(projection(&mut conn, space).await.1, Some(until));
    let expired: bool = sqlx::query_scalar(
        "SELECT expired_awaiting_extension FROM app.space_lifecycles WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    if !expired {
        observe_all_due(&pg).await;
        let expired: bool = sqlx::query_scalar(
            "SELECT expired_awaiting_extension FROM app.space_lifecycles WHERE space_id=$1",
        )
        .bind(space.as_uuid())
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert!(expired);
    }
    let current: Option<Uuid> = sqlx::query_scalar(
        "SELECT current_account_id FROM app.space_memberships WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    if current.is_some() {
        let input = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
        pg.depart_fake_space_member(
            member,
            FixtureMemberDeparture {
                membership_operation: MembershipOperationId::new(),
                lifecycle_operation: input.operation,
                epoch: input.epoch,
                policy_version: input.policy_version,
                ..departure
            },
            None,
        )
        .await
        .unwrap();
    }
    assert_eq!(projection(&mut conn, space).await.1, Some(until));
    let input = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
    let at = UnixSeconds::new(db_now(&mut conn).await);
    let next = UnixSeconds::new(at.get() + 60);
    pg.extend_fake_space(
        owner,
        input,
        next,
        Some(FixtureLifecycleExtendProof::from_server_verification(
            owner,
            input,
            next,
            ReauthenticationMethod::VaultPassword,
            Uuid::new_v4(),
            at,
            UnixSeconds::new(at.get() + 50),
        )),
    )
    .await
    .unwrap();
    let extended = projection(&mut conn, space).await;
    assert_eq!(extended.1, Some(next.get()));
    assert_eq!(extended.3, Some(input.operation.as_uuid()));
    for _ in 0..2 {
        let candidate = bound_candidate(&pg).await;
        let invite = issue(&pg, owner, space).await;
        pg.consume_fake_invite(candidate, invite).await.unwrap();
        let fence = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
        confirm(
            &pg,
            owner,
            duovault_postgres::FixtureConfirmMember {
                epoch: fence.epoch,
                policy_version: fence.policy_version,
                ..confirm_input(invite, candidate)
            },
        )
        .await
        .unwrap();
        assert_eq!(projection(&mut conn, space).await, extended);
        let fence = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
        pg.depart_fake_space_member(
            candidate,
            FixtureMemberDeparture {
                space,
                owner: owner.expected.account_id,
                member: candidate.expected.account_id,
                membership_operation: MembershipOperationId::new(),
                lifecycle_operation: fence.operation,
                epoch: fence.epoch,
                policy_version: fence.policy_version,
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(projection(&mut conn, space).await, extended);
    }
}

// Actual SQL negative controls in a rollback-only transaction of the
// disposable test database. No app can see a mutated definition, and the
// normal migration fingerprint is restored before the next fixture action.
async fn mutate_projection(
    conn: &mut PgConnection,
    space: SpaceId,
    old: &str,
    new: &str,
    expected: &(bool, Option<i64>, Option<String>, Option<Uuid>),
) {
    let mut tx = conn.begin().await.unwrap();
    let definition: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('app.space_fixture_expiry_deadline(uuid)'::regprocedure)",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(definition.contains(old));
    let changed = definition.replace(old, new);
    assert_ne!(changed, definition);
    sqlx::raw_sql(&changed).execute(&mut *tx).await.unwrap();
    assert_ne!(
        &projection(&mut tx, space).await,
        expected,
        "mutated native projection passed the baseline assertion"
    );
    tx.rollback().await.unwrap();
    assert_eq!(&projection(conn, space).await, expected);
}

#[tokio::test]
async fn w_rollback_only_native_projection_mutants() {
    let pg = store().await;
    let mut conn = admin().await;
    for elapsed in [false, true] {
        let (owner, space) = time_space(&pg, 5, ExpiryStart::FromJoin).await;
        let member = bound_candidate(&pg).await;
        let invite = issue(&pg, owner, space).await;
        pg.consume_fake_invite(member, invite).await.unwrap();
        confirm(&pg, owner, confirm_input(invite, member))
            .await
            .unwrap();
        let deadline = projection(&mut conn, space).await.1.unwrap();
        if elapsed {
            while db_now(&mut conn).await < deadline {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
        let fence = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
        pg.depart_fake_space_member(
            member,
            FixtureMemberDeparture {
                space,
                owner: owner.expected.account_id,
                member: member.expected.account_id,
                membership_operation: MembershipOperationId::new(),
                lifecycle_operation: fence.operation,
                epoch: fence.epoch,
                policy_version: fence.policy_version,
            },
            None,
        )
        .await
        .unwrap();
        let baseline = projection(&mut conn, space).await;
        assert_eq!(
            baseline,
            (
                true,
                elapsed.then_some(deadline),
                Some("cease_access".into()),
                None
            )
        );
        if elapsed {
            mutate_projection(&mut conn,space,"COALESCE(m.fixture_departure_expiry_deadline,m.current_joined_at+make_interval(secs=>c.expiry_duration_secs::double precision))","m.current_joined_at+make_interval(secs=>c.expiry_duration_secs::double precision)",&baseline).await;
            // Simulate a backward statement clock only in a rollback-only
            // function copy; no wall-clock adjustment or fake lifecycle row.
            let mut tx = conn.begin().await.unwrap();
            let definition:String=sqlx::query_scalar("SELECT pg_get_functiondef('app.space_fixture_expiry_deadline(uuid)'::regprocedure)").fetch_one(&mut *tx).await.unwrap();
            let rolled = definition.replace(
                "pg_catalog.statement_timestamp()",
                &format!("to_timestamp({})", deadline - 1),
            );
            assert_ne!(rolled, definition);
            sqlx::raw_sql(&rolled).execute(&mut *tx).await.unwrap();
            assert_eq!(
                projection(&mut tx, space).await,
                (false, Some(deadline), Some("cease_access".into()), None)
            );
            tx.rollback().await.unwrap();
            assert_eq!(projection(&mut conn, space).await, baseline);
            observe_all_due(&pg).await;
            let input = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
            let at = UnixSeconds::new(db_now(&mut conn).await);
            let next = UnixSeconds::new(at.get() + 60);
            pg.extend_fake_space(
                owner,
                input,
                next,
                Some(FixtureLifecycleExtendProof::from_server_verification(
                    owner,
                    input,
                    next,
                    ReauthenticationMethod::VaultPassword,
                    Uuid::new_v4(),
                    at,
                    UnixSeconds::new(at.get() + 50),
                )),
            )
            .await
            .unwrap();
            let absolute = projection(&mut conn, space).await;
            assert_eq!(
                absolute,
                (
                    true,
                    Some(next.get()),
                    Some("cease_access".into()),
                    Some(input.operation.as_uuid())
                )
            );
            mutate_projection(
                &mut conn,
                space,
                "WHEN x.operation_id IS NOT NULL THEN x.new_deadline",
                "WHEN x.operation_id IS NOT NULL THEN NULL",
                &absolute,
            )
            .await;
        } else {
            mutate_projection(
                &mut conn,
                space,
                "m.last_departure_account_id IS NULL OR m.fixture_departure_expiry_known",
                "m.last_departure_account_id IS NULL",
                &baseline,
            )
            .await;
            let mode_query = "SELECT app.space_fixture_effective_lease_mode($1,$2)";
            let owner_mode: Option<String> = sqlx::query_scalar(mode_query)
                .bind(space.as_uuid())
                .bind(owner.expected.account_id.as_uuid())
                .fetch_one(&mut conn)
                .await
                .unwrap();
            let former_mode: Option<String> = sqlx::query_scalar(mode_query)
                .bind(space.as_uuid())
                .bind(member.expected.account_id.as_uuid())
                .fetch_one(&mut conn)
                .await
                .unwrap();
            assert_eq!(owner_mode.as_deref(), Some("free"));
            assert_eq!(former_mode, None);
            let mut tx = conn.begin().await.unwrap();
            let def:String=sqlx::query_scalar("SELECT pg_get_functiondef('app.space_fixture_effective_lease_mode(uuid,uuid)'::regprocedure)").fetch_one(&mut *tx).await.unwrap();
            let mutant = def.replace("c.owner_account_id=p_account", "true");
            assert_ne!(mutant, def);
            sqlx::raw_sql(&mutant).execute(&mut *tx).await.unwrap();
            let bad: Option<String> = sqlx::query_scalar(mode_query)
                .bind(space.as_uuid())
                .bind(member.expected.account_id.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            assert_eq!(bad.as_deref(), Some("free"));
            assert_ne!(bad, former_mode);
            tx.rollback().await.unwrap();
            let restored: Option<String> = sqlx::query_scalar(mode_query)
                .bind(space.as_uuid())
                .bind(member.expected.account_id.as_uuid())
                .fetch_one(&mut conn)
                .await
                .unwrap();
            assert_eq!(restored, former_mode);
        }
    }
}

#[tokio::test]
async fn w_native_expiry_membership_operation_matrix() {
    use duovault_domain::ids::{InviteId, UploadOperationId};
    use duovault_postgres::{FixtureCommitUpload, FixtureInviteIssue};
    let pg = store().await;
    let mut conn = admin().await;
    for term in [
        None,
        Some(ExpiryStart::FromCreation),
        Some(ExpiryStart::FromJoin),
    ] {
        let (owner, space) = if let Some(start) = term {
            time_space(&pg, 600, start).await
        } else {
            new_space(&pg).await
        };
        let created:i64=sqlx::query_scalar("SELECT extract(epoch FROM created_at)::bigint FROM app.space_configurations WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
        let mut member = None;
        for stage in 0..4 {
            let current:Option<i64>=sqlx::query_scalar("SELECT extract(epoch FROM current_joined_at)::bigint FROM app.space_memberships WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
            assert_eq!(current.is_some(), stage % 2 == 1);
            let deadline = match term {
                None => None,
                Some(ExpiryStart::FromCreation) => Some(created + 600),
                Some(ExpiryStart::FromJoin) => current.map(|j| j + 600),
            };
            let effective = projection(&mut conn, space).await;
            assert!(effective.0);
            assert_eq!(effective.1, deadline, "{term:?}/{stage}");
            // Read and write through the actual fixture operations, not SQL-only projections.
            pg.issue_fake_read_lease(owner, space).await.unwrap();
            let written =
                super::space_upload_fixture::reserve_and_fake_verify(&pg, owner, space).await;
            let version: i64 =
                sqlx::query_scalar("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
                    .bind(space.as_uuid())
                    .fetch_one(&mut conn)
                    .await
                    .unwrap();
            pg.commit_fake_space_upload(
                owner,
                FixtureCommitUpload {
                    space_id: space,
                    upload_id: written.upload_id,
                    operation_id: UploadOperationId::new(),
                },
                u64::try_from(version).unwrap(),
            )
            .await
            .unwrap();
            // No extension before a real expiry and no early observer.
            let fence = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
            let at = UnixSeconds::new(db_now(&mut conn).await);
            let requested = UnixSeconds::new(at.get() + 1200);
            assert!(
                pg.extend_fake_space(
                    owner,
                    fence,
                    requested,
                    Some(FixtureLifecycleExtendProof::from_server_verification(
                        owner,
                        fence,
                        requested,
                        ReauthenticationMethod::VaultPassword,
                        Uuid::new_v4(),
                        at,
                        UnixSeconds::new(at.get() + 50)
                    ))
                )
                .await
                .is_err()
            );
            observe_all_due(&pg).await;
            let untouched: bool = sqlx::query_scalar("SELECT phase_kind='open' AND NOT expired_awaiting_extension FROM app.space_lifecycles WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
            assert!(untouched);
            if stage % 2 == 0 {
                let candidate = bound_candidate(&pg).await;
                let invite = issue(&pg, owner, space).await;
                pg.consume_fake_invite(candidate, invite).await.unwrap();
                let fence = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
                confirm(
                    &pg,
                    owner,
                    duovault_postgres::FixtureConfirmMember {
                        epoch: fence.epoch,
                        policy_version: fence.policy_version,
                        ..confirm_input(invite, candidate)
                    },
                )
                .await
                .unwrap();
                member = Some(candidate);
            } else {
                let generation = pg.fake_invite_generation(owner, space).await.unwrap();
                assert!(
                    pg.issue_fake_invite(
                        owner,
                        FixtureInviteIssue {
                            space,
                            invite: InviteId::new(),
                            digest: [55; 32],
                            expected_generation: generation
                        }
                    )
                    .await
                    .is_err()
                );
                if stage == 1 {
                    let candidate = member.take().unwrap();
                    let fence = actual_input(&mut conn, space, LifecycleOperationId::new()).await;
                    pg.depart_fake_space_member(
                        candidate,
                        FixtureMemberDeparture {
                            space,
                            owner: owner.expected.account_id,
                            member: candidate.expected.account_id,
                            membership_operation: MembershipOperationId::new(),
                            lifecycle_operation: fence.operation,
                            epoch: fence.epoch,
                            policy_version: fence.policy_version,
                        },
                        None,
                    )
                    .await
                    .unwrap();
                }
            }
        }
    }
}

/// The observer takes any due Space, lowest ID first. Earlier tests in the same
/// database leave Spaces that become due later, so callers observe all of them
/// and then check the state of their own Space.
async fn observe_all_due(pg: &PgStore) {
    while pg.observe_due_fake_space_expiry().await.unwrap() {}
}
