//! 6A fixture-only cross-account debt guard regression. No native unlock,
//! closure, fake clock or production route.
use super::super::{
    admin, now,
    space_fixture::{bound_candidate, confirm, confirm_input, issue, new_space},
    store,
};
use super::published;
use duovault_domain::{
    account_lock::AccountLockReason,
    ids::{AccountLockId, AccountLockOperationId, SensitiveOperationId, SpaceId, TicketId},
    invite::UnixSeconds,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
};
use duovault_postgres::{
    FixtureAccountLockIntent, FixtureAccountLockOutcome, FixtureVerifiedDevice,
};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

fn lock_intent() -> FixtureAccountLockIntent {
    FixtureAccountLockIntent {
        operation_id: AccountLockOperationId::new(),
        lock_id: AccountLockId::new(),
        reason: AccountLockReason::Precautionary,
        expected_generation: 1,
        expected_epoch: 0,
    }
}
fn proof(
    actor: FixtureVerifiedDevice,
    input: FixtureAccountLockIntent,
) -> VerifiedReauthentication {
    let at = UnixSeconds::new(now());
    VerifiedReauthentication::from_server_verification_with_binding_and_session(
        actor.expected.account_id,
        Some(actor.device_id),
        SensitiveOperationId::from_uuid(input.operation_id.as_uuid()).unwrap(),
        SensitiveAction::LockAccount,
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        duovault_postgres::fixture_lock_grant_binding(actor, input),
        GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
    )
}
fn denied(result: Result<impl Sized, sqlx::Error>) -> bool {
    match result {
        Err(e) => e.as_database_error().and_then(|e| e.code()).as_deref() == Some("55000"),
        Ok(_) => false,
    }
}
async fn raw_lease(
    c: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    space: SpaceId,
) -> Result<(Uuid, Uuid), sqlx::Error> {
    let mut tx = c.begin().await?;
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await?;
    let (epoch,policy,at):(i64,i64,i64)=sqlx::query_as("SELECT epoch,policy_version,floor(extract(epoch FROM clock_timestamp()))::bigint FROM app.spaces WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut *tx).await?;
    let lease = Uuid::new_v4();
    let session = Uuid::new_v4();
    let result=sqlx::query("INSERT INTO app.leases(lease_id,session_id,space_id,account_id,device_id,generation,state,access_mode,issued_at,expires_at,renew_after,absolute_deadline,epoch,policy_version,created_at,updated_at) VALUES($1,$2,$3,$4,$5,1,'active','free',to_timestamp($6),to_timestamp($6+300),to_timestamp($6+150),to_timestamp($6+300),$7,$8,to_timestamp($6),to_timestamp($6))").bind(lease).bind(session).bind(space.as_uuid()).bind(actor.expected.account_id.as_uuid()).bind(actor.device_id.as_uuid()).bind(at).bind(epoch).bind(policy).execute(&mut *tx).await;
    if let Err(e) = result {
        tx.rollback().await?;
        return Err(e);
    }
    sqlx::query("INSERT INTO app.lease_lineage(session_id,lease_id,lineage_position,created_at) VALUES($1,$2,1,to_timestamp($3))").bind(session).bind(lease).bind(at).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok((lease, session))
}
async fn raw_signed(
    c: &mut PgConnection,
    actor: FixtureVerifiedDevice,
    template: TicketId,
) -> Result<(), sqlx::Error> {
    let mut tx = c.begin().await?;
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await?;
    let a = actor.expected.account_id.as_uuid();
    // A legitimate predecessor exists; issue a separate historical nonread
    // signed ticket exactly as the old DB fixture permits, not a read sidecar.
    let (seq,at):(i64,i64)=sqlx::query_as("SELECT next_sequence,floor(extract(epoch FROM clock_timestamp()))::bigint FROM app.account_access_tickets WHERE account_id=$1 FOR UPDATE").bind(a).fetch_one(&mut *tx).await?;
    let ticket = Uuid::new_v4();
    let op = Uuid::new_v4();
    sqlx::query("UPDATE app.account_access_tickets SET generation=generation+1,next_sequence=next_sequence+1,last_event_at=to_timestamp($2),last_mutation_kind='issue',last_mutation_operation_id=$3,last_mutation_ticket_id=$4,last_mutation_sequence=$5 WHERE account_id=$1 AND next_sequence=$5").bind(a).bind(at).bind(op).bind(ticket).bind(seq).execute(&mut *tx).await?;
    let insert=sqlx::query("INSERT INTO app.account_access_ticket_entries(account_id,sequence,ticket_id,device_id,lease_id,space_id,item_id,object_kind,object_version,ciphertext_digest,object_ciphertext_size,operation_kind,purpose_kind,range_start,range_len,audience_digest,fence_epoch,fence_policy_version,fence_membership_version,fence_manifest_version,fence_state_version,issued_at,expires_at,state_kind,issue_operation_id) SELECT account_id,$2,$3,device_id,lease_id,space_id,item_id,object_kind,object_version,ciphertext_digest,object_ciphertext_size,'write','interactive',range_start,range_len,audience_digest,fence_epoch,fence_policy_version,fence_membership_version,fence_manifest_version,fence_state_version,to_timestamp($4::bigint),to_timestamp($4::bigint+90),'issued',$5 FROM app.account_access_ticket_entries WHERE account_id=$1 AND ticket_id=$6")
      .bind(a).bind(seq).bind(ticket).bind(at).bind(op).bind(template.as_uuid()).execute(&mut *tx).await;
    if let Err(e) = insert {
        tx.rollback().await?;
        return Err(e);
    }
    sqlx::query("INSERT INTO app.account_access_ticket_refs(account_id,ticket_id) VALUES($1,$2)")
        .bind(a)
        .bind(ticket)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO app.account_access_ticket_refs(account_id,operation_id) VALUES($1,$2)",
    )
    .bind(a)
    .bind(op)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}
#[tokio::test]
async fn owner_ticket_debt_denies_new_member_lease_signed_view_and_preserves_cleanup() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let member = bound_candidate(&pg).await;
    let invite = issue(&pg, owner, space).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(&pg, owner, confirm_input(invite, member))
        .await
        .unwrap();
    let object = published(&pg, owner, space).await;
    let lease = pg.issue_fake_read_lease(member, space).await.unwrap();
    let template = pg
        .issue_fake_read_ticket(member, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let mut c = admin().await;
    let (spare, view) = raw_lease(&mut c, member, space).await.unwrap();
    let intent = lock_intent();
    assert_eq!(
        pg.fixture_lock_account(owner, intent, proof(owner, intent))
            .await
            .unwrap(),
        FixtureAccountLockOutcome::Marked
    );
    let pending: (bool, bool) = sqlx::query_as(
        "SELECT app.account_ticket_cut_pending($1),app.account_ticket_cut_pending($2)",
    )
    .bind(owner.expected.account_id.as_uuid())
    .bind(member.expected.account_id.as_uuid())
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(pending, (true, false));
    // Real DB role and previously authorized current actor, no adapter
    // gate. On the old generic guard the owner debt is not examined.
    let lease_denied = denied(raw_lease(&mut c, member, space).await);
    let signed_denied = denied(raw_signed(&mut c, member, template.ticket_id).await);
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let result=sqlx::query("INSERT INTO app.space_fixture_view_sessions(view_session_id,account_id,device_id,auth_session_id,space_id,created_at,absolute_deadline) SELECT $1,account_id,device_id,$2,space_id,issued_at,absolute_deadline FROM app.leases WHERE lease_id=$3").bind(view).bind(member.session_id).bind(spare).execute(&mut *tx).await;
    let view_denied = denied(result);
    tx.rollback().await.unwrap();
    // A member's existing terminal cleanup must not acquire new authority.
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE app.leases SET generation=generation+1,state='ended',end_reason_code='session_ended',updated_at=date_trunc('second',clock_timestamp()) WHERE lease_id=$1 AND state='active'").bind(spare).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let cleanup: String = sqlx::query_scalar("SELECT state FROM app.leases WHERE lease_id=$1")
        .bind(spare)
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(cleanup, "ended");
    assert_eq!(
        (lease_denied, signed_denied, view_denied),
        (true, true, true),
        "owner debt must deny all new member admissions"
    );
}
#[tokio::test]
async fn owner_debt_admission_pair_locks_two_directions_in_same_order() {
    let pg = store().await;
    let (a, space_a) = new_space(&pg).await;
    let (b, space_b) = new_space(&pg).await;
    for (owner, member, space) in [(a, b, space_a), (b, a, space_b)] {
        let invite = issue(&pg, owner, space).await;
        pg.consume_fake_invite(member, invite).await.unwrap();
        confirm(&pg, owner, confirm_input(invite, member))
            .await
            .unwrap();
    }
    let first = std::cmp::min(
        a.expected.account_id.as_uuid(),
        b.expected.account_id.as_uuid(),
    );
    let mut c = admin().await;
    let mut blocker = c.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(first)
    .execute(&mut *blocker)
    .await
    .unwrap();
    let one = tokio::spawn(async move { raw_lease(&mut admin().await, a, space_b).await });
    let two = tokio::spawn(async move { raw_lease(&mut admin().await, b, space_a).await });
    let mut observer = admin().await;
    // Admin sessions SET ROLE locally, so pg_stat_activity.usename stays
    // the admin identity. Identify only our blocked INSERTs and actual
    // blocking PID, not arbitrary system activity.
    let both=tokio::time::timeout(std::time::Duration::from_millis(1200),async {
        loop {
            let count:i64=sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE state='active' AND wait_event_type='Lock' AND query LIKE 'INSERT INTO app.leases(%' AND cardinality(pg_blocking_pids(pid))>0").fetch_one(&mut observer).await.unwrap();
            let direct:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE query LIKE 'INSERT INTO app.leases(%' AND $1=ANY(pg_blocking_pids(pid)))").bind(pid).fetch_one(&mut observer).await.unwrap();
            if count>=2&&direct {break;}
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.is_ok();
    blocker.commit().await.unwrap();
    one.await.unwrap().unwrap();
    two.await.unwrap().unwrap();
    assert!(
        both,
        "both cross-space admissions must wait on the canonical first registry"
    );
}
#[tokio::test]
async fn owner_debt_denies_member_write_ticket_without_blocking_abort() {
    use super::super::space_fixture::{create_input, seed_actor};
    use duovault_domain::{
        ids::{ItemId, UploadId, UploadOperationId},
        lease::AccessMode,
        permission::MemberPermissions,
        space_config::{SpaceConfig, UnknownDevicePolicy},
        upload::UploadObjectKind,
    };
    use duovault_postgres::{FixtureReserveUpload, FixtureUploadObject, FixtureWriteTicket};
    let pg = store().await;
    let (owner, cloud) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut input = create_input(cloud);
    input.config = SpaceConfig::new(
        MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: false,
            can_delete_space: false,
        },
        AccessMode::Free,
        None,
        true,
        false,
        UnknownDevicePolicy::Block,
    )
    .unwrap();
    pg.create_fake_space(owner, input).await.unwrap();
    let member = bound_candidate(&pg).await;
    let space = input.space_id;
    let invite = issue(&pg, owner, space).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(&pg, owner, confirm_input(invite, member))
        .await
        .unwrap();
    let object = Uuid::new_v4();
    pg.reserve_fake_space_upload(
        member,
        FixtureReserveUpload {
            space_id: space,
            upload_id: UploadId::new(),
            item_id: ItemId::new(),
            reserve_operation: UploadOperationId::new(),
            objects: vec![FixtureUploadObject {
                object_id: object,
                kind: UploadObjectKind::Original,
                bytes: 2,
                digest: [42; 32],
            }],
        },
    )
    .await
    .unwrap();
    let first = FixtureWriteTicket {
        ticket_id: Uuid::new_v4(),
        object_id: object,
        part_index: 0,
        byte_offset: 0,
        byte_count: 1,
        body_digest: [11; 32],
    };
    pg.issue_fake_write_ticket(member, first).await.unwrap();
    let intent = lock_intent();
    assert_eq!(
        pg.fixture_lock_account(owner, intent, proof(owner, intent))
            .await
            .unwrap(),
        FixtureAccountLockOutcome::Marked
    );
    let mut c = admin().await;
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let result=sqlx::query("WITH t AS MATERIALIZED(SELECT date_trunc('second',clock_timestamp()) AS at) INSERT INTO app.space_fixture_write_tickets(ticket_id,object_id,account_id,device_id,session_id,space_id,part_index,byte_offset,byte_count,body_digest,issued_at,deadline_at,state,generation,updated_at) SELECT $1,$2,$3,$4,$5,$6,1,1,1,$7,at,at+interval '30 seconds','issued',1,at FROM t")
        .bind(Uuid::new_v4()).bind(object).bind(member.expected.account_id.as_uuid()).bind(member.device_id.as_uuid()).bind(member.session_id).bind(space.as_uuid()).bind([22_u8;32].as_slice()).execute(&mut *tx).await;
    assert!(denied(result));
    tx.rollback().await.unwrap();
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE app.space_fixture_write_tickets SET state='aborted',generation=generation+1 WHERE ticket_id=$1 AND state='issued'").bind(first.ticket_id).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let state: (String, i64) = sqlx::query_as(
        "SELECT state,generation FROM app.space_fixture_write_tickets WHERE ticket_id=$1",
    )
    .bind(first.ticket_id)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(state, ("aborted".into(), 2));
}
