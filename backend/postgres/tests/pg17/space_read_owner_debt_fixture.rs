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

// K: the view was acquired by a real member before the owner's account
// transition. No actor session/device revocation substitutes for this cut.
async fn k_space(
    pg: &duovault_postgres::PgStore,
) -> (
    FixtureVerifiedDevice,
    FixtureVerifiedDevice,
    SpaceId,
    Uuid,
    duovault_domain::ids::LeaseId,
) {
    let (owner, space) = new_space(pg).await;
    let member = bound_candidate(pg).await;
    let invite = issue(pg, owner, space).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(pg, owner, confirm_input(invite, member))
        .await
        .unwrap();
    let object = published(pg, owner, space).await;
    let lease = pg.issue_fake_read_lease(member, space).await.unwrap();
    (owner, member, space, object, lease.lease_id)
}

async fn k_lock(
    pg: &duovault_postgres::PgStore,
    actor: FixtureVerifiedDevice,
) -> duovault_postgres::FixtureAccountCutSource {
    let intent = lock_intent();
    pg.fixture_lock_account(actor, intent, proof(actor, intent))
        .await
        .unwrap();
    duovault_postgres::FixtureAccountCutSource::Lock(intent.operation_id)
}

async fn k_receipt(c: &mut PgConnection, owner: FixtureVerifiedDevice) -> bool {
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let r=sqlx::query("INSERT INTO app.account_ticket_cut_expiry_receipts(account_id,source_kind,source_operation_id,observed_at) SELECT account_id,source_kind,source_operation_id,clock_timestamp() FROM app.account_ticket_cut_obligations WHERE account_id=$1").bind(owner.expected.account_id.as_uuid()).execute(&mut *tx).await;
    let blocked = denied(r);
    tx.rollback().await.unwrap();
    blocked
}

#[tokio::test]
async fn k1_a_owner_receipt_waits_for_member_windows() {
    use duovault_postgres::FixtureAccountCutDrain as D;
    let pg = store().await;
    let (owner, member, space, object, lease) = k_space(&pg).await;
    // The published owner's own upload tickets have an independent
    // 60-second observation window. Let it end BEFORE issuing member reads.
    let mut c = admin().await;
    let a = owner.expected.account_id.as_uuid();
    sqlx::query("SELECT pg_sleep(greatest(0,COALESCE(extract(epoch FROM max(greatest(deadline_at,issued_at+interval '60 seconds'))-clock_timestamp()),0))+.1) FROM app.space_fixture_write_tickets WHERE account_id=$1").bind(a).execute(&mut c).await.unwrap();
    let own_live: i64 = sqlx::query_scalar("SELECT count(*) FROM app.space_fixture_write_tickets WHERE account_id=$1 AND (state IN ('issued','in_flight') OR deadline_at>date_trunc('second',clock_timestamp()) OR issued_at+interval '60 seconds'>date_trunc('second',clock_timestamp()))").bind(a).fetch_one(&mut c).await.unwrap();
    assert_eq!(own_live, 0);
    let own_signed:i64=sqlx::query_scalar("SELECT count(*) FROM app.account_access_ticket_entries WHERE account_id=$1 AND (state_kind IN ('issued','in_flight') OR expires_at>date_trunc('second',clock_timestamp()) OR issued_at+interval '60 seconds'>date_trunc('second',clock_timestamp()))").bind(a).fetch_one(&mut c).await.unwrap();
    assert_eq!(own_signed, 0);
    let flying = super::ticket_and_consume(&pg, member, space, lease, object).await;
    let permit = pg.permit_fake_read_chunk(flying, 40).await.unwrap();
    pg.serve_fake_read_permit(permit.permit).await.unwrap();
    let issued = pg
        .issue_fake_read_ticket(member, space, lease, object, 0, 100, false)
        .await
        .unwrap();
    pg.issue_fake_read_challenge(member, issued.ticket_id)
        .await
        .unwrap();
    let cut = k_lock(&pg, owner).await;
    let blocked = k_receipt(&mut c, owner).await;
    let waiting = pg
        .fixture_drain_account_cut(owner.expected.account_id, cut)
        .await
        .unwrap();
    assert!(
        blocked && matches!(waiting, D::Waiting { .. }),
        "owner receipt must wait for member read windows, got {waiting:?}"
    );
    // Queue selector must not keep attempting a not-yet-due owner receipt.
    assert_eq!(pg.fixture_drain_next_due_account_cut().await.unwrap(), None);
    sqlx::query("SELECT pg_sleep(greatest(0,extract(epoch FROM max(expires_at)-clock_timestamp()))+.1) FROM app.account_access_ticket_entries WHERE ticket_id IN($1,$2)")
        .bind(flying.as_uuid()).bind(issued.ticket_id.as_uuid()).execute(&mut c).await.unwrap();
    assert!(!k_receipt(&mut c, owner).await);
    assert_eq!(
        pg.fixture_drain_next_due_account_cut().await.unwrap(),
        Some(D::Settled)
    );
    let settled: (bool, bool) = sqlx::query_as("SELECT NOT app.account_ticket_cut_pending($1),NOT EXISTS(SELECT 1 FROM app.account_ticket_cut_alerts WHERE account_id=$1 AND disposition='quarantine')").bind(owner.expected.account_id.as_uuid()).fetch_one(&mut c).await.unwrap();
    assert_eq!(settled, (true, true));
}

async fn k_sql_egress(
    c: &mut PgConnection,
    ticket: TicketId,
    permit: Uuid,
    bytes: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app.space_fixture_read_progress SET generation=generation+1,egress_bytes=egress_bytes+$2,updated_at=date_trunc('second',clock_timestamp()) WHERE ticket_id=$1").bind(ticket.as_uuid()).bind(bytes).execute(&mut *c).await?;
    sqlx::query("UPDATE app.space_fixture_read_permits SET state='egressed',generation=generation+1,egress_at=date_trunc('second',clock_timestamp()) WHERE permit_id=$1 AND state='served'").bind(permit).execute(c).await?;
    Ok(())
}

#[tokio::test]
async fn k1_owner_locked_denies_live_read_authority_and_preserves_cleanup() {
    let pg = store().await;
    let (owner, member, space, object, lease) = k_space(&pg).await;
    let flying = super::ticket_and_consume(&pg, member, space, lease, object).await;
    let permit = pg.permit_fake_read_chunk(flying, 40).await.unwrap();
    pg.serve_fake_read_permit(permit.permit).await.unwrap();
    let pending_permit_ticket = super::ticket_and_consume(&pg, member, space, lease, object).await;
    let pending_permit = pg
        .permit_fake_read_chunk(pending_permit_ticket, 20)
        .await
        .unwrap();
    let issued = pg
        .issue_fake_read_ticket(member, space, lease, object, 0, 100, false)
        .await
        .unwrap();
    let challenge = pg
        .issue_fake_read_challenge(member, issued.ticket_id)
        .await
        .unwrap();
    k_lock(&pg, owner).await;
    let mut c = admin().await;
    let member_active: bool = sqlx::query_scalar("SELECT a.revoked_at IS NULL AND l.state_kind='unlocked' FROM app.account_auth_sessions a JOIN app.account_locks l USING(account_id) WHERE a.session_id=$1")
        .bind(member.session_id).fetch_one(&mut c).await.unwrap();
    assert!(member_active);
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let sql_egress = denied(k_sql_egress(&mut tx, flying, permit.permit, 40).await);
    tx.rollback().await.unwrap();
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let sql_serve=denied(sqlx::query("UPDATE app.space_fixture_read_permits SET state='served',generation=generation+1,served_at=date_trunc('second',clock_timestamp()) WHERE permit_id=$1").bind(pending_permit.permit).execute(&mut *tx).await);
    tx.rollback().await.unwrap();
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let sql_challenge=denied(sqlx::query("INSERT INTO app.space_fixture_read_challenges(challenge_id,ticket_id,expected_digest,issued_at,expires_at) SELECT $1,ticket_id,$2,date_trunc('second',clock_timestamp()),least(expires_at,date_trunc('second',clock_timestamp())+interval '10 seconds') FROM app.account_access_ticket_entries WHERE ticket_id=$3").bind(Uuid::new_v4()).bind([68_u8;32].as_slice()).bind(issued.ticket_id.as_uuid()).execute(&mut *tx).await);
    tx.rollback().await.unwrap();
    // Require the independent Rust denial, not merely a later SQL trigger's
    // rejection. Removing fresh_authority's owner check must turn this red.
    use duovault_postgres::StoreError;
    let rust_egress = matches!(
        pg.egress_fake_read_permit(permit.permit, 40).await,
        Err(StoreError::InvalidStoredState)
    );
    let rust_serve = matches!(
        pg.serve_fake_read_permit(pending_permit.permit).await,
        Err(StoreError::InvalidStoredState)
    );
    let rust_challenge = matches!(
        pg.issue_fake_read_challenge(member, issued.ticket_id).await,
        Err(StoreError::InvalidStoredState)
    );
    let rust_consume = matches!(
        pg.consume_fake_read_ticket(duovault_postgres::FixtureReadPresentation {
            ticket: issued.ticket_id,
            challenge: challenge.challenge_id,
            proof: challenge.proof,
            start: 0,
            len: 100,
        })
        .await,
        Err(StoreError::InvalidStoredState)
    );
    let before: i64 = sqlx::query_scalar(
        "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
    )
    .bind(flying.as_uuid())
    .fetch_one(&mut c)
    .await
    .unwrap();
    let burned: bool = sqlx::query_scalar(
        "SELECT burned_at IS NOT NULL FROM app.space_fixture_read_challenges WHERE challenge_id=$1",
    )
    .bind(challenge.challenge_id)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let aborted = pg.finish_fake_read_ticket(flying, false).await.is_ok();
    let replay = pg.finish_fake_read_ticket(flying, false).await.is_ok();
    assert_eq!(
        (
            sql_egress,
            sql_serve,
            sql_challenge,
            rust_egress,
            rust_serve,
            rust_challenge,
            rust_consume,
            burned,
            aborted,
            replay,
            before
        ),
        (
            true, true, true, true, true, true, true, true, true, true, 0
        )
    );
}

async fn k_raw_consume(
    c: &mut PgConnection,
    account: Uuid,
    ticket: Uuid,
) -> Result<(), sqlx::Error> {
    let mut tx = c.begin().await?;
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account)
    .execute(&mut *tx)
    .await?;
    let (seq,at):(i64,i64)=sqlx::query_as("SELECT next_sequence,extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint FROM app.account_access_tickets WHERE account_id=$1 FOR UPDATE").bind(account).fetch_one(&mut *tx).await?;
    let op = Uuid::new_v4();
    sqlx::query("UPDATE app.account_access_tickets SET generation=generation+1,next_sequence=next_sequence+1,last_event_at=to_timestamp($2),last_mutation_kind='consume',last_mutation_operation_id=$3,last_mutation_ticket_id=$4,last_mutation_sequence=$5 WHERE account_id=$1").bind(account).bind(at).bind(op).bind(ticket).bind(seq).execute(&mut *tx).await?;
    let outcome=sqlx::query("UPDATE app.account_access_ticket_entries SET state_kind='in_flight',consume_sequence=$3,consume_operation_id=$4,consume_body_digest=$5,consume_challenge_digest=$6,consume_observed_at=to_timestamp($7),consume_valid_until=to_timestamp($7+1),consumed_at=to_timestamp($7),state_at=to_timestamp($7) WHERE account_id=$1 AND ticket_id=$2 AND state_kind='issued'").bind(account).bind(ticket).bind(seq).bind(op).bind([71_u8;32].as_slice()).bind(super::super::otp_write::random_tag().as_slice()).bind(at).execute(&mut *tx).await;
    if let Err(e) = outcome {
        tx.rollback().await?;
        return Err(e);
    }
    sqlx::query(
        "INSERT INTO app.account_access_ticket_refs(account_id,operation_id) VALUES($1,$2)",
    )
    .bind(account)
    .bind(op)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

async fn k_raw_finish(
    c: &mut PgConnection,
    account: Uuid,
    ticket: Uuid,
    completed: bool,
) -> Result<(), sqlx::Error> {
    let mut tx = c.begin().await?;
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account)
    .execute(&mut *tx)
    .await?;
    let (seq,at):(i64,i64)=sqlx::query_as("SELECT next_sequence,extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint FROM app.account_access_tickets WHERE account_id=$1 FOR UPDATE").bind(account).fetch_one(&mut *tx).await?;
    let op = Uuid::new_v4();
    sqlx::query("UPDATE app.account_access_tickets SET generation=generation+1,next_sequence=next_sequence+1,last_event_at=to_timestamp($2),last_mutation_kind='finish',last_mutation_operation_id=$3,last_mutation_ticket_id=$4,last_mutation_sequence=$5 WHERE account_id=$1").bind(account).bind(at).bind(op).bind(ticket).bind(seq).execute(&mut *tx).await?;
    let outcome=sqlx::query("UPDATE app.account_access_ticket_entries SET state_kind=$5,abort_cause=$6,state_at=to_timestamp($7),finish_sequence=$3,finish_operation_id=$4,finish_end_kind=$8 WHERE account_id=$1 AND ticket_id=$2 AND state_kind='in_flight'").bind(account).bind(ticket).bind(seq).bind(op).bind(if completed{"completed"}else{"aborted"}).bind(if completed{None}else{Some("proxy")}).bind(at).bind(if completed{"completed"}else{"aborted_proxy"}).execute(&mut *tx).await;
    if let Err(e) = outcome {
        tx.rollback().await?;
        return Err(e);
    }
    sqlx::query(
        "INSERT INTO app.account_access_ticket_refs(account_id,operation_id) VALUES($1,$2)",
    )
    .bind(account)
    .bind(op)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

#[tokio::test]
async fn k2_signed_nonread_consume_and_completion_denied_after_account_lock() {
    let pg = store().await;
    let (actor, space) = new_space(&pg).await;
    let object = published(&pg, actor, space).await;
    let lease = pg.issue_fake_read_lease(actor, space).await.unwrap();
    let template = pg
        .issue_fake_read_ticket(actor, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let first = super::revocation::seed_legal_nonread_history(actor, template.ticket_id).await;
    let second = super::revocation::seed_legal_nonread_history(actor, template.ticket_id).await;
    let a = actor.expected.account_id.as_uuid();
    let mut c = admin().await;
    // Positive exact direct SQL mutation, not merely a malformed request.
    k_raw_consume(&mut c, a, first).await.unwrap();
    let intent = lock_intent();
    assert_eq!(
        pg.fixture_lock_account(actor, intent, proof(actor, intent))
            .await
            .unwrap(),
        FixtureAccountLockOutcome::Deferred
    );
    let pending:bool=sqlx::query_scalar("SELECT app.account_ticket_cut_pending($1) AND EXISTS(SELECT 1 FROM app.account_ticket_cut_alerts WHERE account_id=$1 AND reason='unsupported_history')").bind(a).fetch_one(&mut c).await.unwrap();
    assert!(pending);
    let consume_denied = denied(k_raw_consume(&mut c, a, second).await);
    let complete_denied = denied(k_raw_finish(&mut c, a, first, true).await);
    assert_eq!((consume_denied, complete_denied), (true, true));
    // Aborting only releases the signed ledger slot; no byte authority.
    k_raw_finish(&mut c, a, first, false).await.unwrap();
    let states:(String,String)=sqlx::query_as("SELECT (SELECT state_kind FROM app.account_access_ticket_entries WHERE ticket_id=$1),(SELECT state_kind FROM app.account_access_ticket_entries WHERE ticket_id=$2)").bind(first).bind(second).fetch_one(&mut c).await.unwrap();
    assert_eq!(states, ("aborted".into(), "issued".into()));
}

async fn k_wait_for_blocker(pid: i32) {
    let mut observer = admin().await;
    tokio::time::timeout(std::time::Duration::from_millis(1500), async {
        loop {
            let waiting: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)))").bind(pid).fetch_one(&mut observer).await.unwrap();
            if waiting { break; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.expect("real blocked transaction");
}

#[tokio::test]
async fn k1_owner_cut_and_chunk_two_commit_orders() {
    let pg = store().await;
    for lock_first in [true, false] {
        let (owner, member, space, object, lease) = k_space(&pg).await;
        let flying = super::ticket_and_consume(&pg, member, space, lease, object).await;
        let permit = pg.permit_fake_read_chunk(flying, 40).await.unwrap();
        pg.serve_fake_read_permit(permit.permit).await.unwrap();
        let a = owner.expected.account_id.as_uuid();
        let mut c = admin().await;
        let mut tx = c.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        if lock_first {
            sqlx::query("SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE").bind(a).execute(&mut *tx).await.unwrap();
            let identity: Uuid = sqlx::query_scalar(
                "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
            )
            .bind(a)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            super::super::otp_effects::fixture_apply_authority(
                &mut tx,
                owner.expected.account_id,
                duovault_domain::ids::EmailIdentityId::from_uuid(identity).unwrap(),
                "lock",
            )
            .await;
            let reader = store().await;
            let request =
                tokio::spawn(
                    async move { reader.egress_fake_read_permit(permit.permit, 40).await },
                );
            k_wait_for_blocker(pid).await;
            tx.commit().await.unwrap();
            assert!(request.await.unwrap().is_err());
        } else {
            // A legal chunk transaction takes the canonical participant pair
            // before any dependent read rows; the lock waits on that pair.
            sqlx::query("SELECT account_id FROM app.account_device_registries WHERE account_id IN($1,$2) ORDER BY account_id FOR UPDATE").bind(a).bind(member.expected.account_id.as_uuid()).execute(&mut *tx).await.unwrap();
            k_sql_egress(&mut tx, flying, permit.permit, 40)
                .await
                .unwrap();
            let locker = store().await;
            let request = tokio::spawn(async move { k_lock(&locker, owner).await });
            k_wait_for_blocker(pid).await;
            tx.commit().await.unwrap();
            request.await.unwrap();
            assert!(pg.permit_fake_read_chunk(flying, 1).await.is_err());
        }
        let bytes: i64 = sqlx::query_scalar(
            "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
        )
        .bind(flying.as_uuid())
        .fetch_one(&mut c)
        .await
        .unwrap();
        assert_eq!(bytes, if lock_first { 0 } else { 40 });
    }
}

#[tokio::test]
async fn k1_unlocked_owner_pending_predicate_is_independent() {
    let pg = store().await;
    let (owner, member, space, object, lease) = k_space(&pg).await;
    let flying = super::ticket_and_consume(&pg, member, space, lease, object).await;
    let permit = pg.permit_fake_read_chunk(flying, 40).await.unwrap();
    pg.serve_fake_read_permit(permit.permit).await.unwrap();
    let a = owner.expected.account_id.as_uuid();
    let mut c = admin().await;
    let mut tx = c.begin().await.unwrap();
    // Explicitly approved synthetic pending predicate in disposable PG17.
    // It only adds a denial, no account/head/witness transition or guard
    // bypass. Transaction rollback restores the exact original function.
    let simulated = format!(
        "CREATE OR REPLACE FUNCTION app.account_ticket_cut_pending(target uuid) RETURNS boolean LANGUAGE sql SET search_path='' AS $$ SELECT target='{a}'::uuid OR EXISTS(SELECT 1 FROM app.account_ticket_cut_obligations o WHERE o.account_id=target AND NOT EXISTS(SELECT 1 FROM app.account_ticket_cut_expiry_receipts r WHERE (r.account_id,r.source_kind,r.source_operation_id)=(o.account_id,o.source_kind,o.source_operation_id))) $$"
    );
    sqlx::query(&simulated).execute(&mut *tx).await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let state:bool=sqlx::query_scalar("SELECT state_kind='unlocked' AND app.account_ticket_cut_pending(account_id) FROM app.account_locks WHERE account_id=$1").bind(a).fetch_one(&mut *tx).await.unwrap();
    assert!(state);
    let blocked = denied(k_sql_egress(&mut tx, flying, permit.permit, 40).await);
    tx.rollback().await.unwrap();
    assert!(blocked);
    // Same real ticket, same state, original predicate restored.
    pg.egress_fake_read_permit(permit.permit, 40).await.unwrap();
}

#[tokio::test]
async fn k1_unrelated_owner_lock_does_not_cut_member_window() {
    let pg = store().await;
    let (_, member, space, object, lease) = k_space(&pg).await;
    let (other, _) = new_space(&pg).await;
    let flying = super::ticket_and_consume(&pg, member, space, lease, object).await;
    let permit = pg.permit_fake_read_chunk(flying, 40).await.unwrap();
    pg.serve_fake_read_permit(permit.permit).await.unwrap();
    k_lock(&pg, other).await;
    pg.egress_fake_read_permit(permit.permit, 40).await.unwrap();
    let bytes: i64 = sqlx::query_scalar(
        "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
    )
    .bind(flying.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(bytes, 40);
}

#[tokio::test]
async fn k1_owner_wait_predicate_each_window_independently() {
    let pg = store().await;
    for kind in ["binding", "permit", "challenge"] {
        let (owner, member, space, object, lease) = k_space(&pg).await;
        let ticket = pg
            .issue_fake_read_ticket(member, space, lease, object, 0, 100, false)
            .await
            .unwrap();
        if kind != "binding" {
            if kind == "challenge" {
                // One unburned challenge remains after consuming a different one.
                pg.issue_fake_read_challenge(member, ticket.ticket_id)
                    .await
                    .unwrap();
            }
            let c = pg
                .issue_fake_read_challenge(member, ticket.ticket_id)
                .await
                .unwrap();
            pg.consume_fake_read_ticket(duovault_postgres::FixtureReadPresentation {
                ticket: ticket.ticket_id,
                challenge: c.challenge_id,
                proof: c.proof,
                start: 0,
                len: 100,
            })
            .await
            .unwrap();
            if kind == "permit" {
                let permit = pg
                    .permit_fake_read_chunk(ticket.ticket_id, 40)
                    .await
                    .unwrap();
                pg.serve_fake_read_permit(permit.permit).await.unwrap();
            }
            pg.finish_fake_read_ticket(ticket.ticket_id, false)
                .await
                .unwrap();
        }
        let mut c = admin().await;
        let a = owner.expected.account_id.as_uuid();
        let id = ticket.ticket_id.as_uuid();
        let live:(bool,bool,bool)=sqlx::query_as("SELECT EXISTS(SELECT 1 FROM app.account_access_ticket_entries WHERE ticket_id=$1 AND state_kind IN ('issued','in_flight') AND expires_at>clock_timestamp()),EXISTS(SELECT 1 FROM app.space_fixture_read_permits WHERE ticket_id=$1 AND state IN ('issued','served') AND deadline_at>clock_timestamp()),EXISTS(SELECT 1 FROM app.space_fixture_read_challenges WHERE ticket_id=$1 AND burned_at IS NULL AND expires_at>clock_timestamp())").bind(id).fetch_one(&mut c).await.unwrap();
        assert_eq!(
            live,
            (kind == "binding", kind == "permit", kind == "challenge"),
            "{kind}"
        );
        let mut tx = c.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        let waiting:bool=sqlx::query_scalar("WITH observed AS MATERIALIZED(SELECT date_trunc('second',clock_timestamp()) AS at) SELECT app.space_fixture_owner_read_wait_until($1,at,at) IS NOT NULL FROM observed").bind(a).fetch_one(&mut *tx).await.unwrap();
        assert!(waiting, "isolated {kind} must block the owner receipt");
        tx.rollback().await.unwrap();
    }
}

// L: no change to 0071. Each scenario reuses the guarded fixture, with
// committed fake state and positive controls before the cut.
async fn l_served(
    pg: &duovault_postgres::PgStore,
    actor: FixtureVerifiedDevice,
    space: SpaceId,
    lease: duovault_domain::ids::LeaseId,
    object: Uuid,
) -> (TicketId, duovault_postgres::FixtureReadPermit) {
    let flying = super::ticket_and_consume(pg, actor, space, lease, object).await;
    let permit = pg.permit_fake_read_chunk(flying, 40).await.unwrap();
    pg.serve_fake_read_permit(permit.permit).await.unwrap();
    (flying, permit)
}

async fn l_view(c: &mut PgConnection, ticket: TicketId) -> Uuid {
    sqlx::query_scalar(
        "SELECT view_session_id FROM app.space_fixture_read_bindings WHERE ticket_id=$1",
    )
    .bind(ticket.as_uuid())
    .fetch_one(c)
    .await
    .unwrap()
}

async fn l_view_current(c: &mut PgConnection, view: Uuid) -> bool {
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let current = sqlx::query_scalar("SELECT app.space_fixture_view_account_current($1)")
        .bind(view)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    current
}

async fn l_read_sql(
    c: &mut PgConnection,
    ticket: TicketId,
    permit: duovault_postgres::FixtureReadPermit,
) -> Result<(), sqlx::Error> {
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let result = k_sql_egress(&mut tx, ticket, permit.permit, 40).await;
    tx.rollback().await.unwrap();
    result
}

async fn l_zero(
    pg: &duovault_postgres::PgStore,
    c: &mut PgConnection,
    ticket: TicketId,
    permit: duovault_postgres::FixtureReadPermit,
) {
    assert!(pg.egress_fake_read_permit(permit.permit, 40).await.is_err());
    assert!(denied(l_read_sql(c, ticket, permit).await));
    let progress: i64 = sqlx::query_scalar(
        "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
    )
    .bind(ticket.as_uuid())
    .fetch_one(c)
    .await
    .unwrap();
    assert_eq!(progress, 0);
}

async fn l_transfer(
    pg: &duovault_postgres::PgStore,
    owner: FixtureVerifiedDevice,
    recipient: FixtureVerifiedDevice,
    space: SpaceId,
    object: Uuid,
) -> Uuid {
    use super::super::space_transfer_fixture::{intent, proof as transfer_proof};
    use duovault_domain::ids::LifecycleOperationId;
    use duovault_postgres::{
        FixtureTransferCapacityProof, FixtureTransferOperation, FixtureTransferPurgeKind,
        fixture_transfer_begin_binding, fixture_transfer_commit_binding,
    };
    let request = intent(space, recipient).await;
    pg.request_fake_space_transfer(owner, request, transfer_proof(owner, request))
        .await
        .unwrap();
    let begin = FixtureTransferOperation {
        operation: LifecycleOperationId::new(),
        ..request
    };
    let req = pg
        .observe_fake_transfer_requirements(recipient, begin)
        .await
        .unwrap();
    let at = UnixSeconds::new(now());
    let capacity = FixtureTransferCapacityProof::from_server_verification(
        recipient,
        begin,
        req.destination_cloud,
        req.destination_storage,
        req.required,
        req.required,
        at,
        UnixSeconds::new(at.get() + 60),
    );
    let started = pg
        .begin_fake_space_transfer_copy(
            recipient,
            begin,
            l_transfer_proof(
                recipient,
                begin,
                fixture_transfer_begin_binding(recipient, begin, capacity),
            ),
            capacity,
        )
        .await
        .unwrap();
    let worker = Uuid::new_v4();
    let mut new_object = None;
    for _ in 0..started.object_count {
        let plan = pg.claim_fake_transfer_copy(worker).await.unwrap().unwrap();
        assert_eq!(plan.transfer, request.transfer.as_uuid());
        if plan.source.object == object {
            new_object = Some(plan.destination.object);
        }
        pg.mark_fake_transfer_object_verified(
            worker,
            plan.claim,
            plan.fence,
            plan.size,
            plan.digest,
        )
        .await
        .unwrap();
    }
    let commit = FixtureTransferOperation {
        transfer: request.transfer,
        ..intent(space, recipient).await
    };
    let outcome = pg
        .commit_fake_space_transfer(
            recipient,
            commit,
            l_transfer_proof(
                recipient,
                commit,
                fixture_transfer_commit_binding(recipient, commit),
            ),
        )
        .await
        .unwrap();
    assert!(outcome.source_cleanup_pending);
    assert!(!outcome.over_limit);
    // Confirm exact synthetic source cleanup through the existing fixture,
    // not an invented owner switch or silent epoch reset.
    for _ in 0..started.object_count {
        let purge = pg.claim_fake_transfer_purge(worker).await.unwrap().unwrap();
        assert_eq!(purge.kind, FixtureTransferPurgeKind::RetiredSource);
        pg.complete_fake_transfer_purge(worker, purge.claim, purge.fence, purge.endpoint.object)
            .await
            .unwrap();
    }
    let complete: bool = sqlx::query_scalar(
        "SELECT pending_source_transfer_id IS NULL FROM app.space_lifecycles WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert!(complete);
    new_object.unwrap()
}

fn l_transfer_proof(
    actor: FixtureVerifiedDevice,
    input: duovault_postgres::FixtureTransferOperation,
    binding: duovault_domain::sensitive_action::SensitiveGrantBinding,
) -> VerifiedReauthentication {
    let at = UnixSeconds::new(now());
    VerifiedReauthentication::from_server_verification_with_binding_and_session(
        actor.expected.account_id,
        Some(actor.device_id),
        SensitiveOperationId::from_uuid(input.operation.as_uuid()).unwrap(),
        SensitiveAction::TransferOwnership {
            space: input.space,
            recipient: input.recipient,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        binding,
        GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
    )
}

#[tokio::test]
async fn k3_l_transfer_owner_change_and_same_epoch_return_denied() {
    let pg = store().await;
    let (a, b, space, object, lease) = k_space(&pg).await;
    let (old, permit) = l_served(&pg, b, space, lease, object).await;
    let (control, cp) = l_served(&pg, b, space, lease, object).await;
    let mut c = admin().await;
    assert!(l_read_sql(&mut c, control, cp).await.is_ok());
    pg.egress_fake_read_permit(cp.permit, 40).await.unwrap();
    let view = l_view(&mut c, old).await;
    assert!(l_view_current(&mut c, view).await);
    let epoch: i64 = sqlx::query_scalar("SELECT epoch FROM app.spaces WHERE space_id=$1")
        .bind(space.as_uuid())
        .fetch_one(&mut c)
        .await
        .unwrap();
    let object_b = l_transfer(&pg, a, b, space, object).await;
    assert_ne!(object, object_b);
    let owner_epoch: (Uuid, i64) =
        sqlx::query_as("SELECT owner_account_id,epoch FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(owner_epoch, (b.expected.account_id.as_uuid(), epoch + 1));
    // Independent owner-stamp oracle: both accounts retain original heads.
    // Actual egress also has independent transfer/lease/content fences.
    assert!(!l_view_current(&mut c, view).await);
    l_zero(&pg, &mut c, old, permit).await;
    // A same-epoch owner switch is refused even if the caller-controlled
    // head fields are advanced. 0051 generates upload_state_version itself;
    // assigning it here would mask the independent owner-epoch guard.
    // No commit or bypass of transfer/lifecycle constraints.
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let r=sqlx::query("UPDATE app.spaces SET owner_account_id=$2,generation=generation+1,policy_version=policy_version+1,updated_at=date_trunc('second',clock_timestamp()) WHERE space_id=$1").bind(space.as_uuid()).bind(a.expected.account_id.as_uuid()).execute(&mut *tx).await;
    assert!(denied(r));
    tx.rollback().await.unwrap();
    // Also prove the original epoch cannot be restored on attempted
    // return. Both owner updates are normal app-role SQL, never committed.
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let r=sqlx::query("UPDATE app.spaces SET owner_account_id=$2,epoch=$3,generation=generation+1,policy_version=policy_version+1,updated_at=date_trunc('second',clock_timestamp()) WHERE space_id=$1").bind(space.as_uuid()).bind(a.expected.account_id.as_uuid()).bind(epoch).execute(&mut *tx).await;
    assert!(denied(r));
    tx.rollback().await.unwrap();
    let actual: (Uuid, i64) =
        sqlx::query_as("SELECT owner_account_id,epoch FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(actual, owner_epoch);
    // Read-only projection of a hypothetical original-owner return:
    // the account-only stamp DOES match its original pair. The legal
    // transfer guard prevents same-epoch return; no fake ownership update.
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let projected:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_fixture_view_sessions v CROSS JOIN LATERAL app.space_fixture_account_pair_snapshot(v.account_id,v.owner_account_id) stamp WHERE v.view_session_id=$1 AND v.owner_account_id=$2 AND (v.actor_lock_epoch,v.actor_closure_generation,v.owner_lock_epoch,v.owner_closure_generation) IS NOT DISTINCT FROM (stamp.actor_epoch,stamp.actor_closure,stamp.owner_epoch,stamp.owner_closure))").bind(view).bind(a.expected.account_id.as_uuid()).fetch_one(&mut *tx).await.unwrap();
    tx.rollback().await.unwrap();
    assert!(
        projected,
        "account-only tuple would match original owner again"
    );
    let ttl:bool=sqlx::query_scalar("SELECT t.expires_at>clock_timestamp() AND p.deadline_at>clock_timestamp() FROM app.account_access_ticket_entries t JOIN app.space_fixture_read_permits p USING(ticket_id) WHERE t.ticket_id=$1 AND p.permit_id=$2").bind(old.as_uuid()).bind(permit.permit).fetch_one(&mut c).await.unwrap();
    assert!(
        ttl,
        "attempt must be inside actual signed and permit deadlines"
    );
    l_zero(&pg, &mut c, old, permit).await;
    // The current owner can issue a new view. A transferred ciphertext
    // object is not silently promoted into the new epoch/read registry.
    let lease = pg.issue_fake_read_lease(b, space).await.unwrap();
    let new_view: Uuid = sqlx::query_scalar("SELECT session_id FROM app.leases WHERE lease_id=$1")
        .bind(lease.lease_id.as_uuid())
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert!(l_view_current(&mut c, new_view).await);
    assert!(
        pg.issue_fake_read_ticket(b, space, lease.lease_id, object_b, 0, 100, false)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn k3_l_owner_closure_denies_member_windows() {
    use duovault_postgres::{FixtureReadPresentation, StoreError};
    let pg = store().await;
    let (owner, member, space, object, lease) = k_space(&pg).await;
    let (flying, permit) = l_served(&pg, member, space, lease, object).await;
    let (control, cp) = l_served(&pg, member, space, lease, object).await;
    let mut c = admin().await;
    assert!(l_read_sql(&mut c, control, cp).await.is_ok());
    pg.egress_fake_read_permit(cp.permit, 40).await.unwrap();
    let issued = pg
        .issue_fake_read_ticket(member, space, lease, object, 0, 100, false)
        .await
        .unwrap();
    let challenge = pg
        .issue_fake_read_challenge(member, issued.ticket_id)
        .await
        .unwrap();
    let a = owner.expected.account_id.as_uuid();
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(a)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a)
    .execute(&mut *tx)
    .await
    .unwrap();
    super::account_cut::fixture_close_account_with_history(&mut tx, owner, identity).await;
    tx.commit().await.unwrap();
    let states:(String,String,bool)=sqlx::query_as("SELECT c.state_kind,l.state_kind,app.account_ticket_cut_pending(c.account_id) FROM app.account_closures c JOIN app.account_locks l USING(account_id) WHERE c.account_id=$1").bind(a).fetch_one(&mut c).await.unwrap();
    assert_eq!(states, ("closed".into(), "unlocked".into(), true));
    let member_live:bool=sqlx::query_scalar("SELECT revoked_at IS NULL AND expires_at>clock_timestamp() FROM app.account_auth_sessions WHERE session_id=$1").bind(member.session_id).fetch_one(&mut c).await.unwrap();
    assert!(member_live);
    assert!(!l_view_current(&mut c, l_view(&mut admin().await, flying).await).await);
    assert!(matches!(
        pg.egress_fake_read_permit(permit.permit, 40).await,
        Err(StoreError::InvalidStoredState)
    ));
    assert!(matches!(
        pg.consume_fake_read_ticket(FixtureReadPresentation {
            ticket: issued.ticket_id,
            challenge: challenge.challenge_id,
            proof: challenge.proof,
            start: 0,
            len: 100
        })
        .await,
        Err(StoreError::InvalidStoredState)
    ));
    l_zero(&pg, &mut c, flying, permit).await;
    pg.finish_fake_read_ticket(flying, false).await.unwrap();
}

#[tokio::test]
async fn k3_l_member_nonread_owner_lock_blocks_positive_not_abort() {
    let pg = store().await;
    let (owner, member, space, object, lease) = k_space(&pg).await;
    let template = pg
        .issue_fake_read_ticket(member, space, lease, object, 0, 100, false)
        .await
        .unwrap();
    let first = super::revocation::seed_legal_nonread_history(member, template.ticket_id).await;
    let second = super::revocation::seed_legal_nonread_history(member, template.ticket_id).await;
    let control = super::revocation::seed_legal_nonread_history(member, template.ticket_id).await;
    let a = member.expected.account_id.as_uuid();
    let mut c = admin().await;
    k_raw_consume(&mut c, a, control).await.unwrap();
    k_raw_finish(&mut c, a, control, true).await.unwrap();
    k_raw_consume(&mut c, a, first).await.unwrap();
    k_lock(&pg, owner).await;
    let states: (bool, bool) = sqlx::query_as(
        "SELECT app.account_ticket_cut_pending($1),app.account_ticket_cut_pending($2)",
    )
    .bind(owner.expected.account_id.as_uuid())
    .bind(a)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(states, (true, false));
    // Independent assertions for removal of either transition guard.
    assert!(denied(k_raw_consume(&mut c, a, second).await));
    assert!(denied(k_raw_finish(&mut c, a, first, true).await));
    k_raw_finish(&mut c, a, first, false).await.unwrap();
    let actual:(String,String,String)=sqlx::query_as("SELECT (SELECT state_kind FROM app.account_access_ticket_entries WHERE ticket_id=$1),(SELECT state_kind FROM app.account_access_ticket_entries WHERE ticket_id=$2),(SELECT state_kind FROM app.account_access_ticket_entries WHERE ticket_id=$3)").bind(first).bind(second).bind(control).fetch_one(&mut c).await.unwrap();
    assert_eq!(
        actual,
        ("aborted".into(), "issued".into(), "completed".into())
    );
}

async fn l_wait_owner_windows(c: &mut PgConnection, owner: Uuid) {
    sqlx::query("SELECT pg_sleep(greatest(0,COALESCE(extract(epoch FROM max(greatest(deadline_at,issued_at+interval '60 seconds'))-clock_timestamp()),0))+.1) FROM app.space_fixture_write_tickets WHERE account_id=$1").bind(owner).execute(&mut *c).await.unwrap();
    let (writes,signed):(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.space_fixture_write_tickets WHERE account_id=$1 AND (state IN ('issued','in_flight') OR deadline_at>date_trunc('second',clock_timestamp()) OR issued_at+interval '60 seconds'>date_trunc('second',clock_timestamp()))),(SELECT count(*) FROM app.account_access_ticket_entries WHERE account_id=$1 AND (state_kind IN ('issued','in_flight') OR expires_at>date_trunc('second',clock_timestamp()) OR issued_at+interval '60 seconds'>date_trunc('second',clock_timestamp())))").bind(owner).fetch_one(c).await.unwrap();
    assert_eq!((writes, signed), (0, 0));
}

async fn l_receipt_insert(tx: &mut PgConnection, a: Uuid, op: Uuid) -> Result<u64, sqlx::Error> {
    // Explicit VALUES: INSERT SELECT could silently affect zero rows under
    // a stale snapshot, which is NOT evidence of a rejected receipt.
    sqlx::query("INSERT INTO app.account_ticket_cut_expiry_receipts(account_id,source_kind,source_operation_id,observed_at) VALUES($1,'lock',$2,clock_timestamp())")
        .bind(a).bind(op).execute(tx).await.map(|r|r.rows_affected())
}

async fn l_receipt_racer(
    a: Uuid,
    isolation: &'static str,
    ready: tokio::sync::oneshot::Sender<i32>,
    go: tokio::sync::oneshot::Receiver<Uuid>,
) -> Option<String> {
    let mut c = admin().await;
    let mut tx = c.begin().await.unwrap();
    sqlx::query(isolation).execute(&mut *tx).await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    // Establish the old MVCC snapshot before member issue and account cut.
    let empty: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS(SELECT 1 FROM app.account_ticket_cut_obligations WHERE account_id=$1)",
    )
    .bind(a)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(empty);
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    ready.send(pid).unwrap();
    let op = go.await.unwrap();
    let code = match l_receipt_insert(&mut tx, a, op).await {
        Err(e) => Some(
            e.as_database_error()
                .and_then(|e| e.code())
                .expect("SQLSTATE")
                .into_owned(),
        ),
        Ok(n) => {
            assert_eq!(n, 1);
            None
        }
    };
    tx.rollback().await.unwrap();
    code
}

#[tokio::test]
async fn k3_l_receipt_isolation_race_never_attests_early() {
    let pg = store().await;
    let (owner, member, space, object, lease) = k_space(&pg).await;
    let a = owner.expected.account_id.as_uuid();
    let mut c = admin().await;
    l_wait_owner_windows(&mut c, a).await;
    let modes = [
        "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ",
        "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
    ];
    let mut racers = Vec::new();
    let mut pids = Vec::new();
    for mode in modes {
        let (ready, rx) = tokio::sync::oneshot::channel();
        let (go, proceed) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(l_receipt_racer(a, mode, ready, proceed));
        pids.push(rx.await.unwrap());
        racers.push((go, task));
    }
    let (flying, permit) = l_served(&pg, member, space, lease, object).await;
    assert!(l_read_sql(&mut c, flying, permit).await.is_ok());
    let mut blocker = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a)
    .execute(&mut *blocker)
    .await
    .unwrap();
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(a)
    .fetch_one(&mut *blocker)
    .await
    .unwrap();
    super::super::otp_effects::fixture_apply_authority(
        &mut blocker,
        owner.expected.account_id,
        duovault_domain::ids::EmailIdentityId::from_uuid(identity).unwrap(),
        "lock",
    )
    .await;
    let op:Uuid=sqlx::query_scalar("SELECT source_operation_id FROM app.account_ticket_cut_obligations WHERE account_id=$1 AND source_kind='lock'").bind(a).fetch_one(&mut *blocker).await.unwrap();
    let workers: Vec<_> = racers
        .into_iter()
        .map(|(go, worker)| {
            go.send(op).unwrap();
            worker
        })
        .collect();
    let mut observer = admin().await;
    let blocked=tokio::time::timeout(std::time::Duration::from_millis(1500),async {
        loop {
            let waiting:i64=sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE pid=ANY($1) AND wait_event_type='Lock' AND cardinality(pg_blocking_pids(pid))>0").bind(&pids).fetch_one(&mut observer).await.unwrap();
            let direct:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=ANY($1) AND $2=ANY(pg_blocking_pids(pid)))").bind(&pids).bind(pid).fetch_one(&mut observer).await.unwrap();
            if waiting==3 && direct { break; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.is_ok();
    blocker.commit().await.unwrap();
    let mut codes = Vec::new();
    for worker in workers {
        codes.push(worker.await.unwrap());
    }
    eprintln!("receipt isolation codes RC/RR/SERIALIZABLE: {codes:?}");
    assert!(blocked, "three actual waiting receipt transactions");
    assert_eq!(
        codes[0].as_deref(),
        Some("55000"),
        "RC must see committed member window"
    );
    for code in &codes[1..] {
        assert!(
            matches!(code.as_deref(), Some("55000" | "40001")),
            "stale snapshot cannot attest early: {code:?}"
        );
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.account_ticket_cut_expiry_receipts WHERE account_id=$1",
    )
    .bind(a)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(count, 0);
    let before: i64 = sqlx::query_scalar(
        "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
    )
    .bind(flying.as_uuid())
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(before, 0);
    // Fresh snapshots after the real signed window ends can insert exactly
    // one receipt at all three isolations. Roll back each positive control.
    sqlx::query("SELECT pg_sleep(greatest(0,extract(epoch FROM expires_at-clock_timestamp()))+.1) FROM app.account_access_ticket_entries WHERE ticket_id=$1").bind(flying.as_uuid()).execute(&mut c).await.unwrap();
    for mode in modes {
        let mut tx = c.begin().await.unwrap();
        sqlx::query(mode).execute(&mut *tx).await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(l_receipt_insert(&mut tx, a, op).await.unwrap(), 1);
        tx.rollback().await.unwrap();
    }
}

// M: actual consecutive operations, through existing authenticated fixture
// adapters and the unmodified 0017 CHECKs. The new joining proof is always
// based on the current epoch/policy, not the genesis defaults.
async fn m_join(
    pg: &duovault_postgres::PgStore,
    owner: FixtureVerifiedDevice,
    member: FixtureVerifiedDevice,
    space: SpaceId,
) -> duovault_postgres::FixtureConfirmMember {
    let invite = issue(pg, owner, space).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    let fence = super::super::space_transfer_fixture::intent(space, member).await;
    let mut input = confirm_input(invite, member);
    input.epoch = fence.epoch;
    input.policy_version = fence.policy_version;
    confirm(pg, owner, input).await.unwrap();
    input
}

async fn m_assert_join(
    pg: &duovault_postgres::PgStore,
    owner: FixtureVerifiedDevice,
    member: FixtureVerifiedDevice,
    space: SpaceId,
) {
    let mut input = m_join(pg, owner, member, space).await;
    let stored:(String,Option<Uuid>,Option<Uuid>,i32)=sqlx::query_as("SELECT last_operation_kind,last_param_member_account_id,last_operation_actor_account_id,num_nonnulls(last_param_transfer_id,last_param_delete_mode,last_param_new_deadline,last_param_expiry_deadline,last_param_expiry_behavior,last_param_cloud_policy_state,last_param_readiness_available_bytes,last_param_readiness_required_bytes,last_param_commit_total_bytes,last_param_commit_used_after_bytes,last_param_commit_limit_bytes,last_param_commit_owned_spaces_before,last_param_commit_max_owned_spaces,last_param_within_owned_spaces,last_param_within_max_owned_spaces,last_param_within_used_bytes,last_param_within_limit_bytes) FROM app.space_lifecycles WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        stored,
        (
            "member_joined".into(),
            Some(member.expected.account_id.as_uuid()),
            None,
            0
        )
    );
    let fence = super::super::space_transfer_fixture::intent(space, member).await;
    input.epoch = fence.epoch;
    input.policy_version = fence.policy_version;
    // Exact retry rehydrates and checks the immutable ledger/ref.
    confirm(pg, owner, input).await.unwrap();
    pg.issue_fake_read_lease(member, space).await.unwrap();
}

#[tokio::test]
async fn k4_m_transfer_then_third_member_joins() {
    let pg = store().await;
    let (a, b, space, object, _) = k_space(&pg).await;
    l_transfer(&pg, a, b, space, object).await;
    let third = bound_candidate(&pg).await;
    m_assert_join(&pg, b, third, space).await;
}

#[tokio::test]
async fn k4_m_transfer_then_former_owner_joins() {
    let pg = store().await;
    let (a, b, space, object, lease) = k_space(&pg).await;
    let (old, permit) = l_served(&pg, b, space, lease, object).await;
    l_transfer(&pg, a, b, space, object).await;
    m_assert_join(&pg, b, a, space).await;
    let request = super::super::space_transfer_fixture::intent(space, a).await;
    pg.request_fake_space_transfer(
        b,
        request,
        super::super::space_transfer_fixture::proof(b, request),
    )
    .await
    .unwrap();
    // The reverse request is legal but the current adapter/storage schema
    // admits copy from genesis only. Do not bypass that separate guard.
    let storage: (String, i64) = sqlx::query_as(
        "SELECT last_operation_kind,generation FROM app.space_cloud_storages WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(storage.0, "observe_ownership_transfer");
    assert!(storage.1 > 1);
    let begin = duovault_postgres::FixtureTransferOperation {
        operation: duovault_domain::ids::LifecycleOperationId::new(),
        ..request
    };
    // Observe requirements is itself subject to the genesis/current-object
    // prerequisites. If it succeeds, attempt the real guarded begin.
    let reverse = pg.observe_fake_transfer_requirements(a, begin).await;
    if let Ok(req) = reverse {
        let at = UnixSeconds::new(now());
        let capacity = duovault_postgres::FixtureTransferCapacityProof::from_server_verification(
            a,
            begin,
            req.destination_cloud,
            req.destination_storage,
            req.required,
            req.required,
            at,
            UnixSeconds::new(at.get() + 60),
        );
        let auth = l_transfer_proof(
            a,
            begin,
            duovault_postgres::fixture_transfer_begin_binding(a, begin, capacity),
        );
        assert!(
            pg.begin_fake_space_transfer_copy(a, begin, auth, capacity)
                .await
                .is_err()
        );
    } else {
        assert!(matches!(
            reverse,
            Err(duovault_postgres::StoreError::InvalidStoredState)
        ));
    }
    let cancel = duovault_postgres::FixtureTransferOperation {
        transfer: request.transfer,
        ..super::super::space_transfer_fixture::intent(space, a).await
    };
    pg.cancel_fake_space_transfer(b, cancel).await.unwrap();
    let mut c = admin().await;
    l_zero(&pg, &mut c, old, permit).await;
    let head: Uuid =
        sqlx::query_scalar("SELECT owner_account_id FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(head, b.expected.account_id.as_uuid());
}

#[tokio::test]
async fn k4_m_transfer_then_delete_and_recover() {
    use super::super::space_lifecycle_fixture::{delete_proof, operation, recover_proof};
    let pg = store().await;
    let (a, b, space, object, _) = k_space(&pg).await;
    l_transfer(&pg, a, b, space, object).await;
    let op = operation(space).await;
    let result = pg
        .request_fake_space_delete(b, op, delete_proof(b, op))
        .await
        .unwrap();
    assert_eq!(result.phase, "recovery_hold");
    let recover = operation(space).await;
    assert_eq!(
        pg.recover_fake_space(b, recover, recover_proof(b, recover))
            .await
            .unwrap()
            .phase,
        "open"
    );
    pg.issue_fake_read_lease(b, space).await.unwrap();
}

async fn m_cloud_restore(pg: &duovault_postgres::PgStore, space: SpaceId) {
    use duovault_domain::ids::LifecycleOperationId;
    use duovault_postgres::FixtureCloudPolicyCapacityProof;
    for available in [0, 1024] {
        let at = UnixSeconds::new(now());
        let scope = pg.fake_cloud_policy_scope(space).await.unwrap();
        pg.apply_fake_cloud_policy_capacity(
            FixtureCloudPolicyCapacityProof::from_server_verification(
                scope,
                LifecycleOperationId::new(),
                available,
                at,
                UnixSeconds::new(at.get() + 60),
            ),
        )
        .await
        .unwrap();
    }
    let state:(String,bool)=sqlx::query_as("SELECT last_operation_kind,cloud_quota_policy_lock FROM app.space_lifecycles WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(state, ("clear_cloud_lock".into(), false));
}

#[tokio::test]
async fn k4_m_cloud_restore_then_join() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let member = bound_candidate(&pg).await;
    m_cloud_restore(&pg, space).await;
    m_assert_join(&pg, owner, member, space).await;
}

#[tokio::test]
async fn k4_m_waiting_cloud_restore_then_begin_copy() {
    let pg = store().await;
    let (owner, member, space, _, _) = k_space(&pg).await;
    let request = super::super::space_transfer_fixture::intent(space, member).await;
    pg.request_fake_space_transfer(
        owner,
        request,
        super::super::space_transfer_fixture::proof(owner, request),
    )
    .await
    .unwrap();
    m_cloud_restore(&pg, space).await;
    let begin = duovault_postgres::FixtureTransferOperation {
        transfer: request.transfer,
        ..super::super::space_transfer_fixture::intent(space, member).await
    };
    let req = pg
        .observe_fake_transfer_requirements(member, begin)
        .await
        .unwrap();
    let at = UnixSeconds::new(now());
    let capacity = duovault_postgres::FixtureTransferCapacityProof::from_server_verification(
        member,
        begin,
        req.destination_cloud,
        req.destination_storage,
        req.required,
        req.required,
        at,
        UnixSeconds::new(at.get() + 60),
    );
    let auth = l_transfer_proof(
        member,
        begin,
        duovault_postgres::fixture_transfer_begin_binding(member, begin, capacity),
    );
    let started = pg
        .begin_fake_space_transfer_copy(member, begin, auth, capacity)
        .await
        .unwrap();
    assert_eq!(started.object_count, 1);
    let cancel = duovault_postgres::FixtureTransferOperation {
        transfer: request.transfer,
        ..super::super::space_transfer_fixture::intent(space, member).await
    };
    pg.cancel_fake_space_transfer(owner, cancel).await.unwrap();
    let w = Uuid::new_v4();
    for _ in 0..started.object_count {
        let claim = pg.claim_fake_transfer_purge(w).await.unwrap().unwrap();
        pg.complete_fake_transfer_purge(w, claim.claim, claim.fence, claim.endpoint.object)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn k4_m_expiry_then_terminal_system_departure() {
    use duovault_domain::lifecycle::{DeleteMode, ExpiryBehavior};
    let pg = store().await;
    let (owner, space, deadline) = super::super::space_lifecycle_fixture::timed_space(
        &pg,
        ExpiryBehavior::DeleteSpace,
        DeleteMode::Immediate,
        8,
    )
    .await;
    let member = bound_candidate(&pg).await;
    m_join(&pg, owner, member, space).await;
    tokio::time::sleep(std::time::Duration::from_secs(
        u64::try_from((deadline - now()).max(0) + 1).unwrap(),
    ))
    .await;
    assert!(pg.observe_due_fake_space_expiry().await.unwrap());
    let before: (String, String) = sqlx::query_as(
        "SELECT phase_kind,last_operation_kind FROM app.space_lifecycles WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(
        before,
        (
            "delete_pending_provider".into(),
            "observe_space_expiry".into()
        )
    );
    assert!(
        pg.claim_fake_deletion(Uuid::new_v4())
            .await
            .unwrap()
            .is_none()
    );
    let result:(String,String,Option<Uuid>)=sqlx::query_as("SELECT phase_kind,last_operation_kind,member_account_id FROM app.space_lifecycles WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(result, ("deleted".into(), "member_departed".into(), None));
}

// A transferred time-limited Space retains its original real deadline.
// Test both expiry dispositions with the last operation still commit_transfer.
async fn m_transfer_then_expiry(behavior: duovault_domain::lifecycle::ExpiryBehavior) {
    use duovault_domain::lifecycle::{DeleteMode, ExpiryBehavior};
    let pg = store().await;
    let (a, space, deadline) = super::super::space_lifecycle_fixture::timed_space(
        &pg,
        behavior,
        DeleteMode::Recovery24h,
        8,
    )
    .await;
    let b = bound_candidate(&pg).await;
    m_join(&pg, a, b, space).await;
    let object = published(&pg, a, space).await;
    l_transfer(&pg, a, b, space, object).await;
    let before: (String, Uuid) = sqlx::query_as(
        "SELECT last_operation_kind,owner_account_id FROM app.space_lifecycles WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(
        before,
        ("commit_transfer".into(), b.expected.account_id.as_uuid())
    );
    tokio::time::sleep(std::time::Duration::from_secs(
        u64::try_from((deadline - now()).max(0) + 1).unwrap(),
    ))
    .await;
    assert!(pg.observe_due_fake_space_expiry().await.unwrap());
    let result:(String,String,bool,i32)=sqlx::query_as("SELECT last_operation_kind,phase_kind,expired_awaiting_extension,num_nonnulls(last_param_transfer_id,last_param_commit_total_bytes,last_param_commit_used_after_bytes,last_param_commit_limit_bytes,last_param_commit_owned_spaces_before,last_param_commit_max_owned_spaces) FROM app.space_lifecycles WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    let (phase, expired) = match behavior {
        ExpiryBehavior::CeaseAccess => ("open", true),
        ExpiryBehavior::DeleteSpace => ("recovery_hold", false),
    };
    assert_eq!(
        result,
        ("observe_space_expiry".into(), phase.into(), expired, 0)
    );
    assert!(pg.issue_fake_read_lease(b, space).await.is_err());
}

#[tokio::test]
async fn k4_m_transfer_then_expiry_cease() {
    m_transfer_then_expiry(duovault_domain::lifecycle::ExpiryBehavior::CeaseAccess).await;
}

#[tokio::test]
async fn k4_m_transfer_then_expiry_delete() {
    m_transfer_then_expiry(duovault_domain::lifecycle::ExpiryBehavior::DeleteSpace).await;
}

// Compare to the fully migrated real PG17 catalog, not an independently
// copied list or just the original 0017 declaration. The normal native
// runner picks this up; a future migration adding a last_* column must
// update the common UPDATE projection before CI can be green.
#[tokio::test]
async fn k4_m_projection_inventory_matches_pg17_catalog() {
    use std::collections::BTreeSet;
    let mut c = admin().await;
    let catalog:Vec<String>=sqlx::query_scalar(
        "SELECT a.attname::text FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class r ON r.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname='app' AND r.relname='space_lifecycles' AND a.attnum>0 AND NOT a.attisdropped AND (left(a.attname::text,15)='last_operation_' OR left(a.attname::text,11)='last_param_') ORDER BY a.attnum"
    ).fetch_all(&mut c).await.unwrap();
    let expected = duovault_postgres::fixture_lifecycle_last_operation_columns();
    assert_eq!(expected.len(), 23);
    assert_eq!(
        expected.iter().copied().collect::<BTreeSet<_>>().len(),
        expected.len()
    );
    assert_eq!(
        catalog.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        expected.iter().copied().collect::<BTreeSet<_>>(),
        "all last-operation and last_param columns in applied catalog must be assigned exactly once"
    );
    assert_eq!(catalog.len(), expected.len());
}
