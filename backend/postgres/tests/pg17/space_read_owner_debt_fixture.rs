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
    let outcome=sqlx::query("UPDATE app.account_access_ticket_entries SET state_kind='in_flight',consume_sequence=$3,consume_operation_id=$4,consume_body_digest=$5,consume_challenge_digest=$6,consume_observed_at=to_timestamp($7),consume_valid_until=to_timestamp($7+1),consumed_at=to_timestamp($7),state_at=to_timestamp($7) WHERE account_id=$1 AND ticket_id=$2 AND state_kind='issued'").bind(account).bind(ticket).bind(seq).bind(op).bind([71_u8;32].as_slice()).bind([72_u8;32].as_slice()).bind(at).execute(&mut *tx).await;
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
