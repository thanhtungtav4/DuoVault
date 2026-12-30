//! Work7 actual PG17 revocation reconciliation and bounded topology retries.
use super::super::{
    admin,
    space_fixture::{
        add_secondary, bound_candidate, confirm, confirm_input, device_reauth, issue, new_space,
    },
    store,
};
use super::{published, ticket_and_consume};
use duovault_domain::{
    ids::{DeviceOperationId, LifecycleOperationId, MembershipOperationId, SpaceId, TicketId},
    lease::PolicyVersion,
    space::Epoch,
};
use duovault_postgres::{
    FixtureDeviceMutation, FixtureMemberDeparture, FixtureTopologyEvent, FixtureTopologyProbe,
    FixtureVerifiedDevice, PgStore,
};
use sqlx::Connection;
use uuid::Uuid;
async fn joined_pair(
    pg: &PgStore,
) -> (
    FixtureVerifiedDevice,
    FixtureVerifiedDevice,
    FixtureVerifiedDevice,
    SpaceId,
    SpaceId,
) {
    let (mut owner, first) = new_space(pg).await;
    let second_device = add_secondary(pg, &mut owner).await;
    let (other, second) = new_space(pg).await;
    let inv = issue(pg, other, second).await;
    pg.consume_fake_invite(owner, inv).await.unwrap();
    confirm(pg, other, confirm_input(inv, owner)).await.unwrap();
    (owner, second_device, other, first, second)
}
#[tokio::test]
async fn revoke_device_two_spaces_issued_and_inflight_zero_new_bytes() {
    let pg = store().await;
    let (account, target, other, first, second) = joined_pair(&pg).await;
    let mut tickets = Vec::new();
    for (space, owner) in [(first, account), (second, other)] {
        let object = published(&pg, owner, space).await;
        let lease = pg.issue_fake_read_lease(account, space).await.unwrap();
        let flying = ticket_and_consume(&pg, account, space, lease.lease_id, object).await;
        let issued = pg
            .issue_fake_read_ticket(account, space, lease.lease_id, object, 0, 100, false)
            .await
            .unwrap();
        let permit = pg.permit_fake_read_chunk(flying, 100).await.unwrap();
        pg.serve_fake_read_permit(permit.permit).await.unwrap();
        tickets.push((space, flying, issued.ticket_id, permit.permit));
    }
    let op = DeviceOperationId::new();
    assert_eq!(
        pg.revoke_fake_device(
            account,
            target.device_id,
            op,
            device_reauth(account, op, target.device_id, false)
        )
        .await
        .unwrap(),
        FixtureDeviceMutation::Applied
    );
    for (space, flying, issued, permit) in &tickets {
        assert!(pg.egress_fake_read_permit(*permit, 100).await.is_err());
        assert!(pg.permit_fake_read_chunk(*flying, 1).await.is_err());
        assert!(
            pg.issue_fake_read_challenge(account, *issued)
                .await
                .is_err()
        );
        let states:(String,String,i64)=sqlx::query_as("SELECT f.state_kind,i.state_kind,p.egress_bytes FROM app.account_access_ticket_entries f JOIN app.space_fixture_read_progress p ON p.ticket_id=f.ticket_id JOIN app.account_access_ticket_entries i ON i.ticket_id=$2 WHERE f.ticket_id=$1").bind(flying.as_uuid()).bind(issued.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(states, ("aborted".into(), "revoked".into(), 0));
        let cut: bool =
            sqlx::query_scalar("SELECT security_lock FROM app.space_lifecycles WHERE space_id=$1")
                .bind(space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        assert!(cut);
    }
    let marks:(i64,i64)=sqlx::query_as("SELECT count(*),count(DISTINCT scope_space_id) FROM app.account_access_ticket_revocation_marks WHERE account_id=$1 AND scope_kind='space_locked' AND scope_space_id IN($2,$3)").bind(account.expected.account_id.as_uuid()).bind(first.as_uuid()).bind(second.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(marks, (2, 2));
    let charges: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.account_access_ticket_mark_charges WHERE account_id=$1",
    )
    .bind(account.expected.account_id.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(charges, 0);
    let debts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.space_fixture_read_revocation_debts WHERE affected_account_id=$1",
    )
    .bind(account.expected.account_id.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(debts, 0);
}
// Create a legitimate 0018 Write issue transaction using an existing exact
// owner lease/fence/range. No provider bytes, no trigger disable, and no
// normal executable route; models a historical non-read signed journal.
pub(super) async fn seed_legal_nonread_history(
    account: FixtureVerifiedDevice,
    source: TicketId,
) -> Uuid {
    let url = super::super::url(super::super::APP_URL_VAR);
    let mut conn = sqlx::PgConnection::connect(url.as_str()).await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    let a = account.expected.account_id.as_uuid();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a)
    .execute(&mut *tx)
    .await
    .unwrap();
    let (seq,now):(i64,i64)=sqlx::query_as("SELECT next_sequence,floor(extract(epoch FROM clock_timestamp()))::bigint FROM app.account_access_tickets WHERE account_id=$1 FOR UPDATE").bind(a).fetch_one(&mut *tx).await.unwrap();
    let ticket = Uuid::new_v4();
    let op = Uuid::new_v4();
    sqlx::query("UPDATE app.account_access_tickets SET generation=generation+1,next_sequence=next_sequence+1,last_event_at=to_timestamp($2),last_mutation_kind='issue',last_mutation_operation_id=$3,last_mutation_ticket_id=$4,last_mutation_sequence=$5 WHERE account_id=$1 AND next_sequence=$5").bind(a).bind(now).bind(op).bind(ticket).bind(seq).execute(&mut *tx).await.unwrap();
    let n=sqlx::query("INSERT INTO app.account_access_ticket_entries(account_id,sequence,ticket_id,device_id,lease_id,space_id,item_id,object_kind,object_version,ciphertext_digest,object_ciphertext_size,operation_kind,purpose_kind,range_start,range_len,audience_digest,fence_epoch,fence_policy_version,fence_membership_version,fence_manifest_version,fence_state_version,issued_at,expires_at,state_kind,issue_operation_id) SELECT account_id,$2,$3,device_id,lease_id,space_id,item_id,object_kind,object_version,ciphertext_digest,object_ciphertext_size,'write','interactive',range_start,range_len,audience_digest,fence_epoch,fence_policy_version,fence_membership_version,fence_manifest_version,fence_state_version,to_timestamp($4::bigint),to_timestamp($4::bigint+90),'issued',$5 FROM app.account_access_ticket_entries WHERE account_id=$1 AND ticket_id=$6 AND state_kind='issued' AND operation_kind='read'").bind(a).bind(seq).bind(ticket).bind(now).bind(op).bind(source.as_uuid()).execute(&mut *tx).await.unwrap().rows_affected();
    assert_eq!(n, 1);
    sqlx::query("INSERT INTO app.account_access_ticket_refs(account_id,ticket_id) VALUES($1,$2)")
        .bind(a)
        .bind(ticket)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO app.account_access_ticket_refs(account_id,operation_id) VALUES($1,$2)",
    )
    .bind(a)
    .bind(op)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    ticket
}
#[tokio::test]
async fn unsupported_ticket_history_cannot_rollback_leave_or_device_revocation() {
    let pg = store().await;
    let (account, target, owner_b, first, second) = joined_pair(&pg).await;
    let object_a = published(&pg, account, first).await;
    let lease_a = pg.issue_fake_read_lease(account, first).await.unwrap();
    let source = pg
        .issue_fake_read_ticket(account, first, lease_a.lease_id, object_a, 0, 100, false)
        .await
        .unwrap();
    let flying_a = ticket_and_consume(&pg, account, first, lease_a.lease_id, object_a).await;
    let pa = pg.permit_fake_read_chunk(flying_a, 100).await.unwrap();
    pg.serve_fake_read_permit(pa.permit).await.unwrap();
    let object_b = published(&pg, owner_b, second).await;
    let lease_b = pg.issue_fake_read_lease(account, second).await.unwrap();
    let issued_b = pg
        .issue_fake_read_ticket(account, second, lease_b.lease_id, object_b, 0, 100, false)
        .await
        .unwrap();
    let flying_b = ticket_and_consume(&pg, account, second, lease_b.lease_id, object_b).await;
    let pb = pg.permit_fake_read_chunk(flying_b, 100).await.unwrap();
    pg.serve_fake_read_permit(pb.permit).await.unwrap();
    let write = seed_legal_nonread_history(account, source.ticket_id).await;
    let cut: (i64, i64) =
        sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
            .bind(second.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    let dep = FixtureMemberDeparture {
        space: second,
        owner: owner_b.expected.account_id,
        member: account.expected.account_id,
        membership_operation: MembershipOperationId::new(),
        lifecycle_operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(cut.0 as u32).unwrap(),
        policy_version: PolicyVersion::new(cut.1 as u64),
    };
    pg.depart_fake_space_member(account, dep, None)
        .await
        .unwrap();
    assert!(pg.egress_fake_read_permit(pb.permit, 100).await.is_err());
    assert!(pg.permit_fake_read_chunk(flying_b, 1).await.is_err());
    assert!(
        pg.issue_fake_read_challenge(account, issued_b.ticket_id)
            .await
            .is_err()
    );
    let op = DeviceOperationId::new();
    assert_eq!(
        pg.revoke_fake_device(
            account,
            target.device_id,
            op,
            device_reauth(account, op, target.device_id, false)
        )
        .await
        .unwrap(),
        FixtureDeviceMutation::Applied
    );
    assert!(pg.egress_fake_read_permit(pa.permit, 100).await.is_err());
    assert!(pg.permit_fake_read_chunk(flying_a, 1).await.is_err());
    let a = account.expected.account_id.as_uuid();
    let mut db = admin().await;
    let exact:(bool,bool,bool,i64)=sqlx::query_as("SELECT EXISTS(SELECT 1 FROM app.space_fixture_read_revocation_debts WHERE affected_account_id=$1 AND space_id=$2 AND source_kind='membership' AND source_operation_id=$4 AND lifecycle_operation_id=$5),EXISTS(SELECT 1 FROM app.space_fixture_read_revocation_debts WHERE affected_account_id=$1 AND space_id=$3 AND source_kind='device' AND source_operation_id=$6 AND source_device_id=$7),EXISTS(SELECT 1 FROM app.account_access_ticket_entries WHERE ticket_id=$8 AND operation_kind='write'),(SELECT count(*) FROM app.space_fixture_read_revocation_debts WHERE affected_account_id=$1)").bind(a).bind(second.as_uuid()).bind(first.as_uuid()).bind(dep.membership_operation.as_uuid()).bind(dep.lifecycle_operation.as_uuid()).bind(op.as_uuid()).bind(target.device_id.as_uuid()).bind(write).fetch_one(&mut db).await.unwrap();
    assert_eq!(exact, (true, true, true, 2));
    let bytes:i64=sqlx::query_scalar("SELECT sum(egress_bytes)::bigint FROM app.space_fixture_read_progress WHERE ticket_id IN($1,$2)").bind(flying_a.as_uuid()).bind(flying_b.as_uuid()).fetch_one(&mut db).await.unwrap();
    assert_eq!(bytes, 0);
    let mut raw =
        sqlx::PgConnection::connect(super::super::url(super::super::APP_URL_VAR).as_str())
            .await
            .unwrap();
    assert!(sqlx::query("UPDATE app.space_fixture_read_revocation_debts SET reason='history_too_large' WHERE affected_account_id=$1").bind(a).execute(&mut raw).await.is_err());
    assert!(
        sqlx::query(
            "DELETE FROM app.space_fixture_read_revocation_debts WHERE affected_account_id=$1"
        )
        .bind(a)
        .execute(&mut raw)
        .await
        .is_err()
    );
    assert!(sqlx::query("INSERT INTO app.space_fixture_read_revocation_debts SELECT affected_account_id,space_id,source_kind,source_account_id,$2,source_device_id,lifecycle_operation_id,cut_epoch,cut_policy_version,cut_membership_version,cut_manifest_version,cut_state_version,recorded_at,reason FROM app.space_fixture_read_revocation_debts WHERE affected_account_id=$1 LIMIT 1").bind(a).bind(Uuid::new_v4()).execute(&mut raw).await.is_err());
    // Actual old member permit was served before leave but uncharged;
    // SQL cannot bypass the independent debt cut to release new bytes.
    assert!(sqlx::query("UPDATE app.space_fixture_read_progress SET generation=generation+1,egress_bytes=100,updated_at=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()) WHERE ticket_id=$1").bind(flying_b.as_uuid()).execute(&mut raw).await.is_err());
    let mut t = db.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_worker")
        .execute(&mut *t)
        .await
        .unwrap();
    assert!(
        sqlx::query("SELECT 1 FROM app.space_fixture_read_revocation_debts")
            .execute(&mut *t)
            .await
            .is_err()
    );
    t.rollback().await.unwrap();
    let mut t = db.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_worker")
        .execute(&mut *t)
        .await
        .unwrap();
    assert!(sqlx::query("INSERT INTO app.space_fixture_read_revocation_debts SELECT * FROM app.space_fixture_read_revocation_debts WHERE false").execute(&mut *t).await.is_err());
    t.rollback().await.unwrap();
}
fn probe() -> (
    FixtureTopologyProbe,
    tokio::sync::mpsc::Receiver<FixtureTopologyEvent>,
    tokio::sync::mpsc::Sender<()>,
) {
    let (events, seen) = tokio::sync::mpsc::channel(1);
    let (resume, go) = tokio::sync::mpsc::channel(1);
    (FixtureTopologyProbe::new(events, go), seen, resume)
}
#[tokio::test]
async fn topology_join_first_retries_and_revocation_first_cuts_accept() {
    let pg = store().await;
    for join_first in [true, false] {
        let (mut owner, space) = new_space(&pg).await;
        let target = add_secondary(&pg, &mut owner).await;
        let candidate = bound_candidate(&pg).await;
        let inv = issue(&pg, owner, space).await;
        let op = DeviceOperationId::new();
        let (probe, mut seen, resume) = probe();
        let revoke_pg = pg.clone();
        let revoke = tokio::spawn(async move {
            revoke_pg
                .revoke_fake_device_with_topology_probe(
                    owner,
                    target.device_id,
                    op,
                    device_reauth(owner, op, target.device_id, false),
                    probe,
                )
                .await
        });
        assert_eq!(seen.recv().await, Some(FixtureTopologyEvent::Discovered(1)));
        if join_first {
            pg.consume_fake_invite(candidate, inv).await.unwrap();
            confirm(&pg, owner, confirm_input(inv, candidate))
                .await
                .unwrap();
            resume.send(()).await.unwrap();
            assert_eq!(seen.recv().await, Some(FixtureTopologyEvent::Discovered(2)));
            resume.send(()).await.unwrap();
            assert_eq!(seen.recv().await, Some(FixtureTopologyEvent::Locked(2)));
            resume.send(()).await.unwrap();
        } else {
            resume.send(()).await.unwrap();
            assert_eq!(seen.recv().await, Some(FixtureTopologyEvent::Locked(1)));
            let join_pg = pg.clone();
            let mut join =
                tokio::spawn(async move { join_pg.consume_fake_invite(candidate, inv).await });
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(100), &mut join)
                    .await
                    .is_err()
            );
            resume.send(()).await.unwrap();
            assert!(join.await.unwrap().is_err());
        }
        assert_eq!(
            revoke.await.unwrap().unwrap(),
            FixtureDeviceMutation::Applied
        );
        let current: Option<Uuid> = sqlx::query_scalar(
            "SELECT current_account_id FROM app.space_memberships WHERE space_id=$1",
        )
        .bind(space.as_uuid())
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
        assert_eq!(
            current,
            join_first.then_some(candidate.expected.account_id.as_uuid())
        );
    }
}
#[tokio::test]
async fn topology_three_fresh_transactions_then_generic_denial_no_device_change() {
    let pg = store().await;
    let mut candidate = bound_candidate(&pg).await;
    let target = add_secondary(&pg, &mut candidate).await;
    let mut invitations = Vec::new();
    for _ in 0..3 {
        let (owner, space) = new_space(&pg).await;
        invitations.push(issue(&pg, owner, space).await);
    }
    let op = DeviceOperationId::new();
    let (probe, mut seen, resume) = probe();
    let revoke_pg = pg.clone();
    let revoke = tokio::spawn(async move {
        revoke_pg
            .revoke_fake_device_with_topology_probe(
                candidate,
                target.device_id,
                op,
                device_reauth(candidate, op, target.device_id, false),
                probe,
            )
            .await
    });
    for (idx, inv) in invitations.into_iter().enumerate() {
        assert_eq!(
            seen.recv().await,
            Some(FixtureTopologyEvent::Discovered((idx + 1) as u8))
        );
        pg.consume_fake_invite(candidate, inv).await.unwrap();
        resume.send(()).await.unwrap();
    }
    assert!(revoke.await.unwrap().is_err());
    assert!(seen.recv().await.is_none());
    let unchanged:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_devices WHERE account_id=$1 AND device_id=$2 AND status='active') AND NOT EXISTS(SELECT 1 FROM app.account_operation_ledger_entries WHERE account_id=$1 AND operation_id=$3)").bind(candidate.expected.account_id.as_uuid()).bind(target.device_id.as_uuid()).bind(op.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert!(unchanged);
}

// Observe an actual blocked app query in PG, not a sleep in the revocation
// implementation. The blocker already owns the row lock before we spawn.
async fn wait_for_real_app_row_lock(query_fragment: &str, blocker_pid: i32) {
    let mut observer = admin().await;
    let pattern = format!("%{query_fragment}%");
    tokio::time::timeout(std::time::Duration::from_secs(3),async {
        loop {
            let blocked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE usename='duetvault_app' AND state='active' AND wait_event_type='Lock' AND query LIKE $1 AND $2 = ANY(pg_catalog.pg_blocking_pids(pid)))").bind(&pattern).bind(blocker_pid).fetch_one(&mut observer).await.unwrap();
            if blocked {break;}
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.expect("actual app transaction must be waiting on the row lock");
}
async fn backend_pid(conn: &mut sqlx::PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_catalog.pg_backend_pid()")
        .fetch_one(conn)
        .await
        .unwrap()
}
async fn db_second(conn: &mut sqlx::PgConnection) -> i64 {
    sqlx::query_scalar("SELECT floor(extract(epoch FROM pg_catalog.clock_timestamp()))::bigint")
        .fetch_one(conn)
        .await
        .unwrap()
}

#[tokio::test]
async fn revocation_debt_after_second_space_real_lock_wait_commits_and_cuts_both() {
    let pg = store().await;
    let (account, target, owner_b, first, second) = joined_pair(&pg).await;
    let mut old_tickets = Vec::new();
    let mut source = None;
    for (space, owner) in [(first, account), (second, owner_b)] {
        let object = published(&pg, owner, space).await;
        let lease = pg.issue_fake_read_lease(account, space).await.unwrap();
        let issued = pg
            .issue_fake_read_ticket(account, space, lease.lease_id, object, 0, 100, false)
            .await
            .unwrap();
        if space == first {
            source = Some(issued.ticket_id);
        }
        let flying = ticket_and_consume(&pg, account, space, lease.lease_id, object).await;
        let permit = pg.permit_fake_read_chunk(flying, 100).await.unwrap();
        pg.serve_fake_read_permit(permit.permit).await.unwrap();
        old_tickets.push((space, issued.ticket_id, flying, permit.permit));
    }
    seed_legal_nonread_history(account, source.unwrap()).await;
    // Exact lock_spaces_for_device_revocation ordering is space_id UUID.
    // Two separately held rows give a real >3s cut-to-release delay,
    // while no individual lock wait exceeds the production 3s timeout.
    let mut sorted = [first, second];
    sorted.sort_by_key(|space| space.as_uuid());
    let mut first_blocker = admin().await;
    let mut first_held = first_blocker.begin().await.unwrap();
    let first_pid = backend_pid(&mut first_held).await;
    let mut blocker = admin().await;
    let mut held = blocker.begin().await.unwrap();
    let second_pid = backend_pid(&mut held).await;
    sqlx::query("SELECT space_id FROM app.spaces WHERE space_id=$1 FOR UPDATE")
        .bind(sorted[0].as_uuid())
        .execute(&mut *first_held)
        .await
        .unwrap();
    sqlx::query("SELECT space_id FROM app.spaces WHERE space_id=$1 FOR UPDATE")
        .bind(sorted[1].as_uuid())
        .execute(&mut *held)
        .await
        .unwrap();
    let op = DeviceOperationId::new();
    let worker = pg.clone();
    let revoke = tokio::spawn(async move {
        worker
            .revoke_fake_device(
                account,
                target.device_id,
                op,
                device_reauth(account, op, target.device_id, false),
            )
            .await
    });
    let query = "SELECT owner_account_id FROM app.spaces WHERE space_id=$1 FOR UPDATE";
    wait_for_real_app_row_lock(query, first_pid).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    first_held.commit().await.unwrap();
    wait_for_real_app_row_lock(query, second_pid).await;
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    let release_at = db_second(&mut held).await;
    held.commit().await.unwrap();
    assert_eq!(
        revoke.await.unwrap().unwrap(),
        FixtureDeviceMutation::Applied
    );
    let mut db = admin().await;
    let (count,oldest,newest):(i64,i64,i64)=sqlx::query_as("SELECT count(*),extract(epoch FROM min(recorded_at))::bigint,extract(epoch FROM max(recorded_at))::bigint FROM app.space_fixture_read_revocation_debts WHERE affected_account_id=$1 AND source_kind='device' AND source_operation_id=$2").bind(account.expected.account_id.as_uuid()).bind(op.as_uuid()).fetch_one(&mut db).await.unwrap();
    assert_eq!(count, 2);
    assert_eq!(oldest, newest);
    assert!(
        release_at - newest >= 3,
        "same authoritative cut time must precede observed release by >=3 seconds"
    );
    for (space, issued, flying, permit) in old_tickets {
        assert!(pg.issue_fake_read_challenge(account, issued).await.is_err());
        assert!(pg.permit_fake_read_chunk(flying, 1).await.is_err());
        assert!(pg.egress_fake_read_permit(permit, 100).await.is_err());
        let cut:(bool,i64)=sqlx::query_as("SELECT l.security_lock,(SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$2) FROM app.space_lifecycles l WHERE space_id=$1").bind(space.as_uuid()).bind(flying.as_uuid()).fetch_one(&mut db).await.unwrap();
        assert_eq!(cut, (true, 0));
    }
}

#[tokio::test]
async fn membership_debt_after_real_ticket_head_lock_wait_commits_and_cuts_bytes() {
    let pg = store().await;
    let (account, _target, owner_b, first, second) = joined_pair(&pg).await;
    let object = published(&pg, account, first).await;
    let lease = pg.issue_fake_read_lease(account, first).await.unwrap();
    let source = pg
        .issue_fake_read_ticket(account, first, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let object = published(&pg, owner_b, second).await;
    let lease = pg.issue_fake_read_lease(account, second).await.unwrap();
    let issued = pg
        .issue_fake_read_ticket(account, second, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let flying = ticket_and_consume(&pg, account, second, lease.lease_id, object).await;
    let permit = pg.permit_fake_read_chunk(flying, 100).await.unwrap();
    pg.serve_fake_read_permit(permit.permit).await.unwrap();
    seed_legal_nonread_history(account, source.ticket_id).await;
    let cut: (i64, i64) =
        sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
            .bind(second.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    let dep = FixtureMemberDeparture {
        space: second,
        owner: owner_b.expected.account_id,
        member: account.expected.account_id,
        membership_operation: MembershipOperationId::new(),
        lifecycle_operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(cut.0 as u32).unwrap(),
        policy_version: PolicyVersion::new(cut.1 as u64),
    };
    // Leave samples its final DB event time AFTER lock_space. Hold
    // two later heads in independently committed transactions: first
    // audit, then signed-ticket history. Each wait stays below 3s.
    let mut audit_blocker = admin().await;
    let mut audit_held = audit_blocker.begin().await.unwrap();
    let audit_pid = backend_pid(&mut audit_held).await;
    sqlx::query("SELECT space_id FROM app.space_audit_logs WHERE space_id=$1 FOR UPDATE")
        .bind(second.as_uuid())
        .execute(&mut *audit_held)
        .await
        .unwrap();
    let mut blocker = admin().await;
    let mut held = blocker.begin().await.unwrap();
    let ticket_pid = backend_pid(&mut held).await;
    sqlx::query("SELECT account_id FROM app.account_access_tickets WHERE account_id=$1 FOR UPDATE")
        .bind(account.expected.account_id.as_uuid())
        .execute(&mut *held)
        .await
        .unwrap();
    let worker = pg.clone();
    let leave =
        tokio::spawn(async move { worker.depart_fake_space_member(account, dep, None).await });
    wait_for_real_app_row_lock("FROM app.space_audit_logs WHERE space_id=$1", audit_pid).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    audit_held.commit().await.unwrap();
    wait_for_real_app_row_lock(
        "SELECT account_id FROM app.account_access_tickets WHERE account_id=$1 FOR UPDATE",
        ticket_pid,
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    let release_at = db_second(&mut held).await;
    held.commit().await.unwrap();
    leave.await.unwrap().unwrap();
    let mut db = admin().await;
    let (recorded,empty):(i64,bool)=sqlx::query_as("SELECT extract(epoch FROM d.recorded_at)::bigint,m.current_account_id IS NULL FROM app.space_fixture_read_revocation_debts d JOIN app.space_memberships m USING(space_id) WHERE d.affected_account_id=$1 AND d.space_id=$2 AND d.source_kind='membership' AND d.source_operation_id=$3 AND d.lifecycle_operation_id=$4").bind(account.expected.account_id.as_uuid()).bind(second.as_uuid()).bind(dep.membership_operation.as_uuid()).bind(dep.lifecycle_operation.as_uuid()).fetch_one(&mut db).await.unwrap();
    assert!(empty);
    assert!(release_at - recorded >= 3);
    assert!(
        pg.issue_fake_read_challenge(account, issued.ticket_id)
            .await
            .is_err()
    );
    assert!(pg.permit_fake_read_chunk(flying, 1).await.is_err());
    assert!(
        pg.egress_fake_read_permit(permit.permit, 100)
            .await
            .is_err()
    );
    let egress: i64 = sqlx::query_scalar(
        "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
    )
    .bind(flying.as_uuid())
    .fetch_one(&mut db)
    .await
    .unwrap();
    assert_eq!(egress, 0);
}
