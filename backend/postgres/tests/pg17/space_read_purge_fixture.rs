//! Real PG17 signed-ticket retention. No clock plant or shortened TTL.
use super::super::{APP_URL_VAR, admin, now, space_fixture::new_space, store, url};
use super::{published, ticket_and_consume};
use duovault_postgres::FixtureReadPresentation;
use sqlx::{Connection, PgConnection};
use std::time::Duration;
use uuid::Uuid;

async fn app() -> PgConnection {
    PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .unwrap()
}
async fn wait_until(at: i64) {
    let delay = (at - now()).max(0);
    tokio::time::sleep(Duration::from_secs(u64::try_from(delay).unwrap())).await;
}
async fn start_purge(conn: &mut PgConnection, account: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("BEGIN").execute(&mut *conn).await?;
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account)
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query("UPDATE app.account_access_tickets SET generation=generation+1,last_event_at=pg_catalog.date_trunc('second',pg_catalog.clock_timestamp()),last_mutation_kind='purge_terminal',last_mutation_operation_id=NULL,last_mutation_ticket_id=NULL,last_mutation_sequence=NULL WHERE account_id=$1").bind(account).execute(&mut *conn).await?;
    Ok(())
}
async fn counts(account: Uuid) -> (i64, i64, i64, i64, i64) {
    sqlx::query_as("SELECT (SELECT count(*) FROM app.account_access_ticket_entries WHERE account_id=$1),(SELECT count(*) FROM app.space_fixture_read_bindings WHERE account_id=$1),(SELECT count(*) FROM app.space_fixture_read_challenges c JOIN app.space_fixture_read_bindings b USING(ticket_id) WHERE b.account_id=$1),(SELECT count(*) FROM app.space_fixture_read_progress p JOIN app.space_fixture_read_bindings b USING(ticket_id) WHERE b.account_id=$1),(SELECT count(*) FROM app.account_access_ticket_refs WHERE account_id=$1)")
        .bind(account).fetch_one(&mut admin().await).await.unwrap()
}
#[tokio::test]
async fn real_terminal_parent_purge_exact_and_no_direct_child_delete_or_replay() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let account = owner.expected.account_id.as_uuid();
    let object = published(&pg, owner, space).await;
    let lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    let t = pg
        .issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let challenge = pg
        .issue_fake_read_challenge(owner, t.ticket_id)
        .await
        .unwrap();
    let presentation = FixtureReadPresentation {
        ticket: t.ticket_id,
        challenge: challenge.challenge_id,
        proof: challenge.proof,
        start: 0,
        len: 100,
    };
    pg.consume_fake_read_ticket(presentation).await.unwrap();
    let permit = pg.permit_fake_read_chunk(t.ticket_id, 100).await.unwrap();
    pg.serve_fake_read_permit(permit.permit).await.unwrap();
    pg.egress_fake_read_permit(permit.permit, 100)
        .await
        .unwrap();
    // Native app role may not remove active/in-flight sidecars, even after
    // normal consumption. No role/grant alteration in this test.
    for table in [
        "space_fixture_read_permits",
        "space_fixture_read_challenges",
        "space_fixture_read_progress",
        "space_fixture_read_bindings",
    ] {
        let res = sqlx::query(&format!("DELETE FROM app.{table} WHERE ticket_id=$1"))
            .bind(t.ticket_id.as_uuid())
            .execute(&mut app().await)
            .await;
        assert!(res.is_err(), "direct {table} deletion must deny");
    }
    pg.finish_fake_read_ticket(t.ticket_id, true).await.unwrap();
    // Completed but still before fixed expiry: 0018 head must refuse purge.
    let mut conn = app().await;
    assert!(start_purge(&mut conn, account).await.is_err());
    sqlx::query("ROLLBACK").execute(&mut conn).await.unwrap();
    let active = pg
        .issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 1, false)
        .await
        .unwrap();
    let expiry:i64=sqlx::query_scalar("SELECT extract(epoch FROM expires_at)::bigint FROM app.account_access_ticket_entries WHERE account_id=$1 AND ticket_id=$2").bind(account).bind(t.ticket_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    // Independently create actual H1 history before waiting; both accounts
    // use real expiry and the same elapsed interval.
    use super::super::space_fixture::{bound_candidate, confirm, confirm_input, issue};
    use duovault_domain::{
        ids::{LifecycleOperationId, MembershipOperationId, SensitiveOperationId},
        invite::UnixSeconds,
        lease::PolicyVersion,
        sensitive_action::{
            GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
        },
        space::Epoch,
    };
    use duovault_postgres::{FixtureMemberDeparture, fixture_departure_binding};
    let (other, shared) = new_space(&pg).await;
    let member = bound_candidate(&pg).await;
    let invite = issue(&pg, other, shared).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(&pg, other, confirm_input(invite, member))
        .await
        .unwrap();
    let shared_object = published(&pg, other, shared).await;
    let shared_lease = pg.issue_fake_read_lease(member, shared).await.unwrap();
    let graced =
        ticket_and_consume(&pg, member, shared, shared_lease.lease_id, shared_object).await;
    let p = pg.permit_fake_read_chunk(graced, 40).await.unwrap();
    pg.serve_fake_read_permit(p.permit).await.unwrap();
    pg.egress_fake_read_permit(p.permit, 40).await.unwrap();
    let dep = FixtureMemberDeparture {
        space: shared,
        owner: other.expected.account_id,
        member: member.expected.account_id,
        membership_operation: MembershipOperationId::new(),
        lifecycle_operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(1).unwrap(),
        policy_version: PolicyVersion::new(2),
    };
    let at = UnixSeconds::new(now());
    let grant = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        other.expected.account_id,
        Some(other.device_id),
        SensitiveOperationId::from_uuid(dep.membership_operation.as_uuid()).unwrap(),
        SensitiveAction::RevokeMember {
            space: shared,
            member: dep.member,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_departure_binding(other, dep, true),
        GrantSessionBinding::from_server_session(other.session_id).unwrap(),
    );
    pg.depart_fake_space_member(other, dep, Some(grant))
        .await
        .unwrap();
    // Actual graced ticket completes the remaining bytes before expiry.
    let p = pg.permit_fake_read_chunk(graced, 60).await.unwrap();
    pg.serve_fake_read_permit(p.permit).await.unwrap();
    pg.egress_fake_read_permit(p.permit, 60).await.unwrap();
    pg.finish_fake_read_ticket(graced, true).await.unwrap();
    let member_account = member.expected.account_id.as_uuid();
    let charged_before:(i64,i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.account_access_ticket_revocation_marks WHERE account_id=$1),(SELECT count(*) FROM app.account_access_ticket_mark_served WHERE account_id=$1),(SELECT count(*) FROM app.account_access_ticket_mark_charges WHERE account_id=$1),(SELECT COALESCE(sum(charge_bytes),0)::bigint FROM app.account_access_ticket_mark_charges WHERE account_id=$1)").bind(member_account).fetch_one(&mut admin().await).await.unwrap();
    assert!(
        charged_before.0 > 0
            // The current conservative adapter records no served credit.
            // Its row count (including zero) must be preserved exactly.
            && charged_before.2 > 0
            && charged_before.3 > 0
    );
    let member_expiry:i64=sqlx::query_scalar("SELECT extract(epoch FROM expires_at)::bigint FROM app.account_access_ticket_entries WHERE account_id=$1 AND ticket_id=$2").bind(member_account).bind(graced.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    wait_until(expiry.max(member_expiry) + 1).await;
    // A real eligible purge head still cannot be used to delete a child
    // directly. Its entire transaction rolls back without mutations.
    let before = counts(account).await;
    start_purge(&mut conn, account).await.unwrap();
    assert!(
        sqlx::query("DELETE FROM app.space_fixture_read_challenges WHERE ticket_id=$1")
            .bind(t.ticket_id.as_uuid())
            .execute(&mut conn)
            .await
            .is_err()
    );
    sqlx::query("ROLLBACK").execute(&mut conn).await.unwrap();
    assert_eq!(counts(account).await, before);
    // Actual old RED: unmodified 0052 FK/guard refuses this exact parent
    // deletion. The patched nested guard permits only this eligible row.
    start_purge(&mut conn, account).await.unwrap();
    assert!(sqlx::query("DELETE FROM app.account_access_ticket_entries WHERE account_id=$1 AND ticket_id=$2 AND state_kind='issued'").bind(account).bind(active.ticket_id.as_uuid()).execute(&mut conn).await.is_err());
    sqlx::query("ROLLBACK").execute(&mut conn).await.unwrap();
    start_purge(&mut conn, account).await.unwrap();
    assert_eq!(
        sqlx::query(
            "DELETE FROM app.account_access_ticket_entries WHERE account_id=$1 AND ticket_id=$2"
        )
        .bind(account)
        .bind(t.ticket_id.as_uuid())
        .execute(&mut conn)
        .await
        .unwrap()
        .rows_affected(),
        1
    );
    sqlx::query("COMMIT").execute(&mut conn).await.unwrap();
    let after = counts(account).await;
    assert_eq!(after.0, before.0 - 1);
    assert_eq!(after.1, before.1 - 1);
    assert_eq!(after.2, before.2 - 1);
    assert_eq!(after.3, before.3 - 1);
    assert_eq!(after.4, before.4);
    assert!(pg.consume_fake_read_ticket(presentation).await.is_err());
    assert!(pg.serve_fake_read_permit(permit.permit).await.is_err());
    assert!(pg.permit_fake_read_chunk(t.ticket_id, 1).await.is_err());
    let refs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.account_access_ticket_refs WHERE account_id=$1 AND ticket_id=$2",
    )
    .bind(account)
    .bind(t.ticket_id.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(refs, 1);
    let sidecars:(i64,i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.space_fixture_read_bindings WHERE ticket_id=$1),(SELECT count(*) FROM app.space_fixture_read_challenges WHERE ticket_id=$1),(SELECT count(*) FROM app.space_fixture_read_progress WHERE ticket_id=$1),(SELECT count(*) FROM app.space_fixture_read_permits WHERE ticket_id=$1)").bind(t.ticket_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(sidecars, (0, 0, 0, 0));
    assert!(
        pg.issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 1, false)
            .await
            .is_ok()
    );
    let member_before = counts(member_account).await;
    start_purge(&mut conn, member_account).await.unwrap();
    assert_eq!(
        sqlx::query(
            "DELETE FROM app.account_access_ticket_entries WHERE account_id=$1 AND ticket_id=$2"
        )
        .bind(member_account)
        .bind(graced.as_uuid())
        .execute(&mut conn)
        .await
        .unwrap()
        .rows_affected(),
        1
    );
    sqlx::query("COMMIT").execute(&mut conn).await.unwrap();
    assert_eq!(counts(member_account).await, (0, 0, 0, 0, member_before.4));
    let charged_after:(i64,i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.account_access_ticket_revocation_marks WHERE account_id=$1),(SELECT count(*) FROM app.account_access_ticket_mark_served WHERE account_id=$1),(SELECT count(*) FROM app.account_access_ticket_mark_charges WHERE account_id=$1),(SELECT COALESCE(sum(charge_bytes),0)::bigint FROM app.account_access_ticket_mark_charges WHERE account_id=$1)").bind(member_account).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(charged_after, charged_before);
    assert!(pg.permit_fake_read_chunk(graced, 1).await.is_err());
    // Worker cannot write/delete any sidecar; no grant to worker/public.
    let forbidden:bool=sqlx::query_scalar("SELECT bool_or(has_table_privilege('duetvault_worker',oid,'DELETE') OR has_table_privilege('public',oid,'DELETE')) FROM pg_class WHERE relnamespace='app'::regnamespace AND relname IN ('space_fixture_read_bindings','space_fixture_read_challenges','space_fixture_read_progress','space_fixture_read_permits')").fetch_one(&mut admin().await).await.unwrap();
    assert!(!forbidden);
}

#[tokio::test]
async fn real_over_three_hundred_issues_keep_bounded_ticket_and_sidecar_rows() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let account = owner.expected.account_id.as_uuid();
    let object = published(&pg, owner, space).await;
    let mut lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    let mut issued = 0;
    let mut previous = 0;
    let mut first = None;
    // First group allows room for preceding Work6 write-ticket issuances.
    // Subsequent groups wait a full rate window after the final issue in
    // the previous group, not synthetic/backdated rows. ~5 minutes.
    for batch in [40, 60, 60, 60, 60, 21] {
        if previous != 0 {
            wait_until(previous + 61).await;
        }
        let renew: i64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM renew_after)::bigint FROM app.leases WHERE lease_id=$1",
        )
        .bind(lease.lease_id.as_uuid())
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
        if now() >= renew {
            lease = pg
                .renew_fake_read_lease(owner, space, lease.lease_id)
                .await
                .unwrap();
        }
        for _ in 0..batch {
            let t = ticket_and_consume(&pg, owner, space, lease.lease_id, object).await;
            if first.is_none() {
                first = Some(t);
            }
            pg.finish_fake_read_ticket(t, false).await.unwrap();
            previous = now();
            issued += 1;
            let (entries, bindings, challenges, progress, _) = counts(account).await;
            assert!(entries <= 120 && bindings <= 120 && challenges <= 120 && progress <= 120);
        }
    }
    assert_eq!(issued, 301);
    let old = first.unwrap();
    assert!(pg.permit_fake_read_chunk(old, 1).await.is_err());
    let (entries, bindings, challenges, progress, _refs) = counts(account).await;
    assert!(entries <= 120 && bindings <= 120 && challenges <= 120 && progress <= 120);
    let permanent:i64=sqlx::query_scalar("SELECT count(*) FROM app.account_access_ticket_refs WHERE account_id=$1 AND ticket_id IS NOT NULL").bind(account).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(permanent, 301);
}
