//! Account source cuts are actual guarded PG heads; no accelerated unlock
//! or fake 24h policy. The signed-ticket domain's independent simulated-time
//! Account/AccountUnlock test covers a short sequence without granting a
//! real account unlock before its deadline.
use super::super::{
    admin,
    otp_effects::fixture_apply_authority,
    space_fixture::{bound_candidate, confirm, confirm_input, issue, new_space},
    store,
};
use super::{published, ticket_and_consume};
use duovault_domain::ids::EmailIdentityId;
use duovault_postgres::FixtureReadPresentation;
use sqlx::Connection;
use uuid::Uuid;

// Existing guarded closure fixture reused by owner-cut tests. No API,
// acceleration or production closure adapter.
pub(super) async fn fixture_close_account_with_history(
    conn: &mut sqlx::PgConnection,
    actor: duovault_postgres::FixtureVerifiedDevice,
    identity: Uuid,
) {
    let a = actor.expected.account_id;
    // Unlike the OTP genesis-only helper, a joined member already has
    // registry/membership ledger history. Use its exact locked next seq.
    let at: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let op = Uuid::new_v4();
    let seq: i64 = sqlx::query_scalar(
        "SELECT next_sequence FROM app.account_operation_ledgers WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a.as_uuid())
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'account_closure','confirm_closure','closed',2,to_timestamp($5))").bind(a.as_uuid()).bind(op).bind(seq).bind([3_u8;32].as_slice()).bind(at).execute(&mut *conn).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1").bind(a.as_uuid()).bind(at).execute(&mut *conn).await.unwrap();
    sqlx::query("UPDATE app.account_closures SET state_kind='closed',closure_id=$2,closed_at=to_timestamp($3),deletion_deadline=to_timestamp($3+2592000),generation=2,last_event_at=to_timestamp($3),last_operation_id=$4,last_operation_kind='confirm_closure',last_operation_device_id=$5,last_operation_method='vault_password',last_operation_contact_identity_id=$6 WHERE account_id=$1").bind(a.as_uuid()).bind(Uuid::new_v4()).bind(at).bind(op).bind(actor.device_id.as_uuid()).bind(identity).execute(&mut *conn).await.unwrap();
    sqlx::query("INSERT INTO app.account_closure_obligations(account_id,item_kind,backup_disposition,status_kind,completed_kind) VALUES($1,'backup','no_backup','completed','no_backup')").bind(a.as_uuid()).execute(&mut *conn).await.unwrap();
}

async fn account_head_cut(kind: &str) {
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
    let flying = ticket_and_consume(&pg, member, space, lease.lease_id, object).await;
    let permit = pg.permit_fake_read_chunk(flying, 40).await.unwrap();
    pg.serve_fake_read_permit(permit.permit).await.unwrap();
    let issued = pg
        .issue_fake_read_ticket(member, space, lease.lease_id, object, 0, 100, true)
        .await
        .unwrap();
    let challenge = pg
        .issue_fake_read_challenge(member, issued.ticket_id)
        .await
        .unwrap();
    let a = member.expected.account_id;
    let mut c = admin().await;
    let axes:(i64,i64)=sqlx::query_as("SELECT account_lock_epoch,account_closure_generation FROM app.space_fixture_read_bindings WHERE ticket_id=$1").bind(flying.as_uuid()).fetch_one(&mut c).await.unwrap();
    assert_eq!(axes, (0, 1));
    // Independent exact generation predicate: a current unlocked and active
    // account with mismatching snapshot is not sufficient, even if its
    // nominal ticket TTL is still open. No fake head update to unlock.
    for (epoch, generation, want) in [(0, 1, true), (1, 1, false), (0, 2, false)] {
        let mut tx = c.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        let current: bool =
            sqlx::query_scalar("SELECT app.space_fixture_read_account_current($1,$2,$3)")
                .bind(a.as_uuid())
                .bind(epoch as i64)
                .bind(generation as i64)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(current, want);
        tx.rollback().await.unwrap();
    }
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(a.as_uuid())
    .fetch_one(&mut c)
    .await
    .unwrap();
    // The existing legal account-head fixture respects the app role,
    // canonical registry lock, original operation and 0020/0015 guards.
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    if kind == "lock" {
        fixture_apply_authority(
            &mut tx,
            a,
            EmailIdentityId::from_uuid(identity).unwrap(),
            kind,
        )
        .await;
    } else {
        fixture_close_account_with_history(&mut tx, member, identity).await;
    }
    let witness:(String,String,i64,Option<i64>)=sqlx::query_as("SELECT source_kind,mark_kind,source_generation,lock_epoch FROM app.space_fixture_account_read_cuts WHERE account_id=$1").bind(a.as_uuid()).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(
        witness,
        if kind == "lock" {
            ("lock".into(), "account".into(), 2, Some(1))
        } else {
            ("closure".into(), "account".into(), 2, None)
        }
    );
    let watermark: i64 = sqlx::query_scalar(
        "SELECT cutoff_sequence FROM app.account_ticket_cut_obligations WHERE account_id=$1",
    )
    .bind(a.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let head: i64 = sqlx::query_scalar(
        "SELECT next_sequence-1 FROM app.account_access_tickets WHERE account_id=$1",
    )
    .bind(a.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(watermark, head);
    tx.commit().await.unwrap();
    let pending: bool = sqlx::query_scalar("SELECT app.account_ticket_cut_pending($1)")
        .bind(a.as_uuid())
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert!(pending);
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let prematurely=sqlx::query("INSERT INTO app.account_ticket_cut_expiry_receipts(account_id,source_kind,source_operation_id,observed_at) SELECT account_id,source_kind,source_operation_id,clock_timestamp() FROM app.account_ticket_cut_obligations WHERE account_id=$1")
        .bind(a.as_uuid()).execute(&mut *tx).await.unwrap_err();
    assert_eq!(
        prematurely
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("55000")
    );
    tx.rollback().await.unwrap();
    let still_live:bool=sqlx::query_scalar("SELECT revoked_at IS NULL AND expires_at>clock_timestamp() FROM app.account_auth_sessions WHERE session_id=$1").bind(member.session_id).fetch_one(&mut c).await.unwrap();
    assert!(
        still_live,
        "test independent account cut, not session revocation"
    );
    let before: i64 = sqlx::query_scalar(
        "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
    )
    .bind(flying.as_uuid())
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(before, 0);
    assert!(pg.egress_fake_read_permit(permit.permit, 40).await.is_err());
    assert!(pg.permit_fake_read_chunk(flying, 1).await.is_err());
    assert!(pg.issue_fake_read_lease(member, space).await.is_err());
    for prefetch in [false, true] {
        assert!(
            pg.issue_fake_read_ticket(member, space, lease.lease_id, object, 0, 1, prefetch)
                .await
                .is_err()
        );
    }
    assert!(
        pg.issue_fake_read_challenge(member, issued.ticket_id)
            .await
            .is_err()
    );
    assert!(
        pg.consume_fake_read_ticket(FixtureReadPresentation {
            ticket: issued.ticket_id,
            challenge: challenge.challenge_id,
            proof: challenge.proof,
            start: 0,
            len: 100
        })
        .await
        .is_err()
    );
    let after:(i64,i64,bool)=sqlx::query_as("SELECT (SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1),(SELECT count(*) FROM app.account_access_ticket_entries WHERE ticket_id=$2 AND state_kind='issued'),(SELECT burned_at IS NOT NULL FROM app.space_fixture_read_challenges WHERE challenge_id=$3)").bind(flying.as_uuid()).bind(issued.ticket_id.as_uuid()).bind(challenge.challenge_id).fetch_one(&mut c).await.unwrap();
    assert_eq!(after, (0, 1, true));
    // Direct app role cannot advance a served chunk after the durable source
    // transition, nor create/rewrite an artificial cut witness.
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let err=sqlx::query("UPDATE app.space_fixture_read_progress SET generation=generation+1,egress_bytes=40,updated_at=date_trunc('second',clock_timestamp()) WHERE ticket_id=$1").bind(flying.as_uuid()).execute(&mut *tx).await.unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
    tx.rollback().await.unwrap();
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let err=sqlx::query("INSERT INTO app.space_fixture_account_read_cuts(account_id,source_kind,source_operation_id,mark_kind,source_generation,lock_epoch,recorded_at) SELECT account_id,source_kind,$2,mark_kind,source_generation,lock_epoch,recorded_at FROM app.space_fixture_account_read_cuts WHERE account_id=$1").bind(a.as_uuid()).bind(Uuid::new_v4()).execute(&mut *tx).await.unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
    tx.rollback().await.unwrap();
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let err = sqlx::query("DELETE FROM app.space_fixture_account_read_cuts WHERE account_id=$1")
        .bind(a.as_uuid())
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn account_lock_cuts_issued_and_inflight_before_real_deadline() {
    account_head_cut("lock").await;
}
#[tokio::test]
async fn account_closure_cuts_issued_and_inflight_before_real_deadline() {
    account_head_cut("close").await;
}

#[tokio::test]
async fn co_online_fixture_still_denies_all_unverified_presence() {
    use super::super::space_fixture::{create_input, seed_actor};
    use duovault_domain::{
        lease::{AccessMode, CoOnlineRequirement},
        permission::MemberPermissions,
        space_config::{SpaceConfig, UnknownDevicePolicy},
    };
    let pg = store().await;
    for requirement in [
        CoOnlineRequirement::BothAppsOnline,
        CoOnlineRequirement::BothInSpace,
        CoOnlineRequirement::OwnerApprovedSession,
    ] {
        let (owner, cloud) = seed_actor(&pg).await;
        pg.bind_fake_verified_device(owner).await.unwrap();
        let mut input = create_input(cloud);
        input.config = SpaceConfig::new(
            MemberPermissions {
                can_view: true,
                can_add: false,
                can_delete_own_items: false,
                can_delete_space: false,
            },
            AccessMode::CoOnline(requirement),
            None,
            true,
            false,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        let space = input.space_id;
        pg.create_fake_space(owner, input).await.unwrap();
        assert!(pg.issue_fake_read_lease(owner, space).await.is_err());
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM app.space_fixture_view_sessions WHERE space_id=$1",
        )
        .bind(space.as_uuid())
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
        assert_eq!(n, 0);
    }
}

/// A committed source, no signed/write tickets. Before quarantine the
/// existing receipt would be eligible. The diagnostic must keep denial,
/// survive exact retry and not manufacture a receipt. The lock source
/// is the existing structural synthetic fixture, not the native adapter.
#[tokio::test]
async fn account_cut_quarantine_is_durable_and_serialized() {
    use duovault_domain::ids::AccountLockOperationId;
    use duovault_postgres::{FixtureAccountCutSource, FixtureCutAlertOutcome};
    let pg = store().await;
    let actor = bound_candidate(&pg).await;
    let account = actor.expected.account_id;
    let mut conn = admin().await;
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    fixture_apply_authority(
        &mut tx,
        account,
        EmailIdentityId::from_uuid(identity).unwrap(),
        "lock",
    )
    .await;
    tx.commit().await.unwrap();
    let source_op: Uuid = sqlx::query_scalar(
        "SELECT source_operation_id FROM app.account_ticket_cut_obligations WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let source =
        FixtureAccountCutSource::Lock(AccountLockOperationId::from_uuid(source_op).unwrap());
    assert!(
        pg.fixture_quarantine_account_cut(
            account,
            FixtureAccountCutSource::Lock(AccountLockOperationId::new())
        )
        .await
        .is_err()
    );
    for reason in ["history_too_large", "unsupported_history"] {
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        let error = sqlx::query("INSERT INTO app.account_ticket_cut_alerts(account_id,source_kind,source_operation_id,reason,disposition,observed_at) VALUES($1,'lock',$2,$3,'drain',clock_timestamp())")
            .bind(account.as_uuid()).bind(source_op).bind(reason).execute(&mut *tx).await.unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("55000")
        );
        tx.rollback().await.unwrap();
    }
    let mut blocker = conn.begin().await.unwrap();
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account.as_uuid())
    .execute(&mut *blocker)
    .await
    .unwrap();
    let first = pg.clone();
    let second = pg.clone();
    let a =
        tokio::spawn(async move { first.fixture_quarantine_account_cut(account, source).await });
    let b =
        tokio::spawn(async move { second.fixture_quarantine_account_cut(account, source).await });
    let mut observer = admin().await;
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let count: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE usename='duetvault_app' AND state='active' AND wait_event_type='Lock' AND query LIKE '%account_device_registries%FOR UPDATE%' AND cardinality(pg_blocking_pids(pid))>0")
                .fetch_one(&mut observer).await.unwrap();
            let direct: bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='duetvault_app' AND $1=ANY(pg_blocking_pids(pid)))")
                .bind(blocker_pid).fetch_one(&mut observer).await.unwrap();
            if count>=2 && direct { break }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.expect("both app transactions must actually wait for registry lock");
    blocker.commit().await.unwrap();
    let a = a.await.unwrap().unwrap();
    let b = b.await.unwrap().unwrap();
    assert!(matches!(
        (a, b),
        (
            FixtureCutAlertOutcome::Recorded,
            FixtureCutAlertOutcome::AlreadyRecorded
        ) | (
            FixtureCutAlertOutcome::AlreadyRecorded,
            FixtureCutAlertOutcome::Recorded
        )
    ));
    let before:(String,String,i64,bool,i64)=sqlx::query_as("SELECT reason,disposition,extract(epoch FROM observed_at)::bigint,app.account_ticket_cut_pending(account_id),(SELECT count(*) FROM app.account_ticket_cut_expiry_receipts r WHERE r.account_id=a.account_id) FROM app.account_ticket_cut_alerts a WHERE account_id=$1")
        .bind(account.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(
        (&before.0[..], &before.1[..], before.3, before.4),
        ("manual_review", "quarantine", true, 0)
    );
    assert!(
        pg.fixture_reconcile_account_cut_expiry(account, source)
            .await
            .is_err()
    );
    assert_eq!(
        store()
            .await
            .fixture_quarantine_account_cut(account, source)
            .await
            .unwrap(),
        FixtureCutAlertOutcome::AlreadyRecorded
    );
    let after:(String,String,i64,bool,i64)=sqlx::query_as("SELECT reason,disposition,extract(epoch FROM observed_at)::bigint,app.account_ticket_cut_pending(account_id),(SELECT count(*) FROM app.account_ticket_cut_expiry_receipts r WHERE r.account_id=a.account_id) FROM app.account_ticket_cut_alerts a WHERE account_id=$1")
        .bind(account.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(before, after);
}

#[tokio::test]
async fn account_cut_known_history_diagnostic_survives_later_quarantine() {
    use duovault_domain::ids::AccountLockOperationId;
    use duovault_postgres::{FixtureAccountCutSource, FixtureCutAlertOutcome};
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let object = published(&pg, owner, space).await;
    let lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    let read = pg
        .issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let nonread = super::revocation::seed_legal_nonread_history(owner, read.ticket_id).await;
    let account = owner.expected.account_id;
    let mut conn = admin().await;
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    fixture_apply_authority(
        &mut tx,
        account,
        EmailIdentityId::from_uuid(identity).unwrap(),
        "lock",
    )
    .await;
    let op: Uuid = sqlx::query_scalar(
        "SELECT source_operation_id FROM app.account_ticket_cut_obligations WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO app.account_ticket_cut_alerts(account_id,source_kind,source_operation_id,reason,disposition,observed_at) VALUES($1,'lock',$2,'unsupported_history','drain',clock_timestamp())")
        .bind(account.as_uuid()).bind(op).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let source = FixtureAccountCutSource::Lock(AccountLockOperationId::from_uuid(op).unwrap());
    assert_eq!(
        pg.fixture_quarantine_account_cut(account, source)
            .await
            .unwrap(),
        FixtureCutAlertOutcome::Recorded
    );
    let alerts:Vec<(String,String)>=sqlx::query_as("SELECT reason,disposition FROM app.account_ticket_cut_alerts WHERE account_id=$1 ORDER BY disposition").bind(account.as_uuid()).fetch_all(&mut conn).await.unwrap();
    assert_eq!(
        alerts,
        vec![
            ("unsupported_history".into(), "drain".into()),
            ("manual_review".into(), "quarantine".into())
        ]
    );
    let state:(bool,String,i64)=sqlx::query_as("SELECT app.account_ticket_cut_pending($1),(SELECT state_kind FROM app.account_access_ticket_entries WHERE ticket_id=$2),(SELECT count(*) FROM app.account_ticket_cut_expiry_receipts WHERE account_id=$1)")
        .bind(account.as_uuid()).bind(nonread).fetch_one(&mut conn).await.unwrap();
    assert_eq!(state, (true, "issued".into(), 0));
}

fn lock_reauth(
    actor: duovault_postgres::FixtureVerifiedDevice,
    intent: duovault_postgres::FixtureAccountLockIntent,
) -> duovault_domain::sensitive_action::VerifiedReauthentication {
    use duovault_domain::{
        ids::SensitiveOperationId,
        invite::UnixSeconds,
        sensitive_action::{
            GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
        },
    };
    let at = UnixSeconds::new(super::super::now());
    VerifiedReauthentication::from_server_verification_with_binding_and_session(
        actor.expected.account_id,
        Some(actor.device_id),
        SensitiveOperationId::from_uuid(intent.operation_id.as_uuid()).unwrap(),
        SensitiveAction::LockAccount,
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        duovault_postgres::fixture_lock_grant_binding(actor, intent),
        GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
    )
}
fn new_lock_intent() -> duovault_postgres::FixtureAccountLockIntent {
    use duovault_domain::{
        account_lock::AccountLockReason,
        ids::{AccountLockId, AccountLockOperationId},
    };
    duovault_postgres::FixtureAccountLockIntent {
        operation_id: AccountLockOperationId::new(),
        lock_id: AccountLockId::new(),
        reason: AccountLockReason::Precautionary,
        expected_generation: 1,
        expected_epoch: 0,
    }
}

async fn pending_for_lock(
    pg: &duovault_postgres::PgStore,
    actor: &mut duovault_postgres::FixtureVerifiedDevice,
) -> Uuid {
    use super::super::{now, otp_write::random_tag};
    use duovault_domain::{
        device_registry::{PendingDeviceBinding, VerifiedPendingDeviceRequestAssertion},
        ids::{DeviceId, OtpChallengeId, OtpVerificationAttemptId, PendingDeviceEnrollmentId},
        invite::UnixSeconds,
        otp_passkey_defence::{
            AccountOtpDefence, OtpPurpose, OtpRecordOutcome, OtpVerificationOutcome,
        },
        sensitive_action::GrantSessionBinding,
    };
    let a = actor.expected.account_id;
    let email: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(a.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    let at = UnixSeconds::new(now());
    let identity = EmailIdentityId::from_uuid(email).unwrap();
    let mut otp = AccountOtpDefence::genesis(a, at);
    let challenge = OtpChallengeId::new();
    let attempt = OtpVerificationAttemptId::new();
    assert!(matches!(
        otp.issue(challenge, OtpPurpose::SignIn, identity, at),
        duovault_domain::otp_passkey_defence::OtpIssueOutcome::Issued { .. }
    ));
    assert!(matches!(
        otp.begin_verification(challenge, attempt, OtpPurpose::SignIn, identity, at),
        duovault_domain::otp_passkey_defence::OtpBeginOutcome::Admitted { .. }
    ));
    let OtpRecordOutcome::Verified { assertion, .. } =
        otp.record_outcome(challenge, attempt, OtpVerificationOutcome::CodeMatched, at)
    else {
        panic!("fixture OTP")
    };
    let mut tx = pg.begin().await.unwrap();
    let session = tx
        .create_otp_session(assertion, random_tag(), 1)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let at = UnixSeconds::new(now());
    let pending = PendingDeviceEnrollmentId::new();
    let proof = VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
        a,
        pending,
        DeviceId::new(),
        PendingDeviceBinding {
            fingerprint_digest: random_tag(),
            platform_digest: random_tag(),
            digest_version: 1,
        },
        at,
        UnixSeconds::new(at.get() + 60),
        GrantSessionBinding::from_server_session(session.session_id()).unwrap(),
    );
    assert_eq!(
        pg.begin_fake_device_pending(actor.expected, session.session_id(), proof)
            .await
            .unwrap(),
        duovault_postgres::FixturePendingResult::Created
    );
    actor.expected.generation += 1;
    pending.as_uuid()
}

async fn lock_effect_snapshot(a: Uuid) -> String {
    sqlx::query_scalar("SELECT md5(jsonb_build_array((SELECT to_jsonb(l) FROM app.account_locks l WHERE account_id=$1),(SELECT to_jsonb(d) FROM app.account_device_registries d WHERE account_id=$1),(SELECT to_jsonb(e) FROM app.account_email_changes e WHERE account_id=$1),(SELECT to_jsonb(h) FROM app.account_audit_logs h WHERE account_id=$1),(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM app.account_auth_sessions s WHERE account_id=$1),(SELECT count(*) FROM app.account_lock_operations WHERE account_id=$1),(SELECT count(*) FROM app.notification_deliveries WHERE recipient_account_id=$1),(SELECT count(*) FROM app.account_ticket_cut_obligations WHERE account_id=$1),(SELECT count(*) FROM app.account_access_ticket_revocation_marks WHERE account_id=$1),(SELECT count(*) FROM app.account_ticket_cut_alerts WHERE account_id=$1),(SELECT count(*) FROM app.account_audit_log_entries WHERE account_id=$1))::text)")
        .bind(a).fetch_one(&mut admin().await).await.unwrap()
}

#[tokio::test]
async fn native_account_lock_all_effects_exact_retry_and_pending_source() {
    use duovault_postgres::FixtureAccountLockOutcome;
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
    let ticket = ticket_and_consume(&pg, member, space, lease.lease_id, object).await;
    let permit = pg.permit_fake_read_chunk(ticket, 40).await.unwrap();
    pg.serve_fake_read_permit(permit.permit).await.unwrap();
    let mut actor = member;
    let pending = pending_for_lock(&pg, &mut actor).await;
    let intent = new_lock_intent();
    assert_eq!(
        pg.fixture_lock_account(actor, intent, lock_reauth(actor, intent))
            .await
            .unwrap(),
        FixtureAccountLockOutcome::Marked
    );
    let a = actor.expected.account_id.as_uuid();
    let op = intent.operation_id.as_uuid();
    let mut c = admin().await;
    let effects:(bool,bool,bool,bool,bool,bool)=sqlx::query_as("SELECT (SELECT state_kind='locked' AND lock_epoch=1 AND generation=2 AND last_operation_id=$2 FROM app.account_locks WHERE account_id=$1),(SELECT count(*)=1 FROM app.account_lock_operations WHERE account_id=$1 AND operation_id=$2 AND operation_kind='locked'),(SELECT count(*)=1 FROM app.account_audit_log_entries WHERE account_id=$1 AND source_kind='account_lock' AND source_operation_id=$2 AND kind='account_locked'),(SELECT count(*)=2 FROM app.notification_deliveries WHERE recipient_account_id=$1 AND source_kind='account_lock' AND source_operation_id=$2 AND kind_account_lock_phase='locked'),(SELECT count(*)=0 FROM app.account_auth_sessions WHERE account_id=$1 AND revoked_at IS NULL),(SELECT pending_id=$3 AND pending_status='cancelled' AND pending_cancelled_by_device_id IS NULL AND pending_cancelled_by_account_lock_operation_id=$2 FROM app.account_device_registries WHERE account_id=$1)")
        .bind(a).bind(op).bind(pending).fetch_one(&mut c).await.unwrap();
    assert_eq!(effects, (true, true, true, true, true, true));
    let marked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_access_ticket_revocation_marks WHERE account_id=$1 AND account_cut_source_operation_id=$2 AND scope_kind='account')").bind(a).bind(op).fetch_one(&mut c).await.unwrap();
    assert!(marked);
    assert!(pg.egress_fake_read_permit(permit.permit, 40).await.is_err());
    let before = lock_effect_snapshot(a).await;
    assert_eq!(
        pg.fixture_lock_account(actor, intent, lock_reauth(actor, intent))
            .await
            .unwrap(),
        FixtureAccountLockOutcome::AlreadyApplied
    );
    assert_eq!(lock_effect_snapshot(a).await, before);
    let changed = duovault_postgres::FixtureAccountLockIntent {
        lock_id: duovault_domain::ids::AccountLockId::new(),
        ..intent
    };
    assert!(
        pg.fixture_lock_account(actor, changed, lock_reauth(actor, changed))
            .await
            .is_err()
    );
    assert_eq!(lock_effect_snapshot(a).await, before);
}

#[tokio::test]
async fn native_account_lock_rolls_back_all_mandatory_effect_failure_boundaries() {
    use duovault_postgres::{FixtureAccountLockOutcome, FixtureLockRollbackProbe};
    let pg = store().await;
    let mut actor = bound_candidate(&pg).await;
    pending_for_lock(&pg, &mut actor).await;
    let a = actor.expected.account_id.as_uuid();
    let before = lock_effect_snapshot(a).await;
    let intent = new_lock_intent();
    for probe in [
        FixtureLockRollbackProbe::AfterAudit,
        FixtureLockRollbackProbe::AfterNotification,
        FixtureLockRollbackProbe::AfterPending,
    ] {
        assert!(
            pg.fixture_lock_account_rollback_probe(
                actor,
                intent,
                lock_reauth(actor, intent),
                probe
            )
            .await
            .is_err()
        );
        assert_eq!(lock_effect_snapshot(a).await, before);
    }
    assert_eq!(
        pg.fixture_lock_account(actor, intent, lock_reauth(actor, intent))
            .await
            .unwrap(),
        FixtureAccountLockOutcome::Marked
    );

    // Genuine audit-cap refusal, no schema or role alteration.
    let (other, _) = super::super::space_fixture::seed_actor_with_audit(&pg, 1).await;
    pg.bind_fake_verified_device(other).await.unwrap();
    let a = other.expected.account_id.as_uuid();
    let before = lock_effect_snapshot(a).await;
    let intent = new_lock_intent();
    assert!(
        pg.fixture_lock_account(other, intent, lock_reauth(other, intent))
            .await
            .is_err()
    );
    assert_eq!(lock_effect_snapshot(a).await, before);
}

#[tokio::test]
async fn native_account_lock_typed_debt_and_email_freeze_are_atomic() {
    use duovault_postgres::FixtureAccountLockOutcome;
    let pg = store().await;
    let (mut owner, space) = new_space(&pg).await;
    let secondary = super::super::space_fixture::add_secondary(&pg, &mut owner).await;
    let object = published(&pg, owner, space).await;
    let lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    let read = pg
        .issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let nonread = super::revocation::seed_legal_nonread_history(owner, read.ticket_id).await;
    let a = owner.expected.account_id.as_uuid();
    let mut c = admin().await;
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(a)
    .fetch_one(&mut c)
    .await
    .unwrap();
    // Existing, legal fixture transition into a pending email change on the
    // primary. The other trusted device may lock; the initiator may not.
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
    let seq: i64 = sqlx::query_scalar(
        "SELECT next_sequence FROM app.account_operation_ledgers WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let at: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let op = Uuid::new_v4();
    let next = Uuid::new_v4();
    let change = Uuid::new_v4();
    sqlx::query("INSERT INTO app.email_identities(identity_id,lookup_tag,tag_key_version,created_at) VALUES($1,$2,1,to_timestamp($3))").bind(next).bind(super::super::otp_write::random_tag().as_slice()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'account_email_change','initiate_without_old_email_access','pending_initiated',2,to_timestamp($5))").bind(a).bind(op).bind(seq).bind([3_u8;32].as_slice()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1").bind(a).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_email_changes SET state_kind='pending_safety_wait',generation=2,last_event_at=to_timestamp($2),pending_change_id=$3,pending_to_identity_id=$4,pending_effective_at=to_timestamp($2+259200),pending_safety_wait_secs=259200,pending_initiated_by_device_id=$5,pending_initiation_method='vault_password',last_operation_id=$6,last_operation_kind='initiate_without_old_email_access',last_operation_outcome='pending_initiated',last_operation_recorded_at=to_timestamp($2),last_operation_device_id=$5,last_operation_method='vault_password',last_operation_change_id=$3,last_operation_from_identity_id=$7,last_operation_to_identity_id=$4 WHERE account_id=$1").bind(a).bind(at).bind(change).bind(next).bind(owner.device_id.as_uuid()).bind(op).bind(identity).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let email_before: String = sqlx::query_scalar(
        "SELECT md5(to_jsonb(e)::text) FROM app.account_email_changes e WHERE account_id=$1",
    )
    .bind(a)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let snapshot = lock_effect_snapshot(a).await;
    let intent = new_lock_intent();
    assert!(
        pg.fixture_lock_account(owner, intent, lock_reauth(owner, intent))
            .await
            .is_err()
    );
    assert_eq!(lock_effect_snapshot(a).await, snapshot);
    let intent = new_lock_intent();
    assert_eq!(
        pg.fixture_lock_account(secondary, intent, lock_reauth(secondary, intent))
            .await
            .unwrap(),
        FixtureAccountLockOutcome::Deferred
    );
    let op = intent.operation_id.as_uuid();
    let got:(bool,bool,bool,bool,bool,String)=sqlx::query_as("SELECT (SELECT state_kind='locked' FROM app.account_locks WHERE account_id=$1),(SELECT count(*)=3 FROM app.notification_deliveries WHERE recipient_account_id=$1 AND source_kind='account_lock' AND source_operation_id=$2),(SELECT count(*)=0 FROM app.account_auth_sessions WHERE account_id=$1 AND revoked_at IS NULL),(SELECT count(*)=1 FROM app.account_ticket_cut_alerts WHERE account_id=$1 AND source_operation_id=$2 AND reason='unsupported_history' AND disposition='drain'),app.account_ticket_cut_pending($1),(SELECT state_kind FROM app.account_access_ticket_entries WHERE ticket_id=$3)")
        .bind(a).bind(op).bind(nonread).fetch_one(&mut c).await.unwrap();
    assert_eq!(got, (true, true, true, true, true, "issued".into()));
    let email_after: String = sqlx::query_scalar(
        "SELECT md5(to_jsonb(e)::text) FROM app.account_email_changes e WHERE account_id=$1",
    )
    .bind(a)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(email_before, email_after);
}

#[tokio::test]
async fn native_account_lock_exact_replay_two_real_waiters_and_forged_pending_source() {
    use duovault_postgres::FixtureAccountLockOutcome as O;
    let pg = store().await;
    let mut actor = bound_candidate(&pg).await;
    let pending = pending_for_lock(&pg, &mut actor).await;
    let a = actor.expected.account_id.as_uuid();
    let mut c = admin().await;
    let before = lock_effect_snapshot(a).await;
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let result=sqlx::query("UPDATE app.account_device_registries SET generation=generation+1,last_event_at=date_trunc('second',clock_timestamp()),pending_status='cancelled',pending_terminal_at=date_trunc('second',clock_timestamp()),pending_cancelled_by_account_lock_operation_id=$2 WHERE account_id=$1 AND pending_id=$3").bind(a).bind(Uuid::new_v4()).bind(pending).execute(&mut *tx).await.unwrap_err();
    assert_eq!(
        result.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
    tx.rollback().await.unwrap();
    assert_eq!(lock_effect_snapshot(a).await, before);
    let mut blocker = c.begin().await.unwrap();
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
    let intent = new_lock_intent();
    let first = pg.clone();
    let second = pg.clone();
    let one = tokio::spawn(async move {
        first
            .fixture_lock_account(actor, intent, lock_reauth(actor, intent))
            .await
    });
    let two = tokio::spawn(async move {
        second
            .fixture_lock_account(actor, intent, lock_reauth(actor, intent))
            .await
    });
    let mut observer = admin().await;
    tokio::time::timeout(std::time::Duration::from_secs(3),async {
        loop {
            let blockers:i64=sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE usename='duetvault_app' AND state='active' AND wait_event_type='Lock' AND query LIKE '%account_device_registries%FOR UPDATE%' AND cardinality(pg_blocking_pids(pid))>0").fetch_one(&mut observer).await.unwrap();
            let direct:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='duetvault_app' AND $1=ANY(pg_blocking_pids(pid)))").bind(pid).fetch_one(&mut observer).await.unwrap();
            if blockers>=2 && direct {break;}
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.expect("both native lock operations actually wait");
    blocker.commit().await.unwrap();
    let one = one.await.unwrap().unwrap();
    let two = two.await.unwrap().unwrap();
    assert!(matches!(
        (one, two),
        (O::Marked, O::AlreadyApplied) | (O::AlreadyApplied, O::Marked)
    ));
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM app.account_lock_operations WHERE account_id=$1")
            .bind(a)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn account_cut_worker_drains_actual_due_signed_rows_after_restart() {
    use duovault_postgres::{
        FixtureAccountCutDrain as D, FixtureAccountCutSource, FixtureAccountLockOutcome,
    };
    let pg = store().await;
    let (actor, space) = new_space(&pg).await;
    let object = published(&pg, actor, space).await;
    let lease = pg.issue_fake_read_lease(actor, space).await.unwrap();
    let read = pg
        .issue_fake_read_ticket(actor, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let nonread = super::revocation::seed_legal_nonread_history(actor, read.ticket_id).await;
    let intent = new_lock_intent();
    assert_eq!(
        pg.fixture_lock_account(actor, intent, lock_reauth(actor, intent))
            .await
            .unwrap(),
        FixtureAccountLockOutcome::Deferred
    );
    let a = actor.expected.account_id;
    let source = FixtureAccountCutSource::Lock(intent.operation_id);
    assert!(matches!(
        pg.fixture_drain_account_cut(a, source).await.unwrap(),
        D::Waiting { .. }
    ));
    let mut c = admin().await;
    let cutoff:i64=sqlx::query_scalar("SELECT cutoff_sequence FROM app.account_ticket_cut_obligations WHERE account_id=$1 AND source_operation_id=$2").bind(a.as_uuid()).bind(intent.operation_id.as_uuid()).fetch_one(&mut c).await.unwrap();
    // Pending batch cannot be invented before real expiry, even if caller
    // supplies a fake future clock and arbitrary IDs.
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let bad=sqlx::query("INSERT INTO app.account_ticket_cut_drain_batches(account_id,resulting_generation,source_kind,source_operation_id,observed_at,ticket_ids) SELECT account_id,generation+1,'lock',$2,clock_timestamp()+interval '120 seconds',ARRAY[$3] FROM app.account_access_tickets WHERE account_id=$1")
       .bind(a.as_uuid()).bind(intent.operation_id.as_uuid()).bind(nonread).execute(&mut *tx).await.unwrap_err();
    assert_eq!(
        bad.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
    tx.rollback().await.unwrap();
    sqlx::query("SELECT pg_sleep(greatest(0,extract(epoch FROM max(greatest(expires_at,issued_at+interval '60 seconds'))-clock_timestamp()))+.1) FROM app.account_access_ticket_entries WHERE account_id=$1").bind(a.as_uuid()).execute(&mut c).await.unwrap();
    assert_eq!(
        pg.fixture_drain_account_cut(a, source).await.unwrap(),
        D::Progress {
            signed: 2,
            write: 0
        }
    );
    let pg = store().await; // fresh connection/pool, no cursor state
    assert_eq!(
        pg.fixture_drain_account_cut(a, source).await.unwrap(),
        D::Settled
    );
    assert_eq!(
        pg.fixture_drain_account_cut(a, source).await.unwrap(),
        D::AlreadySettled
    );
    let exact:(i64,i64,i64,i64,bool)=sqlx::query_as("SELECT (SELECT count(*) FROM app.account_ticket_cut_drain_batches WHERE account_id=$1),(SELECT count(*) FROM app.account_access_ticket_entries WHERE account_id=$1 AND state_kind='expired'),(SELECT cutoff_sequence FROM app.account_ticket_cut_obligations WHERE account_id=$1 AND source_operation_id=$2),(SELECT count(*) FROM app.account_access_ticket_revocation_marks WHERE account_id=$1),app.account_ticket_cut_pending($1)").bind(a.as_uuid()).bind(intent.operation_id.as_uuid()).fetch_one(&mut c).await.unwrap();
    assert_eq!(exact, (1, 2, cutoff, 0, false));
}

/// Create a genuinely legal short-TTL historical signed ledger. The app's
/// normal read fixture uses CTO max TTL; the SQL domain schema intentionally
/// accepts lower policy bounds. No clock plant, disabled guard, or fake
/// unlock. Older expired-but-unobserved rows can legally accumulate.
#[tokio::test]
async fn account_cut_worker_signed_batch_64_then_1_actual_history() {
    use duovault_postgres::{
        FixtureAccountCutDrain as D, FixtureAccountCutSource, FixtureAccountLockOutcome,
    };
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let actor = bound_candidate(&pg).await;
    let invitation = issue(&pg, owner, space).await;
    pg.consume_fake_invite(actor, invitation).await.unwrap();
    confirm(&pg, owner, confirm_input(invitation, actor))
        .await
        .unwrap();
    let object = published(&pg, owner, space).await;
    let owner_lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    let template = pg
        .issue_fake_read_ticket(owner, space, owner_lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let lease = pg.issue_fake_read_lease(actor, space).await.unwrap();
    let a = actor.expected.account_id.as_uuid();
    let mut c = admin().await;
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
    sqlx::query("INSERT INTO app.account_access_tickets(account_id,generation,next_sequence,created_at,last_event_at,policy_ttl_secs,policy_max_range_bytes,policy_max_outstanding_per_device_space,policy_max_outstanding_per_account,policy_max_issued_per_minute,policy_post_revocation_max_bytes_per_device_space,policy_post_revocation_max_bytes_per_account) SELECT $1,1,1,at,at,1,67108864,4,20,60,268435456,1342177280 FROM (SELECT date_trunc('second',clock_timestamp()) AS at) q").bind(a).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    for _ in 0..65 {
        // Respect both actual policy caps. Only sleep until a genuine
        // eligible boundary, never supply an old timestamp.
        let wait:Option<f64>=sqlx::query_scalar("WITH live AS (SELECT min(expires_at) AS first_end,count(*) AS n FROM app.account_access_ticket_entries WHERE account_id=$1 AND state_kind='issued' AND expires_at>date_trunc('second',clock_timestamp())), recent AS (SELECT min(issued_at)+interval '60 seconds' AS first_end,count(*) AS n FROM app.account_access_ticket_entries WHERE account_id=$1 AND issued_at>date_trunc('second',clock_timestamp())-interval '60 seconds') SELECT CASE WHEN live.n>=4 OR recent.n>=60 THEN greatest(0,extract(epoch FROM greatest(CASE WHEN live.n>=4 THEN live.first_end END,CASE WHEN recent.n>=60 THEN recent.first_end END)-clock_timestamp()))::float8 END FROM live,recent").bind(a).fetch_one(&mut c).await.unwrap();
        if let Some(wait) = wait {
            tokio::time::sleep(std::time::Duration::from_secs_f64(wait + 0.05)).await;
        }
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
        let (seq,at):(i64,i64)=sqlx::query_as("SELECT next_sequence,floor(extract(epoch FROM clock_timestamp()))::bigint FROM app.account_access_tickets WHERE account_id=$1 FOR UPDATE").bind(a).fetch_one(&mut *tx).await.unwrap();
        let ticket = Uuid::new_v4();
        let op = Uuid::new_v4();
        sqlx::query("UPDATE app.account_access_tickets SET generation=generation+1,next_sequence=next_sequence+1,last_event_at=to_timestamp($2),last_mutation_kind='issue',last_mutation_operation_id=$3,last_mutation_ticket_id=$4,last_mutation_sequence=$5 WHERE account_id=$1 AND next_sequence=$5").bind(a).bind(at).bind(op).bind(ticket).bind(seq).execute(&mut *tx).await.unwrap();
        let rows=sqlx::query("INSERT INTO app.account_access_ticket_entries(account_id,sequence,ticket_id,device_id,lease_id,space_id,item_id,object_kind,object_version,ciphertext_digest,object_ciphertext_size,operation_kind,purpose_kind,range_start,range_len,audience_digest,fence_epoch,fence_policy_version,fence_membership_version,fence_manifest_version,fence_state_version,issued_at,expires_at,state_kind,issue_operation_id) SELECT $1,$2,$3,$4,$5,space_id,item_id,object_kind,object_version,ciphertext_digest,object_ciphertext_size,'write','interactive',range_start,range_len,audience_digest,fence_epoch,fence_policy_version,fence_membership_version,fence_manifest_version,fence_state_version,to_timestamp($6::bigint),to_timestamp($6::bigint+1),'issued',$7 FROM app.account_access_ticket_entries WHERE ticket_id=$8").bind(a).bind(seq).bind(ticket).bind(actor.device_id.as_uuid()).bind(lease.lease_id.as_uuid()).bind(at).bind(op).bind(template.ticket_id.as_uuid()).execute(&mut *tx).await.unwrap().rows_affected();
        assert_eq!(rows, 1);
        sqlx::query(
            "INSERT INTO app.account_access_ticket_refs(account_id,ticket_id) VALUES($1,$2)",
        )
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
    }
    // Lock freezes actual old cutoff; historic non-read policy is diagnosed
    // by the synchronous mark path, not treated as a successful mark.
    let intent = new_lock_intent();
    assert_eq!(
        pg.fixture_lock_account(actor, intent, lock_reauth(actor, intent))
            .await
            .unwrap(),
        FixtureAccountLockOutcome::Deferred
    );
    let source = FixtureAccountCutSource::Lock(intent.operation_id);
    sqlx::query("SELECT pg_sleep(greatest(0,extract(epoch FROM max(expires_at)-clock_timestamp()))+.1) FROM app.account_access_ticket_entries WHERE account_id=$1").bind(a).execute(&mut c).await.unwrap();
    // Both the ordinary global observation and the new typed batch
    // reject a partial mutation. Nothing commits if even one selected
    // row is omitted, and no unselected row may be changed.
    for typed in [false, true] {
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
        let (generation,at):(i64,i64)=sqlx::query_as("SELECT generation+1,floor(extract(epoch FROM clock_timestamp()))::bigint FROM app.account_access_tickets WHERE account_id=$1 FOR UPDATE").bind(a).fetch_one(&mut *tx).await.unwrap();
        let (at, ticket, kind) = if typed {
            let (batch_at,ids):(i64,Vec<Uuid>)=sqlx::query_as("INSERT INTO app.account_ticket_cut_drain_batches(account_id,resulting_generation,source_kind,source_operation_id,observed_at,ticket_ids) VALUES($1,$2,'lock',$3,clock_timestamp(),ARRAY[]::uuid[]) RETURNING extract(epoch FROM observed_at)::bigint,ticket_ids").bind(a).bind(generation).bind(intent.operation_id.as_uuid()).fetch_one(&mut *tx).await.unwrap();
            assert_eq!(ids.len(), 64);
            (batch_at, ids[0], "observe_cut_batch")
        } else {
            let ticket:Uuid=sqlx::query_scalar("SELECT ticket_id FROM app.account_access_ticket_entries WHERE account_id=$1 ORDER BY sequence LIMIT 1").bind(a).fetch_one(&mut *tx).await.unwrap();
            (at, ticket, "observe_time")
        };
        sqlx::query("UPDATE app.account_access_tickets SET generation=$2,last_event_at=to_timestamp($3),last_mutation_kind=$4,last_mutation_operation_id=NULL,last_mutation_ticket_id=NULL,last_mutation_sequence=NULL WHERE account_id=$1").bind(a).bind(generation).bind(at).bind(kind).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE app.account_access_ticket_entries SET state_kind='expired',state_at=to_timestamp($2) WHERE ticket_id=$1").bind(ticket).bind(at).execute(&mut *tx).await.unwrap();
        let error = tx.commit().await.unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("55000")
        );
        let unchanged:i64=sqlx::query_scalar("SELECT count(*) FROM app.account_access_ticket_entries WHERE account_id=$1 AND state_kind='issued'").bind(a).fetch_one(&mut c).await.unwrap();
        assert_eq!(unchanged, 65);
    }
    assert_eq!(
        pg.fixture_drain_account_cut(actor.expected.account_id, source)
            .await
            .unwrap(),
        D::Progress {
            signed: 64,
            write: 0
        }
    );
    let pg = store().await;
    assert_eq!(
        pg.fixture_drain_account_cut(actor.expected.account_id, source)
            .await
            .unwrap(),
        D::Progress {
            signed: 1,
            write: 0
        }
    );
    let progress:Vec<i32>=sqlx::query_scalar("SELECT cardinality(ticket_ids) FROM app.account_ticket_cut_drain_batches WHERE account_id=$1 ORDER BY resulting_generation").bind(a).fetch_all(&mut c).await.unwrap();
    assert_eq!(progress, vec![64, 1]);
    assert!(matches!(
        pg.fixture_drain_account_cut(actor.expected.account_id, source)
            .await
            .unwrap(),
        D::Waiting { .. }
    ));
    let count:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.account_access_ticket_entries WHERE account_id=$1 AND state_kind='expired'),(SELECT cutoff_sequence FROM app.account_ticket_cut_obligations WHERE account_id=$1),(SELECT count(*) FROM app.account_access_ticket_entries WHERE ticket_id=$2 AND state_kind='issued')").bind(a).bind(template.ticket_id.as_uuid()).fetch_one(&mut c).await.unwrap();
    assert_eq!(count, (65, 65, 1));
}

#[tokio::test]
async fn account_cut_worker_skips_quarantine_and_serializes_native_source() {
    use duovault_postgres::{
        FixtureAccountCutDrain as D, FixtureAccountCutSource, FixtureAccountLockOutcome,
    };
    let pg = store().await;
    let first = bound_candidate(&pg).await;
    let first_intent = new_lock_intent();
    let first_source = FixtureAccountCutSource::Lock(first_intent.operation_id);
    assert_eq!(
        pg.fixture_lock_account(first, first_intent, lock_reauth(first, first_intent))
            .await
            .unwrap(),
        FixtureAccountLockOutcome::Marked
    );
    pg.fixture_quarantine_account_cut(first.expected.account_id, first_source)
        .await
        .unwrap();
    assert_eq!(
        pg.fixture_drain_account_cut(first.expected.account_id, first_source)
            .await
            .unwrap(),
        D::Quarantined
    );
    let second = bound_candidate(&pg).await;
    let second_intent = new_lock_intent();
    let second_source = FixtureAccountCutSource::Lock(second_intent.operation_id);
    let a = second.expected.account_id;
    let mut c = admin().await;
    let mut blocker = c.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a.as_uuid())
    .execute(&mut *blocker)
    .await
    .unwrap();
    let actor = pg.clone();
    let lock = tokio::spawn(async move {
        actor
            .fixture_lock_account(second, second_intent, lock_reauth(second, second_intent))
            .await
    });
    let mut observer = admin().await;
    tokio::time::timeout(std::time::Duration::from_secs(3),async{
        loop{
            let direct:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='duetvault_app' AND $1=ANY(pg_blocking_pids(pid)))").bind(pid).fetch_one(&mut observer).await.unwrap();
            if direct {break;}tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.expect("native lock queued first");
    let worker = pg.clone();
    let drain =
        tokio::spawn(async move { worker.fixture_drain_account_cut(a, second_source).await });
    tokio::time::timeout(std::time::Duration::from_secs(3),async{
        loop {
            let waiters:i64=sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE usename='duetvault_app' AND state='active' AND wait_event_type='Lock' AND query LIKE '%account_device_registries%FOR UPDATE%' AND cardinality(pg_blocking_pids(pid))>0").fetch_one(&mut observer).await.unwrap();
            if waiters>=2{break;}tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.expect("both native lock and worker actually block");
    blocker.commit().await.unwrap();
    assert_eq!(
        lock.await.unwrap().unwrap(),
        FixtureAccountLockOutcome::Marked
    );
    assert_eq!(drain.await.unwrap().unwrap(), D::Settled);
    let third = bound_candidate(&pg).await;
    let intent = new_lock_intent();
    assert_eq!(
        pg.fixture_lock_account(third, intent, lock_reauth(third, intent))
            .await
            .unwrap(),
        FixtureAccountLockOutcome::Marked
    );
    // The scheduler may find other legitimate sources in the shared PG
    // container first; each outcome is a bounded step. Quarantine never
    // becomes a runnable source and cannot starve the third account.
    let mut settled = false;
    for _ in 0..32 {
        let _ = pg.fixture_drain_next_due_account_cut().await.unwrap();
        settled = sqlx::query_scalar("SELECT NOT app.account_ticket_cut_pending($1)")
            .bind(third.expected.account_id.as_uuid())
            .fetch_one(&mut c)
            .await
            .unwrap();
        if settled {
            break;
        }
    }
    assert!(settled);
    assert_eq!(
        pg.fixture_drain_account_cut(first.expected.account_id, first_source)
            .await
            .unwrap(),
        D::Quarantined
    );
}

#[tokio::test]
async fn account_cut_worker_legal_history_4095_4096_4097() {
    use duovault_domain::ids::DeviceOperationId;
    use duovault_postgres::{
        FixtureAccountCutDrain as D, FixtureAccountCutSource, FixtureAccountLockOutcome,
        FixtureDeviceMutation,
    };
    let pg = store().await;
    let (mut actor, space) = new_space(&pg).await;
    let secondary = super::super::space_fixture::add_secondary(&pg, &mut actor).await;
    let op = DeviceOperationId::new();
    assert_eq!(
        pg.revoke_fake_device(
            actor,
            secondary.device_id,
            op,
            super::super::space_fixture::device_reauth(actor, op, secondary.device_id, false)
        )
        .await
        .unwrap(),
        FixtureDeviceMutation::Applied
    );
    actor.expected.generation += 1;
    let a = actor.expected.account_id.as_uuid();
    let mut c = admin().await;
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
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM app.account_access_tickets WHERE account_id=$1)",
    )
    .bind(a)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    if !exists {
        sqlx::query("INSERT INTO app.account_access_tickets(account_id,generation,next_sequence,created_at,last_event_at,policy_ttl_secs,policy_max_range_bytes,policy_max_outstanding_per_device_space,policy_max_outstanding_per_account,policy_max_issued_per_minute,policy_post_revocation_max_bytes_per_device_space,policy_post_revocation_max_bytes_per_account) SELECT $1,1,1,at,at,90,67108864,4,20,60,268435456,1342177280 FROM (SELECT date_trunc('second',clock_timestamp()) AS at) q").bind(a).execute(&mut *tx).await.unwrap();
    }
    tx.commit().await.unwrap();
    let mut count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.account_access_ticket_revocation_marks WHERE account_id=$1",
    )
    .bind(a)
    .fetch_one(&mut c)
    .await
    .unwrap();
    // Retained legacy DEVICE-scope journal rows, with real existing revoked
    // device, actual valid fence and per-operation trace. Each advances the
    // legal CAS and immutable ref with the actual database clock. None is
    // an account-source mark, none can settle the later lock obligation.
    for target in [4095_i64, 4096, 4097] {
        while count < target {
            let n = (target - count).min(256);
            let mut tx = c.begin().await.unwrap();
            sqlx::query("SET LOCAL ROLE duetvault_app")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE").bind(a).execute(&mut *tx).await.unwrap();
            let (epoch,policy,membership,manifest,generation):(i64,i64,i64,i64,i64)=sqlx::query_as("SELECT epoch,policy_version,membership_version,manifest_version,generation FROM app.spaces WHERE space_id=$1 FOR SHARE").bind(space.as_uuid()).fetch_one(&mut *tx).await.unwrap();
            // Values are synthetic typed UUIDs and integers, not request
            // input. DO avoids thousands of client round trips; existing
            // guards and deferred validators run normally for EVERY row.
            let statement = format!(
                "DO $$ DECLARE i bigint; seq bigint; at timestamptz; op uuid; BEGIN FOR i IN 1..{n} LOOP SELECT next_sequence INTO seq FROM app.account_access_tickets WHERE account_id='{a}' FOR UPDATE; at:=date_trunc('second',clock_timestamp()); op:=gen_random_uuid(); UPDATE app.account_access_tickets SET generation=generation+1,next_sequence=next_sequence+1,last_event_at=at,last_mutation_kind='mark_revocation',last_mutation_operation_id=op,last_mutation_ticket_id=NULL,last_mutation_sequence=seq WHERE account_id='{a}'; INSERT INTO app.account_access_ticket_revocation_marks(account_id,sequence,operation_id,scope_kind,scope_device_id,fence_epoch,fence_policy_version,fence_membership_version,fence_manifest_version,fence_state_version,recorded_at) VALUES('{a}',seq,op,'device','{device}',{epoch},{policy},{membership},{manifest},{generation},at); INSERT INTO app.account_access_ticket_refs(account_id,operation_id) VALUES('{a}',op); END LOOP; END; $$",
                device = secondary.device_id.as_uuid()
            );
            let near_boundary = n == 1 && count >= 4095;
            if near_boundary {
                sqlx::query("SET LOCAL statement_timeout='5s'")
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                sqlx::query("SET LOCAL lock_timeout='3s'")
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                let gucs: (String, String) = sqlx::query_as(
                    "SELECT current_setting('statement_timeout'),current_setting('lock_timeout')",
                )
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                assert_eq!(gucs, ("5s".into(), "3s".into()));
            }
            let stmt_start = std::time::Instant::now();
            sqlx::query(&statement).execute(&mut *tx).await.unwrap();
            let stmt_elapsed = stmt_start.elapsed();
            let commit_start = std::time::Instant::now();
            tx.commit().await.unwrap();
            let commit_elapsed = commit_start.elapsed();
            count += n;
            if near_boundary {
                eprintln!(
                    "legal near-boundary mark count={count} statement_ms={} deferred_commit_ms={} statement_timeout=5s lock_timeout=3s",
                    stmt_elapsed.as_millis(),
                    commit_elapsed.as_millis()
                );
                assert!(stmt_elapsed < std::time::Duration::from_secs(5));
                assert!(commit_elapsed < std::time::Duration::from_secs(5));
            }
        }
        let actual:(i64,bool)=sqlx::query_as("SELECT count(*),EXISTS(SELECT 1 FROM app.account_access_ticket_revocation_marks WHERE account_id=$1 OFFSET 4096 LIMIT 1) FROM app.account_access_ticket_revocation_marks WHERE account_id=$1").bind(a).fetch_one(&mut c).await.unwrap();
        assert_eq!(actual, (target, target > 4096));
        eprintln!(
            "legal retained mark history count={target}, over_limit={}",
            actual.1
        );
    }
    let intent = new_lock_intent();
    assert_eq!(
        pg.fixture_lock_account(actor, intent, lock_reauth(actor, intent))
            .await
            .unwrap(),
        FixtureAccountLockOutcome::Deferred
    );
    let source = FixtureAccountCutSource::Lock(intent.operation_id);
    let typed:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.account_ticket_cut_alerts WHERE account_id=$1 AND source_operation_id=$2 AND reason='history_too_large' AND disposition='drain')").bind(a).bind(intent.operation_id.as_uuid()).fetch_one(&mut c).await.unwrap();
    assert!(typed);
    let fresh = store().await;
    assert_eq!(
        fresh
            .fixture_drain_account_cut(actor.expected.account_id, source)
            .await
            .unwrap(),
        D::Settled
    );
    assert_eq!(
        fresh
            .fixture_drain_account_cut(actor.expected.account_id, source)
            .await
            .unwrap(),
        D::AlreadySettled
    );
    let exact:(i64,i64,bool)=sqlx::query_as("SELECT (SELECT count(*) FROM app.account_access_ticket_revocation_marks WHERE account_id=$1),(SELECT count(*) FROM app.account_access_ticket_revocation_marks WHERE account_id=$1 AND scope_kind IN ('account','account_unlock')),app.account_ticket_cut_pending($1)").bind(a).fetch_one(&mut c).await.unwrap();
    assert_eq!(exact, (4097, 0, false));
}

async fn f1_pending_cut(
    pg: &duovault_postgres::PgStore,
) -> (
    duovault_domain::ids::AccountId,
    duovault_postgres::FixtureAccountCutSource,
) {
    use duovault_postgres::{FixtureAccountCutSource, FixtureAccountLockOutcome};
    let actor = bound_candidate(pg).await;
    let intent = new_lock_intent();
    assert_eq!(
        pg.fixture_lock_account(actor, intent, lock_reauth(actor, intent))
            .await
            .unwrap(),
        FixtureAccountLockOutcome::Marked
    );
    (
        actor.expected.account_id,
        FixtureAccountCutSource::Lock(intent.operation_id),
    )
}
async fn f1_waiter(blocker: i32) {
    let mut c = admin().await;
    tokio::time::timeout(std::time::Duration::from_secs(2),async {
        loop {
            let blocked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='duetvault_app' AND $1=ANY(pg_blocking_pids(pid)))").bind(blocker).fetch_one(&mut c).await.unwrap();
            if blocked { break; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.expect("actual app backend blocked by the identified transaction");
}
async fn f1_is_pending_not_quarantined(account: duovault_domain::ids::AccountId) {
    let mut c = admin().await;
    let state:(bool,bool)=sqlx::query_as("SELECT app.account_ticket_cut_pending($1),EXISTS(SELECT 1 FROM app.account_ticket_cut_alerts WHERE account_id=$1 AND disposition='quarantine')").bind(account.as_uuid()).fetch_one(&mut c).await.unwrap();
    assert_eq!(state, (true, false));
}
fn f1_assert_state(error: duovault_postgres::StoreError, code: &str) {
    assert!(
        matches!(error,duovault_postgres::StoreError::Rejected(s) if s.as_str()==code),
        "unexpected error {error:?}"
    );
}

#[tokio::test]
async fn f1_transient_registry_lock_timeout_recovers() {
    use duovault_postgres::FixtureAccountCutDrain as D;
    let pg = store().await;
    let (a, source) = f1_pending_cut(&pg).await;
    let mut c = admin().await;
    let mut lock = c.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *lock)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a.as_uuid())
    .execute(&mut *lock)
    .await
    .unwrap();
    let worker = pg.clone();
    let start = std::time::Instant::now();
    let task = tokio::spawn(async move { worker.fixture_drain_account_cut(a, source).await });
    f1_waiter(pid).await;
    tokio::time::sleep(std::time::Duration::from_millis(3300)).await;
    lock.rollback().await.unwrap();
    f1_assert_state(task.await.unwrap().unwrap_err(), "55P03");
    assert!(start.elapsed() >= std::time::Duration::from_secs(3));
    f1_is_pending_not_quarantined(a).await;
    assert_eq!(
        store()
            .await
            .fixture_drain_account_cut(a, source)
            .await
            .unwrap(),
        D::Settled
    );
}

#[tokio::test]
async fn f1_transient_real_deadlock_recovers() {
    use duovault_postgres::FixtureAccountCutDrain as D;
    let pg = store().await;
    let (a, source) = f1_pending_cut(&pg).await;
    let mut c = admin().await;
    let mut lock = c.begin().await.unwrap();
    // Deliberately noncanonical test blocker; worker's order is unchanged.
    sqlx::query("SET LOCAL deadlock_timeout='10s'")
        .execute(&mut *lock)
        .await
        .unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *lock)
        .await
        .unwrap();
    sqlx::query("SELECT generation FROM app.account_access_tickets WHERE account_id=$1 FOR UPDATE")
        .bind(a.as_uuid())
        .fetch_one(&mut *lock)
        .await
        .unwrap();
    let worker = pg.clone();
    let task = tokio::spawn(async move { worker.fixture_drain_account_cut(a, source).await });
    f1_waiter(pid).await;
    // Actual cycle: worker owns registry and waits for head; this
    // transaction owns head and waits registry. Worker detects first.
    tokio::time::timeout(
        std::time::Duration::from_secs(4),
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(a.as_uuid())
        .execute(&mut *lock),
    )
    .await
    .expect("deadlock resolves")
    .unwrap();
    lock.rollback().await.unwrap();
    f1_assert_state(task.await.unwrap().unwrap_err(), "40P01");
    f1_is_pending_not_quarantined(a).await;
    assert_eq!(
        store()
            .await
            .fixture_drain_account_cut(a, source)
            .await
            .unwrap(),
        D::Settled
    );
}

#[tokio::test]
async fn f1_actual_receipt_guard_still_quarantines() {
    use duovault_postgres::FixtureAccountCutDrain as D;
    let pg = store().await;
    let (a, source) = f1_pending_cut(&pg).await;
    f1_assert_state(
        pg.fixture_account_cut_receipt_guard_probe(a, source)
            .await
            .unwrap_err(),
        "55000",
    );
    let mut c = admin().await;
    let state:(bool,bool)=sqlx::query_as("SELECT app.account_ticket_cut_pending($1),EXISTS(SELECT 1 FROM app.account_ticket_cut_alerts WHERE account_id=$1 AND reason='manual_review' AND disposition='quarantine')").bind(a.as_uuid()).fetch_one(&mut c).await.unwrap();
    assert_eq!(state, (true, true));
    assert_eq!(
        pg.fixture_drain_account_cut(a, source).await.unwrap(),
        D::Quarantined
    );
}

#[tokio::test]
async fn f1_repeated_transient_a_does_not_starve_b() {
    use duovault_postgres::FixtureAccountCutDrain as D;
    let pg = store().await;
    let (a, source) = f1_pending_cut(&pg).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (b, bsource) = f1_pending_cut(&pg).await;
    let mut c = admin().await;
    let mut lock = c.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *lock)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a.as_uuid())
    .execute(&mut *lock)
    .await
    .unwrap();
    let worker = pg.clone();
    let task = tokio::spawn(async move { worker.fixture_drain_next_due_account_cut().await });
    f1_waiter(pid).await;
    f1_assert_state(task.await.unwrap().unwrap_err(), "55P03");
    // A remains locked; B must settle before any more attempts at A.
    assert_eq!(
        store()
            .await
            .fixture_drain_next_due_account_cut()
            .await
            .unwrap(),
        Some(D::Settled)
    );
    assert_eq!(
        pg.fixture_drain_account_cut(b, bsource).await.unwrap(),
        D::AlreadySettled
    );
    // Two actual concurrent failures while A's registry is still held;
    // diagnostics serialize independently and survive new pools/restarts.
    let w1 = pg.clone();
    let w2 = pg.clone();
    let (first, second) = tokio::join!(
        w1.fixture_drain_account_cut(a, source),
        w2.fixture_drain_account_cut(a, source)
    );
    // The queued second row waiter may encounter the 5s overall
    // statement timeout before its second individual 3s lock timeout.
    // Both observed codes are explicitly transient; prove the journal
    // retains the actual two codes (rather than guessing their order).
    let timeout_code = |error| match error {
        duovault_postgres::StoreError::Rejected(state)
            if matches!(state.as_str(), "55P03" | "57014") =>
        {
            state.as_str().to_owned()
        }
        other => panic!("unexpected real contention error {other:?}"),
    };
    let mut expected_causes = [
        timeout_code(first.unwrap_err()),
        timeout_code(second.unwrap_err()),
    ];
    expected_causes.sort();
    let mut observer = admin().await;
    let journal:Vec<(i32,String,bool)>=sqlx::query_as("SELECT attempt,cause,exhausted FROM app.account_ticket_cut_retry_attempts WHERE account_id=$1 ORDER BY attempt").bind(a.as_uuid()).fetch_all(&mut observer).await.unwrap();
    assert_eq!(
        journal
            .iter()
            .map(|(attempt, _, warning)| (*attempt, *warning))
            .collect::<Vec<_>>(),
        vec![(1, false), (2, false), (3, true)]
    );
    assert_eq!(journal[0].1, "55P03");
    let mut actual_causes = [journal[1].1.clone(), journal[2].1.clone()];
    actual_causes.sort();
    assert_eq!(actual_causes, expected_causes);
    // Explicit failed calls cannot extend the bounded diagnostic history.
    f1_assert_state(
        pg.fixture_drain_account_cut(a, source).await.unwrap_err(),
        "55P03",
    );
    assert_eq!(
        store()
            .await
            .fixture_drain_next_due_account_cut()
            .await
            .unwrap(),
        None
    );
    f1_is_pending_not_quarantined(a).await;
    lock.rollback().await.unwrap();
    // Explicit exact source after contention clears doesn't unquarantine
    // or reset the durable warnings, but can legally settle.
    assert_eq!(
        store()
            .await
            .fixture_drain_account_cut(a, source)
            .await
            .unwrap(),
        D::Settled
    );
    let after:Vec<(i32,String,bool)>=sqlx::query_as("SELECT attempt,cause,exhausted FROM app.account_ticket_cut_retry_attempts WHERE account_id=$1 ORDER BY attempt").bind(a.as_uuid()).fetch_all(&mut observer).await.unwrap();
    assert_eq!(after, journal);
}

#[tokio::test]
async fn f4_terminated_worker_connection_is_transient() {
    use duovault_postgres::{FixtureAccountCutDrain as D, StoreError};
    let pg = store().await;
    let (a, source) = f1_pending_cut(&pg).await;
    let mut c = admin().await;
    let mut lock = c.begin().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *lock)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a.as_uuid())
    .execute(&mut *lock)
    .await
    .unwrap();
    let worker = pg.clone();
    let task = tokio::spawn(async move { worker.fixture_drain_account_cut(a, source).await });
    f1_waiter(pid).await;
    let mut observer = admin().await;
    let targets:Vec<i32>=sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE usename='duetvault_app' AND $1=ANY(pg_blocking_pids(pid))").bind(pid).fetch_all(&mut observer).await.unwrap();
    assert_eq!(
        targets.len(),
        1,
        "terminate exactly the worker blocked on this synthetic account"
    );
    let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
        .bind(targets[0])
        .fetch_one(&mut observer)
        .await
        .unwrap();
    assert!(terminated);
    lock.rollback().await.unwrap();
    let error = task.await.unwrap().unwrap_err();
    eprintln!("actual terminated worker classification: {error:?}");
    assert!(
        matches!(error, StoreError::Unavailable)
            || matches!(error,StoreError::Rejected(state) if state.as_str()=="57P01")
    );
    f1_is_pending_not_quarantined(a).await;
    let cause:Vec<String>=sqlx::query_scalar("SELECT cause FROM app.account_ticket_cut_retry_attempts WHERE account_id=$1 ORDER BY attempt").bind(a.as_uuid()).fetch_all(&mut observer).await.unwrap();
    assert_eq!(cause, vec!["unavailable".to_owned()]);
    assert_eq!(
        store()
            .await
            .fixture_drain_account_cut(a, source)
            .await
            .unwrap(),
        D::Settled
    );
}

#[tokio::test]
async fn f6_two_exhausted_sources_rotate_and_persist_rest() {
    use duovault_postgres::FixtureAccountCutDrain as D;
    let pg = store().await;
    let (a, source_a) = f1_pending_cut(&pg).await;
    // Deterministically give A the older source time; UUID ordering is not evidence of fairness.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (b, source_b) = f1_pending_cut(&pg).await;
    let mut ca = admin().await;
    let mut cb = admin().await;
    let mut la = ca.begin().await.unwrap();
    let mut lb = cb.begin().await.unwrap();
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *la)
        .await
        .unwrap();
    for (tx, account) in [(&mut la, a), (&mut lb, b)] {
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(account.as_uuid())
        .execute(&mut **tx)
        .await
        .unwrap();
    }
    for _ in 0..3 {
        f1_assert_state(
            pg.fixture_drain_account_cut(a, source_a).await.unwrap_err(),
            "55P03",
        );
        f1_assert_state(
            pg.fixture_drain_account_cut(b, source_b).await.unwrap_err(),
            "55P03",
        );
    }
    lb.rollback().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5200)).await;
    f1_assert_state(
        pg.fixture_drain_next_due_account_cut_short_cooldown()
            .await
            .unwrap_err(),
        "55P03",
    );
    assert_eq!(
        store()
            .await
            .fixture_drain_next_due_account_cut_short_cooldown()
            .await
            .unwrap(),
        Some(D::Settled)
    );
    assert_eq!(
        pg.fixture_drain_account_cut(b, source_b).await.unwrap(),
        D::AlreadySettled
    );
    let mut observer = admin().await;
    let before: i64 = sqlx::query_scalar("SELECT extract(epoch FROM last_failed_at)::bigint FROM app.account_ticket_cut_retry_rest WHERE account_id=$1")
        .bind(a.as_uuid()).fetch_one(&mut observer).await.unwrap();
    let mut role = observer.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *role)
        .await
        .unwrap();
    let after:i64 = sqlx::query_scalar("UPDATE app.account_ticket_cut_retry_rest SET last_failed_at=to_timestamp(0) WHERE account_id=$1 RETURNING extract(epoch FROM last_failed_at)::bigint")
        .bind(a.as_uuid()).fetch_one(&mut *role).await.unwrap();
    assert!(after >= before);
    role.commit().await.unwrap();
    let mut role = observer.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *role)
        .await
        .unwrap();
    let denied = sqlx::query("DELETE FROM app.account_ticket_cut_retry_rest WHERE account_id=$1")
        .bind(a.as_uuid())
        .execute(&mut *role)
        .await
        .unwrap_err();
    assert_eq!(
        denied.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    role.rollback().await.unwrap();
    let w1 = store().await;
    let w2 = store().await;
    let one = tokio::spawn(async move { w1.fixture_drain_account_cut(a, source_a).await });
    let two = tokio::spawn(async move { w2.fixture_drain_account_cut(a, source_a).await });
    // Both real backend sessions must be waiting on the locked registry (the
    // second may wait behind the first). A join alone is not contention evidence.
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let count: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE usename='duetvault_app' AND wait_event_type='Lock' AND query LIKE '%account_device_registries%FOR UPDATE%' AND cardinality(pg_blocking_pids(pid))>0").fetch_one(&mut observer).await.unwrap();
            let direct: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='duetvault_app' AND $1=ANY(pg_blocking_pids(pid)))").bind(blocker).fetch_one(&mut observer).await.unwrap();
            if count >= 2 && direct { break; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }).await.expect("two actual registry waiters");
    let (one, two) = (one.await.unwrap(), two.await.unwrap());
    for result in [one, two] {
        assert!(
            matches!(result,Err(duovault_postgres::StoreError::Rejected(s)) if matches!(s.as_str(),"55P03"|"57014"))
        );
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.account_ticket_cut_retry_rest WHERE account_id=$1",
    )
    .bind(a.as_uuid())
    .fetch_one(&mut observer)
    .await
    .unwrap();
    assert_eq!(count, 1);
    // An operational diagnostic can fail too; the initial registry timeout
    // must still reach the caller and no receipt/quarantine may appear.
    let mut diagnostic = observer.begin().await.unwrap();
    let before: i64 = sqlx::query_scalar("SELECT extract(epoch FROM last_failed_at)::bigint FROM app.account_ticket_cut_retry_rest WHERE account_id=$1 FOR UPDATE")
        .bind(a.as_uuid()).fetch_one(&mut *diagnostic).await.unwrap();
    f1_assert_state(
        pg.fixture_drain_account_cut(a, source_a).await.unwrap_err(),
        "55P03",
    );
    diagnostic.rollback().await.unwrap();
    let after: i64 = sqlx::query_scalar("SELECT extract(epoch FROM last_failed_at)::bigint FROM app.account_ticket_cut_retry_rest WHERE account_id=$1")
        .bind(a.as_uuid()).fetch_one(&mut observer).await.unwrap();
    assert_eq!(after, before);
    f1_is_pending_not_quarantined(a).await;
    la.rollback().await.unwrap();
    assert_eq!(
        store()
            .await
            .fixture_drain_account_cut(a, source_a)
            .await
            .unwrap(),
        D::Settled
    );
}

#[tokio::test]
async fn f6_exhausted_failure_restarts_cooldown() {
    use duovault_postgres::FixtureAccountCutDrain as D;
    let pg = store().await;
    let (account, source) = f1_pending_cut(&pg).await;
    let mut c = admin().await;
    let mut lock = c.begin().await.unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account.as_uuid())
    .execute(&mut *lock)
    .await
    .unwrap();
    for _ in 0..3 {
        f1_assert_state(
            pg.fixture_drain_account_cut(account, source)
                .await
                .unwrap_err(),
            "55P03",
        );
    }
    tokio::time::sleep(std::time::Duration::from_millis(5200)).await;
    f1_assert_state(
        pg.fixture_drain_next_due_account_cut_short_cooldown()
            .await
            .unwrap_err(),
        "55P03",
    );
    assert_eq!(
        store()
            .await
            .fixture_drain_next_due_account_cut_short_cooldown()
            .await
            .unwrap(),
        None,
        "a failed exhausted source must rest after its latest attempt"
    );
    lock.rollback().await.unwrap();
    assert_eq!(
        pg.fixture_drain_account_cut(account, source).await.unwrap(),
        D::Settled
    );
}

#[tokio::test]
async fn f6_rest_ignores_settled_and_quarantined_sources() {
    use duovault_postgres::{FixtureAccountCutDrain as D, FixtureAccountCutSource};
    let pg = store().await;
    let mut c = admin().await;
    for quarantine in [false, true] {
        let (account, source) = f1_pending_cut(&pg).await;
        let FixtureAccountCutSource::Lock(operation) = source else {
            panic!("fixture source kind")
        };
        let a = account.as_uuid();
        let op = operation.as_uuid();
        // Structural diagnostic fixture only: create three allowed immutable
        // attempts through the actual 0068 guard, not a simulated real error.
        let mut tx = c.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        for attempt in 1..=3 {
            let recorded: i32 = sqlx::query_scalar("INSERT INTO app.account_ticket_cut_retry_attempts(account_id,source_kind,source_operation_id,attempt,cause,observed_at,exhausted) VALUES($1,'lock',$2,1,'55P03',clock_timestamp(),false) RETURNING attempt")
                .bind(a).bind(op).fetch_one(&mut *tx).await.unwrap();
            assert_eq!(recorded, attempt);
        }
        let upsert = "INSERT INTO app.account_ticket_cut_retry_rest(account_id,source_kind,source_operation_id,last_failed_at) VALUES($1,'lock',$2,to_timestamp(0)) ON CONFLICT(account_id,source_kind,source_operation_id) DO UPDATE SET last_failed_at=EXCLUDED.last_failed_at";
        assert_eq!(
            sqlx::query(upsert)
                .bind(a)
                .bind(op)
                .execute(&mut *tx)
                .await
                .unwrap()
                .rows_affected(),
            1
        );
        let before: i64 = sqlx::query_scalar("SELECT extract(epoch FROM last_failed_at)::bigint FROM app.account_ticket_cut_retry_rest WHERE account_id=$1 AND source_operation_id=$2")
            .bind(a).bind(op).fetch_one(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        if quarantine {
            f1_assert_state(
                pg.fixture_account_cut_receipt_guard_probe(account, source)
                    .await
                    .unwrap_err(),
                "55000",
            );
            assert_eq!(
                pg.fixture_drain_account_cut(account, source).await.unwrap(),
                D::Quarantined
            );
        } else {
            assert_eq!(
                pg.fixture_drain_account_cut(account, source).await.unwrap(),
                D::Settled
            );
        }
        // Actual app role: a terminal source cannot advance its rest, even
        // after the real DB clock has advanced. The row stays diagnostic only.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let mut tx = c.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(
            sqlx::query(upsert)
                .bind(a)
                .bind(op)
                .execute(&mut *tx)
                .await
                .unwrap()
                .rows_affected(),
            0
        );
        assert_eq!(sqlx::query("UPDATE app.account_ticket_cut_retry_rest SET last_failed_at=clock_timestamp() WHERE account_id=$1 AND source_operation_id=$2").bind(a).bind(op).execute(&mut *tx).await.unwrap().rows_affected(),0);
        let after: i64 = sqlx::query_scalar("SELECT extract(epoch FROM last_failed_at)::bigint FROM app.account_ticket_cut_retry_rest WHERE account_id=$1 AND source_operation_id=$2")
            .bind(a).bind(op).fetch_one(&mut *tx).await.unwrap();
        assert_eq!(after, before);
        tx.commit().await.unwrap();
        // Update permission is restricted to last_failed_at even for a no-op identity change.
        let mut tx = c.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        let denied = sqlx::query("UPDATE app.account_ticket_cut_retry_rest SET source_operation_id=source_operation_id WHERE account_id=$1").bind(a).execute(&mut *tx).await.unwrap_err();
        assert_eq!(
            denied.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501")
        );
        tx.rollback().await.unwrap();
    }
}

#[tokio::test]
async fn f5_exhausted_source_cooldown_then_new_source_first() {
    use duovault_postgres::FixtureAccountCutDrain as D;
    let pg = store().await;
    let (a, source) = f1_pending_cut(&pg).await;
    let mut c = admin().await;
    let mut lock = c.begin().await.unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a.as_uuid())
    .execute(&mut *lock)
    .await
    .unwrap();
    for _ in 0..3 {
        f1_assert_state(
            pg.fixture_drain_account_cut(a, source).await.unwrap_err(),
            "55P03",
        );
    }
    lock.rollback().await.unwrap();
    let warning:bool=sqlx::query_scalar("SELECT exhausted FROM app.account_ticket_cut_retry_attempts WHERE account_id=$1 AND attempt=3").bind(a.as_uuid()).fetch_one(&mut c).await.unwrap();
    assert!(warning);
    assert_eq!(pg.fixture_drain_next_due_account_cut().await.unwrap(), None);
    assert_eq!(
        pg.fixture_drain_next_due_account_cut_short_cooldown()
            .await
            .unwrap(),
        None
    );
    f1_is_pending_not_quarantined(a).await;
    // Real clock, not backdated evidence. A becomes eligible but a new
    // runnable source has higher priority.
    let (b, bsource) = f1_pending_cut(&pg).await;
    tokio::time::sleep(std::time::Duration::from_millis(5200)).await;
    assert_eq!(
        pg.fixture_drain_next_due_account_cut_short_cooldown()
            .await
            .unwrap(),
        Some(D::Settled)
    );
    assert_eq!(
        pg.fixture_drain_account_cut(b, bsource).await.unwrap(),
        D::AlreadySettled
    );
    f1_is_pending_not_quarantined(a).await;
    assert_eq!(
        store()
            .await
            .fixture_drain_next_due_account_cut_short_cooldown()
            .await
            .unwrap(),
        Some(D::Settled)
    );
    assert_eq!(
        pg.fixture_drain_account_cut(a, source).await.unwrap(),
        D::AlreadySettled
    );
    let warning_after:bool=sqlx::query_scalar("SELECT exhausted FROM app.account_ticket_cut_retry_attempts WHERE account_id=$1 AND attempt=3").bind(a.as_uuid()).fetch_one(&mut c).await.unwrap();
    assert!(warning_after);
}
