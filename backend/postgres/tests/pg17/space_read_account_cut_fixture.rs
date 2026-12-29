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
        // Unlike the OTP genesis-only helper, a joined member already has
        // registry/membership ledger history. Use its exact locked next seq.
        let at: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        let op = Uuid::new_v4();
        let seq:i64=sqlx::query_scalar("SELECT next_sequence FROM app.account_operation_ledgers WHERE account_id=$1 FOR UPDATE").bind(a.as_uuid()).fetch_one(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'account_closure','confirm_closure','closed',2,to_timestamp($5))").bind(a.as_uuid()).bind(op).bind(seq).bind([3_u8;32].as_slice()).bind(at).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1").bind(a.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE app.account_closures SET state_kind='closed',closure_id=$2,closed_at=to_timestamp($3),deletion_deadline=to_timestamp($3+2592000),generation=2,last_event_at=to_timestamp($3),last_operation_id=$4,last_operation_kind='confirm_closure',last_operation_device_id=$5,last_operation_method='vault_password',last_operation_contact_identity_id=$6 WHERE account_id=$1").bind(a.as_uuid()).bind(Uuid::new_v4()).bind(at).bind(op).bind(member.device_id.as_uuid()).bind(identity).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO app.account_closure_obligations(account_id,item_kind,backup_disposition,status_kind,completed_kind) VALUES($1,'backup','no_backup','completed','no_backup')").bind(a.as_uuid()).execute(&mut *tx).await.unwrap();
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
