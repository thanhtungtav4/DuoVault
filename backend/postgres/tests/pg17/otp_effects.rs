//! Fake PG17 integration tests for atomic OTP effects and authority boundaries.
use super::otp_write::{
    random_tag, seed_login_account, seed_login_account_at, seed_login_account_with_policy,
};
use super::*;
use duovault_domain::ids::{EmailIdentityId, OtpChallengeId};
use duovault_postgres::{OtpIssueWriteOutcome, OtpRequestTags, OtpVerificationWriteOutcome};

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_burn_recipients_resolved_from_source_account_not_request_identity() {
    let store = store().await;
    let (account, identity) = seed_login_account(&store, 100).await;
    let (other_account, other_identity) = seed_login_account(&store, 100).await;
    let mut admin_conn = admin().await;
    let source_device: Uuid = sqlx::query_scalar(
        "SELECT primary_device_id FROM app.account_device_registries WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut admin_conn)
    .await
    .unwrap();
    let other_device: Uuid = sqlx::query_scalar(
        "SELECT primary_device_id FROM app.account_device_registries WHERE account_id=$1",
    )
    .bind(other_account.as_uuid())
    .fetch_one(&mut admin_conn)
    .await
    .unwrap();
    assert_ne!(source_device, other_device);

    let challenge = OtpChallengeId::new();
    let tag = random_tag();
    let code = random_tag();
    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        tx.issue_sign_in_otp(
            account,
            other_identity,
            challenge,
            OtpRequestTags::new(&tag, &code, 1)
        )
        .await
        .unwrap(),
        OtpIssueWriteOutcome::NotIssued
    );
    tx.commit().await.unwrap();
    assert!(store.begin_otp_login_attempt(&tag).await.unwrap().is_none());
    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        tx.issue_sign_in_otp(
            account,
            identity,
            challenge,
            OtpRequestTags::new(&tag, &code, 1)
        )
        .await
        .unwrap(),
        OtpIssueWriteOutcome::Issued
    );
    tx.commit().await.unwrap();
    let mut last_attempt = None;
    for _ in 0..5 {
        let ticket = store.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
        last_attempt = Some(ticket.attempt_id());
        let mut tx = store.begin().await.unwrap();
        assert!(matches!(
            tx.complete_otp_login(ticket, |_, _| Ok(false))
                .await
                .unwrap(),
            OtpVerificationWriteOutcome::Failed
        ));
        tx.commit().await.unwrap();
    }
    // Query by source operation, not by expected recipient, so extra or wrong
    // accounts cannot be hidden by the assertion's filter.
    type RecipientRow = (String, Uuid, Option<Uuid>, Option<Uuid>, Uuid);
    let snapshots: Vec<RecipientRow> = sqlx::query_as(
        "SELECT recipient_kind,recipient_account_id,recipient_device_id,recipient_identity_id,context_account_id FROM app.notification_deliveries WHERE source_kind='otp_attempt' AND source_operation_id=$1 ORDER BY recipient_kind",
    )
    .bind(last_attempt.unwrap().as_uuid())
    .fetch_all(&mut admin_conn)
    .await
    .unwrap();
    assert_eq!(
        snapshots,
        vec![
            (
                "email_identity".into(),
                account.as_uuid(),
                None,
                Some(identity.as_uuid()),
                account.as_uuid()
            ),
            (
                "push_device".into(),
                account.as_uuid(),
                Some(source_device),
                None,
                account.as_uuid()
            ),
        ]
    );
    assert_eq!(
        projection_rows(account).await,
        vec![("email_identity".into(), true, 1)]
    );
    assert_eq!(otp_effect_counts(other_account).await, (0, 0, 0));
    assert!(projection_rows(other_account).await.is_empty());
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_fifth_failed_tx2_rolls_back_but_expired_admission_burns_and_records_witness() {
    use duovault_postgres::OtpVerificationWriteOutcome;
    let store = store().await;
    let (account, identity) = seed_login_account(&store, 100).await;
    let challenge = OtpChallengeId::new();
    let tag = random_tag();
    let code = random_tag();
    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        tx.issue_sign_in_otp(
            account,
            identity,
            challenge,
            OtpRequestTags::new(&tag, &code, 1)
        )
        .await
        .unwrap(),
        OtpIssueWriteOutcome::Issued
    );
    tx.commit().await.unwrap();
    for _ in 0..4 {
        let ticket = store.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
        let mut tx = store.begin().await.unwrap();
        assert!(matches!(
            tx.complete_otp_login(ticket, |stored, version| {
                assert_eq!(stored, &code);
                assert_eq!(version, 1);
                Ok(false)
            })
            .await
            .unwrap(),
            OtpVerificationWriteOutcome::Failed
        ));
        tx.commit().await.unwrap();
    }
    let ticket = store.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
    let attempt = ticket.attempt_id();
    let mut tx = store.begin().await.unwrap();
    let called = std::sync::atomic::AtomicUsize::new(0);
    assert!(matches!(
        tx.complete_otp_login(ticket, |_, _| {
            called.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(false)
        })
        .await
        .unwrap(),
        OtpVerificationWriteOutcome::Failed
    ));
    assert_eq!(called.load(std::sync::atomic::Ordering::SeqCst), 1);
    // A real existing store rejection poisons Tx2 after comparison/effects;
    // no schema/ACL change or fault switch is installed.
    assert_eq!(
        tx.insert_account_ledger_genesis(&ledger(account, Uuid::new_v4(), 1, now()))
            .await,
        Err(StoreError::AlreadyExists)
    );
    assert_eq!(tx.commit().await, Err(StoreError::TransactionFailed));
    let mut tx = store.begin().await.unwrap();
    let record = tx
        .lock_otp_defence(account)
        .await
        .unwrap()
        .unwrap()
        .to_record();
    assert_eq!(record.challenges[0].failed_attempts, 4);
    assert_eq!(record.challenges[0].in_flight_attempt_id, Some(attempt));
    tx.commit().await.unwrap();
    assert_eq!(otp_effect_counts(account).await, (0, 0, 0));
    // Actual DB time, not fabricated application timestamps.
    tokio::time::sleep(Duration::from_secs(
        u64::try_from(duovault_domain::cto_policy::OTP_VERIFICATION_ADMISSION_TTL_SECS + 1)
            .unwrap(),
    ))
    .await;
    assert!(store.begin_otp_login_attempt(&tag).await.unwrap().is_none());
    let mut tx = store.begin().await.unwrap();
    let record = tx
        .lock_otp_defence(account)
        .await
        .unwrap()
        .unwrap()
        .to_record();
    assert!(record.challenges.is_empty());
    assert_eq!(record.last_terminal_challenge_id, Some(challenge));
    assert_eq!(record.last_attempt_id, Some(attempt));
    assert_eq!(record.last_attempt_challenge_id, Some(challenge));
    assert_eq!(
        record.last_attempt_outcome,
        Some(duovault_domain::otp_passkey_defence::OtpRecordedOutcome::Failed)
    );
    let witness_at = record
        .last_burn_witness_at
        .expect("durable witness timestamp");
    assert_eq!(witness_at, record.last_event_at);
    assert_eq!(record.suppressed_burns, 0);
    tx.commit().await.unwrap();
    let actor:(String,bool,i64)=sqlx::query_as("SELECT actor_kind,otp_attempt_expired,otp_suppressed_burns FROM app.account_audit_log_entries WHERE account_id=$1 AND source_kind='otp_attempt' AND source_operation_id=$2 AND kind='otp_challenge_burned'")
        .bind(account.as_uuid()).bind(attempt.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(actor, ("system".into(), true, 0));
    let recipients:Vec<(String,Option<Uuid>,Option<Uuid>)>=sqlx::query_as("SELECT recipient_kind,recipient_device_id,recipient_identity_id FROM app.notification_deliveries WHERE recipient_account_id=$1 AND source_kind='otp_attempt' AND source_operation_id=$2 ORDER BY recipient_kind")
        .bind(account.as_uuid()).bind(attempt.as_uuid()).fetch_all(&mut admin().await).await.unwrap();
    assert_eq!(recipients.len(), 2);
    assert_eq!(
        recipients[0],
        ("email_identity".into(), None, Some(identity.as_uuid()))
    );
    assert_eq!(recipients[1].0, "push_device");
    assert!(recipients[1].1.is_some());
    assert!(recipients[1].2.is_none());
    assert_eq!(otp_effect_counts(account).await, (1, 2, 0));
    assert_eq!(
        projection_rows(account).await,
        vec![("email_identity".into(), true, 1)]
    );
    // Used/burned remains unavailable, witness cannot be duplicated.
    assert!(store.begin_otp_login_attempt(&tag).await.unwrap().is_none());
    assert_eq!(otp_effect_counts(account).await, (1, 2, 0));
    // A second real burn during witness window persists suppression without
    // generating another audit/notification. Wait only remaining real 60s
    // resend cooldown (the expiry above already waited 31s).
    tokio::time::sleep(Duration::from_secs(
        u64::try_from(
            duovault_domain::cto_policy::OTP_RESEND_COOLDOWN_SECS
                - duovault_domain::cto_policy::OTP_VERIFICATION_ADMISSION_TTL_SECS
                + 1,
        )
        .unwrap(),
    ))
    .await;
    let next_challenge = OtpChallengeId::new();
    let next_tag = random_tag();
    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        tx.issue_sign_in_otp(
            account,
            identity,
            next_challenge,
            OtpRequestTags::new(&next_tag, &random_tag(), 1)
        )
        .await
        .unwrap(),
        OtpIssueWriteOutcome::Issued
    );
    tx.commit().await.unwrap();
    let mut next_attempt = None;
    for _ in 0..5 {
        let ticket = store
            .begin_otp_login_attempt(&next_tag)
            .await
            .unwrap()
            .unwrap();
        next_attempt = Some(ticket.attempt_id());
        let mut tx = store.begin().await.unwrap();
        assert!(matches!(
            tx.complete_otp_login(ticket, |_, _| Ok(false))
                .await
                .unwrap(),
            OtpVerificationWriteOutcome::Failed
        ));
        tx.commit().await.unwrap();
    }
    store.close().await;
    let reopened = super::store().await;
    let mut tx = reopened.begin().await.unwrap();
    let record = tx
        .lock_otp_defence(account)
        .await
        .unwrap()
        .unwrap()
        .to_record();
    assert!(record.challenges.is_empty());
    assert_eq!(record.last_terminal_challenge_id, Some(next_challenge));
    assert_eq!(record.last_attempt_challenge_id, Some(next_challenge));
    assert_eq!(record.last_attempt_id, next_attempt);
    assert_eq!(record.last_burn_witness_at, Some(witness_at));
    assert_eq!(record.suppressed_burns, 1);
    tx.commit().await.unwrap();
    assert_eq!(otp_effect_counts(account).await, (1, 2, 0));
}

async fn otp_effect_counts(account: AccountId) -> (i64, i64, i64) {
    sqlx::query_as("SELECT (SELECT count(*) FROM app.account_audit_log_entries WHERE account_id=$1 AND source_kind='otp_attempt'),(SELECT count(*) FROM app.notification_deliveries WHERE recipient_account_id=$1 AND source_kind='otp_attempt'),(SELECT count(*) FROM app.account_auth_sessions WHERE account_id=$1)")
        .bind(account.as_uuid()).fetch_one(&mut admin().await).await.unwrap()
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_correct_tx2_poison_leaves_pending_no_session_and_success_after_failure_audits() {
    use duovault_postgres::OtpVerificationWriteOutcome;
    let store = store().await;
    for poison in [true, false] {
        let (account, identity) = seed_login_account(&store, 100).await;
        let challenge = OtpChallengeId::new();
        let tag = random_tag();
        let code = random_tag();
        let mut tx = store.begin().await.unwrap();
        assert_eq!(
            tx.issue_sign_in_otp(
                account,
                identity,
                challenge,
                OtpRequestTags::new(&tag, &code, 1)
            )
            .await
            .unwrap(),
            OtpIssueWriteOutcome::Issued
        );
        tx.commit().await.unwrap();
        let ticket = store.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
        let mut tx = store.begin().await.unwrap();
        assert!(matches!(
            tx.complete_otp_login(ticket, |_, _| Ok(false))
                .await
                .unwrap(),
            OtpVerificationWriteOutcome::Failed
        ));
        tx.commit().await.unwrap();
        let ticket = store.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
        let attempt = ticket.attempt_id();
        let mut tx = store.begin().await.unwrap();
        let invoked = std::sync::atomic::AtomicUsize::new(0);
        let outcome = tx
            .complete_otp_login(ticket, |stored, version| {
                assert_eq!(stored, &code);
                assert_eq!(version, 1);
                invoked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(true)
            })
            .await
            .unwrap();
        assert_eq!(invoked.load(std::sync::atomic::Ordering::SeqCst), 1);
        let OtpVerificationWriteOutcome::Verified { assertion } = outcome else {
            panic!("expected verified assertion");
        };
        assert_eq!(assertion.account_id(), account);
        assert_eq!(assertion.email_identity(), identity);
        assert_eq!(assertion.challenge_id(), challenge);
        assert_eq!(
            assertion.purpose(),
            duovault_domain::otp_passkey_defence::OtpPurpose::SignIn
        );
        if poison {
            assert_eq!(
                tx.insert_account_ledger_genesis(&ledger(account, Uuid::new_v4(), 1, now()))
                    .await,
                Err(StoreError::AlreadyExists)
            );
            assert_eq!(tx.commit().await, Err(StoreError::TransactionFailed));
            let mut tx = store.begin().await.unwrap();
            let head = tx
                .lock_otp_defence(account)
                .await
                .unwrap()
                .unwrap()
                .to_record();
            assert_eq!(head.challenges[0].in_flight_attempt_id, Some(attempt));
            assert_eq!(head.challenges[0].failed_attempts, 1);
            tx.commit().await.unwrap();
            assert!(store.begin_otp_login_attempt(&tag).await.unwrap().is_none());
            assert_eq!(otp_effect_counts(account).await, (0, 0, 0));
        } else {
            tx.commit().await.unwrap();
            let axes:(String,i64)=sqlx::query_as("SELECT actor_kind,otp_previous_failed_attempts FROM app.account_audit_log_entries WHERE account_id=$1 AND source_operation_id=$2 AND kind='otp_verified_after_failures'")
                .bind(account.as_uuid()).bind(attempt.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
            assert_eq!(axes, ("account".into(), 1));
            assert_eq!(otp_effect_counts(account).await, (1, 0, 0)); // L6 creates sessions, not 7c.
            assert!(store.begin_otp_login_attempt(&tag).await.unwrap().is_none());
        }
    }
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_second_issue_after_real_cooldown_supersedes_unexpired_and_failed() {
    use duovault_postgres::OtpVerificationWriteOutcome;
    let store = store().await;
    let mut cases = Vec::new();
    for failed in [false, true] {
        let (account, identity) = seed_login_account(&store, 100).await;
        let challenge = OtpChallengeId::new();
        let tag = random_tag();
        let code = random_tag();
        let mut tx = store.begin().await.unwrap();
        assert_eq!(
            tx.issue_sign_in_otp(
                account,
                identity,
                challenge,
                OtpRequestTags::new(&tag, &code, 1)
            )
            .await
            .unwrap(),
            OtpIssueWriteOutcome::Issued
        );
        tx.commit().await.unwrap();
        let last = if failed {
            let ticket = store.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
            let attempt = ticket.attempt_id();
            let mut tx = store.begin().await.unwrap();
            assert!(matches!(
                tx.complete_otp_login(ticket, |_, _| Ok(false))
                    .await
                    .unwrap(),
                OtpVerificationWriteOutcome::Failed
            ));
            tx.commit().await.unwrap();
            Some(attempt)
        } else {
            None
        };
        cases.push((account, identity, challenge, tag, code, last));
    }
    tokio::time::sleep(Duration::from_secs(
        u64::try_from(duovault_domain::cto_policy::OTP_RESEND_COOLDOWN_SECS + 1).unwrap(),
    ))
    .await;
    for (account, identity, challenge, tag, code, last) in cases {
        let new_challenge = OtpChallengeId::new();
        let new_tag = random_tag();
        let new_code = random_tag();
        let mut tx = store.begin().await.unwrap();
        let old_record = tx
            .lock_otp_defence(account)
            .await
            .unwrap()
            .unwrap()
            .to_record();
        assert_eq!(old_record.challenges[0].challenge_id, challenge);
        assert!(old_record.challenges[0].expires_at.get() > now());
        assert_eq!(
            old_record.challenges[0].failed_attempts,
            u32::from(last.is_some())
        );
        tx.commit().await.unwrap();
        let mut tx = store.begin().await.unwrap();
        assert_eq!(
            tx.issue_sign_in_otp(
                account,
                identity,
                new_challenge,
                OtpRequestTags::new(&new_tag, &new_code, 1)
            )
            .await
            .unwrap(),
            OtpIssueWriteOutcome::Issued
        );
        tx.commit().await.unwrap();
        let mut tx = store.begin().await.unwrap();
        let record = tx
            .lock_otp_defence(account)
            .await
            .unwrap()
            .unwrap()
            .to_record();
        assert_eq!(record.challenges.len(), 1);
        assert_eq!(record.challenges[0].challenge_id, new_challenge);
        assert_eq!(record.challenges[0].failed_attempts, 0);
        assert_eq!(record.last_terminal_challenge_id, Some(challenge));
        assert_eq!(record.last_attempt_id, last);
        assert_eq!(record.issues.len(), 2);
        let old_request = tx.read_otp_login_request(&tag).await.unwrap().unwrap();
        let new_request = tx.read_otp_login_request(&new_tag).await.unwrap().unwrap();
        assert_eq!(old_request.code_tag(), &code);
        assert_eq!(old_request.binding().unwrap().challenge_id, challenge);
        assert_eq!(new_request.binding().unwrap().challenge_id, new_challenge);
        assert_eq!(new_request.code_tag(), &new_code);
        tx.commit().await.unwrap();
        assert!(store.begin_otp_login_attempt(&tag).await.unwrap().is_none());
        assert!(
            store
                .begin_otp_login_attempt(&new_tag)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(otp_effect_counts(account).await, (0, 0, 0));
    }
}

async fn historical_sign_in_request(
    store: &PgStore,
    conn: &mut PgConnection,
    at: i64,
) -> (AccountId, EmailIdentityId, OtpChallengeId, [u8; 32]) {
    use duovault_domain::otp_passkey_defence::{AccountOtpDefence, OtpIssueOutcome, OtpPurpose};
    let (account, identity) = seed_login_account_at(store, 100, at).await;
    let challenge = OtpChallengeId::new();
    let tag = random_tag();
    let code = random_tag();
    let mut expected = AccountOtpDefence::genesis(account, UnixSeconds::new(at));
    assert!(matches!(
        expected.issue(
            challenge,
            OtpPurpose::SignIn,
            identity,
            UnixSeconds::new(at)
        ),
        OtpIssueOutcome::Issued { .. }
    ));
    let mut fixture = conn.begin().await.unwrap();
    sqlx::query("INSERT INTO app.account_otp_defences(account_id,suppressed_burns,last_event_at,generation) VALUES($1,0,to_timestamp($2),1)")
        .bind(account.as_uuid()).bind(at).execute(&mut *fixture).await.unwrap();
    sqlx::query("UPDATE app.account_otp_defences SET sign_in_challenge_id=$2,sign_in_email_identity_id=$3,sign_in_issued_at=to_timestamp($4),sign_in_expires_at=to_timestamp($4+600),sign_in_failed_attempts=0,issue_1_purpose='sign_in',issue_1_email_identity_id=$3,issue_1_issued_at=to_timestamp($4),generation=2,last_mutation_kind='challenge_issued',last_mutation_id=$2 WHERE account_id=$1")
        .bind(account.as_uuid()).bind(challenge.as_uuid()).bind(identity.as_uuid()).bind(at).execute(&mut *fixture).await.unwrap();
    sqlx::query("INSERT INTO app.account_otp_defence_refs(account_id,identifier,identifier_kind,purpose,email_identity_id,recorded_at,resulting_generation) VALUES($1,$2,'challenge','sign_in',$3,to_timestamp($4),2)")
        .bind(account.as_uuid()).bind(challenge.as_uuid()).bind(identity.as_uuid()).bind(at).execute(&mut *fixture).await.unwrap();
    sqlx::query("INSERT INTO app.otp_login_requests(request_tag,account_id,challenge_id,email_identity_id,code_tag,tag_key_version,created_at,expires_at) VALUES($1,$2,$3,$4,$5,1,to_timestamp($6),to_timestamp($6+600))")
        .bind(tag.as_slice()).bind(account.as_uuid()).bind(challenge.as_uuid()).bind(identity.as_uuid()).bind(code.as_slice()).bind(at).execute(&mut *fixture).await.unwrap();
    fixture.commit().await.unwrap();
    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        tx.lock_otp_defence(account)
            .await
            .unwrap()
            .unwrap()
            .to_record(),
        expected.to_record()
    );
    tx.commit().await.unwrap();
    (account, identity, challenge, tag)
}

async fn request_exists(conn: &mut PgConnection, tag: &[u8; 32]) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.otp_login_requests WHERE request_tag=$1)")
        .bind(tag.as_slice())
        .fetch_one(conn)
        .await
        .unwrap()
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_second_issue_after_real_challenge_expiry() {
    // Construct a fake historical aggregate through ordinary domain and SQL
    // guards within the permitted 300-second event window; no clock changes.
    // The remaining ~311s elapse on actual PG17 time, allowing 10s setup
    // margin inside the guard window rather than relying on host clock skew.
    let store = store().await;
    let mut conn = admin().await;
    let at: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint-290",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let (account, identity, challenge, tag) =
        historical_sign_in_request(&store, &mut conn, at).await;
    // A separate genuine historical challenge with an abandoned fifth Tx1.
    // Wait for both using the existing expiry wait rather than altering DB time.
    let pending_at: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint-290",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let (pending_account, _, pending_challenge, pending_tag) =
        historical_sign_in_request(&store, &mut conn, pending_at).await;
    for _ in 0..4 {
        let ticket = store
            .begin_otp_login_attempt(&pending_tag)
            .await
            .unwrap()
            .unwrap();
        let mut tx = store.begin().await.unwrap();
        assert!(matches!(
            tx.complete_otp_login(ticket, |_, _| Ok(false))
                .await
                .unwrap(),
            OtpVerificationWriteOutcome::Failed
        ));
        tx.commit().await.unwrap();
    }
    let pending_ticket = store
        .begin_otp_login_attempt(&pending_tag)
        .await
        .unwrap()
        .unwrap();
    let pending_attempt = pending_ticket.attempt_id();
    let remaining: i64 = sqlx::query_scalar("SELECT GREATEST(0,$1-extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint+1)")
        .bind(at.max(pending_at) + duovault_domain::cto_policy::OTP_CHALLENGE_TTL_SECS).fetch_one(&mut conn).await.unwrap();
    tokio::time::sleep(Duration::from_secs(u64::try_from(remaining).unwrap())).await;
    let expired: bool = sqlx::query_scalar(
        "SELECT expires_at <= clock_timestamp() FROM app.otp_login_requests WHERE request_tag=$1",
    )
    .bind(tag.as_slice())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert!(expired);
    let new_challenge = OtpChallengeId::new();
    let new_tag = random_tag();
    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        tx.issue_sign_in_otp(
            account,
            identity,
            new_challenge,
            OtpRequestTags::new(&new_tag, &random_tag(), 1)
        )
        .await
        .unwrap(),
        OtpIssueWriteOutcome::Issued
    );
    tx.commit().await.unwrap();
    let mut tx = store.begin().await.unwrap();
    let record = tx
        .lock_otp_defence(account)
        .await
        .unwrap()
        .unwrap()
        .to_record();
    assert_eq!(record.challenges.len(), 1);
    assert_eq!(record.challenges[0].challenge_id, new_challenge);
    assert_eq!(record.challenges[0].failed_attempts, 0);
    assert_eq!(record.last_terminal_challenge_id, Some(challenge));
    assert_eq!(record.issues.len(), 2);
    assert!(record.last_attempt_id.is_none());
    tx.commit().await.unwrap();
    assert!(store.begin_otp_login_attempt(&tag).await.unwrap().is_none());
    assert!(
        store
            .begin_otp_login_attempt(&new_tag)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(otp_effect_counts(account).await, (0, 0, 0));
    // No cleanup may wait on or bypass a source lock (nor delete a pending
    // expired attempt's immutable request). Original expiry assertions above
    // still exercised the real, retained old row.
    let mut held = conn.begin().await.unwrap();
    sqlx::query("SELECT account_id FROM app.account_otp_defences WHERE account_id=$1 FOR UPDATE")
        .bind(account.as_uuid())
        .execute(&mut *held)
        .await
        .unwrap();
    assert!(store.cleanup_expired_otp_login_requests().await.unwrap() <= 100);
    assert!(request_exists(&mut held, &tag).await);
    assert!(request_exists(&mut held, &pending_tag).await);
    held.rollback().await.unwrap();

    assert!(store.cleanup_expired_otp_login_requests().await.unwrap() <= 100);
    assert!(!request_exists(&mut conn, &tag).await);
    assert!(request_exists(&mut conn, &pending_tag).await);
    assert!(request_exists(&mut conn, &new_tag).await);
    // Expired admission can still be resolved without ever comparing a code.
    let mut complete = store.begin().await.unwrap();
    assert!(matches!(
        complete
            .complete_otp_login(pending_ticket, |_, _| {
                panic!("expired admission must never compare")
            })
            .await
            .unwrap(),
        OtpVerificationWriteOutcome::NotAvailable
    ));
    complete.commit().await.unwrap();
    let mut tx = store.begin().await.unwrap();
    let observed = tx
        .lock_otp_defence(pending_account)
        .await
        .unwrap()
        .unwrap()
        .to_record();
    assert!(observed.challenges.is_empty());
    assert_eq!(observed.last_attempt_id, Some(pending_attempt));
    assert_eq!(observed.last_terminal_challenge_id, Some(pending_challenge));
    assert_eq!(
        observed.last_attempt_outcome,
        Some(duovault_domain::otp_passkey_defence::OtpRecordedOutcome::Failed)
    );
    assert!(observed.last_burn_witness_at.is_some());
    tx.commit().await.unwrap();
    let counts = otp_effect_counts(pending_account).await;
    assert_eq!(counts, (1, 2, 0));
    assert!(store.cleanup_expired_otp_login_requests().await.unwrap() <= 100);
    assert!(!request_exists(&mut conn, &pending_tag).await);
    // Cleanup cannot modify the authoritative defence/effects or replay them.
    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        tx.lock_otp_defence(pending_account)
            .await
            .unwrap()
            .unwrap()
            .to_record(),
        observed
    );
    tx.commit().await.unwrap();
    assert_eq!(otp_effect_counts(pending_account).await, counts);
    let expired_witness: bool = sqlx::query_scalar("SELECT otp_attempt_expired FROM app.account_audit_log_entries WHERE account_id=$1 AND source_kind='otp_attempt' AND source_operation_id=$2 AND kind='otp_challenge_burned'")
        .bind(pending_account.as_uuid()).bind(pending_attempt.as_uuid())
        .fetch_one(&mut conn).await.unwrap();
    assert!(expired_witness);
    let refs: i64 = sqlx::query_scalar("SELECT count(*) FROM app.account_otp_defence_refs WHERE account_id=$1 AND identifier IN ($2, $3)")
        .bind(pending_account.as_uuid()).bind(pending_challenge.as_uuid()).bind(pending_attempt.as_uuid())
        .fetch_one(&mut conn).await.unwrap();
    assert_eq!(refs, 2);
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_stale_tickets_and_abandoned_fifth_each_count_once_without_comparison() {
    let store = store().await;
    let mut stale = Vec::new();
    for failed in [0, 0, 4] {
        let (account, identity) = seed_login_account(&store, 100).await;
        let challenge = OtpChallengeId::new();
        let tag = random_tag();
        let mut tx = store.begin().await.unwrap();
        assert_eq!(
            tx.issue_sign_in_otp(
                account,
                identity,
                challenge,
                OtpRequestTags::new(&tag, &random_tag(), 1)
            )
            .await
            .unwrap(),
            OtpIssueWriteOutcome::Issued
        );
        tx.commit().await.unwrap();
        for _ in 0..failed {
            let ticket = store.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
            let mut tx = store.begin().await.unwrap();
            assert!(matches!(
                tx.complete_otp_login(ticket, |_, _| Ok(false))
                    .await
                    .unwrap(),
                OtpVerificationWriteOutcome::Failed
            ));
            tx.commit().await.unwrap();
        }
        let ticket = store.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
        let attempt = ticket.attempt_id();
        // Last ticket intentionally discarded: real abandoned Tx1, no comparator.
        stale.push((
            account,
            tag,
            challenge,
            attempt,
            if failed == 4 { None } else { Some(ticket) },
        ));
    }
    tokio::time::sleep(Duration::from_secs(
        u64::try_from(duovault_domain::cto_policy::OTP_VERIFICATION_ADMISSION_TTL_SECS + 1)
            .unwrap(),
    ))
    .await;
    for (index, (account, tag, challenge, attempt, ticket)) in stale.into_iter().enumerate() {
        let called = std::sync::atomic::AtomicUsize::new(0);
        let new_ticket = if index == 0 {
            // Observation + next admission are one CAS transition.
            let new = store.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
            let mut tx = store.begin().await.unwrap();
            let record = tx
                .lock_otp_defence(account)
                .await
                .unwrap()
                .unwrap()
                .to_record();
            assert_eq!(record.generation, 4);
            assert_eq!(record.challenges[0].failed_attempts, 1);
            assert_eq!(
                record.challenges[0].in_flight_attempt_id,
                Some(new.attempt_id())
            );
            assert_eq!(record.last_attempt_id, Some(attempt));
            tx.commit().await.unwrap();
            Some(new)
        } else {
            None
        };
        if let Some(old) = ticket {
            let mut tx = store.begin().await.unwrap();
            assert!(matches!(
                tx.complete_otp_login(old, |_, _| {
                    called.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(true)
                })
                .await
                .unwrap(),
                OtpVerificationWriteOutcome::NotAvailable
            ));
            tx.commit().await.unwrap();
            assert_eq!(called.load(std::sync::atomic::Ordering::SeqCst), 0);
            let mut tx = store.begin().await.unwrap();
            let record = tx
                .lock_otp_defence(account)
                .await
                .unwrap()
                .unwrap()
                .to_record();
            assert_eq!(record.generation, 4);
            assert_eq!(record.challenges[0].failed_attempts, 1);
            assert_eq!(record.last_attempt_id, Some(attempt));
            assert_eq!(
                record.challenges[0].in_flight_attempt_id,
                new_ticket.as_ref().map(|t| t.attempt_id())
            );
            tx.commit().await.unwrap();
            assert_eq!(otp_effect_counts(account).await, (0, 0, 0));
        } else {
            assert!(store.begin_otp_login_attempt(&tag).await.unwrap().is_none());
            let mut tx = store.begin().await.unwrap();
            let record = tx
                .lock_otp_defence(account)
                .await
                .unwrap()
                .unwrap()
                .to_record();
            assert_eq!(record.generation, 12);
            assert!(record.challenges.is_empty());
            assert_eq!(record.last_terminal_challenge_id, Some(challenge));
            assert_eq!(record.last_attempt_id, Some(attempt));
            assert!(record.last_burn_witness_at.is_some());
            tx.commit().await.unwrap();
            assert_eq!(otp_effect_counts(account).await, (1, 2, 0));
            assert!(store.begin_otp_login_attempt(&tag).await.unwrap().is_none());
            assert_eq!(otp_effect_counts(account).await, (1, 2, 0));
        }
    }
}

// Produce a valid fake domain transition and ledger append through unmodified
// schema guards. These are fixture bundles, not bypasses or new public APIs.
async fn fixture_ledger_append(
    conn: &mut PgConnection,
    account: AccountId,
    op: Uuid,
    family: &str,
    kind: &str,
    outcome: &str,
    at: i64,
) {
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,2,$3,$4,$5,$6,2,to_timestamp($7))")
       .bind(account.as_uuid()).bind(op).bind(random_tag().as_slice()).bind(family).bind(kind).bind(outcome).bind(at).execute(&mut *conn).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1")
        .bind(account.as_uuid()).bind(at).execute(conn).await.unwrap();
}

async fn fixture_change_authority(account: AccountId, identity: EmailIdentityId, action: &str) {
    let mut conn = admin().await;
    let mut fixture = conn.begin().await.unwrap();
    fixture_apply_authority(&mut fixture, account, identity, action).await;
    fixture.commit().await.unwrap();
}

pub(super) async fn fixture_apply_authority(
    fixture: &mut PgConnection,
    account: AccountId,
    identity: EmailIdentityId,
    action: &str,
) {
    let at: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint",
    )
    .fetch_one(&mut *fixture)
    .await
    .unwrap();
    let op = Uuid::new_v4();
    let device: Uuid = sqlx::query_scalar(
        "SELECT primary_device_id FROM app.account_device_registries WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut *fixture)
    .await
    .unwrap();
    match action {
        "lock" => {
            let lock = Uuid::new_v4();
            sqlx::query("UPDATE app.account_locks SET state_kind='locked',lock_id=$2,locked_at=to_timestamp($3),lock_reason='precautionary',lock_authority='recovery_key',lock_epoch=1,generation=2,last_event_at=to_timestamp($3),last_operation_id=$4,last_operation_kind='locked',last_operation_lock_id=$2,last_operation_reason='precautionary',last_operation_authority='recovery_key' WHERE account_id=$1")
                .bind(account.as_uuid()).bind(lock).bind(at).bind(op).execute(&mut *fixture).await.unwrap();
            sqlx::query("INSERT INTO app.account_lock_operations(account_id,operation_id,operation_kind,lock_id,reason,authority,occurred_at,resulting_state_kind,resulting_lock_epoch,resulting_generation) VALUES($1,$2,'locked',$3,'precautionary','recovery_key',to_timestamp($4),'locked',1,2)")
                .bind(account.as_uuid()).bind(op).bind(lock).bind(at).execute(&mut *fixture).await.unwrap();
        }
        "close" => {
            fixture_ledger_append(
                &mut *fixture,
                account,
                op,
                "account_closure",
                "confirm_closure",
                "closed",
                at,
            )
            .await;
            sqlx::query("UPDATE app.account_closures SET state_kind='closed',closure_id=$2,closed_at=to_timestamp($3),deletion_deadline=to_timestamp($3+2592000),generation=2,last_event_at=to_timestamp($3),last_operation_id=$4,last_operation_kind='confirm_closure',last_operation_device_id=$5,last_operation_method='vault_password',last_operation_contact_identity_id=$6 WHERE account_id=$1")
                .bind(account.as_uuid()).bind(Uuid::new_v4()).bind(at).bind(op).bind(device).bind(identity.as_uuid()).execute(&mut *fixture).await.unwrap();
            sqlx::query("INSERT INTO app.account_closure_obligations(account_id,item_kind,backup_disposition,status_kind,completed_kind) VALUES($1,'backup','no_backup','completed','no_backup')")
                .bind(account.as_uuid()).execute(&mut *fixture).await.unwrap();
        }
        "email" => {
            let next = EmailIdentityId::new();
            sqlx::query("INSERT INTO app.email_identities(identity_id,lookup_tag,tag_key_version,created_at) VALUES($1,$2,1,to_timestamp($3))")
                .bind(next.as_uuid()).bind(random_tag().as_slice()).bind(at).execute(&mut *fixture).await.unwrap();
            fixture_ledger_append(
                &mut *fixture,
                account,
                op,
                "account_email_change",
                "apply_with_old_email_access",
                "applied",
                at,
            )
            .await;
            sqlx::query("UPDATE app.account_email_changes SET current_identity_id=$2,generation=2,last_event_at=to_timestamp($3),last_operation_id=$4,last_operation_kind='apply_with_old_email_access',last_operation_outcome='applied',last_operation_recorded_at=to_timestamp($3),last_operation_device_id=$5,last_operation_method='vault_password',last_operation_from_identity_id=$6,last_operation_to_identity_id=$2 WHERE account_id=$1")
                .bind(account.as_uuid()).bind(next.as_uuid()).bind(at).bind(op).bind(device).bind(identity.as_uuid()).execute(&mut *fixture).await.unwrap();
        }
        _ => panic!("unexpected fake transition"),
    }
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_authority_changed_between_transactions_denies_without_comparing() {
    let store = store().await;
    for action in ["lock", "close", "email"] {
        let (account, identity) = seed_login_account(&store, 100).await;
        let tag = random_tag();
        let mut tx = store.begin().await.unwrap();
        assert_eq!(
            tx.issue_sign_in_otp(
                account,
                identity,
                OtpChallengeId::new(),
                OtpRequestTags::new(&tag, &random_tag(), 1)
            )
            .await
            .unwrap(),
            OtpIssueWriteOutcome::Issued
        );
        tx.commit().await.unwrap();
        let ticket = store.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
        let attempt = ticket.attempt_id();
        fixture_change_authority(account, identity, action).await;
        let called = std::sync::atomic::AtomicUsize::new(0);
        let mut tx = store.begin().await.unwrap();
        assert!(matches!(
            tx.complete_otp_login(ticket, |_, _| {
                called.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(true)
            })
            .await
            .unwrap(),
            OtpVerificationWriteOutcome::NotAvailable
        ));
        assert_eq!(called.load(std::sync::atomic::Ordering::SeqCst), 0);
        tx.commit().await.unwrap();
        let mut tx = store.begin().await.unwrap();
        let record = tx
            .lock_otp_defence(account)
            .await
            .unwrap()
            .unwrap()
            .to_record();
        assert_eq!(record.challenges[0].in_flight_attempt_id, Some(attempt));
        assert_eq!(record.challenges[0].failed_attempts, 0);
        tx.commit().await.unwrap();
        assert_eq!(otp_effect_counts(account).await, (0, 0, 0));
    }
}

// Fake unrelated audit events consume all remaining slots through the normal
// head+entry guard. No policy edits, no forged production events.
async fn fixture_fill_audit(account: AccountId) {
    let mut conn = admin().await;
    let mut fixture = conn.begin().await.unwrap();
    let at: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint",
    )
    .fetch_one(&mut *fixture)
    .await
    .unwrap();
    for sequence in [2i64, 3i64] {
        let op = Uuid::new_v4();
        sqlx::query("UPDATE app.account_audit_logs SET generation=generation+1,last_sequence=$2,last_occurred_at=to_timestamp($3),last_operation_kind='append',last_operation_id=$4,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind='otp_attempt',last_operation_entry_kind='otp_verified_after_failures',last_operation_actor_kind='account',last_operation_actor_device_id=NULL,last_operation_subject_kind='none',last_operation_subject_id=NULL,last_operation_sequence=$2,last_operation_otp_purpose='defensive_old_email',last_operation_otp_previous_failed_attempts=1 WHERE account_id=$1")
            .bind(account.as_uuid()).bind(sequence).bind(at).bind(op).execute(&mut *fixture).await.unwrap();
        sqlx::query("INSERT INTO app.account_audit_log_entries(account_id,sequence,source_kind,source_operation_id,kind,actor_kind,subject_kind,occurred_at,otp_purpose,otp_previous_failed_attempts) VALUES($1,$2,'otp_attempt',$3,'otp_verified_after_failures','account','none',to_timestamp($4),'defensive_old_email',1)")
            .bind(account.as_uuid()).bind(sequence).bind(op).bind(at).execute(&mut *fixture).await.unwrap();
    }
    fixture.commit().await.unwrap();
}

async fn fixture_purge_audit(account: AccountId) {
    let mut conn = admin().await;
    let mut fixture = conn.begin().await.unwrap();
    let at: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint",
    )
    .fetch_one(&mut *fixture)
    .await
    .unwrap();
    sqlx::query("UPDATE app.account_audit_logs SET generation=generation+1,purged_count=3,first_sequence=4,last_operation_kind='purge',last_operation_id=$2,last_operation_recorded_at=to_timestamp($3),last_operation_source_kind=NULL,last_operation_entry_kind=NULL,last_operation_actor_kind=NULL,last_operation_actor_device_id=NULL,last_operation_subject_kind=NULL,last_operation_subject_id=NULL,last_operation_sequence=NULL,last_operation_otp_purpose=NULL,last_operation_otp_previous_failed_attempts=NULL,last_operation_purged_count=3,last_operation_through_sequence=3 WHERE account_id=$1")
        .bind(account.as_uuid()).bind(Uuid::new_v4()).bind(at).execute(&mut *fixture).await.unwrap();
    sqlx::query("DELETE FROM app.account_audit_log_entries WHERE account_id=$1 AND sequence<=3")
        .bind(account.as_uuid())
        .execute(&mut *fixture)
        .await
        .unwrap();
    fixture.commit().await.unwrap();
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_audit_fills_between_transactions_rolls_back_pending_then_expiry_counts_once() {
    let store = store().await;
    let (account, identity) = seed_login_account_with_policy(&store, 3, 1, now()).await;
    let tag = random_tag();
    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        tx.issue_sign_in_otp(
            account,
            identity,
            OtpChallengeId::new(),
            OtpRequestTags::new(&tag, &random_tag(), 1)
        )
        .await
        .unwrap(),
        OtpIssueWriteOutcome::Issued
    );
    tx.commit().await.unwrap();
    let ticket = store.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
    let attempt = ticket.attempt_id();
    fixture_fill_audit(account).await;
    let called = std::sync::atomic::AtomicUsize::new(0);
    let mut tx = store.begin().await.unwrap();
    assert!(matches!(
        tx.complete_otp_login(ticket, |_, _| {
            called.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(true)
        })
        .await,
        Err(StoreError::OtpAuditUnavailable)
    ));
    assert_eq!(called.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(tx.commit().await, Err(StoreError::TransactionFailed));
    let mut tx = store.begin().await.unwrap();
    let record = tx
        .lock_otp_defence(account)
        .await
        .unwrap()
        .unwrap()
        .to_record();
    assert_eq!(record.challenges[0].in_flight_attempt_id, Some(attempt));
    assert_eq!(record.challenges[0].failed_attempts, 0);
    tx.commit().await.unwrap();
    assert_eq!(otp_effect_counts(account).await, (2, 0, 0));
    tokio::time::sleep(Duration::from_secs(
        u64::try_from(duovault_domain::cto_policy::OTP_VERIFICATION_ADMISSION_TTL_SECS + 1)
            .unwrap(),
    ))
    .await;
    // Retention policy was one second in this isolated fake fixture; purge
    // follows the schema's ordinary guarded complete purge, restoring capacity.
    fixture_purge_audit(account).await;
    let new_ticket = store.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
    let mut tx = store.begin().await.unwrap();
    let record = tx
        .lock_otp_defence(account)
        .await
        .unwrap()
        .unwrap()
        .to_record();
    assert_eq!(record.challenges[0].failed_attempts, 1);
    assert_eq!(record.last_attempt_id, Some(attempt));
    assert_eq!(
        record.challenges[0].in_flight_attempt_id,
        Some(new_ticket.attempt_id())
    );
    tx.commit().await.unwrap();
    assert_eq!(otp_effect_counts(account).await, (0, 0, 0));
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn login_email_lookup_is_current_only_and_does_not_authorize_issuance() {
    let store = store().await;
    let (account, identity) = seed_login_account(&store, 100).await;
    let mut tag = [0; 32];
    tag[..16].copy_from_slice(identity.as_uuid().as_bytes());
    tag[16..].copy_from_slice(identity.as_uuid().as_bytes());
    let orphan_id = EmailIdentityId::new();
    let orphan_tag = random_tag();
    let mut fixture = admin().await;
    sqlx::query("INSERT INTO app.email_identities(identity_id,lookup_tag,tag_key_version,created_at) VALUES($1,$2,1,date_trunc('second',clock_timestamp()))")
        .bind(orphan_id.as_uuid()).bind(orphan_tag.as_slice()).execute(&mut fixture).await.unwrap();
    let mut tx = store.begin().await.unwrap();
    let target = tx.lookup_login_email(&tag).await.unwrap().unwrap();
    assert_eq!(target.account_id(), account);
    assert_eq!(target.email_identity_id(), identity);
    assert!(tx.lookup_login_email(&orphan_tag).await.unwrap().is_none());
    assert!(
        tx.lookup_login_email(&random_tag())
            .await
            .unwrap()
            .is_none()
    );
    tx.commit().await.unwrap();

    // A read is only candidate resolution: changing email after lookup
    // invalidates the old candidate under issue_sign_in_otp's own locks.
    fixture_change_authority(account, identity, "email").await;
    let mut tx = store.begin().await.unwrap();
    assert!(tx.lookup_login_email(&tag).await.unwrap().is_none());
    assert_eq!(
        tx.issue_sign_in_otp(
            target.account_id(),
            target.email_identity_id(),
            OtpChallengeId::new(),
            OtpRequestTags::new(&random_tag(), &random_tag(), 1)
        )
        .await
        .unwrap(),
        OtpIssueWriteOutcome::NotIssued
    );
    tx.commit().await.unwrap();

    let new_tag: Vec<u8> = sqlx::query_scalar("SELECT e.lookup_tag FROM app.email_identities e JOIN app.account_email_changes a ON a.current_identity_id=e.identity_id WHERE a.account_id=$1")
        .bind(account.as_uuid()).fetch_one(&mut fixture).await.unwrap();
    let new_tag: [u8; 32] = new_tag.try_into().unwrap();
    let mut tx = store.begin().await.unwrap();
    let current = tx.lookup_login_email(&new_tag).await.unwrap().unwrap();
    assert_eq!(current.account_id(), account);
    assert_ne!(current.email_identity_id(), identity);
    tx.commit().await.unwrap();
    fixture_change_authority(account, current.email_identity_id(), "lock").await;
    let mut tx = store.begin().await.unwrap();
    // Lookup is intentionally not an authorization (locked candidate exists).
    let current = tx.lookup_login_email(&new_tag).await.unwrap().unwrap();
    assert_eq!(
        tx.issue_sign_in_otp(
            current.account_id(),
            current.email_identity_id(),
            OtpChallengeId::new(),
            OtpRequestTags::new(&random_tag(), &random_tag(), 1)
        )
        .await
        .unwrap(),
        OtpIssueWriteOutcome::NotIssued
    );
    tx.commit().await.unwrap();
}

async fn projection_rows(account: AccountId) -> Vec<(String, bool, i64)> {
    sqlx::query_as("SELECT d.recipient_kind,p.eligible,p.version FROM app.notification_eligibility p JOIN app.notification_deliveries d USING(delivery_id) WHERE d.recipient_account_id=$1 ORDER BY d.recipient_kind,p.version")
        .bind(account.as_uuid()).fetch_all(&mut admin().await).await.unwrap()
}

pub(super) async fn prepare_burn(
    store: &PgStore,
    account: AccountId,
    identity: EmailIdentityId,
) -> duovault_postgres::OtpAdmissionTicket {
    let tag = random_tag();
    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        tx.issue_sign_in_otp(
            account,
            identity,
            OtpChallengeId::new(),
            OtpRequestTags::new(&tag, &random_tag(), 1)
        )
        .await
        .unwrap(),
        OtpIssueWriteOutcome::Issued
    );
    tx.commit().await.unwrap();
    for _ in 0..4 {
        let ticket = store.begin_otp_login_attempt(&tag).await.unwrap().unwrap();
        let mut tx = store.begin().await.unwrap();
        assert!(matches!(
            tx.complete_otp_login(ticket, |_, _| Ok(false))
                .await
                .unwrap(),
            OtpVerificationWriteOutcome::Failed
        ));
        tx.commit().await.unwrap();
    }
    store.begin_otp_login_attempt(&tag).await.unwrap().unwrap()
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn projection_source_mutation_atomic_and_only_email_eligible() {
    let store = store().await;
    for action in ["email", "close", "lock"] {
        let (account, identity) = seed_login_account(&store, 100).await;
        let ticket = prepare_burn(&store, account, identity).await;
        let mut tx = store.begin().await.unwrap();
        assert!(matches!(
            tx.complete_otp_login(ticket, |_, _| Ok(false))
                .await
                .unwrap(),
            OtpVerificationWriteOutcome::Failed
        ));
        tx.commit().await.unwrap();
        assert_eq!(
            projection_rows(account).await,
            vec![("email_identity".into(), true, 1)]
        );
        let mut app = PgConnection::connect(url(APP_URL_VAR).as_str())
            .await
            .map_err(|_| "app connection")
            .unwrap();
        let (delivery,push):(Uuid,Uuid)=sqlx::query_as("SELECT (SELECT delivery_id FROM app.notification_deliveries WHERE recipient_account_id=$1 AND recipient_kind='email_identity'),(SELECT delivery_id FROM app.notification_deliveries WHERE recipient_account_id=$1 AND recipient_kind='push_device')")
            .bind(account.as_uuid()).fetch_one(&mut app).await.unwrap();
        // Historical unsupported rows cannot be projected later.
        let error = sqlx::query("INSERT INTO app.notification_eligibility VALUES($1,true,1)")
            .bind(push)
            .execute(&mut app)
            .await
            .unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("55000")
        );
        let expected = if action == "lock" {
            (true, 1_i64)
        } else {
            (false, 2_i64)
        };
        let mut change = app.begin().await.unwrap();
        fixture_apply_authority(&mut change, account, identity, action).await;
        let inside: (bool, i64) = sqlx::query_as(
            "SELECT eligible,version FROM app.notification_eligibility WHERE delivery_id=$1",
        )
        .bind(delivery)
        .fetch_one(&mut *change)
        .await
        .unwrap();
        assert_eq!(inside, expected);
        assert_eq!(
            projection_rows(account).await,
            vec![("email_identity".into(), true, 1)]
        );
        change.rollback().await.unwrap();
        assert_eq!(
            projection_rows(account).await,
            vec![("email_identity".into(), true, 1)]
        );
        let mut change = app.begin().await.unwrap();
        fixture_apply_authority(&mut change, account, identity, action).await;
        change.commit().await.unwrap();
        assert_eq!(
            projection_rows(account).await,
            vec![("email_identity".into(), expected.0, expected.1)]
        );
        let error=sqlx::query("UPDATE app.notification_eligibility SET eligible=true,version=version+1 WHERE delivery_id=$1").bind(delivery).execute(&mut app).await.unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("55000")
        );
        assert_eq!(
            projection_rows(account).await,
            vec![("email_identity".into(), expected.0, expected.1)]
        );
    }
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn projection_source_change_waits_for_otp_genesis_and_invalidates() {
    let store = store().await;
    let (account, identity) = seed_login_account(&store, 100).await;
    let ticket = prepare_burn(&store, account, identity).await;
    let mut tx = store.begin().await.unwrap();
    assert!(matches!(
        tx.complete_otp_login(ticket, |_, _| Ok(false))
            .await
            .unwrap(),
        OtpVerificationWriteOutcome::Failed
    ));
    assert!(projection_rows(account).await.is_empty());
    let mut app = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .map_err(|_| "app connection")
        .unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut app)
        .await
        .unwrap();
    sqlx::query("SET statement_timeout='15s'")
        .execute(&mut app)
        .await
        .unwrap();
    let other = tokio::spawn(async move {
        let mut change = app.begin().await.unwrap();
        fixture_apply_authority(&mut change, account, identity, "email").await;
        change.commit().await.unwrap();
    });
    let mut observer = admin().await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let blocked: bool = sqlx::query_scalar("SELECT cardinality(pg_blocking_pids($1))>0")
                .bind(pid)
                .fetch_one(&mut observer)
                .await
                .unwrap();
            if blocked {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("source update must wait on OTP source lock");
    tx.commit().await.unwrap();
    other.await.unwrap();
    assert_eq!(
        projection_rows(account).await,
        vec![("email_identity".into(), false, 2)]
    );
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn projection_expired_old_identity_attempt_resolves_current_email() {
    let store = store().await;
    let (account, old_identity) = seed_login_account(&store, 100).await;
    let ticket = prepare_burn(&store, account, old_identity).await;
    let attempt = ticket.attempt_id();
    // Pending fifth attempt survives authority change; the later issue
    // observes real expiry with current identity, not the old attempt identity.
    let mut app = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .map_err(|_| "app connection")
        .unwrap();
    let mut change = app.begin().await.unwrap();
    fixture_apply_authority(&mut change, account, old_identity, "email").await;
    change.commit().await.unwrap();
    let current: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut app)
    .await
    .unwrap();
    assert_ne!(current, old_identity.as_uuid());
    tokio::time::sleep(Duration::from_secs(
        u64::try_from(duovault_domain::cto_policy::OTP_VERIFICATION_ADMISSION_TTL_SECS + 1)
            .unwrap(),
    ))
    .await;
    let mut tx = store.begin().await.unwrap();
    let _outcome = tx
        .issue_sign_in_otp(
            account,
            EmailIdentityId::from_uuid(current).unwrap(),
            OtpChallengeId::new(),
            OtpRequestTags::new(&random_tag(), &random_tag(), 1),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (original, recipient, eligible, version):(Uuid,Uuid,bool,i64)=sqlx::query_as("SELECT r.email_identity_id,d.recipient_identity_id,p.eligible,p.version FROM app.account_otp_defence_refs r JOIN app.notification_deliveries d ON d.recipient_account_id=r.account_id AND d.source_operation_id=r.identifier JOIN app.notification_eligibility p ON p.delivery_id=d.delivery_id WHERE r.account_id=$1 AND r.identifier=$2").bind(account.as_uuid()).bind(attempt.as_uuid()).fetch_one(&mut app).await.unwrap();
    assert_eq!(
        (original, recipient, eligible, version),
        (old_identity.as_uuid(), current, true, 1)
    );
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tools/db/test_pg17.py")]
async fn projection_rejects_unwitnessed_and_historical_parent() {
    let store = store().await;
    let (account, identity) = seed_login_account(&store, 100).await;
    let mut app = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .map_err(|_| "app connection")
        .unwrap();
    let delivery = Uuid::new_v4();
    let operation = Uuid::new_v4();
    let mut tx = app.begin().await.unwrap();
    let parent = "WITH instant AS MATERIALIZED (SELECT date_trunc('second',clock_timestamp()) AS at) INSERT INTO app.notification_deliveries(delivery_id,source_kind,source_operation_id,kind_otp_purpose,kind_otp_suppressed_burns,recipient_kind,recipient_account_id,recipient_identity_id,context_kind,context_account_id,policy_max_attempts,policy_initial_backoff_seconds,policy_max_backoff_seconds,policy_jitter_percent,policy_claim_ttl_seconds,policy_max_delivery_age_seconds,policy_terminal_retention_seconds,occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation) SELECT $1,'otp_attempt',$2,'sign_in',0,'email_identity',$3,$4,'account',$3,3,1,100,0,60,3600,86400,at,at,'pending',0,at,1 FROM instant";
    sqlx::query(parent)
        .bind(delivery)
        .bind(operation)
        .bind(account.as_uuid())
        .bind(identity.as_uuid())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SAVEPOINT try_projection")
        .execute(&mut *tx)
        .await
        .unwrap();
    let error = sqlx::query("INSERT INTO app.notification_eligibility VALUES($1,true,1)")
        .bind(delivery)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
    sqlx::query("ROLLBACK TO SAVEPOINT try_projection")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let error = sqlx::query("INSERT INTO app.notification_eligibility VALUES($1,true,1)")
        .bind(delivery)
        .execute(&mut app)
        .await
        .unwrap_err();
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
    assert!(projection_rows(account).await.is_empty());
}
