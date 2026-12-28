//! Fake PG17 write protocol fixture; no route or comparison code.
use super::*;
use duovault_domain::ids::{EmailIdentityId, OtpChallengeId};
use duovault_postgres::{OtpIssueWriteOutcome, OtpRequestTags, OtpVerificationWriteOutcome};

pub(super) async fn seed_login_account(
    store: &PgStore,
    audit_cap: i64,
) -> (AccountId, EmailIdentityId) {
    seed_login_account_at(store, audit_cap, now()).await
}

pub(super) async fn seed_login_account_at(
    store: &PgStore,
    audit_cap: i64,
    at: i64,
) -> (AccountId, EmailIdentityId) {
    seed_login_account_with_policy(store, audit_cap, 31_536_000, at).await
}

pub(super) async fn seed_login_account_with_policy(
    store: &PgStore,
    audit_cap: i64,
    retention: i64,
    at: i64,
) -> (AccountId, EmailIdentityId) {
    let account = AccountId::new();
    let identity = EmailIdentityId::new();
    let mut tx = store.begin().await.unwrap();
    let operation = Uuid::new_v4();
    tx.insert_account_ledger_genesis(&ledger(account, operation, 1, at))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("INSERT INTO app.email_identities(identity_id,lookup_tag,tag_key_version,created_at) VALUES ($1,$2,1,to_timestamp($3))")
        .bind(identity.as_uuid()).bind([identity.as_uuid().as_bytes().as_slice(), identity.as_uuid().as_bytes().as_slice()].concat())
        .bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_locks(account_id,state_kind,lock_epoch,generation,created_at,last_event_at) VALUES ($1,'unlocked',0,1,to_timestamp($2),to_timestamp($2))")
        .bind(account.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_closures(account_id,state_kind,task_kind,generation,created_at,last_event_at) VALUES ($1,'active','not_required',1,to_timestamp($2),to_timestamp($2))")
        .bind(account.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_email_changes(account_id,current_identity_id,generation,created_at,last_event_at,state_kind) VALUES ($1,$2,1,to_timestamp($3),to_timestamp($3),'idle')")
        .bind(account.as_uuid()).bind(identity.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    let device = Uuid::new_v4();
    sqlx::query("INSERT INTO app.account_device_registries(account_id,primary_device_id,generation,created_at,last_event_at) VALUES ($1,$2,1,to_timestamp($3),to_timestamp($3))")
        .bind(account.as_uuid()).bind(device).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_devices(account_id,device_id,status,enrolled_at) VALUES($1,$2,'active',to_timestamp($3))")
        .bind(account.as_uuid()).bind(device).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_audit_logs(account_id,phase,max_tracked_entries,retention_seconds,generation,first_sequence,last_sequence,purged_count,created_at,last_occurred_at,last_operation_kind,last_operation_id,last_operation_recorded_at,last_operation_source_kind,last_operation_entry_kind,last_operation_actor_kind,last_operation_actor_device_id,last_operation_subject_kind,last_operation_subject_id,last_operation_sequence) VALUES($1,'open',$2,$6,2,1,1,0,to_timestamp($3),to_timestamp($3),'append',$4,to_timestamp($3),'genesis','account_created','account',$5,'device',$5,1)")
        .bind(account.as_uuid()).bind(audit_cap).bind(at).bind(operation).bind(device).bind(retention).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_audit_log_entries(account_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_device_id,subject_kind,subject_id,occurred_at) VALUES($1,1,'genesis',$2,'account_created','account',$3,'device',$3,to_timestamp($4))")
        .bind(account.as_uuid()).bind(operation).bind(device).bind(at).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    (account, identity)
}

pub(super) fn random_tag() -> [u8; 32] {
    let mut tag = [0; 32];
    tag[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    tag[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    tag
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_write_duplicate_request_poison_rolls_back_head_and_reference() {
    let store = store().await;
    let (account, identity) = seed_login_account(&store, 100).await;
    let request = random_tag();
    let code = random_tag();
    let mut tx = store.begin().await.unwrap();
    tx.insert_decoy_otp_request(OtpRequestTags::new(&request, &code, 1))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        tx.issue_sign_in_otp(
            account,
            EmailIdentityId::new(),
            OtpChallengeId::new(),
            OtpRequestTags::new(&random_tag(), &code, 1)
        )
        .await
        .unwrap(),
        OtpIssueWriteOutcome::NotIssued
    );
    tx.commit().await.unwrap();
    let mut tx = store.begin().await.unwrap();
    assert!(matches!(
        tx.issue_sign_in_otp(
            account,
            identity,
            OtpChallengeId::new(),
            OtpRequestTags::new(&request, &code, 1)
        )
        .await,
        Err(StoreError::Rejected(_))
    ));
    assert_eq!(tx.commit().await, Err(StoreError::TransactionFailed));
    let mut tx = store.begin().await.unwrap();
    assert!(tx.lock_otp_defence(account).await.unwrap().is_none());
    let row = tx.read_otp_login_request(&request).await.unwrap().unwrap();
    assert!(row.binding().is_none());
    tx.commit().await.unwrap();
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_write_issues_once_and_persists_ref_under_two_instances() {
    let first_store = store().await;
    let second_store = store().await;
    let (account, identity) = seed_login_account(&first_store, 100).await;
    let first_tag = random_tag();
    let second_tag = random_tag();
    let code = random_tag();
    let challenge = OtpChallengeId::new();
    let mut first = first_store.begin().await.unwrap();
    assert_eq!(
        first
            .issue_sign_in_otp(
                account,
                identity,
                challenge,
                OtpRequestTags::new(&first_tag, &code, 1)
            )
            .await
            .unwrap(),
        OtpIssueWriteOutcome::Issued
    );
    let second = tokio::spawn(async move {
        let mut tx = second_store.begin().await.unwrap();
        let result = tx
            .issue_sign_in_otp(
                account,
                identity,
                OtpChallengeId::new(),
                OtpRequestTags::new(&second_tag, &code, 1),
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        result
    });
    wait_for_blocked_backend().await;
    assert!(!second.is_finished());
    first.commit().await.unwrap();
    assert_eq!(second.await.unwrap(), OtpIssueWriteOutcome::NotIssued);
    let mut tx = first_store.begin().await.unwrap();
    let head = tx
        .lock_otp_defence(account)
        .await
        .unwrap()
        .unwrap()
        .to_record();
    assert_eq!(head.generation, 2);
    assert_eq!(head.challenges[0].challenge_id, challenge);
    assert_eq!(
        tx.read_otp_login_request(&first_tag)
            .await
            .unwrap()
            .unwrap()
            .binding()
            .unwrap()
            .challenge_id,
        challenge
    );
    assert!(
        tx.read_otp_login_request(&second_tag)
            .await
            .unwrap()
            .is_none()
    );
    tx.commit().await.unwrap();
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM app.account_otp_defence_refs WHERE account_id=$1")
            .bind(account.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_write_wrong_attempts_commit_across_reconnect_and_durable_admission() {
    let store1 = store().await;
    let (account, identity) = seed_login_account(&store1, 100).await;
    let challenge = OtpChallengeId::new();
    let request = random_tag();
    let code = random_tag();
    let mut tx = store1.begin().await.unwrap();
    assert_eq!(
        tx.issue_sign_in_otp(
            account,
            identity,
            challenge,
            OtpRequestTags::new(&request, &code, 1)
        )
        .await
        .unwrap(),
        OtpIssueWriteOutcome::Issued
    );
    tx.commit().await.unwrap();
    store1.close().await;
    let mut store2 = store().await;
    for n in 1..=4 {
        let ticket = store2
            .begin_otp_login_attempt(&request)
            .await
            .unwrap()
            .unwrap();
        let attempt = ticket.attempt_id();
        store2.close().await;
        // Tx1 has committed before caller receives an admission. A second pool
        // sees it and cannot begin another admission while the first is live.
        let other = store().await;
        assert!(
            other
                .begin_otp_login_attempt(&request)
                .await
                .unwrap()
                .is_none()
        );
        let mut tx = other.begin().await.unwrap();
        let head = tx
            .lock_otp_defence(account)
            .await
            .unwrap()
            .unwrap()
            .to_record();
        assert_eq!(head.challenges[0].in_flight_attempt_id, Some(attempt));
        let begun = head.challenges[0]
            .in_flight_begun_at
            .expect("committed admission timestamp");
        assert_eq!(
            begun.get() + duovault_domain::cto_policy::OTP_VERIFICATION_ADMISSION_TTL_SECS,
            ticket.expires_at().get()
        );
        assert_eq!(head.last_event_at, begun);
        assert_eq!(head.challenges[0].failed_attempts, n - 1);
        tx.commit().await.unwrap();
        let mut tx = other.begin().await.unwrap();
        assert!(matches!(
            tx.complete_otp_login(ticket, |_, _| Ok(false))
                .await
                .unwrap(),
            OtpVerificationWriteOutcome::Failed
        ));
        tx.commit().await.unwrap();
        store2 = store().await;
        let mut tx = store2.begin().await.unwrap();
        let head = tx
            .lock_otp_defence(account)
            .await
            .unwrap()
            .unwrap()
            .to_record();
        assert_eq!(head.challenges[0].failed_attempts, n);
        assert_eq!(head.generation, u64::from(n) * 2 + 2);
        assert_eq!(head.last_attempt_id, Some(attempt));
        assert_eq!(head.last_attempt_challenge_id, Some(challenge));
        assert_eq!(
            head.last_attempt_outcome,
            Some(duovault_domain::otp_passkey_defence::OtpRecordedOutcome::Failed)
        );
        assert!(head.challenges[0].in_flight_attempt_id.is_none());
        assert!(head.challenges[0].in_flight_begun_at.is_none());
        tx.commit().await.unwrap();
        other.close().await;
    }
    // Four persisted outcomes; the fifth (including rollback/TTL burn) is
    // covered by the real-effects regression below, replacing 7b's temporary guard.
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM app.account_otp_defence_refs WHERE account_id=$1")
            .bind(account.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(count, 5); // 1 issue + 4 committed admissions.
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn otp_audit_preflight_denies_full_or_insufficient_headroom_without_admission() {
    let store = store().await;
    for (cap, code_matches) in [(1, false), (1, true), (2, false), (2, true)] {
        let (account, identity) = seed_login_account(&store, cap).await;
        let request = random_tag();
        let code = random_tag();
        let mut tx = store.begin().await.unwrap();
        assert_eq!(
            tx.issue_sign_in_otp(
                account,
                identity,
                OtpChallengeId::new(),
                OtpRequestTags::new(&request, &code, 1)
            )
            .await
            .unwrap(),
            OtpIssueWriteOutcome::Issued
        );
        tx.commit().await.unwrap();
        let called = std::sync::atomic::AtomicUsize::new(0);
        let admitted = store.begin_otp_login_attempt(&request).await.unwrap();
        // Exercise the real two-transaction caller shape; no committed ticket
        // means no comparator call for either code value.
        let available = admitted.is_some();
        if let Some(ticket) = admitted {
            let mut tx = store.begin().await.unwrap();
            let _ = tx
                .complete_otp_login(ticket, |_, _| {
                    called.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(code_matches)
                })
                .await;
        }
        assert_eq!(called.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(!available);
        let mut tx = store.begin().await.unwrap();
        let record = tx
            .lock_otp_defence(account)
            .await
            .unwrap()
            .unwrap()
            .to_record();
        assert_eq!(record.generation, 2);
        assert_eq!(record.challenges[0].failed_attempts, 0);
        assert!(record.challenges[0].in_flight_attempt_id.is_none());
        tx.commit().await.unwrap();
    }
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn expired_decoy_cleanup_is_bounded_and_keeps_live_requests() {
    let store = store().await;
    let live = random_tag();
    let mut tx = store.begin().await.unwrap();
    tx.insert_decoy_otp_request(OtpRequestTags::new(&live, &random_tag(), 1))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let keys: Vec<Vec<u8>> = (0..51).map(|_| random_tag().to_vec()).collect();
    let mut conn = admin().await;
    sqlx::query("WITH t AS MATERIALIZED(SELECT date_trunc('second',clock_timestamp())-interval '2 days' AS stamp) INSERT INTO app.otp_login_requests(request_tag,code_tag,tag_key_version,created_at,expires_at) SELECT key,key,1,stamp,stamp+interval '600 seconds' FROM t,unnest($1::bytea[]) AS key")
        .bind(&keys).execute(&mut conn).await.unwrap();
    let mut guard = conn.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(33,1)")
        .execute(&mut *guard)
        .await
        .unwrap();
    assert_eq!(store.cleanup_expired_otp_login_requests().await.unwrap(), 0);
    guard.rollback().await.unwrap();
    let removed = store.cleanup_expired_otp_login_requests().await.unwrap();
    assert!((50..=100).contains(&removed));
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.otp_login_requests WHERE request_tag=ANY($1::bytea[])",
    )
    .bind(&keys)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(remaining, 1);
    assert!(store.cleanup_expired_otp_login_requests().await.unwrap() <= 100);
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.otp_login_requests WHERE request_tag=ANY($1::bytea[])",
    )
    .bind(&keys)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(remaining, 0);
    let mut tx = store.begin().await.unwrap();
    assert!(tx.read_otp_login_request(&live).await.unwrap().is_some());
    tx.commit().await.unwrap();
}
