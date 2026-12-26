//! Fake PG17 write protocol fixture; no route or comparison code.
use super::*;
use duovault_domain::ids::{EmailIdentityId, OtpChallengeId};
use duovault_postgres::{OtpIssueWriteOutcome, OtpRequestTags};

async fn seed_login_account(store: &PgStore, audit_cap: i64) -> (AccountId, EmailIdentityId) {
    let account = AccountId::new();
    let identity = EmailIdentityId::new();
    let at = now();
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
    sqlx::query("INSERT INTO app.account_audit_logs(account_id,phase,max_tracked_entries,retention_seconds,generation,first_sequence,last_sequence,purged_count,created_at,last_occurred_at,last_operation_kind,last_operation_id,last_operation_recorded_at,last_operation_source_kind,last_operation_entry_kind,last_operation_actor_kind,last_operation_actor_device_id,last_operation_subject_kind,last_operation_subject_id,last_operation_sequence) VALUES($1,'open',$2,31536000,2,1,1,0,to_timestamp($3),to_timestamp($3),'append',$4,to_timestamp($3),'genesis','account_created','account',$5,'device',$5,1)")
        .bind(account.as_uuid()).bind(audit_cap).bind(at).bind(operation).bind(device).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_audit_log_entries(account_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_device_id,subject_kind,subject_id,occurred_at) VALUES($1,1,'genesis',$2,'account_created','account',$3,'device',$3,to_timestamp($4))")
        .bind(account.as_uuid()).bind(operation).bind(device).bind(at).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    (account, identity)
}

fn random_tag() -> [u8; 32] {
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
