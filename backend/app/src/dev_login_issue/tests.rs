#![allow(clippy::unwrap_used)]
use super::*;
use duovault_contracts::login::OtpRequest;
use duovault_domain::ids::{AccountId, EmailIdentityId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::operation_ledger::{
    AccountOperationLedger, AccountOperationLedgerPolicy, OperationIntentFingerprint,
};
use duovault_postgres::DatabaseConfig;
use duovault_server_digest::{DigestKey, DigestPurpose, KeyVersion};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

pub(crate) fn keys() -> LoginKeys {
    let key =
        |purpose, byte| DigestKey::new(purpose, KeyVersion::new(1).unwrap(), &[byte; 32]).unwrap();
    LoginKeys {
        email_lookup: key(DigestPurpose::EmailLookup, 11),
        otp_code: key(DigestPurpose::OtpCode, 12),
        session_token: key(DigestPurpose::SessionToken, 13),
        login_request: key(DigestPurpose::LoginRequest, 14),
        rate_limit: key(DigestPurpose::RateLimitKey, 15),
    }
}

pub(crate) fn request(email: &str, installation: Uuid) -> OtpRequest {
    OtpRequest::from_json_bytes(
        format!(r#"{{"email":"{email}","installation_id":"{installation}"}}"#).as_bytes(),
    )
    .unwrap()
}

#[test]
fn service_refuses_disabled_and_nondev_config() {
    for env in [AppEnv::Dev, AppEnv::Production, AppEnv::Staging] {
        assert!(DevLoginIssue::from_config(&AppConfig { env, login: None }).is_none());
        assert_eq!(
            DevLoginIssue::from_config(&AppConfig {
                env,
                login: Some(keys())
            })
            .is_some(),
            env == AppEnv::Dev,
        );
    }
}

pub(crate) async fn store() -> PgStore {
    let config =
        DatabaseConfig::from_url(&std::env::var("DUETVAULT_TEST_PG17_APP_URL").unwrap()).unwrap();
    PgStore::connect(&config).await.unwrap()
}

pub(crate) async fn admin() -> PgConnection {
    PgConnection::connect(&std::env::var("DUETVAULT_TEST_PG17_ADMIN_URL").unwrap())
        .await
        .map_err(|_| "fixture connection")
        .unwrap()
}

// This is a disposable integration fixture, not the product seed command.
// The latter must use plan_account_creation and all genesis heads.
pub(crate) async fn seed(store: &PgStore, keys: &LoginKeys, email: &str) -> AccountId {
    seed_with_audit_cap(store, keys, email, 100).await
}

pub(crate) async fn seed_with_audit_cap(
    store: &PgStore,
    keys: &LoginKeys,
    email: &str,
    audit_cap: i64,
) -> AccountId {
    let account = AccountId::new();
    let identity = EmailIdentityId::new();
    let device = Uuid::new_v4();
    let operation = Uuid::new_v4();
    let mut conn = admin().await;
    let at: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let (ledger, _) = AccountOperationLedger::create_genesis(
        account,
        AccountOperationLedgerPolicy {
            max_tracked_entries: 200_000,
        },
        operation,
        OperationIntentFingerprint::from_bytes([1; 32]),
        UnixSeconds::new(at),
    )
    .unwrap();
    let mut tx = store.begin().await.unwrap();
    tx.insert_account_ledger_genesis(&ledger).await.unwrap();
    tx.commit().await.unwrap();
    let tag = keys.email_lookup.digest(&[email.as_bytes()]);
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("INSERT INTO app.email_identities(identity_id,lookup_tag,tag_key_version,created_at) VALUES ($1,$2,1,to_timestamp($3))")
        .bind(identity.as_uuid()).bind(tag.as_bytes().as_slice()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_locks(account_id,state_kind,lock_epoch,generation,created_at,last_event_at) VALUES ($1,'unlocked',0,1,to_timestamp($2),to_timestamp($2))")
        .bind(account.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_closures(account_id,state_kind,task_kind,generation,created_at,last_event_at) VALUES ($1,'active','not_required',1,to_timestamp($2),to_timestamp($2))")
        .bind(account.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_email_changes(account_id,current_identity_id,generation,created_at,last_event_at,state_kind) VALUES ($1,$2,1,to_timestamp($3),to_timestamp($3),'idle')")
        .bind(account.as_uuid()).bind(identity.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_device_registries(account_id,primary_device_id,generation,created_at,last_event_at) VALUES ($1,$2,1,to_timestamp($3),to_timestamp($3))")
        .bind(account.as_uuid()).bind(device).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_devices(account_id,device_id,status,enrolled_at) VALUES($1,$2,'active',to_timestamp($3))")
        .bind(account.as_uuid()).bind(device).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_audit_logs(account_id,phase,max_tracked_entries,retention_seconds,generation,first_sequence,last_sequence,purged_count,created_at,last_occurred_at,last_operation_kind,last_operation_id,last_operation_recorded_at,last_operation_source_kind,last_operation_entry_kind,last_operation_actor_kind,last_operation_actor_device_id,last_operation_subject_kind,last_operation_subject_id,last_operation_sequence) VALUES($1,'open',$5,31536000,2,1,1,0,to_timestamp($2),to_timestamp($2),'append',$3,to_timestamp($2),'genesis','account_created','account',$4,'device',$4,1)")
        .bind(account.as_uuid()).bind(at).bind(operation).bind(device).bind(audit_cap).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_audit_log_entries(account_id,sequence,source_kind,source_operation_id,kind,actor_kind,actor_device_id,subject_kind,subject_id,occurred_at) VALUES($1,1,'genesis',$2,'account_created','account',$3,'device',$3,to_timestamp($4))")
        .bind(account.as_uuid()).bind(operation).bind(device).bind(at).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    account
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 17 via tools/db/test_pg17.py --login-issue-tests"]
async fn real_pg17_issue_commits_real_and_decoy_and_rate_cap() {
    let store = store().await;
    let cfg = AppConfig {
        env: AppEnv::Dev,
        login: Some(keys()),
    };
    let service = DevLoginIssue::from_config(&cfg).unwrap();
    let keys = cfg.login.as_ref().unwrap();
    let email = format!("fixture-{}@example.test", Uuid::new_v4());
    let account = seed(&store, keys, &email).await;
    let install = Uuid::new_v4();
    let ip = std::net::Ipv4Addr::new(192, 0, 2, 71);
    let (accepted, pending) = service
        .issue(&store, ip, request(&email.to_ascii_uppercase(), install))
        .await
        .unwrap()
        .into_parts();
    assert_eq!(
        (accepted.expires_in_seconds, accepted.resend_after_seconds),
        (600, 60)
    );
    let pending = pending.unwrap();
    assert_eq!(pending.email.as_str(), email);
    let request_tag = keys
        .login_request
        .digest(&[accepted.login_request.as_bytes()]);
    // Separate transaction after issue returns proves commit; compare via
    // digest API, not raw equality or logging clear code.
    let mut tx = store.begin().await.unwrap();
    let stored = tx
        .read_otp_login_request(request_tag.as_bytes())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.binding().unwrap().account_id, account);
    let digest = duovault_server_digest::DigestTag::from_stored(
        KeyVersion::new(stored.tag_key_version()).unwrap(),
        stored.code_tag(),
    )
    .unwrap();
    assert!(keys.otp_code.verify(
        &[accepted.login_request.as_bytes(), pending.code.as_bytes()],
        &digest
    ));
    tx.commit().await.unwrap();

    // Four additional admitted attempts are cooldown decoys, not new mail.
    for _ in 0..4 {
        let (accepted, pending) = service
            .issue(&store, ip, request(&email, install))
            .await
            .unwrap()
            .into_parts();
        assert!(pending.is_none());
        let tag = keys
            .login_request
            .digest(&[accepted.login_request.as_bytes()]);
        let mut tx = store.begin().await.unwrap();
        let row = tx
            .read_otp_login_request(tag.as_bytes())
            .await
            .unwrap()
            .unwrap();
        assert!(row.binding().is_none());
        tx.commit().await.unwrap();
    }
    // Capped: same response, no unbounded row.
    let (accepted, pending) = service
        .issue(&store, ip, request(&email, install))
        .await
        .unwrap()
        .into_parts();
    assert!(pending.is_none());
    assert_eq!(
        (accepted.expires_in_seconds, accepted.resend_after_seconds),
        (600, 60)
    );
    let mut tx = store.begin().await.unwrap();
    assert!(
        tx.read_otp_login_request(
            keys.login_request
                .digest(&[accepted.login_request.as_bytes()])
                .as_bytes()
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        tx.read_otp_login_request(request_tag.as_bytes())
            .await
            .unwrap()
            .unwrap()
            .binding()
            .is_some()
    );
    tx.commit().await.unwrap();

    // Unknown, on a different installation/IP, gets an admitted decoy.
    let unknown = format!("unknown-{}@example.test", Uuid::new_v4());
    let (accepted, pending) = service
        .issue(
            &store,
            std::net::Ipv4Addr::new(192, 0, 2, 72),
            request(&unknown, Uuid::new_v4()),
        )
        .await
        .unwrap()
        .into_parts();
    assert!(pending.is_none());
    let mut tx = store.begin().await.unwrap();
    assert!(
        tx.read_otp_login_request(
            keys.login_request
                .digest(&[accepted.login_request.as_bytes()])
                .as_bytes()
        )
        .await
        .unwrap()
        .unwrap()
        .binding()
        .is_none()
    );
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 17 via tools/db/test_pg17.py --login-issue-tests"]
async fn real_pg17_nonfake_recipient_is_decoy_and_failure_is_generic() {
    let store = store().await;
    let cfg = AppConfig {
        env: AppEnv::Dev,
        login: Some(keys()),
    };
    let service = DevLoginIssue::from_config(&cfg).unwrap();
    let keys = cfg.login.as_ref().unwrap();
    // Reserved .invalid, not a real mailbox; deliberately outside the only
    // allowed fake mail suffix. Even an accidental DB match must not issue.
    let email = format!("fixture-{}@example.invalid", Uuid::new_v4());
    let account = seed(&store, keys, &email).await;
    let ip = std::net::Ipv4Addr::new(192, 0, 2, 73);
    let (accepted, pending) = service
        .issue(&store, ip, request(&email, Uuid::new_v4()))
        .await
        .unwrap()
        .into_parts();
    assert!(pending.is_none());
    let mut tx = store.begin().await.unwrap();
    assert!(
        tx.read_otp_login_request(
            keys.login_request
                .digest(&[accepted.login_request.as_bytes()])
                .as_bytes()
        )
        .await
        .unwrap()
        .unwrap()
        .binding()
        .is_none()
    );
    assert!(tx.lock_otp_defence(account).await.unwrap().is_none());
    tx.commit().await.unwrap();
    store.close().await;
    assert!(matches!(
        service
            .issue(&store, ip, request("not-an-address", Uuid::new_v4()))
            .await,
        Err(IssueError::Invalid)
    ));
    assert!(matches!(
        service
            .issue(&store, ip, request(&email, Uuid::new_v4()))
            .await,
        Err(IssueError::Unavailable)
    ));
}
