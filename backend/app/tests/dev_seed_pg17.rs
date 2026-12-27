//! Only the explicit dev-seed feature and disposable test runner use this.
#![cfg(feature = "dev-seed")]
#![allow(clippy::unwrap_used)]

use duovault_domain::{
    email_address::NormalizedEmail, operation_ledger::OperationIntentFingerprint,
};
use duovault_postgres::{DatabaseConfig, PgStore, StoreError};
use duovault_server_digest::{DigestKey, DigestPurpose, KeyVersion, random_256};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

fn fake_intent() -> OperationIntentFingerprint {
    OperationIntentFingerprint::from_bytes(*random_256().unwrap())
}

#[test]
fn target_refuses_remote_and_nonapp() {
    for (url, expected) in [
        (
            "postgres://duetvault_app:fake@postgres:5432/duovault?sslmode=disable",
            true,
        ),
        (
            "postgres://duetvault_app:fake@localhost:5432/duovault?sslmode=disable",
            false,
        ),
        (
            "postgres://duetvault_app:fake@db.example.test:5432/duovault?sslmode=disable",
            false,
        ),
        (
            "postgres://postgres:fake@postgres:5432/duovault?sslmode=disable",
            false,
        ),
        (
            "postgres://duetvault_app:fake@postgres:5433/duovault?sslmode=disable",
            false,
        ),
        (
            "postgres://duetvault_app:fake@postgres:5432/other?sslmode=disable",
            false,
        ),
    ] {
        assert_eq!(
            DatabaseConfig::from_url(url).unwrap().is_dev_seed_target(),
            expected
        );
    }
}

#[tokio::test]
#[ignore = "requires disposable PG17 native runner and explicit dev-seed feature"]
async fn real_pg17_seed_full_bundle_and_duplicate_no_changes() {
    let db =
        DatabaseConfig::from_url(&std::env::var("DUETVAULT_TEST_PG17_APP_URL").unwrap()).unwrap();
    let store = PgStore::connect(&db).await.unwrap();
    let key = DigestKey::new(
        DigestPurpose::EmailLookup,
        KeyVersion::new(1).unwrap(),
        &[13; 32],
    )
    .unwrap();
    let email = NormalizedEmail::parse(&format!("seed-{}@example.test", Uuid::new_v4())).unwrap();
    let tag = key.digest(&[email.as_str().as_bytes()]);
    let account = store
        .seed_dev_account(&email, tag.as_bytes(), fake_intent())
        .await
        .unwrap();
    let mut admin = PgConnection::connect(&std::env::var("DUETVAULT_TEST_PG17_ADMIN_URL").unwrap())
        .await
        .map_err(|_| "fixture connection")
        .unwrap();
    // Each required genesis head exists exactly once, both ledger entries
    // present, no snapshots/quota/directive data invented.
    let query = "SELECT ARRAY[
        (SELECT count(*) FROM app.accounts WHERE account_id=$1),
        (SELECT count(*) FROM app.account_operation_ledgers WHERE account_id=$1),
        (SELECT count(*) FROM app.account_operation_ledger_entries WHERE account_id=$1),
        (SELECT count(*) FROM app.account_device_registries WHERE account_id=$1),
        (SELECT count(*) FROM app.account_devices WHERE account_id=$1),
        (SELECT count(*) FROM app.account_email_changes WHERE account_id=$1),
        (SELECT count(*) FROM app.account_closures WHERE account_id=$1),
        (SELECT count(*) FROM app.account_locks WHERE account_id=$1),
        (SELECT count(*) FROM app.account_vault_backups WHERE account_id=$1),
        (SELECT count(*) FROM app.account_audit_logs WHERE account_id=$1),
        (SELECT count(*) FROM app.account_audit_log_entries WHERE account_id=$1),
        (SELECT count(*) FROM app.account_quota_ledgers WHERE account_id=$1),
        (SELECT count(*) FROM app.account_device_directive_ledgers WHERE account_id=$1)]";
    let before: Vec<i64> = sqlx::query_scalar(query)
        .bind(account.as_uuid())
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(before, vec![1; 13]);
    let count_before: i64 = sqlx::query_scalar("SELECT count(*) FROM app.accounts")
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(
        store
            .seed_dev_account(&email, tag.as_bytes(), fake_intent())
            .await,
        Err(StoreError::AlreadyExists)
    );
    let nonfake = NormalizedEmail::parse("not-a-mailbox@example.invalid").unwrap();
    assert_eq!(
        store
            .seed_dev_account(&nonfake, tag.as_bytes(), fake_intent())
            .await,
        Err(StoreError::InvalidGenesis)
    );
    let after: Vec<i64> = sqlx::query_scalar(query)
        .bind(account.as_uuid())
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(after, before);
    let count_after: i64 = sqlx::query_scalar("SELECT count(*) FROM app.accounts")
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(count_after, count_before);
    let mut tx = store.begin().await.unwrap();
    let candidate = tx
        .lookup_login_email(tag.as_bytes())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(candidate.account_id(), account);
    tx.commit().await.unwrap();
}

#[test]
fn separate_binary_rejects_nondev_and_disabled_before_database() {
    use std::process::Command;
    let binary = env!("CARGO_BIN_EXE_duovault-dev-seed");
    for vars in [
        vec![("APP_ENV", "production"), ("LOGIN_ENABLED", "true")],
        vec![("APP_ENV", "staging"), ("LOGIN_ENABLED", "true")],
        vec![("APP_ENV", "dev"), ("LOGIN_ENABLED", "false")],
        vec![("APP_ENV", "dev"), ("LOGIN_ENABLED", "true")],
    ] {
        let output = Command::new(binary)
            .env_clear()
            .envs(vars)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .starts_with("dev seed: ")
        );
    }
}

#[tokio::test]
#[ignore = "requires disposable PG17 native runner and explicit dev-seed feature"]
async fn real_pg17_concurrent_duplicate_never_commits_partial_account() {
    let db =
        DatabaseConfig::from_url(&std::env::var("DUETVAULT_TEST_PG17_APP_URL").unwrap()).unwrap();
    let first = PgStore::connect(&db).await.unwrap();
    let second = PgStore::connect(&db).await.unwrap();
    let email = NormalizedEmail::parse(&format!("race-{}@example.test", Uuid::new_v4())).unwrap();
    let tag = random_256().unwrap();
    let mut admin = PgConnection::connect(&std::env::var("DUETVAULT_TEST_PG17_ADMIN_URL").unwrap())
        .await
        .map_err(|_| "fixture connection")
        .unwrap();
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM app.accounts")
        .fetch_one(&mut admin)
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        first.seed_dev_account(&email, &tag, fake_intent()),
        second.seed_dev_account(&email, &tag, fake_intent()),
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let winner = a.or(b).unwrap();
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM app.accounts")
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(after, before + 1);
    let mut tx = first.begin().await.unwrap();
    let candidate = tx.lookup_login_email(&tag).await.unwrap().unwrap();
    assert_eq!(candidate.account_id(), winner);
    tx.commit().await.unwrap();
}
