//! Real PG17 read of the existing 0023/0024 admission bundle under app role.
use super::otp_write::seed_login_account_at;
use super::*;
use duovault_domain::{ids::VaultTransferId, vault_transfer::VaultTransferChannel};
use duovault_relay::persistence::{PresentedRelaySession, StoreForwardAdmissionPlan};

async fn paired_transfer(store: &PgStore, at: i64) -> (AccountId, VaultTransferId) {
    let (account, _) = seed_login_account_at(store, 100, at).await;
    let mut conn = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .unwrap();
    let mut tx = conn.begin().await.unwrap();
    let source: Uuid = sqlx::query_scalar(
        "SELECT primary_device_id FROM app.account_device_registries WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let destination = Uuid::new_v4();
    let pending = Uuid::new_v4();
    let operation = Uuid::new_v4();
    let transfer = VaultTransferId::new();
    let transfer_operation = Uuid::new_v4();
    sqlx::query("UPDATE app.account_device_registries SET generation=2,last_event_at=to_timestamp($2),pending_id=$3,pending_candidate_device_id=$4,pending_fingerprint_digest=$5,pending_platform_digest=$6,pending_digest_version=1,pending_status='pending',pending_created_at=to_timestamp($2),pending_expires_at=to_timestamp($2)+interval '900 seconds' WHERE account_id=$1")
        .bind(account.as_uuid()).bind(at).bind(pending).bind(destination).bind([2u8;32].as_slice()).bind([3u8;32].as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_pending_device_begin_refs(account_id,pending_id,begun_at,resulting_generation) VALUES($1,$2,to_timestamp($3),2)")
        .bind(account.as_uuid()).bind(pending).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_device_registries SET generation=3,last_event_at=to_timestamp($2),last_operation_id=$3,last_operation_kind='enroll',last_operation_recorded_at=to_timestamp($2),last_operation_resulting_primary_device_id=$4,last_operation_target_device_id=$5,last_operation_actor_device_id=$4,last_operation_enrollment_method='trusted_device_approval',last_operation_reauth_method='vault_password',last_operation_pending_id=$6,last_operation_pending_fingerprint_digest=$7,last_operation_pending_platform_digest=$8,last_operation_pending_digest_version=1,pending_status='consumed',pending_terminal_at=to_timestamp($2) WHERE account_id=$1")
        .bind(account.as_uuid()).bind(at).bind(operation).bind(source).bind(destination).bind(pending).bind([2u8;32].as_slice()).bind([3u8;32].as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_devices(account_id,device_id,status,enrolled_at) VALUES($1,$2,'active',to_timestamp($3))")
        .bind(account.as_uuid()).bind(destination).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,2,$3,'device','enroll','enrolled',3,to_timestamp($4))")
        .bind(account.as_uuid()).bind(operation).bind([1u8;32].as_slice()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=3,entry_count=2,next_sequence=3,updated_at=to_timestamp($2) WHERE account_id=$1")
        .bind(account.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_vault_transfers(account_id,transfer_id,source_device_id,destination_device_id,channel,vault_snapshot_id,total_bytes,declared_vault_ciphertext_bytes,manifest_digest,relay_consent,cellular_allowed,method,pairing_ttl_secs,relay_session_ttl_secs,store_forward_retention_secs,received_verified_ttl_secs,promote_cancellation_window_secs,phase,relay_cleanup,sent_bytes,received_bytes,created_at,pairing_deadline,relay_deadline,generation,last_event_at,last_operation_id,last_operation_kind,last_operation_actor_device_id) VALUES($1,$2,$3,$4,'store_and_forward',$5,1000,1000,$6,true,false,'vault_password',900,3600,604800,3600,60,'paired','not_required',0,0,to_timestamp($7),to_timestamp($7)+interval '900 seconds',NULL,1,to_timestamp($7),$8,'create',$3)")
        .bind(account.as_uuid()).bind(transfer.as_uuid()).bind(source).bind(destination).bind(Uuid::new_v4()).bind([1u8;32].as_slice()).bind(at).bind(transfer_operation).execute(&mut *tx).await.unwrap();
    // The 0023 deferred validator needs both immutable references, not only
    // the paired transfer row. Keep the fixture on the real app role.
    sqlx::query("INSERT INTO app.account_vault_transfer_operations(account_id,operation_id,transfer_id,kind,resulting_generation,recorded_at) VALUES($1,$2,$3,'create',1,to_timestamp($4))")
        .bind(account.as_uuid()).bind(transfer_operation).bind(transfer.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,3,$3,'vault_transfer','create','applied',1,to_timestamp($4))")
        .bind(account.as_uuid()).bind(transfer_operation).bind([4u8;32].as_slice()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=4,entry_count=3,next_sequence=4,updated_at=to_timestamp($2) WHERE account_id=$1")
        .bind(account.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    (account, transfer)
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn relay_read_existing_bundle_preserves_meter_and_rejects_wrong_account() {
    let at = now();
    let store = store().await;
    let (account, transfer) = paired_transfer(&store, at).await;
    let mut tx = store.begin().await.unwrap();
    let empty = tx
        .read_relay_store_forward(account, transfer)
        .await
        .unwrap();
    assert!(!empty.admitted && !empty.holds_slot);
    assert_eq!((empty.used_bytes, empty.budget_bytes), (None, None));
    tx.commit().await.unwrap();

    seed_admission(account, transfer, at).await;
    let mut conn = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .unwrap();
    sqlx::query("UPDATE app.account_relay_admission_meters SET used_bytes=321,generation=2 WHERE account_id=$1 AND transfer_id=$2")
        .bind(account.as_uuid()).bind(transfer.as_uuid()).execute(&mut conn).await.unwrap();
    drop(conn);

    // New pool after committed writes, two reads cannot mint/reset the meter.
    let reopened = super::store().await;
    for _ in 0..2 {
        let mut tx = reopened.begin().await.unwrap();
        let result = tx
            .read_relay_store_forward(account, transfer)
            .await
            .unwrap();
        assert!(result.admitted && result.holds_slot);
        assert_eq!(result.used_bytes, Some(321));
        assert_eq!(result.budget_bytes, Some(1000 + 50 + 16 * 1024 * 1024));
        tx.commit().await.unwrap();
    }
    let mut tx = reopened.begin().await.unwrap();
    assert_eq!(
        tx.read_relay_store_forward(AccountId::new(), transfer)
            .await
            .unwrap_err(),
        StoreError::InvalidStoredState
    );
    assert_eq!(
        tx.commit().await.unwrap_err(),
        StoreError::TransactionFailed
    );
    let counts: (i64,i64,i64) = sqlx::query_as("SELECT (SELECT count(*) FROM app.account_relay_admissions WHERE account_id=$1),(SELECT generation FROM app.account_relay_admission_ledgers WHERE account_id=$1),(SELECT generation FROM app.account_relay_admission_meters WHERE account_id=$1 AND transfer_id=$2)")
        .bind(account.as_uuid()).bind(transfer.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(counts, (1, 2, 2));
}

async fn seed_admission(account: AccountId, transfer: VaultTransferId, at: i64) {
    let mut conn = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("INSERT INTO app.account_relay_admission_ledgers(account_id,last_observed_at,active_store_forward_transfer_id,generation) VALUES($1,NULL,NULL,1)")
        .bind(account.as_uuid()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_relay_admissions(account_id,transfer_id,admitted_at) VALUES($1,$2,to_timestamp($3))")
        .bind(account.as_uuid()).bind(transfer.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_relay_admission_meters(account_id,transfer_id,used_bytes,generation) VALUES($1,$2,0,1)")
        .bind(account.as_uuid()).bind(transfer.as_uuid()).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_relay_admission_ledgers SET last_observed_at=to_timestamp($3),active_store_forward_transfer_id=$2,generation=2 WHERE account_id=$1")
        .bind(account.as_uuid()).bind(transfer.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

fn presentation(transfer: VaultTransferId) -> PresentedRelaySession {
    PresentedRelaySession {
        transfer_id: transfer,
        channel: VaultTransferChannel::StoreAndForward,
        declared_bytes: 1000,
        manifest_digest: [1; 32],
    }
}
async fn snapshot(account: AccountId) -> String {
    sqlx::query_scalar("SELECT jsonb_build_array(
        (SELECT to_jsonb(t) FROM app.account_relay_admission_ledgers t WHERE account_id=$1),
        (SELECT jsonb_agg(to_jsonb(t) ORDER BY transfer_id) FROM app.account_relay_admissions t WHERE account_id=$1),
        (SELECT jsonb_agg(to_jsonb(t) ORDER BY transfer_id) FROM app.account_relay_admission_meters t WHERE account_id=$1))::text")
        .bind(account.as_uuid()).fetch_one(&mut admin().await).await.unwrap()
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn relay_preview_exact_denial_and_new_leave_all_rows_unchanged() {
    let at = now();
    let store = store().await;
    let (account, transfer) = paired_transfer(&store, at).await;
    let before = snapshot(account).await;
    let mut tx = store.begin().await.unwrap();
    assert!(matches!(
        tx.preview_relay_store_forward(account, transfer, &presentation(transfer))
            .await
            .unwrap(),
        StoreForwardAdmissionPlan::New { .. }
    ));
    tx.commit().await.unwrap();
    assert_eq!(snapshot(account).await, before);
    seed_admission(account, transfer, at).await;
    let before = snapshot(account).await;
    let mut tx = store.begin().await.unwrap();
    assert!(matches!(
        tx.preview_relay_store_forward(account, transfer, &presentation(transfer))
            .await
            .unwrap(),
        StoreForwardAdmissionPlan::AlreadyAdmitted(_)
    ));
    tx.commit().await.unwrap();
    assert_eq!(snapshot(account).await, before);
    let mut tx = store.begin().await.unwrap();
    let mut wrong = presentation(transfer);
    wrong.manifest_digest = [2; 32];
    assert_eq!(
        tx.preview_relay_store_forward(account, transfer, &wrong)
            .await
            .unwrap_err(),
        StoreError::InvalidStoredState
    );
    assert_eq!(
        tx.commit().await.unwrap_err(),
        StoreError::TransactionFailed
    );
    assert_eq!(snapshot(account).await, before);
}

#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn relay_preview_fails_closed_before_committed_watermark() {
    let at = now();
    let store = store().await;
    let (account, transfer) = paired_transfer(&store, at).await;
    // Synthetic future timestamp within the existing 0024 guard's 60s
    // tolerance; no clock changes or injection in the actual adapter.
    let future = now() + 45;
    seed_admission(account, transfer, future).await;
    let before = snapshot(account).await;
    let mut tx = store.begin().await.unwrap();
    assert_eq!(
        tx.preview_relay_store_forward(account, transfer, &presentation(transfer))
            .await
            .unwrap_err(),
        StoreError::InvalidStoredState
    );
    assert_eq!(
        tx.commit().await.unwrap_err(),
        StoreError::TransactionFailed
    );
    assert_eq!(snapshot(account).await, before);
}
