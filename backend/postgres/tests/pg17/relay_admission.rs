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
        assert_eq!(result.budget_bytes, Some(1000 + 50 + 32 * 1024 * 1024));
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

#[cfg(all(unix, pg17_tests))]
const READER_FIXTURE_SHA: [u8; 32] = [
    252, 89, 205, 15, 171, 233, 147, 101, 240, 20, 81, 55, 62, 60, 15, 49, 175, 2, 10, 172, 233,
    84, 50, 132, 239, 99, 20, 248, 224, 83, 136, 116,
];

// Deliberate child entrypoint: real disk read with the same exclusive owner,
// no DB credentials. The parent kills it rather than simulating Drop.
#[cfg(all(unix, pg17_tests))]
fn relay_reader_fixture_child() -> ! {
    use duovault_relay::disk_store::{DiskPartStore, OpaquePartStore, PartKey, PartMetadata};
    use std::{fs, path::PathBuf};
    assert_eq!(
        std::env::var("DOT_READER_FIXTURE_CHILD").as_deref(),
        Ok("read")
    );
    let root = PathBuf::from(std::env::var("DOT_READER_FIXTURE_ROOT").unwrap());
    assert_eq!(root.parent(), Some(std::env::temp_dir().as_path()));
    assert!(
        root.file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix("relay-reader-fixture-"))
            .is_some_and(|id| Uuid::parse_str(id).is_ok())
    );
    let account = AccountId::from_uuid(
        Uuid::parse_str(&std::env::var("DOT_READER_FIXTURE_ACCOUNT").unwrap()).unwrap(),
    )
    .unwrap();
    let transfer = VaultTransferId::from_uuid(
        Uuid::parse_str(&std::env::var("DOT_READER_FIXTURE_TRANSFER").unwrap()).unwrap(),
    )
    .unwrap();
    let part = Uuid::parse_str(&std::env::var("DOT_READER_FIXTURE_PART").unwrap()).unwrap();
    let mut disk = DiskPartStore::open(&root).unwrap();
    let mut bytes = [0u8; 1000];
    disk.read_range(
        PartKey::from_ids(account, transfer, part).unwrap(),
        PartMetadata {
            len: 1000,
            sha256: READER_FIXTURE_SHA,
        },
        0,
        &mut bytes,
    )
    .unwrap();
    assert_eq!(bytes, [6u8; 1000]);
    fs::write(root.join("child-ready"), b"ready").unwrap();
    loop {
        std::thread::park_timeout(Duration::from_secs(1));
    }
}

#[cfg(all(unix, pg17_tests))]
#[tokio::test]
async fn relay_reader_recovery_needs_real_owner_and_exact_expired_fence() {
    // The same harness test is the child entrypoint; the runner removes
    // these synthetic env values for its main process. No ignored/vacuous
    // test, and the parent still requires a real child read+SIGKILL.
    if std::env::var_os("DOT_READER_FIXTURE_CHILD").is_some() {
        relay_reader_fixture_child();
    }
    use duovault_postgres::FixtureRecoveryOwner;
    use duovault_relay::disk_store::{
        DiskError, DiskPartStore, OpaquePartStore, PartKey, PartMetadata,
    };
    use std::{
        fs,
        path::PathBuf,
        process::{Child, Command, Stdio},
        time::Instant,
    };
    struct FakeRoot(PathBuf);
    impl Drop for FakeRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct Kill(Child);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let root =
        FakeRoot(std::env::temp_dir().join(format!("relay-reader-fixture-{}", Uuid::new_v4())));
    let at = now();
    let pg = store().await;
    let (a, t) = paired_transfer(&pg, at).await;
    seed_admission(a, t, at).await;
    let (obj, part, attempt, fence, request) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    // Explicit fake owner provision on disposable PG only; no migration seed.
    let mut owner = admin().await;
    sqlx::query("SET ROLE duetvault_owner")
        .execute(&mut owner)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.relay_storage_budget VALUES(true,10000,100,0,1)")
        .execute(&mut owner)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.relay_upload_layout_limits VALUES(true,1000,1,1,18,1,1,1,4)")
        .execute(&mut owner)
        .await
        .unwrap();
    let mut conn = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .unwrap();
    // Real operation references, no disabled validators or fabricated database state.
    async fn phase(
        conn: &mut PgConnection,
        a: AccountId,
        t: VaultTransferId,
        at: i64,
        kind: &str,
        generation: i64,
        sequence: i64,
    ) {
        let mut tx = conn.begin().await.unwrap();
        let op = Uuid::new_v4();
        let (phase, sent, stored, retention) = match kind {
            "begin_transfer" => ("transferring", 0, false, false),
            "report_progress" => ("transferring", 1000, false, false),
            "mark_stored" => ("stored_on_relay", 1000, true, true),
            _ => unreachable!(),
        };
        sqlx::query("UPDATE app.account_vault_transfers SET phase=$3,generation=$4,last_event_at=to_timestamp($5),last_operation_id=$6,last_operation_kind=$7,last_operation_actor_device_id=source_device_id,sent_bytes=$8::bigint,stored_at=CASE WHEN $9 THEN to_timestamp($5) ELSE NULL END,retention_deadline=CASE WHEN $10 THEN to_timestamp($5)+interval '604800 seconds' ELSE NULL END WHERE account_id=$1 AND transfer_id=$2")
            .bind(a.as_uuid()).bind(t.as_uuid()).bind(phase).bind(generation).bind(at).bind(op).bind(kind).bind(sent).bind(stored).bind(retention).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO app.account_vault_transfer_operations VALUES($1,$2,$3,$4,$5,to_timestamp($6))").bind(a.as_uuid()).bind(op).bind(t.as_uuid()).bind(kind).bind(generation).bind(at).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,'vault_transfer',$5,'applied',$6,to_timestamp($7))")
            .bind(a.as_uuid()).bind(op).bind(sequence).bind([6u8;32].as_slice()).bind(kind).bind(generation).bind(at).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE app.account_operation_ledgers SET generation=$2,entry_count=$3,next_sequence=$2,updated_at=to_timestamp($4) WHERE account_id=$1").bind(a.as_uuid()).bind(sequence+1).bind(sequence).bind(at).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("INSERT INTO app.relay_storage_reservations VALUES($1,$2,2100,'reserved',1)")
        .bind(a.as_uuid())
        .bind(t.as_uuid())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE app.relay_storage_budget SET reserved_bytes=2100,generation=2 WHERE singleton",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO app.relay_upload_packages VALUES($1,$2,1000,1,1,1000,18,3,72)")
        .bind(a.as_uuid())
        .bind(t.as_uuid())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.relay_upload_objects VALUES($1,$2,$3,'key_package',1000,$4,1)")
        .bind(a.as_uuid())
        .bind(t.as_uuid())
        .bind(obj)
        .bind(READER_FIXTURE_SHA.as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    phase(&mut conn, a, t, at, "begin_transfer", 2, 4).await;
    sqlx::query("INSERT INTO app.relay_upload_progress VALUES($1,$2,$3,0,1,NULL)")
        .bind(a.as_uuid())
        .bind(t.as_uuid())
        .bind(obj)
        .execute(&mut conn)
        .await
        .unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("INSERT INTO app.relay_upload_parts VALUES($1,$2,$3,$4,0,1000,$5,'pending',1)")
        .bind(a.as_uuid())
        .bind(t.as_uuid())
        .bind(part)
        .bind(obj)
        .bind(READER_FIXTURE_SHA.as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO app.relay_upload_attempts VALUES($1,$2,$3,$4,$5,1000,'initial','reserved',1)",
    )
    .bind(a.as_uuid())
    .bind(t.as_uuid())
    .bind(part)
    .bind(attempt)
    .bind(fence)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE app.account_relay_admission_meters SET used_bytes=1000,generation=2 WHERE account_id=$1 AND transfer_id=$2").bind(a.as_uuid()).bind(t.as_uuid()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let mut disk = DiskPartStore::open(&root.0).unwrap();
    disk.publish(
        PartKey::from_ids(a, t, part).unwrap(),
        PartMetadata {
            len: 1000,
            sha256: READER_FIXTURE_SHA,
        },
        &[6u8; 1000],
    )
    .unwrap();
    drop(disk);
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("UPDATE app.relay_upload_attempts SET state='committed',generation=2 WHERE account_id=$1 AND transfer_id=$2 AND attempt_id=$3").bind(a.as_uuid()).bind(t.as_uuid()).bind(attempt).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.relay_upload_parts SET state='committed',generation=2 WHERE account_id=$1 AND transfer_id=$2 AND part_id=$3").bind(a.as_uuid()).bind(t.as_uuid()).bind(part).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.relay_upload_progress SET committed_bytes=1000,generation=2,last_part_id=$4 WHERE account_id=$1 AND transfer_id=$2 AND object_id=$3").bind(a.as_uuid()).bind(t.as_uuid()).bind(obj).bind(part).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    phase(&mut conn, a, t, at, "report_progress", 3, 5).await;
    phase(&mut conn, a, t, at, "mark_stored", 4, 6).await;
    sqlx::query("INSERT INTO app.relay_egress_allowances VALUES($1,$2,16779216,60,18,4)")
        .bind(a.as_uuid())
        .bind(t.as_uuid())
        .execute(&mut owner)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.relay_egress_meters VALUES($1,$2,0,1)")
        .bind(a.as_uuid())
        .bind(t.as_uuid())
        .execute(&mut conn)
        .await
        .unwrap();
    async fn reserve(
        conn: &mut PgConnection,
        binding: (AccountId, VaultTransferId),
        obj: Uuid,
        r: Uuid,
        f: Uuid,
        used: i64,
        generation: i64,
    ) {
        let (a, t) = binding;
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("INSERT INTO app.relay_egress_readers(account_id,transfer_id,request_id,object_id,owner_fence,offset_bytes,range_bytes,lease_until,state,generation) VALUES($1,$2,$3,$4,$5,0,1000,date_trunc('second',clock_timestamp())+interval '5 seconds','reserved',1)").bind(a.as_uuid()).bind(t.as_uuid()).bind(r).bind(obj).bind(f).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE app.relay_egress_meters SET used_bytes=$3,generation=$4 WHERE account_id=$1 AND transfer_id=$2").bind(a.as_uuid()).bind(t.as_uuid()).bind(used).bind(generation).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }
    async fn snapshot(
        conn: &mut PgConnection,
        a: AccountId,
        t: VaultTransferId,
    ) -> (i64, i64, i64) {
        sqlx::query_as("SELECT used_bytes,generation,(SELECT count(*) FROM app.relay_egress_readers WHERE account_id=$1 AND transfer_id=$2 AND state='reserved') FROM app.relay_egress_meters WHERE account_id=$1 AND transfer_id=$2").bind(a.as_uuid()).bind(t.as_uuid()).fetch_one(conn).await.unwrap()
    }
    reserve(&mut conn, (a, t), obj, request, fence, 1000, 2).await;
    let mut unexpired = FixtureRecoveryOwner::acquire(&root.0).unwrap();
    assert!(
        !unexpired
            .reclaim_expired(&pg, a, t, request, fence)
            .await
            .unwrap()
    );
    drop(unexpired);
    let mut child = Kill(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "relay_admission::relay_reader_recovery_needs_real_owner_and_exact_expired_fence",
                "--nocapture",
            ])
            .env_clear()
            .env("TMPDIR", std::env::temp_dir())
            .env("DOT_READER_FIXTURE_CHILD", "read")
            .env("DOT_READER_FIXTURE_ROOT", &root.0)
            .env("DOT_READER_FIXTURE_ACCOUNT", a.as_uuid().to_string())
            .env("DOT_READER_FIXTURE_TRANSFER", t.as_uuid().to_string())
            .env("DOT_READER_FIXTURE_PART", part.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while !root.0.join("child-ready").is_file() {
        assert!(child.0.try_wait().unwrap().is_none());
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    loop {
        let expired:bool=sqlx::query_scalar("SELECT lease_until<=clock_timestamp() FROM app.relay_egress_readers WHERE request_id=$1").bind(request).fetch_one(&mut conn).await.unwrap();
        if expired {
            break;
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        FixtureRecoveryOwner::acquire(&root.0).unwrap_err(),
        DiskError::Unavailable
    );
    assert_eq!(snapshot(&mut conn, a, t).await, (1000, 2, 1));
    assert!(child.0.try_wait().unwrap().is_none());
    child.0.kill().unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(child.0.wait().unwrap().signal(), Some(9));
    fs::remove_file(root.0.join("child-ready")).unwrap();
    let mut recovered = FixtureRecoveryOwner::acquire(&root.0).unwrap();
    assert!(
        !recovered
            .reclaim_expired(&pg, a, t, request, Uuid::new_v4())
            .await
            .unwrap()
    );
    assert!(
        recovered
            .reclaim_expired(&pg, a, t, request, fence)
            .await
            .unwrap()
    );
    assert!(
        !recovered
            .reclaim_expired(&pg, a, t, request, fence)
            .await
            .unwrap()
    );
    let mut reopened = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .unwrap();
    assert_eq!(snapshot(&mut reopened, a, t).await, (1000, 2, 0));
    reserve(
        &mut reopened,
        (a, t),
        obj,
        Uuid::new_v4(),
        Uuid::new_v4(),
        2000,
        3,
    )
    .await;
    assert_eq!(snapshot(&mut reopened, a, t).await, (2000, 3, 1));
    drop(recovered);
}
