//! Real PG17 read of the existing 0023/0024 admission bundle under app role.
use super::otp_write::seed_login_account_at;
use super::*;
use duovault_domain::{ids::VaultTransferId, vault_transfer::VaultTransferChannel};
use duovault_relay::persistence::{PresentedRelaySession, StoreForwardAdmissionPlan};

pub(super) async fn paired_transfer(store: &PgStore, at: i64) -> (AccountId, VaultTransferId) {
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
    // After process death and exact fenced reclaim, switch to the real
    // data-plane adapter. Identities come from the disposable fixture, not
    // from request metadata. Real disk bytes + PG meter/reader are checked.
    drop(recovered);
    let mut disk = DiskPartStore::open(&root.0).unwrap();
    use duovault_domain::ids::DeviceId;
    use duovault_postgres::FixtureReaderOutcome;
    use duovault_relay::egress_plan::{ReaderBinding, ReaderRequest, ReaderState};
    let (source, destination): (Uuid, Uuid) = sqlx::query_as("SELECT source_device_id,destination_device_id FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2").bind(a.as_uuid()).bind(t.as_uuid()).fetch_one(&mut reopened).await.unwrap();
    let source = DeviceId::from_uuid(source).unwrap();
    let destination = DeviceId::from_uuid(destination).unwrap();
    let binding = ReaderBinding {
        account: a,
        transfer: t,
    };
    let request = ReaderRequest {
        id: Uuid::new_v4(),
        object: obj,
        offset: 0,
        len: 1000,
    };
    let fence = Uuid::new_v4();
    assert!(
        pg.reserve_fake_relay_reader(binding, source, request, fence, &disk)
            .await
            .is_err()
    );
    assert!(
        pg.reserve_fake_relay_reader(
            ReaderBinding {
                account: AccountId::from_uuid(Uuid::new_v4()).unwrap(),
                transfer: t
            },
            destination,
            request,
            fence,
            &disk
        )
        .await
        .is_err()
    );
    assert!(
        pg.reserve_fake_relay_reader(
            binding,
            destination,
            ReaderRequest { len: 1, ..request },
            fence,
            &disk
        )
        .await
        .is_err()
    );
    assert_eq!(snapshot(&mut reopened, a, t).await, (1000, 2, 0));
    let FixtureReaderOutcome::Reserved(reader) = pg
        .reserve_fake_relay_reader(binding, destination, request, fence, &disk)
        .await
        .unwrap()
    else {
        panic!("expected a real reader");
    };
    assert_eq!(snapshot(&mut reopened, a, t).await, (2000, 3, 1));
    assert_eq!(
        pg.read_fake_relay_reader(&reader, &mut disk).await.unwrap(),
        vec![6u8; 1000]
    );
    assert!(matches!(
        pg.reserve_fake_relay_reader(
            binding,
            destination,
            ReaderRequest {
                id: Uuid::new_v4(),
                ..request
            },
            Uuid::new_v4(),
            &disk
        )
        .await
        .unwrap(),
        FixtureReaderOutcome::Busy
    ));
    pg.finish_fake_relay_reader(reader, &mut disk, true)
        .await
        .unwrap();
    assert_eq!(snapshot(&mut reopened, a, t).await, (2000, 3, 0));
    assert!(matches!(
        pg.reserve_fake_relay_reader(binding, destination, request, Uuid::new_v4(), &disk)
            .await
            .unwrap(),
        FixtureReaderOutcome::ExactStatus(ReaderState::Completed)
    ));
    assert_eq!(snapshot(&mut reopened, a, t).await, (2000, 3, 0));
    let FixtureReaderOutcome::Reserved(reader) = pg
        .reserve_fake_relay_reader(
            binding,
            destination,
            ReaderRequest {
                id: Uuid::new_v4(),
                ..request
            },
            Uuid::new_v4(),
            &disk,
        )
        .await
        .unwrap()
    else {
        panic!("expected second reader");
    };
    pg.finish_fake_relay_reader(reader, &mut disk, false)
        .await
        .unwrap();
    assert_eq!(snapshot(&mut reopened, a, t).await, (3000, 4, 0));
}

#[cfg(all(unix, pg17_tests))]
#[tokio::test]
#[cfg_attr(not(pg17_tests), ignore = "needs PostgreSQL 17: tests/run_pg17.py")]
async fn relay_upload_preview_reads_actual_journal_without_spending() {
    if std::env::var("DOT_FIXTURE_RELAY_CHILD").as_deref() == Ok("publish") {
        relay_fixture_disk_child();
    }
    use duovault_relay::{
        disk_store::{DiskPartStore, OpaquePartStore, PartKey, PartMetadata},
        object_integrity::verify_completed_object,
        part_journal::{PartDescriptor, PartPlan},
    };
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};
    struct FakeDisk(PathBuf);
    impl Drop for FakeDisk {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let root = FakeDisk(std::env::temp_dir().join(format!("relay-pg-fixture-{}", Uuid::new_v4())));
    fs::create_dir(&root.0).unwrap();
    fs::set_permissions(&root.0, fs::Permissions::from_mode(0o700)).unwrap();
    let mut disk = DiskPartStore::open(&root.0).unwrap();
    let key_sha: [u8; 32] = [
        103, 140, 238, 5, 163, 165, 245, 30, 50, 91, 60, 65, 200, 25, 115, 213, 8, 134, 150, 255,
        149, 64, 18, 79, 212, 130, 156, 69, 89, 147, 0, 94,
    ];
    let file_sha: [u8; 32] = [
        61, 98, 248, 158, 149, 126, 27, 159, 164, 144, 73, 30, 33, 230, 172, 98, 91, 67, 11, 161,
        108, 186, 101, 53, 44, 238, 232, 239, 255, 217, 93, 243,
    ];
    let full_part_sha: [u8; 32] = [
        125, 217, 211, 91, 60, 13, 55, 35, 14, 79, 119, 55, 133, 34, 115, 194, 137, 228, 239, 197,
        183, 212, 32, 123, 200, 127, 37, 184, 120, 154, 228, 197,
    ];
    let tail_sha: [u8; 32] = [
        19, 53, 81, 240, 12, 130, 245, 22, 183, 112, 120, 112, 93, 18, 52, 252, 11, 204, 162, 207,
        25, 131, 226, 211, 91, 92, 36, 40, 7, 134, 115, 137,
    ];
    let at = now();
    let store = store().await;
    let (account, transfer) = paired_transfer(&store, at).await;
    let (a, t) = (account.as_uuid(), transfer.as_uuid());
    let actor=duovault_domain::ids::DeviceId::from_uuid(sqlx::query_scalar("SELECT source_device_id FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2").bind(a).bind(t).fetch_one(&mut admin().await).await.unwrap()).unwrap();
    let key = Uuid::new_v4();
    let file = Uuid::new_v4();
    let part = Uuid::new_v4();
    let fence = Uuid::new_v4();
    let operation = Uuid::new_v4();
    use duovault_postgres::{FixtureAdmissionOutcome, FixtureObjectDeclaration};
    use duovault_relay::package_layout::{ObjectDeclaration, ObjectKind};
    let mut declaration = [
        FixtureObjectDeclaration {
            declaration: ObjectDeclaration {
                id: key,
                kind: ObjectKind::KeyPackage,
                bytes: 100,
            },
            expected_sha256: key_sha,
        },
        FixtureObjectDeclaration {
            declaration: ObjectDeclaration {
                id: file,
                kind: ObjectKind::CiphertextFile,
                bytes: 900,
            },
            expected_sha256: file_sha,
        },
    ];
    async fn admission_rows(account: AccountId) -> String {
        sqlx::query_scalar("SELECT jsonb_build_array(
            (SELECT to_jsonb(t) FROM app.account_relay_admission_ledgers t WHERE account_id=$1),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY transfer_id) FROM app.account_relay_admissions t WHERE account_id=$1),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY transfer_id) FROM app.account_relay_admission_meters t WHERE account_id=$1),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY transfer_id) FROM app.relay_storage_reservations t WHERE account_id=$1),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY transfer_id) FROM app.relay_upload_packages t WHERE account_id=$1),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY object_id) FROM app.relay_upload_objects t WHERE account_id=$1),
            (SELECT to_jsonb(t) FROM app.relay_storage_budget t WHERE singleton))::text")
            .bind(account.as_uuid()).fetch_one(&mut admin().await).await.unwrap()
    }
    let before = admission_rows(account).await;
    assert!(
        store
            .admit_fake_relay_package(
                account,
                transfer,
                actor,
                &presentation(transfer),
                &declaration,
                &disk
            )
            .await
            .is_err()
    );
    assert_eq!(admission_rows(account).await, before);
    let mut owner = admin().await;
    sqlx::query("SET ROLE duetvault_owner")
        .execute(&mut owner)
        .await
        .unwrap();
    // Earlier native reader recovery may already own a durable reservation.
    // Preserve it rather than resetting the global budget.
    let old: Option<(i64, i64)> = sqlx::query_as(
        "SELECT reserved_bytes,generation FROM app.relay_storage_budget WHERE singleton",
    )
    .fetch_optional(&mut owner)
    .await
    .unwrap();
    let (baseline, baseline_generation) = match old {
        Some((reserved, generation)) => {
            sqlx::query("UPDATE app.relay_storage_budget SET limit_bytes=$1,pg_margin_bytes=100,generation=generation+1 WHERE singleton").bind(reserved+2629).execute(&mut owner).await.unwrap();
            (reserved, generation + 1)
        }
        None => {
            sqlx::query("INSERT INTO app.relay_storage_budget VALUES(true,2629,100,0,1)")
                .execute(&mut owner)
                .await
                .unwrap();
            (0, 1)
        }
    };
    sqlx::query("INSERT INTO app.relay_upload_layout_limits(singleton,chunk_bytes,max_objects,max_parts,max_attempts,object_metadata_bytes,part_metadata_bytes,attempt_metadata_bytes,egress_request_metadata_bytes) VALUES(true,256,3,5,26,1,1,1,1) ON CONFLICT(singleton) DO UPDATE SET chunk_bytes=EXCLUDED.chunk_bytes,max_objects=EXCLUDED.max_objects,max_parts=EXCLUDED.max_parts,max_attempts=EXCLUDED.max_attempts,object_metadata_bytes=EXCLUDED.object_metadata_bytes,part_metadata_bytes=EXCLUDED.part_metadata_bytes,attempt_metadata_bytes=EXCLUDED.attempt_metadata_bytes,egress_request_metadata_bytes=EXCLUDED.egress_request_metadata_bytes")
        .execute(&mut owner).await.unwrap();
    drop(owner);
    assert_eq!(
        store
            .admit_fake_relay_package(
                account,
                transfer,
                actor,
                &presentation(transfer),
                &declaration,
                &disk
            )
            .await
            .unwrap(),
        FixtureAdmissionOutcome::Created
    );
    let before = admission_rows(account).await;
    declaration.swap(0, 1);
    assert_eq!(
        store
            .admit_fake_relay_package(
                account,
                transfer,
                actor,
                &presentation(transfer),
                &declaration,
                &disk
            )
            .await
            .unwrap(),
        FixtureAdmissionOutcome::AlreadyDeclared
    );
    assert_eq!(admission_rows(account).await, before);
    declaration[0].expected_sha256 = [9; 32];
    assert!(
        store
            .admit_fake_relay_package(
                account,
                transfer,
                actor,
                &presentation(transfer),
                &declaration,
                &disk
            )
            .await
            .is_err()
    );
    assert_eq!(admission_rows(account).await, before);
    declaration[0].expected_sha256 = file_sha;
    // 1315-byte conservatively reserved allocation; a second exact geometry
    // exceeds the remaining fake global limit 2629 by one byte. No committed head,
    // meter, admission, or budget mutation on denial. A smaller layout fits,
    // proving that the rejected attempt did not consume the admission slot.
    let (other_account, other_transfer) = paired_transfer(&store, at).await;
    let other_actor=duovault_domain::ids::DeviceId::from_uuid(sqlx::query_scalar("SELECT source_device_id FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2").bind(other_account.as_uuid()).bind(other_transfer.as_uuid()).fetch_one(&mut admin().await).await.unwrap()).unwrap();
    let before_other = admission_rows(other_account).await;
    let other_objects = [
        FixtureObjectDeclaration {
            declaration: ObjectDeclaration {
                id: Uuid::new_v4(),
                kind: ObjectKind::KeyPackage,
                bytes: 100,
            },
            expected_sha256: key_sha,
        },
        FixtureObjectDeclaration {
            declaration: ObjectDeclaration {
                id: Uuid::new_v4(),
                kind: ObjectKind::CiphertextFile,
                bytes: 900,
            },
            expected_sha256: file_sha,
        },
    ];
    assert!(
        store
            .admit_fake_relay_package(
                other_account,
                other_transfer,
                other_actor,
                &presentation(other_transfer),
                &other_objects,
                &disk
            )
            .await
            .is_err()
    );
    assert_eq!(admission_rows(other_account).await, before_other);
    let smaller = [FixtureObjectDeclaration {
        declaration: ObjectDeclaration {
            id: Uuid::new_v4(),
            kind: ObjectKind::KeyPackage,
            bytes: 1000,
        },
        expected_sha256: [3; 32],
    }];
    assert_eq!(
        store
            .admit_fake_relay_package(
                other_account,
                other_transfer,
                other_actor,
                &presentation(other_transfer),
                &smaller,
                &disk
            )
            .await
            .unwrap(),
        FixtureAdmissionOutcome::Created
    );
    let (reserved, generation): (i64, i64) = sqlx::query_as(
        "SELECT reserved_bytes,generation FROM app.relay_storage_budget WHERE singleton",
    )
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(
        (reserved, generation),
        (baseline + 2624, baseline_generation + 2)
    );
    let mut conn = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("UPDATE app.account_vault_transfers SET phase='transferring',generation=2,last_event_at=to_timestamp($3),last_operation_id=$4,last_operation_kind='begin_transfer',last_operation_actor_device_id=source_device_id WHERE account_id=$1 AND transfer_id=$2")
        .bind(a).bind(t).bind(at).bind(operation).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_vault_transfer_operations VALUES($1,$2,$3,'begin_transfer',2,to_timestamp($4))")
        .bind(a).bind(operation).bind(t).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,4,$3,'vault_transfer','begin_transfer','applied',2,to_timestamp($4))")
        .bind(a).bind(operation).bind([6u8;32].as_slice()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=5,entry_count=4,next_sequence=5,updated_at=to_timestamp($2) WHERE account_id=$1").bind(a).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query(
        "INSERT INTO app.relay_upload_progress VALUES($1,$2,$3,0,1,NULL),($1,$2,$4,0,1,NULL)",
    )
    .bind(a)
    .bind(t)
    .bind(key)
    .bind(file)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let descriptor = PartDescriptor {
        id: part,
        object: key,
        offset: 0,
        bytes: 100,
        sha256: key_sha,
    };
    let other = PartDescriptor {
        id: Uuid::new_v4(),
        object: file,
        offset: 0,
        bytes: 256,
        sha256: full_part_sha,
    };
    async fn journal(account: AccountId) -> String {
        sqlx::query_scalar("SELECT jsonb_build_array(
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY transfer_id) FROM app.account_relay_admission_meters t WHERE account_id=$1),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY object_id) FROM app.relay_upload_progress t WHERE account_id=$1),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY part_id) FROM app.relay_upload_parts t WHERE account_id=$1),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY attempt_id) FROM app.relay_upload_attempts t WHERE account_id=$1))::text")
            .bind(account.as_uuid()).fetch_one(&mut admin().await).await.unwrap()
    }
    async fn check(
        store: &PgStore,
        account: AccountId,
        transfer: VaultTransferId,
        shown: &PartDescriptor,
        expected: Option<PartPlan>,
    ) {
        let before = journal(account).await;
        let mut tx = store.begin().await.unwrap();
        let actual = tx.preview_relay_part(account, transfer, shown).await;
        if let Some(expected) = expected {
            assert_eq!(actual.unwrap(), expected);
            tx.commit().await.unwrap();
        } else {
            assert_eq!(actual.unwrap_err(), StoreError::InvalidStoredState);
            assert_eq!(
                tx.commit().await.unwrap_err(),
                StoreError::TransactionFailed
            );
        }
        assert_eq!(journal(account).await, before);
    }
    check(
        &store,
        account,
        transfer,
        &descriptor,
        Some(PartPlan::ReserveInitial),
    )
    .await;
    use duovault_postgres::FixtureReserveOutcome;
    let key_request = || PartDescriptor {
        id: part,
        object: key,
        offset: 0,
        bytes: 100,
        sha256: key_sha,
    };
    let reservation = match store
        .reserve_fake_initial_relay_part(account, transfer, actor, key_request(), fence)
        .await
        .unwrap()
    {
        FixtureReserveOutcome::Reserved(r) => r,
        other => panic!("fixture did not reserve: {other:?}"),
    };
    check(
        &store,
        account,
        transfer,
        &descriptor,
        Some(PartPlan::RecoverOutstanding),
    )
    .await;
    check(&store, account, transfer, &other, None).await;
    let wrong = PartDescriptor {
        id: Uuid::new_v4(),
        object: key,
        offset: 0,
        bytes: 100,
        sha256: key_sha,
    };
    check(&store, account, transfer, &wrong, None).await;
    check(&store, AccountId::new(), transfer, &descriptor, None).await;
    store
        .abort_fake_initial_relay_part(reservation, &mut disk)
        .await
        .unwrap();
    let spent:i64=sqlx::query_scalar("SELECT used_bytes::bigint FROM app.account_relay_admission_meters WHERE account_id=$1 AND transfer_id=$2").bind(a).bind(t).fetch_one(&mut conn).await.unwrap();
    assert_eq!(spent, 100);
    check(
        &store,
        account,
        transfer,
        &descriptor,
        Some(PartPlan::ReserveRetry),
    )
    .await;
    let retry = match store
        .reserve_fake_initial_relay_part(account, transfer, actor, key_request(), Uuid::new_v4())
        .await
        .unwrap()
    {
        FixtureReserveOutcome::Reserved(r) => r,
        other => panic!("expected charged retry: {other:?}"),
    };
    let spent:i64=sqlx::query_scalar("SELECT used_bytes::bigint FROM app.account_relay_admission_meters WHERE account_id=$1 AND transfer_id=$2").bind(a).bind(t).fetch_one(&mut conn).await.unwrap();
    assert_eq!(spent, 200);
    disk.publish(
        PartKey::from_ids(account, transfer, part).unwrap(),
        PartMetadata {
            len: 100,
            sha256: key_sha,
        },
        &[5; 100],
    )
    .unwrap();
    store
        .commit_fake_initial_relay_part(retry, &mut disk)
        .await
        .unwrap();
    drop(conn);
    let reopened = super::store().await;
    check(
        &reopened,
        account,
        transfer,
        &descriptor,
        Some(PartPlan::AlreadyCommitted),
    )
    .await;
    check(
        &reopened,
        account,
        transfer,
        &other,
        Some(PartPlan::ReserveInitial),
    )
    .await;
    let mismatch = PartDescriptor {
        id: part,
        object: key,
        offset: 0,
        bytes: 100,
        sha256: [9; 32],
    };
    check(&reopened, account, transfer, &mismatch, None).await;
    // Partial journal cannot be called a complete package.
    let before = journal(account).await;
    let mut incomplete = reopened.begin().await.unwrap();
    assert_eq!(
        incomplete
            .read_complete_relay_package(account, transfer)
            .await
            .unwrap_err(),
        StoreError::InvalidStoredState
    );
    assert_eq!(
        incomplete.commit().await.unwrap_err(),
        StoreError::TransactionFailed
    );
    assert_eq!(journal(account).await, before);
    for (offset, len, sha) in [
        (0u64, 256u64, full_part_sha),
        (256, 256, full_part_sha),
        (512, 256, full_part_sha),
        (768, 132, tail_sha),
    ] {
        let part_id = Uuid::new_v4();
        let descriptor = || PartDescriptor {
            id: part_id,
            object: file,
            offset,
            bytes: len,
            sha256: sha,
        };
        let reservation = match reopened
            .reserve_fake_initial_relay_part(account, transfer, actor, descriptor(), Uuid::new_v4())
            .await
            .unwrap()
        {
            FixtureReserveOutcome::Reserved(reservation) => reservation,
            other => panic!("fixture did not reserve: {other:?}"),
        };
        let before = journal(account).await;
        assert!(matches!(
            reopened
                .reserve_fake_initial_relay_part(
                    account,
                    transfer,
                    actor,
                    descriptor(),
                    Uuid::new_v4()
                )
                .await
                .unwrap(),
            FixtureReserveOutcome::NeedsRecovery
        ));
        assert_eq!(journal(account).await, before);
        if offset == 0 {
            // Actual subprocess owns the disk, publishes this reserved fake
            // part, then is killed before PostgreSQL completion. No credential
            // environment is inherited by the disk-only subprocess.
            drop(disk);
            kill_relay_fixture_after_publish(&root.0, account, transfer, part_id);
            disk = DiskPartStore::open(&root.0).unwrap();
        } else {
            disk.publish(
                PartKey::from_ids(account, transfer, part_id).unwrap(),
                PartMetadata { len, sha256: sha },
                &vec![6; usize::try_from(len).unwrap()],
            )
            .unwrap();
        }
        // Lose the response/in-memory reservation after final publication.
        // Reacquire the real filesystem owner and reload the exact DB fence.
        fn lose_response(_reservation: duovault_postgres::FixtureReservation) {}
        lose_response(reservation);
        drop(disk);
        disk = DiskPartStore::open(&root.0).unwrap();
        let reservation = reopened
            .reopen_fake_reserved_relay_part(account, transfer, actor, descriptor())
            .await
            .unwrap();
        reopened
            .commit_fake_initial_relay_part(reservation, &mut disk)
            .await
            .unwrap();
        let before = journal(account).await;
        assert!(matches!(
            reopened
                .reserve_fake_initial_relay_part(
                    account,
                    transfer,
                    actor,
                    descriptor(),
                    Uuid::new_v4()
                )
                .await
                .unwrap(),
            FixtureReserveOutcome::AlreadyCommitted
        ));
        assert_eq!(journal(account).await, before);
    }
    drop(disk);
    let mut disk = DiskPartStore::open(&root.0).unwrap();
    let before = journal(account).await;
    let mut tx = reopened.begin().await.unwrap();
    let package = tx
        .read_complete_relay_package(account, transfer)
        .await
        .unwrap();
    assert_eq!(package.objects.len(), 2);
    assert_eq!(
        package.objects.iter().map(|o| o.parts.len()).sum::<usize>(),
        5
    );
    for o in &package.objects {
        verify_completed_object(
            &mut disk,
            account,
            transfer,
            &o.declaration,
            o.expected_sha256,
            package.limits,
            &o.parts,
        )
        .unwrap();
    }
    tx.commit().await.unwrap();
    assert_eq!(journal(account).await, before);
    // No cleanup before terminal domain state. The independent physical
    // bytes still exist after the refusal, and no DB reservation is released.
    use duovault_postgres::FixtureCleanupOutcome;
    let before = admission_rows(account).await;
    assert!(
        reopened
            .release_fake_terminal_relay_capacity(account, transfer, &mut disk)
            .await
            .is_err()
    );
    assert_eq!(admission_rows(account).await, before);
    for o in &package.objects {
        verify_completed_object(
            &mut disk,
            account,
            transfer,
            &o.declaration,
            o.expected_sha256,
            package.limits,
            &o.parts,
        )
        .unwrap();
    }
    // Actual app-role terminal transition + domain operation refs/ledger.
    // The test has not recorded domain sent progress; cleanup is not_required
    // even though local bytes exist. Capacity still cannot be released before
    // durable absence. Pending domain cleanup is deliberately not minted here.
    let mut conn = PgConnection::connect(url(APP_URL_VAR).as_str())
        .await
        .unwrap();
    let cancel = Uuid::new_v4();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("UPDATE app.account_vault_transfers SET phase='cancelled',generation=3,last_event_at=to_timestamp($3),last_operation_id=$4,last_operation_kind='cancel',last_operation_reason='user_cancelled',last_operation_actor_device_id=source_device_id WHERE account_id=$1 AND transfer_id=$2")
        .bind(a).bind(t).bind(at).bind(cancel).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_vault_transfer_operations VALUES($1,$2,$3,'cancel',3,to_timestamp($4))")
        .bind(a).bind(cancel).bind(t).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,5,$3,'vault_transfer','cancel','applied',3,to_timestamp($4))")
        .bind(a).bind(cancel).bind([8u8;32].as_slice()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=6,entry_count=5,next_sequence=6,updated_at=to_timestamp($2) WHERE account_id=$1")
        .bind(a).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_relay_admission_ledgers SET active_store_forward_transfer_id=NULL,generation=3 WHERE account_id=$1")
        .bind(a).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    drop(conn);
    // Actual unsafe filesystem entry causes deletion refusal. All legitimate
    // parts and unrelated fake sentinel survive because namespace validation
    // precedes deletion. Remove only the injected symlink and retry.
    let sentinel = root.0.join("cleanup-sentinel");
    fs::write(&sentinel, b"unrelated fake").unwrap();
    let dir = root.0.join(format!("{}-{}", a.simple(), t.simple()));
    let bad = dir.join(format!("{}.part", Uuid::new_v4().simple()));
    std::os::unix::fs::symlink(&sentinel, &bad).unwrap();
    let before = admission_rows(account).await;
    let journal_before = journal(account).await;
    assert_eq!(
        reopened
            .release_fake_terminal_relay_capacity(account, transfer, &mut disk)
            .await
            .unwrap_err(),
        StoreError::Unavailable
    );
    assert_eq!(admission_rows(account).await, before);
    assert_eq!(journal(account).await, journal_before);
    assert_eq!(fs::read(&sentinel).unwrap(), b"unrelated fake");
    for o in &package.objects {
        verify_completed_object(
            &mut disk,
            account,
            transfer,
            &o.declaration,
            o.expected_sha256,
            package.limits,
            &o.parts,
        )
        .unwrap();
    }
    fs::remove_file(&bad).unwrap();
    assert_eq!(
        reopened
            .release_fake_terminal_relay_capacity(account, transfer, &mut disk)
            .await
            .unwrap(),
        FixtureCleanupOutcome::Released
    );
    assert!(!dir.exists());
    assert_eq!(fs::read(&sentinel).unwrap(), b"unrelated fake");
    assert_eq!(journal(account).await, journal_before); // no ingress refund
    let (reserved, generation): (i64, i64) = sqlx::query_as(
        "SELECT reserved_bytes,generation FROM app.relay_storage_budget WHERE singleton",
    )
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(
        (reserved, generation),
        (baseline + 1309, baseline_generation + 3)
    );
    drop(disk);
    let mut disk = DiskPartStore::open(&root.0).unwrap();
    let reopened = super::store().await;
    let before = admission_rows(account).await;
    assert_eq!(
        reopened
            .release_fake_terminal_relay_capacity(account, transfer, &mut disk)
            .await
            .unwrap(),
        FixtureCleanupOutcome::AlreadyReleased
    );
    assert_eq!(admission_rows(account).await, before);
    assert_eq!(journal(account).await, journal_before);
    // Persisted metadata cannot substitute for physical bytes after erase.
    assert!(
        verify_completed_object(
            &mut disk,
            account,
            transfer,
            &package.objects[0].declaration,
            package.objects[0].expected_sha256,
            package.limits,
            &package.objects[0].parts
        )
        .is_err()
    );
}

// Deliberate child entrypoint, invoked and killed by the actual PG17 parent
// fixture. It accepts only the generated private fake root convention.
#[cfg(all(unix, pg17_tests))]
fn relay_fixture_disk_child() -> ! {
    use duovault_relay::disk_store::{DiskPartStore, OpaquePartStore, PartKey, PartMetadata};
    use std::{fs, path::PathBuf, time::Duration};
    assert_eq!(
        std::env::var("DOT_FIXTURE_RELAY_CHILD").as_deref(),
        Ok("publish")
    );
    let root = PathBuf::from(std::env::var("DOT_FIXTURE_RELAY_ROOT").unwrap());
    assert_eq!(root.parent(), Some(std::env::temp_dir().as_path()));
    assert!(
        root.file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix("relay-pg-fixture-"))
            .is_some_and(|id| Uuid::parse_str(id).is_ok())
    );
    let a = AccountId::from_uuid(
        Uuid::parse_str(&std::env::var("DOT_FIXTURE_RELAY_ACCOUNT").unwrap()).unwrap(),
    )
    .unwrap();
    let t = VaultTransferId::from_uuid(
        Uuid::parse_str(&std::env::var("DOT_FIXTURE_RELAY_TRANSFER").unwrap()).unwrap(),
    )
    .unwrap();
    let p = Uuid::parse_str(&std::env::var("DOT_FIXTURE_RELAY_PART").unwrap()).unwrap();
    let sha = [
        125, 217, 211, 91, 60, 13, 55, 35, 14, 79, 119, 55, 133, 34, 115, 194, 137, 228, 239, 197,
        183, 212, 32, 123, 200, 127, 37, 184, 120, 154, 228, 197,
    ];
    let mut disk = DiskPartStore::open(&root).unwrap();
    disk.publish(
        PartKey::from_ids(a, t, p).unwrap(),
        PartMetadata {
            len: 256,
            sha256: sha,
        },
        &[6; 256],
    )
    .unwrap();
    fs::write(root.join("child-ready"), b"ready").unwrap();
    // Do not drop the exclusive owner voluntarily.
    loop {
        std::thread::park_timeout(Duration::from_secs(1));
    }
}
#[cfg(all(unix, pg17_tests))]
fn kill_relay_fixture_after_publish(
    root: &std::path::Path,
    account: AccountId,
    transfer: VaultTransferId,
    part: Uuid,
) {
    use duovault_relay::disk_store::{DiskError, DiskPartStore};
    use std::{
        fs,
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };
    struct Kill(Child);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "relay_admission::relay_upload_preview_reads_actual_journal_without_spending",
            "--nocapture",
        ])
        .env_clear()
        .env("TMPDIR", std::env::temp_dir())
        .env("DOT_FIXTURE_RELAY_CHILD", "publish")
        .env("DOT_FIXTURE_RELAY_ROOT", root)
        .env("DOT_FIXTURE_RELAY_ACCOUNT", account.as_uuid().to_string())
        .env("DOT_FIXTURE_RELAY_TRANSFER", transfer.as_uuid().to_string())
        .env("DOT_FIXTURE_RELAY_PART", part.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = Kill(command.spawn().unwrap());
    let until = Instant::now() + Duration::from_secs(5);
    while !root.join("child-ready").is_file() {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "fixture child exited early"
        );
        assert!(
            Instant::now() < until,
            "fixture child did not reach publish boundary"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        DiskPartStore::open(root).unwrap_err(),
        DiskError::Unavailable
    );
    child.0.kill().unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(child.0.wait().unwrap().signal(), Some(9));
    fs::remove_file(root.join("child-ready")).unwrap();
}
