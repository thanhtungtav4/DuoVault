//! Regression: real dev fixture cleanup after a valid completed promotion
//! releases precisely that account's relay slot, permitting another admission.
//! Promotion itself is seeded with the same guarded app-role transitions and
//! immutable references as the 0046 SQL fixture; no product promote route.
use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::Duration,
};

struct Root(std::path::PathBuf);
impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn route(
    store: &PgStore,
    owner: &Arc<Mutex<DiskPartStore>>,
    account: AccountId,
    transfer: VaultTransferId,
    source: DeviceId,
    destination: DeviceId,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let routes = router(RelayHttp {
        verifier: Box::new(FakeProof {
            account,
            transfer,
            source,
            destination,
            source_session: Uuid::new_v4(),
            destination_session: Uuid::new_v4(),
        }),
        port: Box::new(PgFixturePort {
            store: store.clone(),
            owner: owner.clone(),
        }),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, routes).await.unwrap();
    });
    (addr, server)
}

async fn call(
    addr: std::net::SocketAddr,
    op: &str,
    proof: &str,
    extra: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut client = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /v1/dev/relay/{op} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {proof}\r\nConnection: close\r\nContent-Length: {}\r\n{extra}\r\n",
        body.len()
    );
    client.write_all(head.as_bytes()).await.unwrap();
    client.write_all(body).await.unwrap();
    let mut data = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut data))
        .await
        .unwrap()
        .unwrap();
    data
}
fn op_header() -> String {
    format!("X-Relay-Operation: {}\r\n", Uuid::new_v4())
}
const SHA: &str = "fc59cd0fabe99365f01451373e3c0f31af020aace9543284ef6314f8e0538874";
fn layout(object: Uuid) -> String {
    serde_json::json!({"declared_bytes":1000,"manifest_digest":"01".repeat(32),"objects":[{"id":object.to_string(),"kind":"key_package","length":1000,"sha256":SHA}]}).to_string()
}
async fn clock(conn: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(conn)
        .await
        .unwrap()
}
#[allow(clippy::too_many_arguments)]
async fn append_ledger(
    conn: &mut PgConnection,
    a: Uuid,
    op: Uuid,
    family: &str,
    kind: &str,
    outcome: &str,
    generation: i64,
    at: i64,
) {
    let sequence: i64 = sqlx::query_scalar(
        "SELECT next_sequence FROM app.account_operation_ledgers WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,to_timestamp($9))").bind(a).bind(op).bind(sequence).bind([6u8;32].as_slice()).bind(family).bind(kind).bind(outcome).bind(generation).bind(at).execute(&mut *conn).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=to_timestamp($2) WHERE account_id=$1").bind(a).bind(at).execute(conn).await.unwrap();
}

// Closed synthetic steps. Must pass all real, deferred SQL constraints.
async fn advance(conn: &mut PgConnection, a: Uuid, t: Uuid, step: &str, at: i64) {
    let (phase, method, extra, outcome) = match step {
        "initiate_promotion" => (
            "promote_pending",
            Some("vault_password"),
            ",promote_initiated_at=to_timestamp($4),promote_effective_at=to_timestamp($4)+interval '1 second'",
            "applied",
        ),
        "effectuate_promotion" => (
            "promote_pending",
            None,
            ",promote_effectuated_at=to_timestamp($4)",
            "promote_ready",
        ),
        "complete_promotion" => ("completed", None, "", "applied"),
        _ => panic!("unsupported synthetic promotion step"),
    };
    let op = Uuid::new_v4();
    let query = format!(
        "UPDATE app.account_vault_transfers SET phase=$3,generation=generation+1,last_event_at=to_timestamp($4),last_operation_id=$5,last_operation_kind=$6,last_operation_actor_device_id=destination_device_id,last_operation_method=$7,last_operation_reason=NULL,last_operation_cause=NULL{extra} WHERE account_id=$1 AND transfer_id=$2 RETURNING generation"
    );
    let generation: i64 = sqlx::query_scalar(&query)
        .bind(a)
        .bind(t)
        .bind(phase)
        .bind(at)
        .bind(op)
        .bind(step)
        .bind(method)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO app.account_vault_transfer_operations VALUES($1,$2,$3,$4,$5,to_timestamp($6))",
    )
    .bind(a)
    .bind(op)
    .bind(t)
    .bind(step)
    .bind(generation)
    .bind(at)
    .execute(&mut *conn)
    .await
    .unwrap();
    append_ledger(conn, a, op, "vault_transfer", step, outcome, generation, at).await;
}

async fn complete_promotion(conn: &mut PgConnection, a: Uuid, t: Uuid, source: Uuid, dest: Uuid) {
    let mut tx = conn.begin().await.unwrap();
    let _: i64 = sqlx::query_scalar(
        "SELECT generation FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let at = clock(&mut tx).await;
    advance(&mut tx, a, t, "initiate_promotion", at).await;
    tx.commit().await.unwrap();
    // Real DB time, no artificial timestamp advancement or disabled guard.
    sqlx::query(
        "SELECT pg_sleep(greatest(0,extract(epoch FROM to_timestamp($1)-clock_timestamp())))",
    )
    .bind(at + 1)
    .execute(&mut *conn)
    .await
    .unwrap();
    let mut tx = conn.begin().await.unwrap();
    let _: i64 = sqlx::query_scalar(
        "SELECT generation FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let now = clock(&mut tx).await;
    assert!(now > at);
    advance(&mut tx, a, t, "effectuate_promotion", now).await;
    let op = Uuid::new_v4();
    let snap:Uuid=sqlx::query_scalar("SELECT vault_snapshot_id FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2").bind(a).bind(t).fetch_one(&mut *tx).await.unwrap();
    let generation:i64=sqlx::query_scalar("UPDATE app.account_device_registries SET generation=generation+1,last_event_at=to_timestamp($2),primary_device_id=$3,last_operation_id=$4,last_operation_kind='promote',last_operation_recorded_at=to_timestamp($2),last_operation_resulting_primary_device_id=$3,last_operation_target_device_id=$3,last_operation_from_device_id=$5,last_operation_actor_device_id=$5,last_operation_enrollment_method=NULL,last_operation_reauth_method='vault_password',last_operation_transfer_path='direct_transfer',last_operation_was_primary=NULL,last_operation_vault_snapshot_id=$6,last_operation_pending_id=NULL,last_operation_pending_fingerprint_digest=NULL,last_operation_pending_platform_digest=NULL,last_operation_pending_digest_version=NULL,last_operation_snapshot_sequence=NULL,last_operation_begin_operation_id=NULL,last_operation_complete_operation_id=NULL,last_operation_manifest_digest=NULL,last_operation_restore_completed_at=NULL,last_operation_latest_complete_sequence=NULL,last_operation_writing_present=NULL,last_operation_newer_complete_all_unusable=NULL WHERE account_id=$1 RETURNING generation").bind(a).bind(now).bind(dest).bind(op).bind(source).bind(snap).fetch_one(&mut *tx).await.unwrap();
    append_ledger(
        &mut tx, a, op, "device", "promote", "promoted", generation, now,
    )
    .await;
    advance(&mut tx, a, t, "complete_promotion", now).await;
    tx.commit().await.unwrap();
}

async fn next_pair(conn: &mut PgConnection, a: Uuid, source: Uuid, dest: Uuid) -> VaultTransferId {
    let mut tx = conn.begin().await.unwrap();
    let _: i64 = sqlx::query_scalar(
        "SELECT generation FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(a)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let now = clock(&mut tx).await;
    let t = VaultTransferId::new();
    let op = Uuid::new_v4();
    sqlx::query("INSERT INTO app.account_vault_transfers(account_id,transfer_id,source_device_id,destination_device_id,channel,vault_snapshot_id,total_bytes,declared_vault_ciphertext_bytes,manifest_digest,relay_consent,cellular_allowed,method,pairing_ttl_secs,relay_session_ttl_secs,store_forward_retention_secs,received_verified_ttl_secs,promote_cancellation_window_secs,phase,relay_cleanup,sent_bytes,received_bytes,created_at,pairing_deadline,relay_deadline,generation,last_event_at,last_operation_id,last_operation_kind,last_operation_actor_device_id) VALUES($1,$2,$3,$4,'store_and_forward',$5,1000,1000,$6,true,false,'vault_password',900,3600,604800,3600,1,'paired','not_required',0,0,to_timestamp($7),to_timestamp($7)+interval '900 seconds',NULL,1,to_timestamp($7),$8,'create',$3)").bind(a).bind(t.as_uuid()).bind(source).bind(dest).bind(Uuid::new_v4()).bind([1u8;32].as_slice()).bind(now).bind(op).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_vault_transfer_operations VALUES($1,$2,$3,'create',1,to_timestamp($4))").bind(a).bind(op).bind(t.as_uuid()).bind(now).execute(&mut *tx).await.unwrap();
    append_ledger(
        &mut tx,
        a,
        op,
        "vault_transfer",
        "create",
        "applied",
        1,
        now,
    )
    .await;
    tx.commit().await.unwrap();
    t
}

async fn holder(conn: &mut PgConnection, a: Uuid) -> Option<Uuid> {
    sqlx::query_scalar("SELECT active_store_forward_transfer_id FROM app.account_relay_admission_ledgers WHERE account_id=$1").bind(a).fetch_one(conn).await.unwrap()
}

#[tokio::test]
async fn completed_cleanup_releases_only_its_slot_and_allows_next_admission() {
    let root = Root(std::env::temp_dir().join(format!("relay-http-completed-{}", Uuid::new_v4())));
    let owner = Arc::new(Mutex::new(DiskPartStore::open(&root.0).unwrap()));
    let store = crate::dev_login_issue::tests::store().await;
    let mut admin = crate::dev_login_issue::tests::admin().await;
    sqlx::query("SET ROLE duetvault_owner")
        .execute(&mut admin)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.relay_storage_budget VALUES(true,100000,100,0,1) ON CONFLICT(singleton) DO UPDATE SET limit_bytes=app.relay_storage_budget.reserved_bytes+100000,pg_margin_bytes=100,generation=app.relay_storage_budget.generation+1").execute(&mut admin).await.unwrap();
    sqlx::query("INSERT INTO app.relay_upload_layout_limits VALUES(true,1000,1,1,18,1,1,1,4) ON CONFLICT(singleton) DO UPDATE SET chunk_bytes=1000,max_objects=1,max_parts=1,max_attempts=18,object_metadata_bytes=1,part_metadata_bytes=1,attempt_metadata_bytes=1,egress_request_metadata_bytes=4").execute(&mut admin).await.unwrap();
    let (account, transfer, source, dest) = paired_transfer_with_window(&store, 1).await;
    let (a, t) = (account.as_uuid(), transfer.as_uuid());
    let (addr, server) = route(&store, &owner, account, transfer, source, dest).await;
    let object = Uuid::new_v4();
    assert!(
        call(
            addr,
            "admit",
            "Fixture source",
            "",
            layout(object).as_bytes()
        )
        .await
        .starts_with(b"HTTP/1.1 201")
    );
    assert!(
        call(addr, "begin", "Fixture source", &op_header(), b"")
            .await
            .starts_with(b"HTTP/1.1 204")
    );
    let part = format!(
        "X-Relay-Part: {}\r\nX-Relay-Object: {object}\r\nX-Relay-Offset: 0\r\nX-Relay-Length: 1000\r\nX-Relay-Digest: {SHA}\r\n",
        Uuid::new_v4()
    );
    assert!(
        call(addr, "part", "Fixture source", &part, &[6u8; 1000])
            .await
            .starts_with(b"HTTP/1.1 204")
    );
    assert!(
        call(addr, "stored", "Fixture source", &op_header(), b"")
            .await
            .starts_with(b"HTTP/1.1 204")
    );
    let download = format!(
        "X-Relay-Request: {}\r\nX-Relay-Object: {object}\r\nX-Relay-Offset: 0\r\nX-Relay-Length: 1000\r\n",
        Uuid::new_v4()
    );
    let bytes = call(addr, "download", "Fixture destination", &download, b"").await;
    assert!(bytes.starts_with(b"HTTP/1.1 206") && bytes.windows(1000).any(|w| w == [6u8; 1000]));
    assert!(
        call(
            addr,
            "receipt",
            "Fixture receipt verified",
            &op_header(),
            b""
        )
        .await
        .starts_with(b"HTTP/1.1 204")
    );
    let mut conn = PgConnection::connect(&std::env::var("DUETVAULT_TEST_PG17_APP_URL").unwrap())
        .await
        .unwrap();
    complete_promotion(&mut conn, a, t, source.as_uuid(), dest.as_uuid()).await;
    let (phase,cleanup):(String,String)=sqlx::query_as("SELECT phase,relay_cleanup FROM app.account_vault_transfers WHERE account_id=$1 AND transfer_id=$2").bind(a).bind(t).fetch_one(&mut conn).await.unwrap();
    assert_eq!((phase.as_str(), cleanup.as_str()), ("completed", "pending"));
    assert_eq!(holder(&mut conn, a).await, Some(t));
    // The unique active-transfer index independently blocks new genesis
    // while cleanup is pending. Only create a new pair after confirmed erase.
    let clean = op_header();
    assert!(
        call(addr, "cleanup", "Fixture destination", &clean, b"")
            .await
            .starts_with(b"HTTP/1.1 204")
    );
    assert_eq!(
        holder(&mut conn, a).await,
        None,
        "completed cleanup did not release its own relay slot"
    );
    let (cleanup,reservation):(String,String)=sqlx::query_as("SELECT t.relay_cleanup,r.state FROM app.account_vault_transfers t JOIN app.relay_storage_reservations r USING(account_id,transfer_id) WHERE t.account_id=$1 AND t.transfer_id=$2").bind(a).bind(t).fetch_one(&mut conn).await.unwrap();
    assert_eq!(
        (cleanup.as_str(), reservation.as_str()),
        ("confirmed", "released")
    );
    let new = next_pair(&mut conn, a, dest.as_uuid(), source.as_uuid()).await;
    let (addr2, server2) = route(&store, &owner, account, new, dest, source).await;
    let new_layout = layout(Uuid::new_v4());
    assert!(
        call(addr2, "admit", "Fixture source", "", new_layout.as_bytes())
            .await
            .starts_with(b"HTTP/1.1 201")
    );
    assert_eq!(holder(&mut conn, a).await, Some(new.as_uuid()));
    assert!(
        call(addr, "cleanup", "Fixture destination", &clean, b"")
            .await
            .starts_with(b"HTTP/1.1 204")
    );
    assert_eq!(
        holder(&mut conn, a).await,
        Some(new.as_uuid()),
        "old cleanup cleared new holder"
    );
    server2.abort();
    let _ = server2.await;
    server.abort();
    let _ = server.await;
}
