//! Controlled real DB second-boundary checks for worker transfer object CAS.
//! Raw app-role statements are rolled back; these are guard controls, not
//! claims that a provider copied or deleted bytes. The existing native/TCP
//! journeys independently verify copy/purge and publication.
use super::space_transfer_fixture::{intent, joined, proof};
use super::space_upload_fixture::reserve_and_fake_verify;
use super::{admin, now, store};
use duovault_domain::{
    ids::{LifecycleOperationId, SensitiveOperationId, UploadOperationId},
    invite::UnixSeconds,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
};
use duovault_postgres::{
    FixtureCommitUpload, FixtureTransferCapacityProof, FixtureTransferOperation,
    FixtureVerifiedDevice, PgStore, fixture_transfer_begin_binding,
    fixture_transfer_commit_binding,
};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

async fn copying_with_member(
    pg: &PgStore,
) -> (
    FixtureVerifiedDevice,
    FixtureVerifiedDevice,
    FixtureTransferOperation,
    Uuid,
) {
    let (owner, member, space) = joined(pg).await;
    let upload = reserve_and_fake_verify(pg, owner, space).await;
    let mv: i64 = sqlx::query_scalar("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
        .bind(space.as_uuid())
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
    pg.commit_fake_space_upload(
        owner,
        FixtureCommitUpload {
            space_id: space,
            upload_id: upload.upload_id,
            operation_id: UploadOperationId::new(),
        },
        u64::try_from(mv).unwrap(),
    )
    .await
    .unwrap();
    let request = intent(space, member).await;
    pg.request_fake_space_transfer(owner, request, proof(owner, request))
        .await
        .unwrap();
    let begin = FixtureTransferOperation {
        operation: LifecycleOperationId::new(),
        ..request
    };
    let req = pg
        .observe_fake_transfer_requirements(member, begin)
        .await
        .unwrap();
    let at = UnixSeconds::new(now());
    let capacity = FixtureTransferCapacityProof::from_server_verification(
        member,
        begin,
        req.destination_cloud,
        req.destination_storage,
        req.required,
        req.required,
        at,
        UnixSeconds::new(at.get() + 60),
    );
    let reauth = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        member.expected.account_id,
        Some(member.device_id),
        SensitiveOperationId::from_uuid(begin.operation.as_uuid()).unwrap(),
        SensitiveAction::TransferOwnership {
            space,
            recipient: member.expected.account_id,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_transfer_begin_binding(member, begin, capacity),
        GrantSessionBinding::from_server_session(member.session_id).unwrap(),
    );
    pg.begin_fake_space_transfer_copy(member, begin, reauth, capacity)
        .await
        .unwrap();
    (owner, member, begin, upload.objects[0].object_id)
}
async fn copying(pg: &PgStore) -> (FixtureVerifiedDevice, FixtureTransferOperation, Uuid) {
    let (owner, _, begin, object) = copying_with_member(pg).await;
    (owner, begin, object)
}
async fn next_second(conn: &mut PgConnection) -> i64 {
    let at: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    loop {
        let observed: i64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint",
        )
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        if observed > at {
            assert_eq!(
                observed,
                at + 1,
                "control must cross exactly one actual DB second"
            );
            return at;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}
async fn locked_role(conn: &mut PgConnection, transfer: Uuid, object: Uuid) {
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *conn)
        .await
        .unwrap();
    let _:Uuid=sqlx::query_scalar("SELECT source_object FROM app.space_fixture_transfer_objects WHERE transfer_id=$1 AND source_object=$2 FOR UPDATE").bind(transfer).bind(object).fetch_one(&mut *conn).await.unwrap();
}
#[tokio::test]
async fn copy_claim_real_second_crossing_uses_authoritative_clock() {
    let pg = store().await;
    let (_, begin, object) = copying(&pg).await;
    let mut db = admin().await;
    let mut tx = db.begin().await.unwrap();
    locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
    let at = next_second(&mut tx).await;
    let (event,lease):(i64,i64)=sqlx::query_as("UPDATE app.space_fixture_transfer_objects SET state='copy_claimed',generation=generation+1,worker_id=$3,claim_id=$4,lease_until=to_timestamp($5+120),updated_at=to_timestamp($5) WHERE transfer_id=$1 AND source_object=$2 RETURNING extract(epoch FROM updated_at)::bigint,extract(epoch FROM lease_until)::bigint").bind(begin.transfer.as_uuid()).bind(object).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(at).fetch_one(&mut *tx).await.unwrap();
    assert!(event > at);
    assert_eq!(lease - event, 120);
    tx.rollback().await.unwrap();
}
// Claim the actual selected fixture row, not a global worker scan which
// could pick an unrelated valid fixture left by another test in this cluster.
async fn initial_raw_claim(
    conn: &mut PgConnection,
    transfer: Uuid,
    object: Uuid,
    state: &str,
) -> Uuid {
    let claim = Uuid::new_v4();
    let n=sqlx::query("WITH t AS MATERIALIZED(SELECT date_trunc('second',clock_timestamp()) AS at) UPDATE app.space_fixture_transfer_objects SET state=$3,generation=generation+1,worker_id=$4,claim_id=$5,lease_until=t.at+interval '120 seconds',updated_at=t.at FROM t WHERE transfer_id=$1 AND source_object=$2").bind(transfer).bind(object).bind(state).bind(Uuid::new_v4()).bind(claim).execute(&mut *conn).await.unwrap().rows_affected();
    assert_eq!(n, 1);
    claim
}
#[tokio::test]
async fn copy_verified_real_second_crossing_uses_authoritative_clock() {
    let pg = store().await;
    let (_, begin, object) = copying(&pg).await;
    let mut db = admin().await;
    let mut tx = db.begin().await.unwrap();
    locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
    let claim = initial_raw_claim(&mut tx, begin.transfer.as_uuid(), object, "copy_claimed").await;
    // Remain in the row-locked transaction; verify is rolled back, not a
    // claim that any provider copied bytes.
    let at = next_second(&mut tx).await;
    let (event,verified):(i64,i64)=sqlx::query_as("UPDATE app.space_fixture_transfer_objects SET state='verified',generation=generation+1,worker_id=NULL,claim_id=NULL,lease_until=NULL,verified_at=to_timestamp($2),updated_at=to_timestamp($2) WHERE claim_id=$1 RETURNING extract(epoch FROM updated_at)::bigint,extract(epoch FROM verified_at)::bigint").bind(claim).bind(at).fetch_one(&mut *tx).await.unwrap();
    assert!(event > at);
    assert_eq!(verified, event);
    tx.rollback().await.unwrap();
}
async fn cancelled(pg: &PgStore) -> (FixtureTransferOperation, Uuid) {
    let (owner, begin, object) = copying(pg).await;
    let (e, p): (i64, i64) =
        sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
            .bind(begin.space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    let cancel = FixtureTransferOperation {
        operation: LifecycleOperationId::new(),
        epoch: duovault_domain::space::Epoch::from_raw(u32::try_from(e).unwrap()).unwrap(),
        policy_version: duovault_domain::lease::PolicyVersion::new(u64::try_from(p).unwrap()),
        ..begin
    };
    pg.cancel_fake_space_transfer(owner, cancel).await.unwrap();
    (begin, object)
}
#[tokio::test]
async fn destination_purge_claim_real_second_crossing_uses_authoritative_clock() {
    let pg = store().await;
    let (begin, object) = cancelled(&pg).await;
    let mut db = admin().await;
    let mut tx = db.begin().await.unwrap();
    locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
    let at = next_second(&mut tx).await;
    let (event,lease):(i64,i64)=sqlx::query_as("UPDATE app.space_fixture_transfer_objects SET state='destination_purge_claimed',generation=generation+1,worker_id=$3,claim_id=$4,lease_until=to_timestamp($5+120),updated_at=to_timestamp($5) WHERE transfer_id=$1 AND source_object=$2 RETURNING extract(epoch FROM updated_at)::bigint,extract(epoch FROM lease_until)::bigint").bind(begin.transfer.as_uuid()).bind(object).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(at).fetch_one(&mut *tx).await.unwrap();
    assert!(event > at);
    assert_eq!(lease - event, 120);
    tx.rollback().await.unwrap();
}
#[tokio::test]
async fn destination_purge_receipt_real_second_crossing_uses_authoritative_clock() {
    let pg = store().await;
    let (begin, object) = cancelled(&pg).await;
    let mut db = admin().await;
    let mut tx = db.begin().await.unwrap();
    locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
    let claim = initial_raw_claim(
        &mut tx,
        begin.transfer.as_uuid(),
        object,
        "destination_purge_claimed",
    )
    .await;
    let at = next_second(&mut tx).await;
    let (event,purged):(i64,i64)=sqlx::query_as("UPDATE app.space_fixture_transfer_objects SET state='destination_purged',generation=generation+1,worker_id=NULL,claim_id=NULL,lease_until=NULL,purged_at=to_timestamp($2),updated_at=to_timestamp($2) WHERE claim_id=$1 RETURNING extract(epoch FROM updated_at)::bigint,extract(epoch FROM purged_at)::bigint").bind(claim).bind(at).fetch_one(&mut *tx).await.unwrap();
    assert!(event > at);
    assert_eq!(purged, event);
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn incorrect_proposed_claim_lease_and_receipt_time_remain_denied() {
    let pg = store().await;
    let (_, begin, object) = copying(&pg).await;
    let mut db = admin().await;
    let mut tx = db.begin().await.unwrap();
    locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
    let bad=sqlx::query("WITH t AS MATERIALIZED(SELECT date_trunc('second',clock_timestamp()) AS at) UPDATE app.space_fixture_transfer_objects SET state='copy_claimed',generation=generation+1,worker_id=$3,claim_id=$4,lease_until=t.at+interval '121 seconds',updated_at=t.at FROM t WHERE transfer_id=$1 AND source_object=$2").bind(begin.transfer.as_uuid()).bind(object).bind(Uuid::new_v4()).bind(Uuid::new_v4()).execute(&mut *tx).await.unwrap_err();
    assert_eq!(
        bad.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
    tx.rollback().await.unwrap();
    let mut tx = db.begin().await.unwrap();
    locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
    let claim = initial_raw_claim(&mut tx, begin.transfer.as_uuid(), object, "copy_claimed").await;
    let bad=sqlx::query("WITH t AS MATERIALIZED(SELECT date_trunc('second',clock_timestamp()) AS at) UPDATE app.space_fixture_transfer_objects SET state='verified',generation=generation+1,worker_id=NULL,claim_id=NULL,lease_until=NULL,verified_at=t.at-interval '1 second',updated_at=t.at FROM t WHERE claim_id=$1").bind(claim).execute(&mut *tx).await.unwrap_err();
    assert_eq!(
        bad.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn expired_copy_claim_receipt_denies_after_actual_120_seconds() {
    let pg = store().await;
    let (_, begin, object) = copying(&pg).await;
    let mut db = admin().await;
    let mut tx = db.begin().await.unwrap();
    locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
    let claim = initial_raw_claim(&mut tx, begin.transfer.as_uuid(), object, "copy_claimed").await;
    let (worker,generation,size,digest,event,deadline):(Uuid,i64,i64,Vec<u8>,i64,i64)=sqlx::query_as("SELECT worker_id,generation,ciphertext_size,ciphertext_digest,extract(epoch FROM updated_at)::bigint,extract(epoch FROM lease_until)::bigint FROM app.space_fixture_transfer_objects WHERE claim_id=$1").bind(claim).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(deadline - event, 120);
    tx.commit().await.unwrap();
    loop {
        let actual: i64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM date_trunc('second',clock_timestamp()))::bigint",
        )
        .fetch_one(&mut db)
        .await
        .unwrap();
        if actual >= deadline {
            assert_eq!(actual, deadline, "must observe exact half-open boundary");
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(
            u64::try_from((deadline - actual - 1).max(0)).unwrap(),
        ))
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        pg.mark_fake_transfer_object_verified(
            worker,
            claim,
            u64::try_from(generation - 1).unwrap(),
            u64::try_from(size).unwrap(),
            digest.try_into().unwrap()
        )
        .await
        .is_err()
    );
    let mut tx = db.begin().await.unwrap();
    locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
    let bad=sqlx::query("UPDATE app.space_fixture_transfer_objects SET state='verified',generation=generation+1,worker_id=NULL,claim_id=NULL,lease_until=NULL,verified_at=to_timestamp($2),updated_at=to_timestamp($2) WHERE claim_id=$1").bind(claim).bind(deadline-1).execute(&mut *tx).await.unwrap_err();
    assert_eq!(
        bad.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
    tx.rollback().await.unwrap();
    let state:(String,i64,bool)=sqlx::query_as("SELECT state,generation,verified_at IS NULL FROM app.space_fixture_transfer_objects WHERE claim_id=$1").bind(claim).fetch_one(&mut db).await.unwrap();
    assert_eq!(state, ("copy_claimed".into(), generation, true));
}

// Produce a real native published ownership composite, without global worker
// selection; only the raw claim/receipt controls below are rolled back.
async fn published(pg: &PgStore) -> (FixtureTransferOperation, Uuid) {
    let (_, member, begin, object) = copying_with_member(pg).await;
    let mut db = admin().await;
    let mut tx = db.begin().await.unwrap();
    locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
    let claim = initial_raw_claim(&mut tx, begin.transfer.as_uuid(), object, "copy_claimed").await;
    let n=sqlx::query("WITH t AS MATERIALIZED(SELECT date_trunc('second',clock_timestamp()) AS at) UPDATE app.space_fixture_transfer_objects SET state='verified',generation=generation+1,worker_id=NULL,claim_id=NULL,lease_until=NULL,verified_at=t.at,updated_at=t.at FROM t WHERE claim_id=$1").bind(claim).execute(&mut *tx).await.unwrap().rows_affected();
    assert_eq!(n, 1);
    tx.commit().await.unwrap();
    let commit = FixtureTransferOperation {
        transfer: begin.transfer,
        ..intent(begin.space, member).await
    };
    let at = UnixSeconds::new(now());
    let grant = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        member.expected.account_id,
        Some(member.device_id),
        SensitiveOperationId::from_uuid(commit.operation.as_uuid()).unwrap(),
        SensitiveAction::TransferOwnership {
            space: begin.space,
            recipient: member.expected.account_id,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_transfer_commit_binding(member, commit),
        GrantSessionBinding::from_server_session(member.session_id).unwrap(),
    );
    pg.commit_fake_space_transfer(member, commit, grant)
        .await
        .unwrap();
    (begin, object)
}
#[tokio::test]
async fn source_purge_claim_real_second_crossing_uses_authoritative_clock() {
    let pg = store().await;
    let (begin, object) = published(&pg).await;
    let mut db = admin().await;
    let mut tx = db.begin().await.unwrap();
    locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
    let at = next_second(&mut tx).await;
    let (event,lease):(i64,i64)=sqlx::query_as("UPDATE app.space_fixture_transfer_objects SET state='source_purge_claimed',generation=generation+1,worker_id=$3,claim_id=$4,lease_until=to_timestamp($5+120),updated_at=to_timestamp($5) WHERE transfer_id=$1 AND source_object=$2 RETURNING extract(epoch FROM updated_at)::bigint,extract(epoch FROM lease_until)::bigint").bind(begin.transfer.as_uuid()).bind(object).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(at).fetch_one(&mut *tx).await.unwrap();
    assert!(event > at);
    assert_eq!(lease - event, 120);
    tx.rollback().await.unwrap();
}
#[tokio::test]
async fn source_purge_receipt_real_second_crossing_uses_authoritative_clock() {
    let pg = store().await;
    let (begin, object) = published(&pg).await;
    let mut db = admin().await;
    let mut tx = db.begin().await.unwrap();
    locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
    let claim = initial_raw_claim(
        &mut tx,
        begin.transfer.as_uuid(),
        object,
        "source_purge_claimed",
    )
    .await;
    let at = next_second(&mut tx).await;
    let (event,purged):(i64,i64)=sqlx::query_as("UPDATE app.space_fixture_transfer_objects SET state='source_purged',generation=generation+1,worker_id=NULL,claim_id=NULL,lease_until=NULL,purged_at=to_timestamp($2),updated_at=to_timestamp($2) WHERE claim_id=$1 RETURNING extract(epoch FROM updated_at)::bigint,extract(epoch FROM purged_at)::bigint").bind(claim).bind(at).fetch_one(&mut *tx).await.unwrap();
    assert!(event > at);
    assert_eq!(purged, event);
    tx.rollback().await.unwrap();
}
#[tokio::test]
async fn null_future_stale_and_mutated_verified_times_remain_denied() {
    let pg = store().await;
    let (_, begin, object) = copying(&pg).await;
    let mut db = admin().await;
    for timestamp in [None, Some(3_i64), Some(-3_i64)] {
        let mut tx = db.begin().await.unwrap();
        locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
        let bad=sqlx::query("WITH t AS MATERIALIZED(SELECT date_trunc('second',clock_timestamp())+make_interval(secs=>$5::bigint::double precision) AS at) UPDATE app.space_fixture_transfer_objects SET state='copy_claimed',generation=generation+1,worker_id=$3,claim_id=$4,lease_until=t.at+interval '120 seconds',updated_at=t.at FROM t WHERE transfer_id=$1 AND source_object=$2").bind(begin.transfer.as_uuid()).bind(object).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(timestamp).execute(&mut *tx).await.unwrap_err();
        assert_eq!(
            bad.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("55000")
        );
        tx.rollback().await.unwrap();
    }
    let (begin, object) = published(&pg).await;
    let mut tx = db.begin().await.unwrap();
    locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
    let bad=sqlx::query("WITH t AS MATERIALIZED(SELECT date_trunc('second',clock_timestamp()) AS at) UPDATE app.space_fixture_transfer_objects SET state='source_purge_claimed',generation=generation+1,worker_id=$3,claim_id=$4,lease_until=t.at+interval '120 seconds',updated_at=t.at,verified_at=verified_at-interval '1 second' FROM t WHERE transfer_id=$1 AND source_object=$2").bind(begin.transfer.as_uuid()).bind(object).bind(Uuid::new_v4()).bind(Uuid::new_v4()).execute(&mut *tx).await.unwrap_err();
    assert_eq!(
        bad.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
    tx.rollback().await.unwrap();
    let mut tx = db.begin().await.unwrap();
    locked_role(&mut tx, begin.transfer.as_uuid(), object).await;
    let claim = initial_raw_claim(
        &mut tx,
        begin.transfer.as_uuid(),
        object,
        "source_purge_claimed",
    )
    .await;
    let bad=sqlx::query("WITH t AS MATERIALIZED(SELECT date_trunc('second',clock_timestamp()) AS at) UPDATE app.space_fixture_transfer_objects SET state='source_purged',generation=generation+1,worker_id=NULL,claim_id=NULL,lease_until=NULL,purged_at=t.at,updated_at=t.at,verified_at=verified_at-interval '1 second' FROM t WHERE claim_id=$1").bind(claim).execute(&mut *tx).await.unwrap_err();
    assert_eq!(
        bad.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn batch_reservation_after_real_three_second_wait_retains_source_provenance() {
    let pg = &store().await;
    let (owner, member, space) = joined(pg).await;
    for _ in 0..2 {
        let upload = reserve_and_fake_verify(pg, owner, space).await;
        let mv: i64 =
            sqlx::query_scalar("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
                .bind(space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: upload.upload_id,
                operation_id: UploadOperationId::new(),
            },
            u64::try_from(mv).unwrap(),
        )
        .await
        .unwrap();
    }
    let request = intent(space, member).await;
    pg.request_fake_space_transfer(owner, request, proof(owner, request))
        .await
        .unwrap();
    let begin = FixtureTransferOperation {
        operation: LifecycleOperationId::new(),
        ..request
    };
    let req = pg
        .observe_fake_transfer_requirements(member, begin)
        .await
        .unwrap();
    let at = UnixSeconds::new(now());
    let capacity = FixtureTransferCapacityProof::from_server_verification(
        member,
        begin,
        req.destination_cloud,
        req.destination_storage,
        req.required,
        req.required,
        at,
        UnixSeconds::new(at.get() + 60),
    );
    let reauth = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        member.expected.account_id,
        Some(member.device_id),
        SensitiveOperationId::from_uuid(begin.operation.as_uuid()).unwrap(),
        SensitiveAction::TransferOwnership {
            space,
            recipient: member.expected.account_id,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_transfer_begin_binding(member, begin, capacity),
        GrantSessionBinding::from_server_session(member.session_id).unwrap(),
    );
    let result = pg
        .begin_fake_space_transfer_copy_after_first_real_wait(member, begin, reauth, capacity)
        .await;
    if result.is_err() {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM app.space_fixture_transfer_runs WHERE transfer_id=$1",
        )
        .bind(begin.transfer.as_uuid())
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
        assert_eq!(
            n, 0,
            "failed native begin must rollback entire run and reservations"
        );
        let phase: String =
            sqlx::query_scalar("SELECT phase_kind FROM app.space_lifecycles WHERE space_id=$1")
                .bind(space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        assert_eq!(phase, "transfer_waiting");
    }
    let started =
        result.expect("actual >2s batch reservation must not fail legitimate native begin");
    assert_eq!(started.object_count, 2);
    assert_eq!(started.required_bytes, 200);
    let result:(i64,i64)=sqlx::query_as("SELECT count(*),count(*) FILTER(WHERE o.updated_at=r.started_at AND o.state='reserved' AND o.generation=1) FROM app.space_fixture_transfer_objects o JOIN app.space_fixture_transfer_runs r USING(transfer_id) WHERE o.transfer_id=$1").bind(begin.transfer.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(result, (2, 2));
    let run = begin.transfer.as_uuid();
    let mut db = admin().await;
    let stamp: Option<String> = sqlx::query_scalar(
        "SELECT genesis_txid::text FROM app.space_fixture_transfer_runs WHERE transfer_id=$1",
    )
    .bind(run)
    .fetch_one(&mut db)
    .await
    .unwrap();
    assert!(stamp.is_some());
    let (source,size,digest,started):(Uuid,i64,Vec<u8>,i64)=sqlx::query_as("SELECT o.source_object,o.ciphertext_size,o.ciphertext_digest,extract(epoch FROM r.started_at)::bigint FROM app.space_fixture_transfer_objects o JOIN app.space_fixture_transfer_runs r USING(transfer_id) WHERE o.transfer_id=$1 ORDER BY o.source_object LIMIT 1").bind(run).fetch_one(&mut db).await.unwrap();
    for (role, code) in [("duetvault_app", "55000"), ("duetvault_worker", "42501")] {
        let mut tx = db.begin().await.unwrap();
        let set = match role {
            "duetvault_app" => "SET LOCAL ROLE duetvault_app",
            _ => "SET LOCAL ROLE duetvault_worker",
        };
        sqlx::query(set).execute(&mut *tx).await.unwrap();
        let err=sqlx::query("INSERT INTO app.space_fixture_transfer_objects(transfer_id,source_object,destination_object,ciphertext_size,ciphertext_digest,generation,state,updated_at) VALUES($1,$2,$3,$4,$5,1,'reserved',to_timestamp($6))").bind(run).bind(source).bind(Uuid::new_v4()).bind(size).bind(&digest).bind(started).execute(&mut *tx).await.unwrap_err();
        assert_eq!(
            err.as_database_error().and_then(|e| e.code()).as_deref(),
            Some(code)
        );
        tx.rollback().await.unwrap();
    }
    let mut tx = db.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let err=sqlx::query("UPDATE app.space_fixture_transfer_runs SET genesis_txid=pg_current_xact_id(),generation=generation+1 WHERE transfer_id=$1").bind(run).execute(&mut *tx).await.unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("55000")
    );
    tx.rollback().await.unwrap();
    let result:(i64,i64,Option<String>)=sqlx::query_as("SELECT count(*),count(*) FILTER(WHERE o.updated_at=r.started_at AND o.state='reserved' AND o.generation=1),r.genesis_txid::text FROM app.space_fixture_transfer_objects o JOIN app.space_fixture_transfer_runs r USING(transfer_id) WHERE o.transfer_id=$1 GROUP BY r.genesis_txid").bind(run).fetch_one(&mut db).await.unwrap();
    assert_eq!(result, (2, 2, stamp));
}
