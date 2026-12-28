//! Actual PG17 quota preparation evidence only. No manual/fake owner swap.
use super::super::{
    admin,
    space_fixture::{bound_candidate, confirm, confirm_input, create_input, issue, seed_actor},
    space_upload_fixture::reserve_and_fake_verify,
    store,
};
use duovault_domain::{
    cto_policy::FREE_STORAGE_BYTES,
    ids::{AccountId, ItemId, SpaceId, TransferId, UploadId, UploadOperationId},
    upload::UploadObjectKind,
};
use duovault_postgres::{
    FixtureCommitUpload, FixtureCommitUploadOutcome, FixtureQuotaTransferPreview,
    FixtureReserveUpload, FixtureReserveUploadOutcome, FixtureSpaceCreateOutcome,
    FixtureUploadObject, FixtureVerifiedDevice, PgStore,
};
use sqlx::Connection;
use uuid::Uuid;

async fn committed(pg: &PgStore, actor: FixtureVerifiedDevice, space: SpaceId) {
    let input = reserve_and_fake_verify(pg, actor, space).await;
    assert_eq!(
        pg.commit_fake_space_upload(
            actor,
            FixtureCommitUpload {
                space_id: space,
                upload_id: input.upload_id,
                operation_id: UploadOperationId::new(),
            },
            u64::try_from(
                sqlx::query_scalar::<_, i64>(
                    "SELECT manifest_version FROM app.spaces WHERE space_id=$1"
                )
                .bind(space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap()
            )
            .unwrap(),
        )
        .await
        .unwrap(),
        FixtureCommitUploadOutcome::Committed
    );
}
async fn reserve(pg: &PgStore, actor: FixtureVerifiedDevice, space: SpaceId, bytes: u64) {
    assert_eq!(
        pg.reserve_fake_space_upload(
            actor,
            FixtureReserveUpload {
                space_id: space,
                upload_id: UploadId::new(),
                item_id: ItemId::new(),
                reserve_operation: UploadOperationId::new(),
                objects: vec![FixtureUploadObject {
                    object_id: Uuid::new_v4(),
                    kind: UploadObjectKind::Original,
                    bytes,
                    digest: [42; 32],
                }],
            },
        )
        .await
        .unwrap(),
        FixtureReserveUploadOutcome::Reserved
    );
}
async fn own_space(
    pg: &PgStore,
    actor: FixtureVerifiedDevice,
    cloud: duovault_domain::ids::CloudConnectionId,
) -> SpaceId {
    let input = create_input(cloud);
    assert_eq!(
        pg.create_fake_space(actor, input).await.unwrap(),
        FixtureSpaceCreateOutcome::Created
    );
    input.space_id
}
async fn pair(
    pg: &PgStore,
) -> (
    FixtureVerifiedDevice,
    FixtureVerifiedDevice,
    SpaceId,
    SpaceId,
) {
    let (owner, owner_cloud) = seed_actor(pg).await;
    let (recipient, recipient_cloud) = seed_actor(pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    pg.bind_fake_verified_device(recipient).await.unwrap();
    let transfer_space = own_space(pg, owner, owner_cloud).await;
    let other_destination = own_space(pg, recipient, recipient_cloud).await;
    let invite = issue(pg, owner, transfer_space).await;
    pg.consume_fake_invite(recipient, invite).await.unwrap();
    confirm(pg, owner, confirm_input(invite, recipient))
        .await
        .unwrap();
    (owner, recipient, transfer_space, other_destination)
}
async fn snapshot(a: AccountId, b: AccountId) -> String {
    sqlx::query_scalar("SELECT jsonb_build_object('heads',(SELECT jsonb_agg(to_jsonb(h) ORDER BY account_id) FROM app.account_quota_ledgers h WHERE account_id=ANY($1)),'entries',(SELECT jsonb_agg(to_jsonb(e) ORDER BY account_id,entry_id) FROM app.account_quota_ledger_entries e WHERE account_id=ANY($1)),'markers',(SELECT jsonb_agg(to_jsonb(m) ORDER BY account_id,space_id,marker_kind) FROM app.account_quota_ledger_markers m WHERE account_id=ANY($1)))::text")
        .bind(vec![a.as_uuid(),b.as_uuid()]).fetch_one(&mut admin().await).await.unwrap()
}
#[tokio::test]
async fn actual_complete_quota_prepare_moves_only_space_usage_and_has_no_writes() {
    let pg = store().await;
    let (owner, recipient, space, other_destination) = pair(&pg).await;
    committed(&pg, owner, space).await;
    committed(&pg, recipient, other_destination).await;
    // Recipient is already near capacity due to another reservation. Transfer
    // is not rejected by quota; lifecycle must apply over-limit semantics.
    let reserve_bytes = FREE_STORAGE_BYTES - 100;
    reserve(&pg, recipient, other_destination, reserve_bytes).await;
    let from = owner.expected.account_id;
    let to = recipient.expected.account_id;
    let before = snapshot(from, to).await;
    let result = pg
        .test_preview_fixture_transfer_quota(from, to, space, TransferId::new())
        .await
        .unwrap();
    assert_eq!(
        result,
        FixtureQuotaTransferPreview {
            moved_count: 1,
            moved_bytes: 100,
            used_after_bytes: 200,
            committed_after_bytes: FREE_STORAGE_BYTES + 100
        }
    );
    assert!(
        snapshot(from, to).await == before,
        "read-only quota prepare must not mutate any entries, markers, or heads"
    );
    let current: Uuid =
        sqlx::query_scalar("SELECT owner_account_id FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert_eq!(current, from.as_uuid());
}
#[tokio::test]
async fn active_source_reservation_denied_and_wrong_pair_leaves_actual_quota_unchanged() {
    let pg = store().await;
    let (owner, recipient, space, _) = pair(&pg).await;
    committed(&pg, owner, space).await;
    reserve(&pg, owner, space, 25).await;
    let from = owner.expected.account_id;
    let to = recipient.expected.account_id;
    let before = snapshot(from, to).await;
    assert!(
        pg.test_preview_fixture_transfer_quota(from, to, space, TransferId::new())
            .await
            .is_err(),
        "source Reserved quota blocks transfer preparation"
    );
    let stranger = bound_candidate(&pg).await;
    assert!(
        pg.test_preview_fixture_transfer_quota(
            from,
            stranger.expected.account_id,
            space,
            TransferId::new()
        )
        .await
        .is_err()
    );
    assert!(
        pg.test_preview_fixture_transfer_quota(to, from, space, TransferId::new())
            .await
            .is_err()
    );
    assert!(
        snapshot(from, to).await == before,
        "denial must leave quota snapshot exact"
    );
    let mut admin = admin().await;
    let mut tx = admin.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_worker")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(sqlx::query("UPDATE app.account_quota_ledger_entries SET account_id=$2 WHERE account_id=$1 AND state='used'").bind(from.as_uuid()).bind(to.as_uuid()).execute(&mut *tx).await.is_err(),"worker must not move quota rows");
    tx.rollback().await.unwrap();
    assert!(snapshot(from, to).await == before);
}

#[tokio::test]
async fn real_terminal_space_marker_and_released_item_rehydrate_without_moving_history() {
    use duovault_domain::{
        ids::{LifecycleOperationId, SensitiveOperationId},
        invite::UnixSeconds,
        lease::PolicyVersion,
        lifecycle::DeleteMode,
        sensitive_action::{
            GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
        },
        space::Epoch,
    };
    use duovault_postgres::{FixtureLifecycleOperation, fixture_lifecycle_binding};
    let pg = store().await;
    let (owner, owner_cloud) = seed_actor(&pg).await;
    let (recipient, recipient_cloud) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    pg.bind_fake_verified_device(recipient).await.unwrap();
    let source = own_space(&pg, owner, owner_cloud).await;
    committed(&pg, owner, source).await;
    let mut previous = create_input(recipient_cloud);
    previous.delete_mode = DeleteMode::Immediate;
    assert_eq!(
        pg.create_fake_space(recipient, previous).await.unwrap(),
        FixtureSpaceCreateOutcome::Created
    );
    committed(&pg, recipient, previous.space_id).await;
    let (epoch, version): (i64, i64) =
        sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
            .bind(previous.space_id.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    let operation = FixtureLifecycleOperation {
        space: previous.space_id,
        operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(u32::try_from(epoch).unwrap()).unwrap(),
        policy_version: PolicyVersion::new(u64::try_from(version).unwrap()),
    };
    let at = UnixSeconds::new(super::super::now());
    let proof = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        recipient.expected.account_id,
        Some(recipient.device_id),
        SensitiveOperationId::from_uuid(operation.operation.as_uuid()).unwrap(),
        SensitiveAction::DeleteSpace {
            space: operation.space,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_lifecycle_binding(recipient, operation, false),
        GrantSessionBinding::from_server_session(recipient.session_id).unwrap(),
    );
    assert_eq!(
        pg.request_fake_space_delete(recipient, operation, proof)
            .await
            .unwrap()
            .phase,
        "delete_pending_provider"
    );
    let worker = Uuid::new_v4();
    let claim = pg.claim_fake_deletion(worker).await.unwrap().unwrap();
    pg.resolve_fake_deletion(worker, claim.claim, claim.fence)
        .await
        .unwrap();
    pg.complete_fake_deletion(worker, claim.claim, claim.fence, claim.object)
        .await
        .unwrap();
    while let Some(claim) = pg.claim_fake_deletion(worker).await.unwrap() {
        pg.resolve_fake_deletion(worker, claim.claim, claim.fence)
            .await
            .unwrap();
        pg.complete_fake_deletion(worker, claim.claim, claim.fence, claim.object)
            .await
            .unwrap();
    }
    let recipient_id = recipient.expected.account_id;
    let history:(i64,i64,String)=sqlx::query_as("SELECT (SELECT count(*) FROM app.account_quota_ledger_markers WHERE account_id=$1 AND space_id=$2 AND marker_kind='space_release'),(SELECT count(*) FROM app.account_quota_ledger_entries WHERE account_id=$1 AND space_id=$2 AND state='released'),last_operation_kind FROM app.account_quota_ledgers WHERE account_id=$1").bind(recipient_id.as_uuid()).bind(previous.space_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(history, (1, 1, "release_space".to_owned()));
    let invite = issue(&pg, owner, source).await;
    pg.consume_fake_invite(recipient, invite).await.unwrap();
    confirm(&pg, owner, confirm_input(invite, recipient))
        .await
        .unwrap();
    let owner_id = owner.expected.account_id;
    let before = snapshot(owner_id, recipient_id).await;
    let result = pg
        .test_preview_fixture_transfer_quota(owner_id, recipient_id, source, TransferId::new())
        .await
        .unwrap();
    assert_eq!(
        result,
        FixtureQuotaTransferPreview {
            moved_count: 1,
            moved_bytes: 100,
            used_after_bytes: 100,
            committed_after_bytes: 100
        }
    );
    assert!(
        snapshot(owner_id, recipient_id).await == before,
        "history and quota heads must remain byte-identical after preview rollback"
    );
}

// Deliberately raw app-role writes; no helper that preauthorizes a transfer.
// This sets one exact candidate head but never publishes a Space owner.
#[allow(clippy::too_many_arguments)] // spell every raw attack axis independently
async fn raw_transfer_head(
    conn: &mut sqlx::PgConnection,
    account: AccountId,
    from: AccountId,
    to: AccountId,
    space: SpaceId,
    transfer: TransferId,
    operation: Uuid,
    now: i64,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    sqlx::query("UPDATE app.account_quota_ledgers SET generation=generation+1,entries_transferred_in=entries_transferred_in+CASE WHEN account_id=$2 THEN 1 ELSE 0 END,entries_transferred_out=entries_transferred_out+CASE WHEN account_id=$3 THEN 1 ELSE 0 END,transfer_writes=transfer_writes+1,last_occurred_at=to_timestamp($4),last_operation_at=to_timestamp($4),last_operation_kind='transfer',last_operation_id=$5,last_operation_occurred_at=to_timestamp($4),last_operation_space_id=$6,last_operation_item_id=NULL,last_operation_migration_id=NULL,last_operation_owner_account_id=NULL,last_operation_added_by_account_id=NULL,last_operation_release_cause=NULL,last_operation_bytes=100,last_operation_entry_count=1,last_operation_purged_count=NULL,last_operation_entries_purged=NULL,last_operation_markers_purged=NULL,last_operation_from_owner_account_id=$3,last_operation_to_owner_account_id=$2,last_operation_transfer_id=$7,last_operation_from_connection_id=NULL,last_operation_to_connection_id=NULL,last_operation_upload_id=NULL,last_operation_reserve_operation_id=NULL,last_operation_actor_account_id=NULL,last_operation_device_id=NULL,last_operation_owner_at_reserve_account_id=NULL,last_operation_destination_connection_id=NULL,last_operation_epoch=NULL,last_operation_policy_version=NULL,last_operation_bundle_original_bytes=NULL,last_operation_bundle_optimized_bytes=NULL,last_operation_bundle_preview_bytes=NULL,last_operation_provider_reserved=NULL,last_operation_deadline_at=NULL,last_operation_max_evidence_window_secs=NULL,last_operation_limit_bytes=NULL,last_operation_provider_available_bytes=NULL WHERE account_id=$1")
        .bind(account.as_uuid()).bind(to.as_uuid()).bind(from.as_uuid()).bind(now).bind(operation).bind(space.as_uuid()).bind(transfer.as_uuid()).execute(conn).await
}

fn expect_state_guard<T>(result: Result<T, sqlx::Error>) {
    let error = match result {
        Ok(_) => panic!("raw quota mutation unexpectedly succeeded"),
        Err(err) => err,
    };
    assert_eq!(
        error
            .as_database_error()
            .and_then(|db| db.code())
            .as_deref(),
        Some("55000"),
        "expected the actual state guard, not a syntax or unrelated database error"
    );
}

#[tokio::test]
async fn app_role_raw_wrong_quota_pairing_and_marker_fail_without_publication() {
    let pg = store().await;
    let (owner, recipient, space, _) = pair(&pg).await;
    committed(&pg, owner, space).await;
    let from = owner.expected.account_id;
    let to = recipient.expected.account_id;
    let before = snapshot(from, to).await;
    let (low, high) = if from.as_uuid() < to.as_uuid() {
        (from, to)
    } else {
        (to, from)
    };
    let mut conn = admin().await;
    // Raw account_id mutation cannot move Used rows without paired heads.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    expect_state_guard(sqlx::query("UPDATE app.account_quota_ledger_entries SET account_id=$2 WHERE account_id=$1 AND space_id=$3 AND state='used'").bind(from.as_uuid()).bind(to.as_uuid()).bind(space.as_uuid()).execute(&mut *tx).await);
    tx.rollback().await.unwrap();
    // Lock both heads in canonical order, prepare one valid candidate head,
    // then try a different operation on its counterpart. Immediate guard
    // must reject the mismatched pair; no row or owner was published.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let _:Vec<Uuid>=sqlx::query_scalar("SELECT account_id FROM app.account_quota_ledgers WHERE account_id=ANY($1) ORDER BY account_id FOR UPDATE").bind(vec![low.as_uuid(),high.as_uuid()]).fetch_all(&mut *tx).await.unwrap();
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch from clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    let transfer = TransferId::new();
    let operation = Uuid::new_v4();
    assert_eq!(
        raw_transfer_head(&mut tx, low, from, to, space, transfer, operation, now)
            .await
            .unwrap()
            .rows_affected(),
        1
    );
    expect_state_guard(
        raw_transfer_head(
            &mut tx,
            high,
            from,
            to,
            space,
            transfer,
            Uuid::new_v4(),
            now,
        )
        .await,
    );
    tx.rollback().await.unwrap();
    // Both correctly paired heads alone are not authorization for a wrong
    // marker. The marker count must equal exact Used count, even when both
    // heads were correctly staged and before any row is moved.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let _:Vec<Uuid>=sqlx::query_scalar("SELECT account_id FROM app.account_quota_ledgers WHERE account_id=ANY($1) ORDER BY account_id FOR UPDATE").bind(vec![low.as_uuid(),high.as_uuid()]).fetch_all(&mut *tx).await.unwrap();
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch from clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    let transfer = TransferId::new();
    let operation = Uuid::new_v4();
    for account in [low, high] {
        assert_eq!(
            raw_transfer_head(&mut tx, account, from, to, space, transfer, operation, now)
                .await
                .unwrap()
                .rows_affected(),
            1
        );
    }
    expect_state_guard(sqlx::query("INSERT INTO app.account_quota_ledger_markers(account_id,space_id,marker_kind,other_owner_account_id,transfer_id,entry_count,bytes,at) VALUES($1,$2,'transfer_out',$3,$4,2,100,to_timestamp($5))").bind(from.as_uuid()).bind(space.as_uuid()).bind(to.as_uuid()).bind(transfer.as_uuid()).bind(now).execute(&mut *tx).await);
    tx.rollback().await.unwrap();
    // Staged paired heads with neither row movement nor markers also cannot
    // become durable. Deferred guards refuse commit, not merely later reads.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let _:Vec<Uuid>=sqlx::query_scalar("SELECT account_id FROM app.account_quota_ledgers WHERE account_id=ANY($1) ORDER BY account_id FOR UPDATE").bind(vec![low.as_uuid(),high.as_uuid()]).fetch_all(&mut *tx).await.unwrap();
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch from clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    let transfer = TransferId::new();
    let operation = Uuid::new_v4();
    for account in [low, high] {
        assert_eq!(
            raw_transfer_head(&mut tx, account, from, to, space, transfer, operation, now)
                .await
                .unwrap()
                .rows_affected(),
            1
        );
    }
    expect_state_guard(tx.commit().await);
    assert!(
        snapshot(from, to).await == before,
        "all raw invalid attempts leave both ledgers unchanged"
    );
    let current: Uuid =
        sqlx::query_scalar("SELECT owner_account_id FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(current, from.as_uuid());
}
