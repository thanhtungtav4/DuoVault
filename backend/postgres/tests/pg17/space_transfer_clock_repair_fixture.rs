//! Exact actual PG17 controls for transfer copy worker scope/clock.
use super::super::{admin, now, space_upload_fixture::reserve_and_fake_verify, store};
use super::{intent, joined, proof};
use duovault_domain::{
    ids::{LifecycleOperationId, SensitiveOperationId, SpaceId, UploadOperationId},
    invite::UnixSeconds,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
};
use duovault_postgres::{
    FixtureCommitUpload, FixtureTransferCapacityProof, FixtureTransferOperation,
    FixtureTransferPurgeKind, FixtureVerifiedDevice, PgStore, fixture_transfer_begin_binding,
};
use uuid::Uuid;
async fn copying(
    pg: &PgStore,
    owner: FixtureVerifiedDevice,
    member: FixtureVerifiedDevice,
    space: SpaceId,
) -> (FixtureTransferOperation, Uuid) {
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
    assert_eq!(
        pg.begin_fake_space_transfer_copy(member, begin, reauth, capacity)
            .await
            .unwrap()
            .object_count,
        1
    );
    (begin, upload.objects[0].object_id)
}
async fn cleanup(
    pg: &PgStore,
    owner: FixtureVerifiedDevice,
    member: FixtureVerifiedDevice,
    input: FixtureTransferOperation,
) {
    let cancel = FixtureTransferOperation {
        transfer: input.transfer,
        ..intent(input.space, member).await
    };
    pg.cancel_fake_space_transfer(owner, cancel).await.unwrap();
    let worker = Uuid::new_v4();
    let purge = pg.claim_fake_transfer_purge(worker).await.unwrap().unwrap();
    assert_eq!(purge.transfer, input.transfer.as_uuid());
    assert_eq!(purge.kind, FixtureTransferPurgeKind::CancelledDestination);
    pg.complete_fake_transfer_purge(worker, purge.claim, purge.fence, purge.endpoint.object)
        .await
        .unwrap();
}
#[tokio::test]
async fn native_verified_copy_exact_run_real_second_boundary() {
    let pg = store().await;
    let (owner, member, space) = joined(&pg).await;
    let (begin, object) = copying(&pg, owner, member, space).await;
    let worker = Uuid::new_v4();
    let plan = pg.claim_fake_transfer_copy(worker).await.unwrap().unwrap();
    assert_eq!(plan.transfer, begin.transfer.as_uuid());
    assert_eq!(plan.space, space.as_uuid());
    assert_eq!(plan.source.object, object);
    let before: (String, i64) = sqlx::query_as(
        "SELECT state,generation FROM app.space_fixture_transfer_objects WHERE claim_id=$1",
    )
    .bind(plan.claim)
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    let result = pg
        .mark_fake_transfer_object_verified_after_real_second(
            worker,
            plan.claim,
            plan.fence,
            plan.size,
            plan.digest,
        )
        .await;
    if result.is_err() {
        let after: (String, i64) = sqlx::query_as(
            "SELECT state,generation FROM app.space_fixture_transfer_objects WHERE claim_id=$1",
        )
        .bind(plan.claim)
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
        assert_eq!(
            after, before,
            "receipt error must rollback the exact intended object"
        );
    }
    result.expect("actual native receipt should honor authoritative real-second boundary on exact intended run");
    cleanup(&pg, owner, member, begin).await;
}
#[tokio::test]
async fn global_copy_claim_returns_authorized_plan_not_caller_intent() {
    let pg = store().await;
    let a = joined(&pg).await;
    let b = joined(&pg).await;
    let (first, second) = if a.2.as_uuid() < b.2.as_uuid() {
        (a, b)
    } else {
        (b, a)
    };
    let (one, source_one) = copying(&pg, first.0, first.1, first.2).await;
    let (two, source_two) = copying(&pg, second.0, second.1, second.2).await;
    let worker = Uuid::new_v4();
    let selected = pg.claim_fake_transfer_copy(worker).await.unwrap().unwrap();
    assert_eq!(selected.transfer, one.transfer.as_uuid());
    assert_ne!(selected.transfer, two.transfer.as_uuid());
    assert_eq!(selected.source.object, source_one);
    assert_eq!(
        pg.resolve_fake_transfer_copy(worker, selected.claim, selected.fence)
            .await
            .unwrap(),
        selected
    );
    // Worker uses returned scope; not the test's desired other run. No
    // unrelated receipt is ever credited to the other Space.
    pg.mark_fake_transfer_object_verified(
        worker,
        selected.claim,
        selected.fence,
        selected.size,
        selected.digest,
    )
    .await
    .unwrap();
    let next = pg.claim_fake_transfer_copy(worker).await.unwrap().unwrap();
    assert_eq!(next.transfer, two.transfer.as_uuid());
    assert_eq!(next.source.object, source_two);
    pg.mark_fake_transfer_object_verified(worker, next.claim, next.fence, next.size, next.digest)
        .await
        .unwrap();
    cleanup(&pg, first.0, first.1, one).await;
    cleanup(&pg, second.0, second.1, two).await;
}
