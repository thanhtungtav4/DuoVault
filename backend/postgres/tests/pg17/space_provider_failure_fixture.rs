//! Negative native app-role controls only. Positive definitive failure
//! evidence must pass actual fake-provider TCP verification (app fixture).
use super::{
    admin, now,
    space_fixture::{create_input, seed_actor},
    space_upload_fixture::reserve_and_fake_verify,
    store,
};
use duovault_domain::{
    ids::{LifecycleOperationId, SensitiveOperationId, UploadOperationId},
    invite::UnixSeconds,
    lease::PolicyVersion,
    lifecycle::DeleteMode,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
    space::Epoch,
};
use duovault_postgres::{
    FixtureCommitUpload, FixtureDefinitiveFailureReceipt, FixtureLifecycleOperation,
    fixture_lifecycle_binding,
};
use sqlx::Connection;
use uuid::Uuid;

#[tokio::test]
async fn definitive_failure_requires_exact_live_claim_and_native_source_witness() {
    let pg = store().await;
    let (owner, cloud) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut create = create_input(cloud);
    create.delete_mode = DeleteMode::Immediate;
    let space = create.space_id;
    pg.create_fake_space(owner, create).await.unwrap();
    let upload = reserve_and_fake_verify(&pg, owner, space).await;
    let object = upload.objects[0].object_id;
    let manifest = pg
        .fake_upload_manifest_version(owner, object)
        .await
        .unwrap();
    pg.commit_fake_space_upload(
        owner,
        FixtureCommitUpload {
            space_id: space,
            upload_id: upload.upload_id,
            operation_id: UploadOperationId::new(),
        },
        manifest,
    )
    .await
    .unwrap();
    let input = FixtureLifecycleOperation {
        space,
        operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(1).unwrap(),
        policy_version: PolicyVersion::new(1),
    };
    let at = UnixSeconds::new(now());
    let proof = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        owner.expected.account_id,
        Some(owner.device_id),
        SensitiveOperationId::from_uuid(input.operation.as_uuid()).unwrap(),
        SensitiveAction::DeleteSpace { space },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_lifecycle_binding(owner, input, false),
        GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
    );
    pg.request_fake_space_delete(owner, input, proof)
        .await
        .unwrap();
    let worker = Uuid::new_v4();
    let c = pg.claim_fake_deletion(worker).await.unwrap().unwrap();
    let episode = input.operation.as_uuid();
    assert_eq!(c.episode, Some(episode));
    let before:(i64,i64,bool,String,i64)=sqlx::query_as("SELECT l.generation,s.upload_state_version,COALESCE(l.provider_definitive_failure,false),j.state,(SELECT sum(bytes)::bigint FROM app.account_quota_ledger_entries WHERE space_id=$1 AND state='used') FROM app.space_lifecycles l JOIN app.spaces s USING(space_id) JOIN app.space_fixture_deletion_jobs j USING(space_id) WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    // Negative only: this deliberately wrong receipt cannot stand in for
    // a provider observation; no successful direct proof is minted here.
    let wrong = FixtureDefinitiveFailureReceipt {
        receipt_id: Uuid::new_v4(),
        claim: c.claim,
        fence: c.fence,
        space: c.space,
        episode: Uuid::new_v4(),
        connection: c.connection,
        object: c.object,
    };
    assert!(
        pg.report_fake_provider_definitive_failure(worker, wrong)
            .await
            .is_err()
    );
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let raw=sqlx::query("INSERT INTO app.space_fixture_provider_failure_receipts(receipt_id,claim_id,worker_id,fence,space_id,episode_operation_id,registered_object_id,provider_object_id,connection_id,lifecycle_operation_id,provider_total_bytes,provider_deleted_bytes,observed_at,source_txid) VALUES($1,$2,$3,$4,$5,$6,$7,$7,$8,NULL,100,0,date_trunc('second',clock_timestamp()),pg_current_xact_id())").bind(Uuid::new_v4()).bind(c.claim).bind(worker).bind(i64::try_from(c.fence).unwrap()).bind(c.space).bind(episode).bind(object).bind(c.connection).execute(&mut *tx).await;
    assert!(
        raw.is_err(),
        "receipt without native failure state must deny"
    );
    tx.rollback().await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let forged=sqlx::query("UPDATE app.space_lifecycles SET provider_progress_total_bytes=100,provider_progress_deleted_bytes=0,provider_definitive_failure=true,provider_failure_kind='definitive_failure',generation=generation+1,last_event_at=date_trunc('second',clock_timestamp()) WHERE space_id=$1").bind(space.as_uuid()).execute(&mut *tx).await;
    if forged.is_ok() {
        assert!(
            tx.commit().await.is_err(),
            "native state cannot commit without bound exact receipt"
        )
    } else {
        tx.rollback().await.unwrap()
    }
    let after:(i64,i64,bool,String,i64)=sqlx::query_as("SELECT l.generation,s.upload_state_version,COALESCE(l.provider_definitive_failure,false),j.state,(SELECT sum(bytes)::bigint FROM app.account_quota_ledger_entries WHERE space_id=$1 AND state='used') FROM app.space_lifecycles l JOIN app.spaces s USING(space_id) JOIN app.space_fixture_deletion_jobs j USING(space_id) WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(before, after);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.space_fixture_provider_failure_receipts WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(count, 0);
}
