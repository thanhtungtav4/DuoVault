//! Actual native sensitive grant -> change delete mode -> upload fence.
use super::{
    admin, space_fixture::new_space, space_upload_fixture::reserve_and_fake_verify, store,
};
use duovault_domain::{
    ids::{LifecycleOperationId, SensitiveOperationId, SpaceId, UploadOperationId},
    invite::UnixSeconds,
    lease::PolicyVersion,
    lifecycle::DeleteMode,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
    space::Epoch,
};
use duovault_postgres::{
    FixtureCommitUpload, FixtureLifecycleOperation, FixtureVerifiedDevice,
    fixture_delete_mode_binding,
};
async fn head(space: SpaceId) -> (i64, i64, i64, i64) {
    sqlx::query_as("SELECT epoch,policy_version,upload_state_version,manifest_version FROM app.spaces WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap()
}
fn op(space: SpaceId, h: (i64, i64, i64, i64)) -> FixtureLifecycleOperation {
    FixtureLifecycleOperation {
        space,
        operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(u32::try_from(h.0).unwrap()).unwrap(),
        policy_version: PolicyVersion::new(u64::try_from(h.1).unwrap()),
    }
}
async fn proof(
    actor: FixtureVerifiedDevice,
    input: FixtureLifecycleOperation,
    mode: DeleteMode,
) -> VerifiedReauthentication {
    let t: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
    let now = UnixSeconds::new(t);
    VerifiedReauthentication::from_server_verification_with_binding_and_session(
        actor.expected.account_id,
        Some(actor.device_id),
        SensitiveOperationId::from_uuid(input.operation.as_uuid()).unwrap(),
        SensitiveAction::ChangeSpaceConfiguration { space: input.space },
        ReauthenticationMethod::VaultPassword,
        now,
        UnixSeconds::new(t + 60),
        fixture_delete_mode_binding(actor, input, mode),
        GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
    )
}
#[tokio::test]
async fn delete_mode_change_cuts_old_verified_upload_and_preserves_manifest_until_fresh_commit() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let old = reserve_and_fake_verify(&pg, owner, space).await;
    let before = head(space).await;
    let input = op(space, before);
    // Reauthentication for the other mode cannot authorize the target. No mutation.
    assert!(
        pg.change_fake_space_delete_mode(
            owner,
            input,
            DeleteMode::Immediate,
            proof(owner, input, DeleteMode::Recovery24h).await
        )
        .await
        .is_err()
    );
    assert_eq!(head(space).await, before);
    pg.change_fake_space_delete_mode(
        owner,
        input,
        DeleteMode::Immediate,
        proof(owner, input, DeleteMode::Immediate).await,
    )
    .await
    .unwrap();
    let after = head(space).await;
    assert_eq!(after, (before.0, before.1 + 1, before.2 + 1, before.3));
    let exact = FixtureLifecycleOperation {
        policy_version: PolicyVersion::new(u64::try_from(after.1).unwrap()),
        ..input
    };
    pg.change_fake_space_delete_mode(
        owner,
        exact,
        DeleteMode::Immediate,
        proof(owner, exact, DeleteMode::Immediate).await,
    )
    .await
    .unwrap();
    assert_eq!(head(space).await, after);
    let same = op(space, after);
    assert!(
        pg.change_fake_space_delete_mode(
            owner,
            same,
            DeleteMode::Immediate,
            proof(owner, same, DeleteMode::Immediate).await
        )
        .await
        .is_err()
    );
    assert_eq!(head(space).await, after);
    assert!(
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: old.upload_id,
                operation_id: UploadOperationId::new()
            },
            u64::try_from(after.3).unwrap()
        )
        .await
        .is_err()
    );
    let second = op(space, after);
    pg.change_fake_space_delete_mode(
        owner,
        second,
        DeleteMode::Recovery24h,
        proof(owner, second, DeleteMode::Recovery24h).await,
    )
    .await
    .unwrap();
    let returned = head(space).await;
    assert_eq!(returned, (after.0, after.1 + 1, after.2 + 1, after.3));
    assert!(
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: old.upload_id,
                operation_id: UploadOperationId::new()
            },
            u64::try_from(returned.3).unwrap()
        )
        .await
        .is_err()
    );
    let fresh = reserve_and_fake_verify(&pg, owner, space).await;
    pg.commit_fake_space_upload(
        owner,
        FixtureCommitUpload {
            space_id: space,
            upload_id: fresh.upload_id,
            operation_id: UploadOperationId::new(),
        },
        u64::try_from(returned.3).unwrap(),
    )
    .await
    .unwrap();
    let count:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.space_fixture_delete_mode_refs WHERE space_id=$1),(SELECT count(*) FROM app.space_audit_log_entries WHERE space_id=$1 AND kind='delete_mode_changed'),(SELECT count(*) FROM app.account_operation_ledger_entries WHERE account_id=$2 AND family='sensitive' AND kind='change_space_configuration')").bind(space.as_uuid()).bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(count, (2, 2, 2));
}

#[tokio::test]
async fn delete_mode_member_denied_exact_member_notice_and_raw_source_forgery_denied() {
    use sqlx::Connection;
    use uuid::Uuid;
    let pg = store().await;
    let (owner, member, space) = super::space_transfer_fixture::joined(&pg).await;
    let before = head(space).await;
    let input = op(space, before);
    assert!(
        pg.change_fake_space_delete_mode(
            member,
            input,
            DeleteMode::Immediate,
            proof(member, input, DeleteMode::Immediate).await
        )
        .await
        .is_err()
    );
    assert_eq!(head(space).await, before);
    pg.change_fake_space_delete_mode(
        owner,
        input,
        DeleteMode::Immediate,
        proof(owner, input, DeleteMode::Immediate).await,
    )
    .await
    .unwrap();
    let notice:Vec<(Uuid,Uuid,String)>=sqlx::query_as("SELECT delivery_id,recipient_account_id,notify_target FROM app.notification_deliveries WHERE source_operation_id=$1 AND source_kind='lifecycle' AND subkind='delete_mode_changed' ORDER BY recipient_kind").bind(input.operation.as_uuid()).fetch_all(&mut admin().await).await.unwrap();
    assert_eq!(notice.len(), 2);
    for (delivery, recipient, target) in notice {
        assert_eq!(recipient, member.expected.account_id.as_uuid());
        assert_eq!(target, "member");
        assert!(pg.dispatch_space_fixture_notice(delivery).await.unwrap());
        assert!(!pg.dispatch_space_fixture_notice(delivery).await.unwrap());
    }
    let mut app = sqlx::PgConnection::connect(super::url(super::APP_URL_VAR).as_str())
        .await
        .unwrap();
    let raw=sqlx::query("INSERT INTO app.space_fixture_delete_mode_refs(account_id,operation_id,space_id,old_mode,new_mode,lifecycle_generation,recorded_at,source_txid) SELECT account_id,$2,space_id,old_mode,new_mode,lifecycle_generation,recorded_at,pg_current_xact_id() FROM app.space_fixture_delete_mode_refs WHERE operation_id=$1").bind(input.operation.as_uuid()).bind(Uuid::new_v4()).execute(&mut app).await;
    assert!(raw.is_err());
    let unchanged: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.space_fixture_delete_mode_refs WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(unchanged, 1);
}
