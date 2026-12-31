//! Device revoke after actual nonempty over-limit ownership transfer.
use super::super::{
    admin,
    space_fixture::{add_secondary, device_reauth},
};
use duovault_domain::{
    ids::{DeviceOperationId, ItemId, SpaceId, UploadId, UploadOperationId},
    upload::UploadObjectKind,
};
use duovault_postgres::{
    FixtureDeviceMutation, FixtureReserveUpload, FixtureUploadObject, FixtureVerifiedDevice,
    PgStore,
};
use uuid::Uuid;

// Keep the full before picture: security may be represented either by the
// native lifecycle lock or an independently durable fallback fence, but the
// recipient's seven-day quota lock and ownership must survive exactly.
type SecurityState = (String, Uuid, i64, i64, i64, i64, bool, bool);
async fn security_state(space: SpaceId) -> SecurityState {
    sqlx::query_as("SELECT l.phase_kind,l.owner_account_id,l.epoch,l.policy_version,extract(epoch from l.over_limit_since)::bigint,extract(epoch from l.over_limit_resolve_by)::bigint,l.over_limit_overdue_noted,(l.security_lock OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=l.space_id)) FROM app.space_lifecycles l WHERE l.space_id=$1")
        .bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap()
}

pub(super) async fn assert_recipient_revocation_after_overlimit(
    pg: &PgStore,
    mut recipient: FixtureVerifiedDevice,
    space: SpaceId,
    retired_object: Uuid,
    destination_object: Uuid,
) {
    let secondary = add_secondary(pg, &mut recipient).await;
    let before = security_state(space).await;
    assert_eq!(before.0, "open");
    assert_eq!(before.1, recipient.expected.account_id.as_uuid());
    assert_eq!(before.5 - before.4, 7 * 24 * 60 * 60);
    assert!(!before.7);
    // Existing owner lease metadata may be available in the quota lock. If
    // so the old lease must not grant further ciphertext after device loss.
    let pre_lease = pg.issue_fake_read_lease(recipient, space).await.ok();
    let operation = DeviceOperationId::new();
    assert_eq!(
        pg.revoke_fake_device(
            recipient,
            secondary.device_id,
            operation,
            device_reauth(recipient, operation, secondary.device_id, false)
        )
        .await
        .unwrap(),
        FixtureDeviceMutation::Applied
    );
    recipient.expected.generation += 1;
    let after = security_state(space).await;
    assert_eq!(
        after,
        (
            before.0,
            before.1,
            before.2,
            before.3 + 1,
            before.4,
            before.5,
            before.6,
            true
        )
    );
    let state:(String,bool)=sqlx::query_as("SELECT d.status,s.revoked_at IS NOT NULL FROM app.account_devices d JOIN app.account_auth_session_device_bindings b USING(account_id,device_id) JOIN app.account_auth_sessions s USING(account_id,session_id) WHERE d.account_id=$1 AND d.device_id=$2 AND s.session_id=$3")
        .bind(recipient.expected.account_id.as_uuid()).bind(secondary.device_id.as_uuid()).bind(secondary.session_id).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(state, ("revoked".into(), true));
    assert!(
        pg.list_fake_spaces(recipient)
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.space == space && entry.locked)
    );
    assert!(
        pg.issue_fake_read_lease(secondary, space).await.is_err(),
        "revoked bound session cannot mint a fresh lease"
    );
    if let Some(lease) = pre_lease {
        for object in [retired_object, destination_object] {
            assert!(
                pg.issue_fake_read_ticket(recipient, space, lease.lease_id, object, 0, 100, false)
                    .await
                    .is_err(),
                "old lease cannot grant either retired or destination ciphertext"
            );
        }
    }
    if let Ok(lease) = pg.issue_fake_read_lease(recipient, space).await {
        for object in [retired_object, destination_object] {
            assert!(
                pg.issue_fake_read_ticket(recipient, space, lease.lease_id, object, 0, 100, false)
                    .await
                    .is_err()
            );
        }
    }
    assert!(
        pg.reserve_fake_space_upload(
            recipient,
            FixtureReserveUpload {
                space_id: space,
                upload_id: UploadId::new(),
                item_id: ItemId::new(),
                reserve_operation: UploadOperationId::new(),
                objects: vec![FixtureUploadObject {
                    object_id: Uuid::new_v4(),
                    kind: UploadObjectKind::Original,
                    bytes: 100,
                    digest: [42; 32]
                }]
            }
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn recipient_device_revoke_after_actual_overlimit_transfer_preserves_quota_lock() {
    super::verified_copy_commit_and_source_cleanup(true, false, true, false, false, false).await;
}
