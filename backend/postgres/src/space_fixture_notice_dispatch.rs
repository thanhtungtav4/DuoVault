//! PG17-only local fake channel. A receipt is the entire side effect; never
//! contact a real mail/push provider or change the real notification queue.
//! Production projection 0038 intentionally accepts only sign-in OTP.
use crate::{
    PgStore, StoreError,
    device_registry_fixture::db_now,
    space_fixture_invite::{lock_registry_pair, lock_space},
};
use duovault_domain::ids::{AccountId, SpaceId};
use sqlx::PgConnection;
use uuid::Uuid;

const INVALID: StoreError = StoreError::InvalidStoredState;

impl PgStore {
    /// Record at most one durable fake-channel receipt. The delivery UUID is
    /// a lookup key, not authority. All audience and source facts are read
    /// from the store. False means no new receipt (ineligible or already
    /// recorded). A lost commit response is an error; subsequent calls can
    /// never append a second receipt. This is not real dispatch or delivery.
    /// # Errors
    /// Generic store refusal/unavailability; never recipient identifiers.
    pub async fn dispatch_space_fixture_notice(&self, delivery: Uuid) -> Result<bool, StoreError> {
        let mut tx = self.begin().await?;
        let sent = tx.run(async |conn| dispatch(conn, delivery).await).await?;
        tx.commit().await?;
        Ok(sent)
    }
}

async fn dispatch(conn: &mut PgConnection, delivery: Uuid) -> Result<bool, StoreError> {
    let candidate: Option<(Uuid, Uuid, Uuid)> = sqlx::query_as(
        "SELECT d.context_space_id,d.recipient_account_id,s.owner_account_id
         FROM app.notification_deliveries d JOIN app.spaces s ON s.space_id=d.context_space_id
         WHERE d.delivery_id=$1 AND d.source_kind IN ('lifecycle','item_deletion')
         AND d.notify_target IN ('owner','member','former_owner') AND d.context_kind='space'",
    )
    .bind(delivery)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((space, recipient, owner)) = candidate else {
        return Ok(false);
    };
    let space = SpaceId::from_uuid(space).ok_or(INVALID)?;
    let owner = AccountId::from_uuid(owner).ok_or(INVALID)?;
    let recipient = AccountId::from_uuid(recipient).ok_or(INVALID)?;
    // Registry-before-account-before-Space is the same order used by device
    // revocation and membership transitions. The recipient registry also
    // fences concurrent revocation. Current identity/closure rows are held
    // SHARE through the atomic sink insertion.
    lock_registry_pair(conn, owner, recipient).await?;
    let closure: String = sqlx::query_scalar(
        "SELECT state_kind FROM app.account_closures WHERE account_id=$1 FOR SHARE",
    )
    .bind(recipient.as_uuid())
    .fetch_one(&mut *conn)
    .await?;
    let _: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1 FOR SHARE",
    )
    .bind(recipient.as_uuid())
    .fetch_one(&mut *conn)
    .await?;
    let row = lock_space(conn, space).await?;
    if row.owner != owner || closure != "active" {
        return Ok(false);
    }
    let at = db_now(conn).await?;
    // The following fresh statement sees the committed winner of every
    // authority race, and independently checks the exact durable witness.
    // The guard on the receipt table repeats these checks at insertion.
    let inserted = sqlx::query(
        "INSERT INTO app.space_fixture_notice_receipts(delivery_id,observed_at)
        SELECT d.delivery_id,to_timestamp($4) FROM app.notification_deliveries d
        JOIN app.spaces s ON s.space_id=d.context_space_id
        JOIN app.space_memberships m ON m.space_id=s.space_id
        WHERE d.delivery_id=$1 AND s.space_id=$2 AND d.recipient_account_id=$3
          AND d.context_kind='space' AND d.state_kind='pending'
          AND d.generation=1 AND d.attempt_count=0
          AND d.next_attempt_at<=to_timestamp($4)
          AND extract(epoch FROM d.occurred_at)+d.policy_max_delivery_age_seconds > $4
          AND ((d.notify_target='owner' AND s.owner_account_id=$3)
            OR (d.notify_target='member' AND m.current_account_id=$3
                AND m.current_joined_at<=d.occurred_at
                AND (m.last_departure_at IS NULL OR m.last_departure_at<d.occurred_at))
            OR (d.notify_target='former_owner' AND d.source_kind='lifecycle'
                AND d.subkind IN ('transfer_committed','source_deletion_confirmed')
                AND s.owner_account_id<>d.recipient_account_id))
          AND EXISTS(SELECT 1 FROM app.account_closures c WHERE c.account_id=$3 AND c.state_kind='active')
          AND ((d.recipient_kind='push_device' AND EXISTS(SELECT 1 FROM app.account_devices a
                WHERE a.account_id=$3 AND a.device_id=d.recipient_device_id AND a.status='active'))
            OR (d.recipient_kind='email_identity' AND EXISTS(SELECT 1 FROM app.account_email_changes e
                WHERE e.account_id=$3 AND e.current_identity_id=d.recipient_identity_id)))
          AND ((d.source_kind='lifecycle' AND d.subkind IN ('delete_requested','delete_mode_changed','space_extended','space_recovered',
                'provider_deletion_started','provider_deletion_progress','provider_deletion_failed','space_deleted','member_departed',
                'transfer_requested','transfer_cancelled','transfer_copy_started','space_expired_access_ceased',
                'transfer_committed','over_limit_started','source_deletion_confirmed'))
            OR (d.source_kind='item_deletion' AND d.subkind IN ('deletion_requested','restored','provider_deletion_failed')))
          AND EXISTS(SELECT 1 FROM app.space_operation_ledger_entries l
            WHERE l.space_id=s.space_id AND l.operation_id=d.source_operation_id
              AND l.family=CASE WHEN d.source_kind='lifecycle' THEN 'lifecycle' ELSE 'item' END
              AND l.outcome='applied' AND l.recorded_at=d.occurred_at
              AND (d.notify_target='former_owner' OR NOT EXISTS(
                  SELECT 1 FROM app.space_fixture_transfer_runs r JOIN app.space_operation_ledger_entries t
                    ON t.space_id=r.space_id AND t.operation_id=r.commit_operation
                  WHERE r.space_id=s.space_id AND r.phase IN ('published','complete') AND t.sequence>l.sequence)))
          AND ((d.subkind<>'space_deleted' AND EXISTS(SELECT 1 FROM app.space_audit_log_entries a
            WHERE a.space_id=s.space_id AND a.source_operation_id=d.source_operation_id
              AND a.source_kind=CASE WHEN d.source_kind='lifecycle' THEN 'lifecycle' ELSE 'item' END
              AND a.kind=CASE WHEN d.source_kind='lifecycle' THEN d.subkind ELSE 'item_'||d.subkind END
              AND a.occurred_at=d.occurred_at))
            OR (d.source_kind='lifecycle' AND d.subkind='space_deleted' AND d.notify_target='owner'
              AND EXISTS(SELECT 1 FROM app.space_audit_logs a
                WHERE a.space_id=s.space_id AND a.phase='deleted' AND a.last_operation_id=d.source_operation_id
                  AND a.last_operation_entry_kind='space_deleted' AND a.last_occurred_at=d.occurred_at)
              AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs r
                WHERE r.space_id=s.space_id AND r.operation_id=d.source_operation_id AND r.kind='confirm_provider_deletion')))
          AND ((d.source_kind='lifecycle' AND (
                (d.subkind='delete_requested' AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f
                    WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.kind='request_delete'
                      AND ((d.notify_target='member' AND f.actor_account_id=s.owner_account_id)
                        OR (d.notify_target='owner' AND f.actor_account_id<>s.owner_account_id))))
                OR (d.subkind='delete_requested' AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f
                    WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id
                      AND f.kind='observe_space_expiry' AND f.actor_account_id IS NULL))
                OR (d.subkind='space_extended' AND d.notify_target='member' AND EXISTS(SELECT 1 FROM app.space_fixture_expiry_extensions f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.actor_account_id=s.owner_account_id AND f.member_account_id=d.recipient_account_id AND f.recorded_at=d.occurred_at))
                OR (d.subkind='delete_mode_changed' AND d.notify_target='member' AND EXISTS(SELECT 1 FROM app.space_fixture_delete_mode_refs f WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.account_id=s.owner_account_id))
                OR (d.subkind='space_recovered' AND d.notify_target='member' AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f
                    WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id
                      AND f.kind='recover' AND f.actor_account_id=s.owner_account_id))
                OR (d.subkind='member_departed' AND d.notify_target='owner' AND EXISTS(SELECT 1 FROM app.space_fixture_system_departure_refs f
                    WHERE f.space_id=s.space_id AND f.lifecycle_operation_id=d.source_operation_id AND f.cause='space_deleted'))
                OR (d.subkind IN ('provider_deletion_started','provider_deletion_progress','provider_deletion_failed','space_deleted')
                    AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f WHERE f.space_id=s.space_id
                      AND f.operation_id=d.source_operation_id AND f.kind IN ('observe_time','confirm_provider_deletion')))
                OR (d.subkind='space_expired_access_ceased' AND EXISTS(SELECT 1 FROM app.space_fixture_lifecycle_refs f
                    WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND f.kind='observe_space_expiry' AND f.actor_account_id IS NULL))
                OR (d.subkind IN ('transfer_committed','over_limit_started','source_deletion_confirmed')
                    AND EXISTS(SELECT 1 FROM app.space_fixture_transfer_runs r
                      WHERE r.space_id=s.space_id AND r.to_owner=s.owner_account_id
                        AND ((r.phase IN ('published','complete') AND r.commit_operation=d.source_operation_id
                              AND d.subkind IN ('transfer_committed','over_limit_started'))
                          OR (r.phase='complete' AND r.source_cleanup_operation=d.source_operation_id
                              AND d.subkind='source_deletion_confirmed'))
                        AND ((d.notify_target='owner' AND r.to_owner=d.recipient_account_id)
                          OR (d.notify_target='former_owner' AND r.from_owner=d.recipient_account_id
                              AND d.subkind IN ('transfer_committed','source_deletion_confirmed')))))
                OR (d.subkind='transfer_copy_started' AND EXISTS(SELECT 1 FROM app.space_fixture_transfer_runs r
                    WHERE r.space_id=s.space_id AND r.begin_operation=d.source_operation_id AND r.started_at=d.occurred_at
                      AND ((d.notify_target='owner' AND r.from_owner=d.recipient_account_id)
                        OR (d.notify_target='member' AND r.to_owner=d.recipient_account_id))))
                OR (d.subkind IN ('transfer_requested','transfer_cancelled') AND d.notify_target='member'
                    AND EXISTS(SELECT 1 FROM app.space_fixture_transfer_refs f WHERE f.space_id=s.space_id
                      AND f.operation_id=d.source_operation_id AND f.recipient_account_id=d.recipient_account_id
                      AND f.actor_account_id=s.owner_account_id
                      AND f.kind=CASE d.subkind WHEN 'transfer_requested' THEN 'request_transfer' ELSE 'cancel_transfer' END))))
            OR (d.source_kind='item_deletion' AND EXISTS(SELECT 1 FROM app.space_item_operation_refs f
                JOIN app.space_item_deletions i ON i.space_id=f.space_id AND i.item_id=f.item_id
                WHERE f.space_id=s.space_id AND f.operation_id=d.source_operation_id AND (
                    (d.subkind='deletion_requested' AND (
                        (f.kind='request_deletion_ordinary' AND f.actor_account_id=s.owner_account_id AND d.notify_target='member'
                          AND i.added_by_account_id=d.recipient_account_id)
                        OR (f.kind='request_deletion_withdraw_on_leave' AND d.notify_target='owner' AND f.actor_account_id=i.added_by_account_id)))
                    OR (d.subkind='restored' AND f.kind='restore' AND f.actor_account_id=s.owner_account_id
                        AND d.notify_target='member' AND i.added_by_account_id=d.recipient_account_id)
                    OR (d.subkind='provider_deletion_failed' AND f.kind='confirm_provider_deletion' AND d.notify_target='owner')))))
          AND NOT EXISTS(SELECT 1 FROM app.space_fixture_notice_receipts r WHERE r.delivery_id=d.delivery_id)
        ON CONFLICT (delivery_id) DO NOTHING",
    )
    .bind(delivery)
    .bind(space.as_uuid())
    .bind(recipient.as_uuid())
    .bind(at.get())
    .execute(&mut *conn)
    .await?
    .rows_affected();
    Ok(inserted == 1)
}
