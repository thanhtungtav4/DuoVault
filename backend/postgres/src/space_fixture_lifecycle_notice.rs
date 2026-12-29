//! Fixture-only durable delivery enqueue with independently selected role and
//! recipients. Existing notification schema owns eligibility and retries;
//! this adapter never sends any real message.
use crate::StoreError;
use duovault_domain::{
    ids::{AccountId, SpaceId},
    invite::UnixSeconds,
    notification_delivery::NotificationDeliveryPolicy,
};
use sqlx::PgConnection;
use uuid::Uuid;
const INVALID: StoreError = StoreError::InvalidStoredState;
#[allow(clippy::too_many_arguments)] // Typed fixture source/recipient axes; do not infer IDs from labels.
pub(crate) async fn enqueue_space_fixture_notice(
    conn: &mut PgConnection,
    space: SpaceId,
    source: Uuid,
    family: &str,
    target: &str,
    subkind: &str,
    recipient: AccountId,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    // Current role is resolved independently. Voluntary transfer's two
    // supported H4 former-owner outcomes require the exact durable run,
    // already published/complete in this same transaction. No generic
    // former recipient, account-closure email, or unreconciled failure.
    let actual: Option<Uuid> = match (target,family,subkind) {
        ("owner"|"former_owner","lifecycle","transfer_committed"|"source_deletion_confirmed")
        | ("owner","lifecycle","over_limit_started") => {
            sqlx::query_scalar("SELECT CASE WHEN $2='former_owner' THEN r.from_owner ELSE r.to_owner END
                FROM app.space_fixture_transfer_runs r JOIN app.spaces s ON s.space_id=r.space_id
                WHERE r.space_id=$1 AND r.to_owner=s.owner_account_id AND r.from_owner<>s.owner_account_id
                  AND ((r.phase IN ('published','complete') AND r.commit_operation=$3 AND $4 IN ('transfer_committed','over_limit_started'))
                    OR (r.phase='complete' AND r.source_cleanup_operation=$3 AND $4='source_deletion_confirmed'))")
                .bind(space.as_uuid()).bind(target).bind(source).bind(subkind).fetch_optional(&mut *conn).await?
        }
        (_, "lifecycle", "transfer_committed"|"over_limit_started"|"source_deletion_confirmed"|"source_deletion_failed")=>return Err(INVALID),
        ("owner",_,_) => {
            sqlx::query_scalar("SELECT owner_account_id FROM app.spaces WHERE space_id=$1")
                .bind(space.as_uuid())
                .fetch_optional(&mut *conn)
                .await?
        }
        ("member",_,_) => {
            sqlx::query_scalar(
                "SELECT current_account_id FROM app.space_memberships WHERE space_id=$1",
            )
            .bind(space.as_uuid())
            .fetch_one(&mut *conn)
            .await?
        }
        _ => return Err(INVALID),
    };
    if actual != Some(recipient.as_uuid()) || !matches!(family, "lifecycle" | "item_deletion") {
        return Err(INVALID);
    }
    let account = recipient.as_uuid();
    let devices:Vec<Uuid>=sqlx::query_scalar("SELECT device_id FROM app.account_devices WHERE account_id=$1 AND status='active' ORDER BY device_id LIMIT $2").bind(account).bind(i64::from(duovault_domain::cto_policy::MAX_TRUSTED_DEVICES)+1).fetch_all(&mut *conn).await?;
    if devices.len() > duovault_domain::cto_policy::MAX_TRUSTED_DEVICES as usize {
        return Err(INVALID);
    }
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(account)
    .fetch_one(&mut *conn)
    .await?;
    let p = NotificationDeliveryPolicy::cto();
    for (recipient_kind, device, email) in devices
        .into_iter()
        .map(|d| ("push_device", Some(d), None))
        .chain(std::iter::once(("email_identity", None, Some(identity))))
    {
        sqlx::query("INSERT INTO app.notification_deliveries(delivery_id,source_kind,source_operation_id,notify_target,subkind,recipient_kind,recipient_account_id,recipient_device_id,recipient_identity_id,context_kind,context_space_id,policy_max_attempts,policy_initial_backoff_seconds,policy_max_backoff_seconds,policy_jitter_percent,policy_claim_ttl_seconds,policy_max_delivery_age_seconds,policy_terminal_retention_seconds,occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'space',$10,$11,$12,$13,$14,$15,$16,$17,to_timestamp($18),to_timestamp($18),'pending',0,to_timestamp($18),1)")
        .bind(Uuid::new_v4()).bind(family).bind(source).bind(target).bind(subkind).bind(recipient_kind).bind(account).bind(device).bind(email).bind(space.as_uuid()).bind(i64::from(p.max_attempts)).bind(p.initial_backoff_seconds).bind(p.max_backoff_seconds).bind(i64::from(p.jitter_percent)).bind(p.claim_ttl_seconds).bind(p.max_delivery_age_seconds).bind(p.terminal_retention_seconds).bind(now.get()).execute(&mut *conn).await?;
    }
    Ok(())
}
