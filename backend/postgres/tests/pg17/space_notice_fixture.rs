use super::{
    admin, now,
    space_fixture::{
        add_secondary, bound_candidate, confirm, confirm_input, create_input, device_reauth, issue,
        new_space, seed_actor, wait_registry_queue,
    },
    space_upload_fixture::reserve_and_fake_verify,
    store,
    worker_expiry::worker_conn,
};
use duovault_domain::{
    ids::{
        DeviceOperationId, ItemOperationId, LifecycleOperationId, MembershipOperationId,
        SensitiveOperationId, SpaceId, UploadOperationId,
    },
    invite::UnixSeconds,
    lease::{AccessMode, PolicyVersion},
    permission::MemberPermissions,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
    space::Epoch,
    space_config::{SpaceConfig, UnknownDevicePolicy},
};
use duovault_postgres::{
    FixtureCommitUpload, FixtureItemOperation, FixtureLifecycleOperation, FixtureMemberDeparture,
    FixtureVerifiedDevice, PgStore, fixture_item_binding, fixture_lifecycle_binding,
};
use sqlx::Connection;
use uuid::Uuid;

// Real fixture domain operations produce the original immutable audience;
// test does not hand-author a positive delivery or a fake receipt.
async fn manifest(space: duovault_domain::ids::SpaceId) -> u64 {
    let n: i64 = sqlx::query_scalar("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
        .bind(space.as_uuid())
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
    u64::try_from(n).unwrap()
}

async fn notice(
    pg: &PgStore,
    secondary: bool,
) -> (FixtureVerifiedDevice, FixtureVerifiedDevice, SpaceId, Uuid) {
    notice_with_host_hint(pg, secondary, None).await
}
async fn notice_with_host_hint(
    pg: &PgStore,
    secondary: bool,
    host_ahead_for_regression: Option<i64>,
) -> (FixtureVerifiedDevice, FixtureVerifiedDevice, SpaceId, Uuid) {
    let (owner, cloud) = seed_actor(pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut create = create_input(cloud);
    create.config = SpaceConfig::new(
        MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: true,
            can_delete_space: false,
        },
        AccessMode::Free,
        None,
        true,
        false,
        UnknownDevicePolicy::Block,
    )
    .unwrap();
    pg.create_fake_space(owner, create).await.unwrap();
    let mut member = bound_candidate(pg).await;
    if secondary {
        let _ = add_secondary(pg, &mut member).await;
    }
    let invite = issue(pg, owner, create.space_id).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(pg, owner, confirm_input(invite, member))
        .await
        .unwrap();
    let upload = reserve_and_fake_verify(pg, member, create.space_id).await;
    pg.commit_fake_space_upload(
        member,
        FixtureCommitUpload {
            space_id: create.space_id,
            upload_id: upload.upload_id,
            operation_id: UploadOperationId::new(),
        },
        manifest(create.space_id).await,
    )
    .await
    .unwrap();
    let (e,p,g):(i64,i64,i64)=sqlx::query_as("SELECT s.epoch,s.policy_version,d.generation FROM app.spaces s JOIN app.space_item_deletions d USING(space_id) WHERE s.space_id=$1 AND d.item_id=$2").bind(create.space_id.as_uuid()).bind(upload.item_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    let op = FixtureItemOperation {
        space_id: create.space_id,
        item_id: upload.item_id,
        operation_id: ItemOperationId::new(),
        item_generation: u64::try_from(g).unwrap(),
        epoch: Epoch::from_raw(u32::try_from(e).unwrap()).unwrap(),
        policy_version: PolicyVersion::new(u64::try_from(p).unwrap()),
    };
    let at = super::fixture_positive_proof_at(host_ahead_for_regression).await;
    let proof = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        owner.expected.account_id,
        Some(owner.device_id),
        SensitiveOperationId::from_uuid(op.operation_id.as_uuid()).unwrap(),
        SensitiveAction::DeleteItem {
            space: op.space_id,
            item: op.item_id,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_item_binding(owner, op, false),
        GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
    );
    pg.request_fake_item_delete(owner, op, proof).await.unwrap();
    let delivery:Uuid=sqlx::query_scalar("SELECT delivery_id FROM app.notification_deliveries WHERE context_space_id=$1 AND source_operation_id=$2 AND recipient_account_id=$3 AND notify_target='member' AND recipient_kind='email_identity'").bind(create.space_id.as_uuid()).bind(op.operation_id.as_uuid()).bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    (owner, member, create.space_id, delivery)
}

async fn facts(delivery: Uuid) -> (String, i64, i64, i64) {
    sqlx::query_as("SELECT state_kind,generation,attempt_count,(SELECT count(*) FROM app.space_fixture_notice_receipts r WHERE r.delivery_id=d.delivery_id) FROM app.notification_deliveries d WHERE delivery_id=$1").bind(delivery).fetch_one(&mut admin().await).await.unwrap()
}

#[tokio::test]
async fn fixture_notice_atomic_duplicate_and_worker_role_denied() {
    let pg = store().await;
    let (owner, _, _, delivery) = notice(&pg, false).await;
    // Negative control: the historical queue shape permits an app enqueue
    // using the matching item event but the opposite target. The trusted
    // fixture did not produce it. Neither adapter nor receipt guard may
    // treat that shape-only row as a selected audience.
    let forged = Uuid::new_v4();
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.notification_deliveries(delivery_id,source_kind,source_operation_id,notify_target,subkind,recipient_kind,recipient_account_id,recipient_identity_id,context_kind,context_space_id,policy_max_attempts,policy_initial_backoff_seconds,policy_max_backoff_seconds,policy_jitter_percent,policy_claim_ttl_seconds,policy_max_delivery_age_seconds,policy_terminal_retention_seconds,occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation)
        SELECT $1,d.source_kind,d.source_operation_id,'owner',d.subkind,'email_identity',$2,e.current_identity_id,d.context_kind,d.context_space_id,d.policy_max_attempts,d.policy_initial_backoff_seconds,d.policy_max_backoff_seconds,d.policy_jitter_percent,d.policy_claim_ttl_seconds,d.policy_max_delivery_age_seconds,d.policy_terminal_retention_seconds,d.occurred_at,d.created_at,'pending',0,d.next_attempt_at,1
        FROM app.notification_deliveries d JOIN app.account_email_changes e ON e.account_id=$2 WHERE d.delivery_id=$3").bind(forged).bind(owner.expected.account_id.as_uuid()).bind(delivery).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert!(!pg.dispatch_space_fixture_notice(forged).await.unwrap());
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(sqlx::query("INSERT INTO app.space_fixture_notice_receipts(delivery_id,observed_at) VALUES($1,date_trunc('second',clock_timestamp()))").bind(forged).execute(&mut *tx).await.is_err());
    tx.rollback().await.unwrap();
    // An uncommitted fake send is just an insert: rollback cannot leave a
    // side effect; a committed one survives a fresh pool.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.space_fixture_notice_receipts(delivery_id,observed_at) VALUES($1,date_trunc('second',clock_timestamp()))").bind(delivery).execute(&mut *tx).await.unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(facts(delivery).await, ("pending".into(), 1, 0, 0));
    let (a, b) = tokio::join!(
        pg.dispatch_space_fixture_notice(delivery),
        pg.dispatch_space_fixture_notice(delivery)
    );
    assert_ne!(a.unwrap(), b.unwrap());
    assert_eq!(facts(delivery).await, ("pending".into(), 1, 0, 1));
    let reopened = store().await;
    assert!(
        !reopened
            .dispatch_space_fixture_notice(delivery)
            .await
            .unwrap()
    );
    assert!(
        !pg.dispatch_space_fixture_notice(Uuid::new_v4())
            .await
            .unwrap()
    );
    let mut worker = worker_conn().await;
    assert!(
        super::worker_expiry::claim_with_fence(&mut worker, delivery, now(), Some(1))
            .await
            .is_err()
    );
    assert!(
        sqlx::query("SELECT count(*) FROM app.space_fixture_notice_receipts")
            .execute(&mut worker)
            .await
            .is_err()
    );
    assert!(sqlx::query("INSERT INTO app.space_fixture_notice_receipts(delivery_id,observed_at) VALUES($1,date_trunc('second',clock_timestamp()))").bind(delivery).execute(&mut worker).await.is_err());
    assert!(
        sqlx::query("SELECT owner_account_id FROM app.spaces")
            .execute(&mut worker)
            .await
            .is_err()
    );
    assert_eq!(facts(delivery).await, ("pending".into(), 1, 0, 1));
}

#[tokio::test]
async fn fixture_notice_member_departure_both_commit_orders() {
    let pg = store().await;
    for dispatch_first in [true, false] {
        let (owner, member, space, delivery) = notice(&pg, false).await;
        let (e, p): (i64, i64) =
            sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
                .bind(space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        let leave = FixtureMemberDeparture {
            space,
            owner: owner.expected.account_id,
            member: member.expected.account_id,
            membership_operation: MembershipOperationId::new(),
            lifecycle_operation: LifecycleOperationId::new(),
            epoch: Epoch::from_raw(u32::try_from(e).unwrap()).unwrap(),
            policy_version: PolicyVersion::new(u64::try_from(p).unwrap()),
        };
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        let common = owner
            .expected
            .account_id
            .as_uuid()
            .min(member.expected.account_id.as_uuid());
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(common)
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch_dispatch = || {
            let pg = pg.clone();
            tokio::spawn(async move { pg.dispatch_space_fixture_notice(delivery).await })
        };
        let launch_leave = || {
            let pg = pg.clone();
            tokio::spawn(async move { pg.depart_fake_space_member(member, leave, None).await })
        };
        let (d, l) = if dispatch_first {
            let d = launch_dispatch();
            wait_registry_queue(1).await;
            let l = launch_leave();
            wait_registry_queue(2).await;
            (d, l)
        } else {
            let l = launch_leave();
            wait_registry_queue(1).await;
            let d = launch_dispatch();
            wait_registry_queue(2).await;
            (d, l)
        };
        blocker.commit().await.unwrap();
        assert_eq!(d.await.unwrap().unwrap(), dispatch_first);
        l.await.unwrap().unwrap();
        assert!(!pg.dispatch_space_fixture_notice(delivery).await.unwrap());
        assert_eq!(
            facts(delivery).await,
            ("pending".into(), 1, 0, i64::from(dispatch_first))
        );
    }
}

#[tokio::test]
async fn fixture_notice_device_revocation_both_commit_orders() {
    let pg = store().await;
    for dispatch_first in [true, false] {
        let (owner, member, space, email_delivery) = notice(&pg, true).await;
        let (delivery,target):(Uuid,Uuid)=sqlx::query_as("SELECT n.delivery_id,n.recipient_device_id FROM app.notification_deliveries n JOIN app.notification_deliveries e ON e.source_operation_id=n.source_operation_id WHERE e.delivery_id=$1 AND n.recipient_kind='push_device' AND n.recipient_account_id=$2 AND n.recipient_device_id<>$3").bind(email_delivery).bind(member.expected.account_id.as_uuid()).bind(member.device_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        let target = duovault_domain::ids::DeviceId::from_uuid(target).unwrap();
        let op = DeviceOperationId::new();
        let grant = device_reauth(member, op, target, false);
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        let common = owner
            .expected
            .account_id
            .as_uuid()
            .min(member.expected.account_id.as_uuid());
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(common)
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch_dispatch = || {
            let pg = pg.clone();
            tokio::spawn(async move { pg.dispatch_space_fixture_notice(delivery).await })
        };
        let launch_revoke = || {
            let pg = pg.clone();
            tokio::spawn(async move { pg.revoke_fake_device(member, target, op, grant).await })
        };
        let (d, r) = if dispatch_first {
            let d = launch_dispatch();
            wait_registry_queue(1).await;
            let r = launch_revoke();
            wait_registry_queue(2).await;
            (d, r)
        } else {
            let r = launch_revoke();
            wait_registry_queue(1).await;
            let d = launch_dispatch();
            wait_registry_queue(2).await;
            (d, r)
        };
        blocker.commit().await.unwrap();
        assert_eq!(d.await.unwrap().unwrap(), dispatch_first);
        r.await.unwrap().unwrap();
        assert!(!pg.dispatch_space_fixture_notice(delivery).await.unwrap());
        assert_eq!(
            facts(delivery).await,
            ("pending".into(), 1, 0, i64::from(dispatch_first))
        );
        // Membership stays active; a distinct snapshotted email remains
        // eligible after device-specific revoke, no recipient substitution.
        assert!(
            pg.dispatch_space_fixture_notice(email_delivery)
                .await
                .unwrap()
        );
        let locked: bool =
            sqlx::query_scalar("SELECT security_lock FROM app.space_lifecycles WHERE space_id=$1")
                .bind(space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        assert!(locked);
    }
}

#[tokio::test]
async fn fixture_notice_lifecycle_current_member_email_and_device() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let member = bound_candidate(&pg).await;
    let invite = issue(&pg, owner, space).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(&pg, owner, confirm_input(invite, member))
        .await
        .unwrap();
    let (e, p): (i64, i64) =
        sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    let op = FixtureLifecycleOperation {
        space,
        operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(u32::try_from(e).unwrap()).unwrap(),
        policy_version: PolicyVersion::new(u64::try_from(p).unwrap()),
    };
    let at = UnixSeconds::new(now());
    let proof = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        owner.expected.account_id,
        Some(owner.device_id),
        SensitiveOperationId::from_uuid(op.operation.as_uuid()).unwrap(),
        SensitiveAction::DeleteSpace { space },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_lifecycle_binding(owner, op, false),
        GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
    );
    pg.request_fake_space_delete(owner, op, proof)
        .await
        .unwrap();
    let rows:Vec<(Uuid,String,Uuid)>=sqlx::query_as("SELECT delivery_id,recipient_kind,recipient_account_id FROM app.notification_deliveries WHERE source_kind='lifecycle' AND source_operation_id=$1 AND notify_target='member' ORDER BY recipient_kind").bind(op.operation.as_uuid()).fetch_all(&mut admin().await).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].1, "email_identity");
    assert_eq!(rows[1].1, "push_device");
    for (delivery, _, recipient) in rows {
        assert_eq!(recipient, member.expected.account_id.as_uuid());
        assert!(pg.dispatch_space_fixture_notice(delivery).await.unwrap());
        assert_eq!(facts(delivery).await, ("pending".into(), 1, 0, 1));
    }
}

#[tokio::test]
async fn notice_positive_delete_proof_uses_db_clock_despite_future_host_hint() {
    let pg = store().await;
    let (_, _, _, delivery) = notice_with_host_hint(&pg, false, Some(30)).await;
    assert_eq!(facts(delivery).await, ("pending".into(), 1, 0, 0));
}
