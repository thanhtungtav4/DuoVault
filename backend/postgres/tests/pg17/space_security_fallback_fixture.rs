use super::{
    admin, now,
    space_fixture::{
        add_secondary, bound_candidate, confirm, confirm_input, create_input, device_reauth, issue,
        seed_actor, wait_registry_queue,
    },
    space_upload_fixture::reserve_and_fake_verify,
    store,
};
use duovault_domain::{
    ids::{
        DeviceOperationId, ItemId, LifecycleOperationId, SensitiveOperationId, SpaceId, UploadId,
        UploadOperationId,
    },
    invite::UnixSeconds,
    lease::PolicyVersion,
    lifecycle::DeleteMode,
    sensitive_action::{
        GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
    },
    space::Epoch,
    upload::UploadObjectKind,
};
use duovault_postgres::{
    FixtureCommitUpload, FixtureCommitUploadOutcome, FixtureDeviceMutation,
    FixtureLifecycleOperation, FixtureLifecycleRestoreProof, FixtureReserveUpload,
    FixtureUploadObject, FixtureVerifiedDevice, FixtureWriteTicket, PgStore,
    fixture_lifecycle_binding,
};
use sqlx::Connection;
use uuid::Uuid;

async fn joined_with_secondary(
    pg: &PgStore,
    mode: DeleteMode,
) -> (
    FixtureVerifiedDevice,
    FixtureVerifiedDevice,
    FixtureVerifiedDevice,
    SpaceId,
) {
    let (mut owner, cloud) = seed_actor(pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut create = create_input(cloud);
    create.delete_mode = mode;
    pg.create_fake_space(owner, create).await.unwrap();
    let member = bound_candidate(pg).await;
    let proof = issue(pg, owner, create.space_id).await;
    pg.consume_fake_invite(member, proof).await.unwrap();
    confirm(pg, owner, confirm_input(proof, member))
        .await
        .unwrap();
    let secondary = add_secondary(pg, &mut owner).await;
    (owner, member, secondary, create.space_id)
}
async fn publish(
    pg: &PgStore,
    actor: FixtureVerifiedDevice,
    space: SpaceId,
) -> FixtureReserveUpload {
    let upload = reserve_and_fake_verify(pg, actor, space).await;
    assert_eq!(
        pg.commit_fake_space_upload(
            actor,
            FixtureCommitUpload {
                space_id: space,
                upload_id: upload.upload_id,
                operation_id: UploadOperationId::new()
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
    upload
}
async fn op(space: SpaceId) -> FixtureLifecycleOperation {
    let (e, p): (i64, i64) =
        sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    FixtureLifecycleOperation {
        space,
        operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(u32::try_from(e).unwrap()).unwrap(),
        policy_version: PolicyVersion::new(u64::try_from(p).unwrap()),
    }
}
fn delete_proof(
    actor: FixtureVerifiedDevice,
    input: FixtureLifecycleOperation,
) -> VerifiedReauthentication {
    let at = UnixSeconds::new(now());
    VerifiedReauthentication::from_server_verification_with_binding_and_session(
        actor.expected.account_id,
        Some(actor.device_id),
        SensitiveOperationId::from_uuid(input.operation.as_uuid()).unwrap(),
        SensitiveAction::DeleteSpace { space: input.space },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_lifecycle_binding(actor, input, false),
        GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
    )
}
fn recover_proof(
    actor: FixtureVerifiedDevice,
    input: FixtureLifecycleOperation,
) -> FixtureLifecycleRestoreProof {
    let at = UnixSeconds::new(now());
    FixtureLifecycleRestoreProof::from_server_verification(
        actor,
        input,
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
    )
}
async fn security_state(space: SpaceId) -> (String, bool, i64, i64) {
    sqlx::query_as("SELECT l.phase_kind,l.security_lock,l.policy_version,(SELECT count(*) FROM app.space_fixture_security_fences f WHERE f.space_id=l.space_id) FROM app.space_lifecycles l WHERE l.space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap()
}
async fn revoke(
    pg: &PgStore,
    owner: &mut FixtureVerifiedDevice,
    secondary: FixtureVerifiedDevice,
) -> DeviceOperationId {
    let op = DeviceOperationId::new();
    assert_eq!(
        pg.revoke_fake_device(
            *owner,
            secondary.device_id,
            op,
            device_reauth(*owner, op, secondary.device_id, false)
        )
        .await
        .unwrap(),
        FixtureDeviceMutation::Applied
    );
    owner.expected.generation += 1;
    let (state,revoked):(String,bool)=sqlx::query_as("SELECT d.status,s.revoked_at IS NOT NULL FROM app.account_devices d JOIN app.account_auth_session_device_bindings b USING(account_id,device_id) JOIN app.account_auth_sessions s USING(account_id,session_id) WHERE d.account_id=$1 AND d.device_id=$2").bind(owner.expected.account_id.as_uuid()).bind(secondary.device_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!((state, revoked), ("revoked".into(), true));
    op
}
async fn plant_unsupported_history(space: SpaceId) {
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.space_operation_ledger_entries(space_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) SELECT space_id,$2,next_sequence,$3,'future_fixture_family','future_operation','applied',1,date_trunc('second',clock_timestamp()) FROM app.space_operation_ledgers WHERE space_id=$1").bind(space.as_uuid()).bind(Uuid::new_v4()).bind([87_u8;32].as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.space_operation_ledgers SET generation=generation+1,entry_count=entry_count+1,next_sequence=next_sequence+1,updated_at=date_trunc('second',clock_timestamp()) WHERE space_id=$1").bind(space.as_uuid()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}
async fn ledger_count(space: SpaceId) -> (i64, i64) {
    sqlx::query_as(
        "SELECT entry_count,max_tracked_entries FROM app.space_operation_ledgers WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap()
}
fn fresh_upload(space: SpaceId) -> FixtureReserveUpload {
    FixtureReserveUpload {
        space_id: space,
        upload_id: UploadId::new(),
        item_id: ItemId::new(),
        reserve_operation: UploadOperationId::new(),
        objects: vec![FixtureUploadObject {
            object_id: Uuid::new_v4(),
            kind: UploadObjectKind::Original,
            bytes: 100,
            digest: [42; 32],
        }],
    }
}

#[tokio::test]
async fn device_revoke_other_lifecycle_phases_never_block_security_or_cleanup() {
    let pg = store().await;
    // Recovery hold is a supported domain lock. Restore preserves the
    // actual security lock and never reopens content.
    let (mut owner, member, secondary, space) =
        joined_with_secondary(&pg, DeleteMode::Recovery24h).await;
    let upload = publish(&pg, owner, space).await;
    let d = op(space).await;
    pg.request_fake_space_delete(owner, d, delete_proof(owner, d))
        .await
        .unwrap();
    let before = security_state(space).await;
    revoke(&pg, &mut owner, secondary).await;
    assert_eq!(
        security_state(space).await,
        ("recovery_hold".into(), true, before.2 + 1, 0)
    );
    let r = op(space).await;
    pg.recover_fake_space(owner, r, recover_proof(owner, r))
        .await
        .unwrap();
    // The existing domain allows owner lease metadata under
    // Locked(SecurityEvent), but no signed ciphertext read ticket.
    assert!(security_state(space).await.1);
    let owner_lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    assert!(
        pg.issue_fake_read_ticket(
            owner,
            space,
            owner_lease.lease_id,
            upload.objects[0].object_id,
            0,
            100,
            false
        )
        .await
        .is_err()
    );
    assert!(pg.issue_fake_read_lease(member, space).await.is_err());
    // DeletePending disallows actual domain security-lock event. Fallback
    // policy fence remains independent and content denied. Deletion cleanup
    // works while the actual phase never falsely changes to open/locked.
    let (mut owner, member, secondary, space) =
        joined_with_secondary(&pg, DeleteMode::Immediate).await;
    let upload = publish(&pg, owner, space).await;
    let d = op(space).await;
    pg.request_fake_space_delete(owner, d, delete_proof(owner, d))
        .await
        .unwrap();
    let before = security_state(space).await;
    let event = revoke(&pg, &mut owner, secondary).await;
    assert_eq!(
        security_state(space).await,
        ("delete_pending_provider".into(), false, before.2 + 1, 1)
    );
    let cause:String=sqlx::query_scalar("SELECT reason FROM app.space_fixture_security_fences WHERE space_id=$1 AND device_operation_id=$2").bind(space.as_uuid()).bind(event.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(cause, "lifecycle_phase");
    assert!(pg.issue_fake_read_lease(member, space).await.is_err());
    let worker = Uuid::new_v4();
    let claim = pg.claim_fake_deletion(worker).await.unwrap().unwrap();
    assert_eq!(claim.object, upload.objects[0].object_id);
    pg.complete_fake_deletion(worker, claim.claim, claim.fence, claim.object)
        .await
        .unwrap();
    assert_eq!(security_state(space).await.0, "deleted");
    // Previously deleted Space never blocks another actual revoke.
    let replacement = add_secondary(&pg, &mut owner).await;
    let before = security_state(space).await;
    revoke(&pg, &mut owner, replacement).await;
    assert_eq!(security_state(space).await, before);
}

#[tokio::test]
async fn full_space_ledger_still_revokes_device_and_fences_old_and_new_content() {
    let pg = store().await;
    use super::space_transfer_fixture::{intent, proof};
    use duovault_domain::ids::ItemOperationId;
    use duovault_postgres::{
        FixtureItemMutation, FixtureItemOperation, FixtureTransferOperation, fixture_item_binding,
    };
    let (mut owner, cloud) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut create = create_input(cloud);
    create.delete_mode = DeleteMode::Recovery24h;
    pg.create_fake_space_minimum_ledger_capacity_fixture(owner, create)
        .await
        .unwrap();
    let space = create.space_id;
    let member = bound_candidate(&pg).await;
    let invite = issue(&pg, owner, space).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(&pg, owner, confirm_input(invite, member))
        .await
        .unwrap();
    let secondary = add_secondary(&pg, &mut owner).await;
    let upload = publish(&pg, owner, space).await;
    let sacrificial = publish(&pg, owner, space).await;

    // Fill the normal lane with actual operations while preserving the
    // legal minimum server-owned cap of 20. Reserve one additional unused
    // upload if needed for parity, then perform exact request/cancel pairs.
    let (mut used, cap) = ledger_count(space).await;
    assert_eq!(cap, 20);
    assert!(used < 18);
    if used % 2 != 0 {
        reserve_and_fake_verify(&pg, owner, space).await;
        assert_eq!(ledger_count(space).await, (used + 1, cap));
        used += 1;
    }
    while used < 18 {
        let request = intent(space, member).await;
        pg.request_fake_space_transfer(owner, request, proof(owner, request))
            .await
            .unwrap();
        let cancel = FixtureTransferOperation {
            operation: LifecycleOperationId::new(),
            ..request
        };
        pg.cancel_fake_space_transfer(owner, cancel).await.unwrap();
        used += 2;
        assert_eq!(ledger_count(space).await, (used, cap));
    }
    let pending = reserve_and_fake_verify(&pg, owner, space).await;
    assert_eq!(ledger_count(space).await, (19, 20));
    // The final legal emergency entry is an actual deletion of a different
    // committed item. Its manifest bump cannot revoke the surviving item.
    let (e,p,g):(i64,i64,i64)=sqlx::query_as("SELECT s.epoch,s.policy_version,d.generation FROM app.spaces s JOIN app.space_item_deletions d USING(space_id) WHERE s.space_id=$1 AND d.item_id=$2").bind(space.as_uuid()).bind(sacrificial.item_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    let item = FixtureItemOperation {
        space_id: space,
        item_id: sacrificial.item_id,
        operation_id: ItemOperationId::new(),
        item_generation: u64::try_from(g).unwrap(),
        epoch: Epoch::from_raw(u32::try_from(e).unwrap()).unwrap(),
        policy_version: PolicyVersion::new(u64::try_from(p).unwrap()),
    };
    let at = UnixSeconds::new(now());
    let delete = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        owner.expected.account_id,
        Some(owner.device_id),
        SensitiveOperationId::from_uuid(item.operation_id.as_uuid()).unwrap(),
        SensitiveAction::DeleteItem {
            space,
            item: item.item_id,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        UnixSeconds::new(at.get() + 60),
        fixture_item_binding(owner, item, false),
        GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
    );
    assert_eq!(
        pg.request_fake_item_delete(owner, item, delete)
            .await
            .unwrap(),
        FixtureItemMutation::Applied
    );
    assert_eq!(ledger_count(space).await, (20, 20));
    let lease = pg.issue_fake_read_lease(member, space).await.unwrap();
    let t = pg
        .issue_fake_read_ticket(
            member,
            space,
            lease.lease_id,
            upload.objects[0].object_id,
            0,
            100,
            false,
        )
        .await
        .unwrap();
    let flying = pg
        .issue_fake_read_ticket(
            member,
            space,
            lease.lease_id,
            upload.objects[0].object_id,
            0,
            100,
            false,
        )
        .await
        .unwrap();
    let challenge = pg
        .issue_fake_read_challenge(member, flying.ticket_id)
        .await
        .unwrap();
    pg.consume_fake_read_ticket(duovault_postgres::FixtureReadPresentation {
        ticket: flying.ticket_id,
        challenge: challenge.challenge_id,
        proof: challenge.proof,
        start: 0,
        len: 100,
    })
    .await
    .unwrap();
    let permit = pg
        .permit_fake_read_chunk(flying.ticket_id, 100)
        .await
        .unwrap();
    pg.serve_fake_read_permit(permit.permit).await.unwrap();
    let old = security_state(space).await;
    let event = revoke(&pg, &mut owner, secondary).await;
    assert_eq!(
        security_state(space).await,
        ("open".into(), false, old.2 + 1, 1)
    );
    let(cause,actual_count,cap):(String,i64,i64)=sqlx::query_as("SELECT f.reason,l.entry_count,l.max_tracked_entries FROM app.space_fixture_security_fences f JOIN app.space_operation_ledgers l USING(space_id) WHERE f.space_id=$1 AND f.device_operation_id=$2").bind(space.as_uuid()).bind(event.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(cause, "unsupported_or_full_journal");
    assert_eq!(actual_count, cap);
    assert!(
        pg.issue_fake_read_challenge(member, t.ticket_id)
            .await
            .is_err()
    );
    assert!(
        pg.permit_fake_read_chunk(flying.ticket_id, 1)
            .await
            .is_err()
    );
    assert!(
        pg.egress_fake_read_permit(permit.permit, 100)
            .await
            .is_err()
    );
    let bytes: i64 = sqlx::query_scalar(
        "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
    )
    .bind(flying.ticket_id.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(bytes, 0);
    assert!(pg.issue_fake_read_lease(member, space).await.is_err());
    assert!(pg.issue_fake_read_lease(owner, space).await.is_err());
    assert!(
        pg.list_fake_spaces(member)
            .await
            .unwrap()
            .iter()
            .any(|r| r.space == space && r.locked)
    );
    assert!(
        pg.reserve_fake_space_upload(owner, fresh_upload(space))
            .await
            .is_err()
    );
    assert!(
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: pending.upload_id,
                operation_id: UploadOperationId::new()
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
        .is_err()
    );
    assert!(
        pg.issue_fake_write_ticket(
            owner,
            FixtureWriteTicket {
                ticket_id: Uuid::new_v4(),
                object_id: pending.objects[0].object_id,
                part_index: 0,
                byte_offset: 0,
                byte_count: 100,
                body_digest: pending.objects[0].digest
            }
        )
        .await
        .is_err()
    );
    // A forged fallback marker cannot commit in a separate app transaction
    // (no same-transaction verified device revoke event).
    let mut conn = admin().await;
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    let forged=sqlx::query("INSERT INTO app.space_fixture_security_fences(space_id,account_id,device_id,device_operation_id,policy_version,recorded_at,reason) SELECT s.space_id,$2,$3,$4,s.policy_version,s.updated_at,'unsupported_or_full_journal' FROM app.spaces s WHERE s.space_id=$1").bind(space.as_uuid()).bind(owner.expected.account_id.as_uuid()).bind(secondary.device_id.as_uuid()).bind(Uuid::new_v4()).execute(&mut *tx).await;
    if forged.is_ok() {
        assert!(tx.commit().await.is_err())
    } else {
        tx.rollback().await.unwrap();
    }
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_worker")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(
        sqlx::query("SELECT * FROM app.space_fixture_security_fences")
            .fetch_all(&mut *tx)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn unsupported_space_history_device_revoke_and_read_issue_both_commit_orders() {
    let pg = store().await;
    for revoke_first in [true, false] {
        let (mut owner, member, secondary, space) =
            joined_with_secondary(&pg, DeleteMode::Recovery24h).await;
        let upload = publish(&pg, owner, space).await;
        let object = upload.objects[0].object_id;
        let lease = pg.issue_fake_read_lease(member, space).await.unwrap();
        plant_unsupported_history(space).await;
        let event = DeviceOperationId::new();
        let old = security_state(space).await;
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(owner.expected.account_id.as_uuid())
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch_revoke = || {
            let pg = pg.clone();
            tokio::spawn(async move {
                pg.revoke_fake_device(
                    owner,
                    secondary.device_id,
                    event,
                    device_reauth(owner, event, secondary.device_id, false),
                )
                .await
            })
        };
        let launch_read = || {
            let pg = pg.clone();
            tokio::spawn(async move {
                pg.issue_fake_read_ticket(member, space, lease.lease_id, object, 0, 100, false)
                    .await
            })
        };
        let (a, b) = if revoke_first {
            let a = launch_revoke();
            wait_registry_queue(1).await;
            let b = launch_read();
            wait_registry_queue(2).await;
            (a, b)
        } else {
            let b = launch_read();
            wait_registry_queue(1).await;
            let a = launch_revoke();
            wait_registry_queue(2).await;
            (a, b)
        };
        blocker.commit().await.unwrap();
        assert_eq!(a.await.unwrap().unwrap(), FixtureDeviceMutation::Applied);
        let b = b.await.unwrap();
        assert_eq!(b.is_err(), revoke_first);
        if let Ok(ticket) = b {
            assert!(
                pg.issue_fake_read_challenge(member, ticket.ticket_id)
                    .await
                    .is_err()
            );
        }
        owner.expected.generation += 1;
        assert_eq!(
            security_state(space).await,
            ("open".into(), false, old.2 + 1, 1)
        );
        assert!(pg.issue_fake_read_lease(owner, space).await.is_err());
        assert!(
            pg.list_fake_spaces(member)
                .await
                .unwrap()
                .iter()
                .any(|r| r.space == space && r.locked)
        );
    }
}

#[tokio::test]
async fn mixed_unsupported_and_normal_spaces_revoke_all_actual_content_authority() {
    let pg = store().await;
    let (mut owner, _member, secondary, first) =
        joined_with_secondary(&pg, DeleteMode::Recovery24h).await;
    let (other, cloud) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(other).await.unwrap();
    let create = create_input(cloud);
    pg.create_fake_space(other, create).await.unwrap();
    let second = create.space_id;
    let inv = issue(&pg, other, second).await;
    pg.consume_fake_invite(owner, inv).await.unwrap();
    confirm(&pg, other, confirm_input(inv, owner))
        .await
        .unwrap();
    let mut tickets = Vec::new();
    for (space, actor) in [(first, owner), (second, other)] {
        let upload = publish(&pg, actor, space).await;
        let lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
        let ticket = pg
            .issue_fake_read_ticket(
                owner,
                space,
                lease.lease_id,
                upload.objects[0].object_id,
                0,
                100,
                false,
            )
            .await
            .unwrap();
        let c = pg
            .issue_fake_read_challenge(owner, ticket.ticket_id)
            .await
            .unwrap();
        pg.consume_fake_read_ticket(duovault_postgres::FixtureReadPresentation {
            ticket: ticket.ticket_id,
            challenge: c.challenge_id,
            proof: c.proof,
            start: 0,
            len: 100,
        })
        .await
        .unwrap();
        let p = pg
            .permit_fake_read_chunk(ticket.ticket_id, 100)
            .await
            .unwrap();
        pg.serve_fake_read_permit(p.permit).await.unwrap();
        let state: i64 =
            sqlx::query_scalar("SELECT upload_state_version FROM app.spaces WHERE space_id=$1")
                .bind(space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        tickets.push((
            space,
            ticket.ticket_id,
            p.permit,
            state,
            upload.objects[0].object_id,
        ));
    }
    plant_unsupported_history(first).await;
    let event = revoke(&pg, &mut owner, secondary).await;
    for (space, ticket, permit, old_state, object) in tickets {
        assert!(pg.egress_fake_read_permit(permit, 100).await.is_err());
        assert!(pg.permit_fake_read_chunk(ticket, 1).await.is_err());
        let (state,lease_active,egress):(i64,bool,i64)=sqlx::query_as("SELECT s.upload_state_version,EXISTS(SELECT 1 FROM app.leases x WHERE x.space_id=s.space_id AND x.state='active'),(SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$2) FROM app.spaces s WHERE s.space_id=$1").bind(space.as_uuid()).bind(ticket.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!((state, lease_active, egress), (old_state + 1, false, 0));
        if let Ok(lease) = pg.issue_fake_read_lease(owner, space).await {
            assert!(
                pg.issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 100, false)
                    .await
                    .is_err()
            );
        }
        assert!(
            pg.reserve_fake_space_upload(owner, fresh_upload(space))
                .await
                .is_err()
        );
    }
    let independent:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app.space_fixture_security_fences WHERE space_id=$1 AND device_operation_id=$2)").bind(first.as_uuid()).bind(event.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert!(independent);
    assert!(security_state(second).await.1);
}

#[tokio::test]
async fn device_revoke_after_actual_observed_expiry_preserves_expired_state_and_cuts_content() {
    use duovault_domain::{
        lease::AccessMode,
        lifecycle::ExpiryBehavior,
        permission::MemberPermissions,
        space_config::{ExpiryStart, SpaceConfig, SpaceExpiry, UnknownDevicePolicy},
    };
    let pg = store().await;
    let (mut owner, cloud) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let secondary = add_secondary(&pg, &mut owner).await;
    let mut input = create_input(cloud);
    input.config = SpaceConfig::new(
        MemberPermissions {
            can_view: true,
            can_add: false,
            can_delete_own_items: false,
            can_delete_space: false,
        },
        AccessMode::TimeLimited,
        Some(
            SpaceExpiry::new(110, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess).unwrap(),
        ),
        true,
        false,
        UnknownDevicePolicy::Block,
    )
    .unwrap();
    pg.create_fake_space(owner, input).await.unwrap();
    let space = input.space_id;
    let member = bound_candidate(&pg).await;
    let invite = issue(&pg, owner, space).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(&pg, owner, confirm_input(invite, member))
        .await
        .unwrap();
    let upload = publish(&pg, owner, space).await;
    let pending = reserve_and_fake_verify(&pg, owner, space).await;
    let lease = pg.issue_fake_read_lease(member, space).await.unwrap();
    // A real 110s Space allows a full fixed 90s read ticket. Its
    // own deadline is no later than the lease/Space deadline, so by
    // observed Space expiry it has naturally expired. No live old
    // ticket is manufactured and no TTL is weakened.
    let ticket = pg
        .issue_fake_read_ticket(
            member,
            space,
            lease.lease_id,
            upload.objects[0].object_id,
            0,
            100,
            false,
        )
        .await
        .unwrap();
    let mut db = admin().await;
    let deadline:i64=sqlx::query_scalar("SELECT extract(epoch FROM created_at)::bigint+expiry_duration_secs FROM app.space_configurations WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut db).await.unwrap();
    assert!(ticket.expires_at <= deadline);
    // Wait the actual PG clock, not a fake clock or altered timestamp.
    loop {
        let at: i64 = sqlx::query_scalar(
            "SELECT floor(extract(epoch FROM pg_catalog.clock_timestamp()))::bigint",
        )
        .fetch_one(&mut db)
        .await
        .unwrap();
        if at >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(
            u64::try_from(deadline - at).unwrap(),
        ))
        .await;
    }
    assert!(pg.observe_due_fake_space_expiry().await.unwrap());
    let before:(bool,i64,i64,bool)=sqlx::query_as("SELECT l.expired_awaiting_extension,s.policy_version,s.upload_state_version,l.security_lock FROM app.space_lifecycles l JOIN app.spaces s USING(space_id) WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut db).await.unwrap();
    assert!(before.0);
    assert!(!before.3);
    revoke(&pg, &mut owner, secondary).await;
    let after:(bool,i64,i64,bool)=sqlx::query_as("SELECT l.expired_awaiting_extension,s.policy_version,s.upload_state_version,l.security_lock OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=l.space_id) FROM app.space_lifecycles l JOIN app.spaces s USING(space_id) WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut db).await.unwrap();
    assert_eq!(after, (true, before.1 + 1, before.2 + 1, true));
    let inactive: bool = sqlx::query_scalar(
        "SELECT state<>'active' FROM app.leases WHERE space_id=$1 AND lease_id=$2",
    )
    .bind(space.as_uuid())
    .bind(lease.lease_id.as_uuid())
    .fetch_one(&mut db)
    .await
    .unwrap();
    assert!(inactive);
    assert!(
        pg.issue_fake_read_challenge(member, ticket.ticket_id)
            .await
            .is_err()
    );
    assert!(
        pg.issue_fake_read_ticket(
            member,
            space,
            lease.lease_id,
            upload.objects[0].object_id,
            0,
            100,
            false
        )
        .await
        .is_err()
    );
    assert!(pg.issue_fake_read_lease(secondary, space).await.is_err());
    assert!(pg.issue_fake_read_lease(member, space).await.is_err());
    let manifest: u64 = u64::try_from(
        sqlx::query_scalar::<_, i64>("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut db)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: pending.upload_id,
                operation_id: UploadOperationId::new()
            },
            manifest
        )
        .await
        .is_err()
    );
    assert!(
        pg.issue_fake_write_ticket(
            owner,
            FixtureWriteTicket {
                ticket_id: Uuid::new_v4(),
                object_id: pending.objects[0].object_id,
                part_index: 0,
                byte_offset: 0,
                byte_count: 100,
                body_digest: pending.objects[0].digest
            }
        )
        .await
        .is_err()
    );
    assert!(
        pg.reserve_fake_space_upload(owner, fresh_upload(space))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn device_revoke_while_cloud_quota_locked_preserves_policy_and_all_content_cuts() {
    // Native PG case uses the existing independently scoped synthetic
    // capacity verification seam. The separate Work8 TCP provider test
    // establishes actual fake drive zero-capacity and restored capacity.
    // No direct lifecycle row planting or fake security unlock here.
    let pg = store().await;
    let (mut owner, member, secondary, space) =
        joined_with_secondary(&pg, DeleteMode::Recovery24h).await;
    let object = publish(&pg, owner, space).await.objects[0].object_id;
    let old_upload = reserve_and_fake_verify(&pg, owner, space).await;
    let lease = pg.issue_fake_read_lease(member, space).await.unwrap();
    let ticket = pg
        .issue_fake_read_ticket(member, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let challenge = pg
        .issue_fake_read_challenge(member, ticket.ticket_id)
        .await
        .unwrap();
    pg.consume_fake_read_ticket(duovault_postgres::FixtureReadPresentation {
        ticket: ticket.ticket_id,
        challenge: challenge.challenge_id,
        proof: challenge.proof,
        start: 0,
        len: 100,
    })
    .await
    .unwrap();
    let permit = pg
        .permit_fake_read_chunk(ticket.ticket_id, 100)
        .await
        .unwrap();
    pg.serve_fake_read_permit(permit.permit).await.unwrap();
    let scope = pg.fake_cloud_policy_scope(space).await.unwrap();
    let at = UnixSeconds::new(now());
    pg.apply_fake_cloud_policy_capacity(
        duovault_postgres::FixtureCloudPolicyCapacityProof::from_server_verification(
            scope,
            LifecycleOperationId::new(),
            0,
            at,
            UnixSeconds::new(at.get() + 60),
        ),
    )
    .await
    .unwrap();
    let before:(bool,bool,i64,i64)=sqlx::query_as("SELECT l.cloud_quota_policy_lock,l.security_lock,s.policy_version,s.upload_state_version FROM app.space_lifecycles l JOIN app.spaces s USING(space_id) WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert!(before.0);
    assert!(!before.1);
    assert!(
        pg.egress_fake_read_permit(permit.permit, 100)
            .await
            .is_err()
    );
    let _event = revoke(&pg, &mut owner, secondary).await;
    let after:(bool,bool,i64,i64)=sqlx::query_as("SELECT l.cloud_quota_policy_lock,l.security_lock OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=l.space_id),s.policy_version,s.upload_state_version FROM app.space_lifecycles l JOIN app.spaces s USING(space_id) WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(after, (true, true, before.2 + 1, before.3 + 1));
    assert!(
        pg.egress_fake_read_permit(permit.permit, 100)
            .await
            .is_err()
    );
    assert!(
        pg.permit_fake_read_chunk(ticket.ticket_id, 1)
            .await
            .is_err()
    );
    let (egress,active):(i64,bool)=sqlx::query_as("SELECT (SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1),EXISTS(SELECT 1 FROM app.leases WHERE space_id=$2 AND state='active')").bind(ticket.ticket_id.as_uuid()).bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!((egress, active), (0, false));
    let manifest: i64 =
        sqlx::query_scalar("SELECT manifest_version FROM app.spaces WHERE space_id=$1")
            .bind(space.as_uuid())
            .fetch_one(&mut admin().await)
            .await
            .unwrap();
    assert!(
        pg.commit_fake_space_upload(
            owner,
            FixtureCommitUpload {
                space_id: space,
                upload_id: old_upload.upload_id,
                operation_id: UploadOperationId::new()
            },
            u64::try_from(manifest).unwrap()
        )
        .await
        .is_err()
    );
    assert!(
        pg.reserve_fake_space_upload(owner, fresh_upload(space))
            .await
            .is_err()
    );
    assert!(pg.issue_fake_read_lease(member, space).await.is_err());
}
