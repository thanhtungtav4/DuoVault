//! Real elapsed expiry and native extension; no planted time, no unlock.
use super::{
    admin,
    space_fixture::{
        add_secondary, bound_candidate, confirm, confirm_input, create_input, device_reauth, issue,
        seed_actor, wait_registry_queue,
    },
    space_upload_fixture::reserve_and_fake_verify,
    store,
};
use duovault_domain::{
    ids::{DeviceOperationId, LifecycleOperationId, SpaceId, TicketId, UploadOperationId},
    invite::UnixSeconds,
    lease::{AccessMode, PolicyVersion},
    lifecycle::ExpiryBehavior,
    permission::MemberPermissions,
    sensitive_action::ReauthenticationMethod,
    space::Epoch,
    space_config::{ExpiryStart, SpaceConfig, SpaceExpiry, UnknownDevicePolicy},
};
use duovault_postgres::{
    FixtureCommitUpload, FixtureDeviceMutation, FixtureLifecycleExtendProof,
    FixtureLifecycleOperation, FixtureReadPresentation, FixtureVerifiedDevice, PgStore,
};
use sqlx::Connection;
use uuid::Uuid;
const DURATION: i64 = 110;
async fn at() -> i64 {
    sqlx::query_scalar("SELECT floor(extract(epoch FROM pg_catalog.clock_timestamp()))::bigint")
        .fetch_one(&mut admin().await)
        .await
        .unwrap()
}
async fn wait_until(deadline: i64) {
    loop {
        let n = at().await;
        if n >= deadline {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(
            u64::try_from(deadline - n).unwrap(),
        ))
        .await;
    }
}
struct Timed {
    owner: FixtureVerifiedDevice,
    secondary: FixtureVerifiedDevice,
    member: Option<FixtureVerifiedDevice>,
    space: SpaceId,
    deadline: i64,
}
async fn create(pg: &PgStore, joined: bool) -> Timed {
    create_with_duration(pg, joined, DURATION).await
}
async fn create_with_duration(pg: &PgStore, joined: bool, duration: i64) -> Timed {
    let (mut owner, cloud) = seed_actor(pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let secondary = add_secondary(pg, &mut owner).await;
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
            SpaceExpiry::new(
                duration,
                ExpiryStart::FromCreation,
                ExpiryBehavior::CeaseAccess,
            )
            .unwrap(),
        ),
        true,
        false,
        UnknownDevicePolicy::Block,
    )
    .unwrap();
    pg.create_fake_space(owner, input).await.unwrap();
    let space = input.space_id;
    let member = if joined {
        let member = bound_candidate(pg).await;
        let invitation = issue(pg, owner, space).await;
        pg.consume_fake_invite(member, invitation).await.unwrap();
        confirm(pg, owner, confirm_input(invitation, member))
            .await
            .unwrap();
        Some(member)
    } else {
        None
    };
    let deadline:i64=sqlx::query_scalar("SELECT extract(epoch FROM deadline)::bigint FROM app.space_fixture_expiry_deadline($1) WHERE known AND behavior='cease_access'").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    Timed {
        owner,
        secondary,
        member,
        space,
        deadline,
    }
}
async fn head(space: SpaceId) -> (i64, i64, i64, i64, bool, bool) {
    sqlx::query_as("SELECT s.epoch,s.policy_version,s.upload_state_version,s.manifest_version,l.expired_awaiting_extension,l.security_lock OR EXISTS(SELECT 1 FROM app.space_fixture_security_fences f WHERE f.space_id=s.space_id) FROM app.spaces s JOIN app.space_lifecycles l USING(space_id) WHERE s.space_id=$1").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap()
}
fn op(space: SpaceId, h: (i64, i64, i64, i64, bool, bool)) -> FixtureLifecycleOperation {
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
    deadline: UnixSeconds,
    id: Uuid,
) -> FixtureLifecycleExtendProof {
    let n = at().await;
    FixtureLifecycleExtendProof::from_server_verification(
        actor,
        input,
        deadline,
        ReauthenticationMethod::VaultPassword,
        id,
        UnixSeconds::new(n),
        UnixSeconds::new(n + 60),
    )
}
async fn apply(
    pg: &PgStore,
    owner: FixtureVerifiedDevice,
    input: FixtureLifecycleOperation,
    deadline: UnixSeconds,
    id: Uuid,
) -> Result<duovault_postgres::FixtureLifecycleMutation, duovault_postgres::StoreError> {
    pg.extend_fake_space(
        owner,
        input,
        deadline,
        Some(proof(owner, input, deadline, id).await),
    )
    .await
}
async fn durable_deadline(space: SpaceId) -> i64 {
    sqlx::query_scalar("SELECT extract(epoch FROM deadline)::bigint FROM app.space_fixture_expiry_deadline($1) WHERE known").bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap()
}
async fn observer_candidate() -> Option<Uuid> {
    sqlx::query_scalar("SELECT l.space_id FROM app.space_lifecycles l CROSS JOIN LATERAL app.space_fixture_expiry_deadline(l.space_id) e WHERE (l.phase_kind IN('open','transfer_waiting') OR (l.phase_kind='transfer_copying' AND l.transfer_origin='voluntary')) AND NOT l.expired_awaiting_extension AND e.known AND e.deadline<=date_trunc('second',clock_timestamp()) ORDER BY l.space_id LIMIT 1").fetch_optional(&mut admin().await).await.unwrap()
}
struct OldRead {
    issued: FixtureReadPresentation,
    flying: TicketId,
    permit: Uuid,
}
async fn old_read(
    pg: &PgStore,
    actor: FixtureVerifiedDevice,
    space: SpaceId,
    object: Uuid,
    deadline: i64,
) -> OldRead {
    let lease = pg.issue_fake_read_lease(actor, space).await.unwrap();
    let issued = pg
        .issue_fake_read_ticket(actor, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let flying = pg
        .issue_fake_read_ticket(actor, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    assert!(issued.expires_at <= deadline && flying.expires_at <= deadline);
    let c = pg
        .issue_fake_read_challenge(actor, issued.ticket_id)
        .await
        .unwrap();
    let issued = FixtureReadPresentation {
        ticket: issued.ticket_id,
        challenge: c.challenge_id,
        proof: c.proof,
        start: 0,
        len: 100,
    };
    let c = pg
        .issue_fake_read_challenge(actor, flying.ticket_id)
        .await
        .unwrap();
    pg.consume_fake_read_ticket(FixtureReadPresentation {
        ticket: flying.ticket_id,
        challenge: c.challenge_id,
        proof: c.proof,
        start: 0,
        len: 100,
    })
    .await
    .unwrap();
    let p = pg
        .permit_fake_read_chunk(flying.ticket_id, 100)
        .await
        .unwrap();
    pg.serve_fake_read_permit(p.permit).await.unwrap();
    OldRead {
        issued,
        flying: flying.ticket_id,
        permit: p.permit,
    }
}
async fn assert_old_cut(pg: &PgStore, old: &OldRead) {
    assert!(pg.consume_fake_read_ticket(old.issued).await.is_err());
    assert!(pg.permit_fake_read_chunk(old.flying, 1).await.is_err());
    assert!(pg.egress_fake_read_permit(old.permit, 100).await.is_err());
    let bytes: i64 = sqlx::query_scalar(
        "SELECT egress_bytes FROM app.space_fixture_read_progress WHERE ticket_id=$1",
    )
    .bind(old.flying.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(bytes, 0);
}
async fn fresh_read(
    pg: &PgStore,
    actor: FixtureVerifiedDevice,
    space: SpaceId,
    object: Uuid,
    deadline: i64,
) {
    let l = pg.issue_fake_read_lease(actor, space).await.unwrap();
    // Session maximum is independent of the current Space deadline.
    // The actual lease expiry and each fixed ticket must be clamped.
    assert!(l.expires_at <= deadline);
    let persisted: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM space_deadline)::bigint FROM app.leases WHERE lease_id=$1",
    )
    .bind(l.lease_id.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(persisted, deadline);
    let t = pg
        .issue_fake_read_ticket(actor, space, l.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    assert!(t.expires_at <= deadline);
    let c = pg
        .issue_fake_read_challenge(actor, t.ticket_id)
        .await
        .unwrap();
    pg.consume_fake_read_ticket(FixtureReadPresentation {
        ticket: t.ticket_id,
        challenge: c.challenge_id,
        proof: c.proof,
        start: 0,
        len: 100,
    })
    .await
    .unwrap();
    let p = pg.permit_fake_read_chunk(t.ticket_id, 100).await.unwrap();
    pg.serve_fake_read_permit(p.permit).await.unwrap();
    pg.egress_fake_read_permit(p.permit, 100).await.unwrap();
    pg.finish_fake_read_ticket(t.ticket_id, true).await.unwrap();
}
#[tokio::test]
async fn extension_real_elapsed_authority_and_both_race_orders() {
    let pg = store().await;
    // Four Spaces share one real wait; two will test extension-vs-revocation.
    let joined = create(&pg, true).await;
    let private = create(&pg, false).await;
    let revoke_first = create(&pg, false).await;
    let extend_first = create(&pg, false).await;
    let member = joined.member.unwrap();
    // Real committed objects on both device-revocation race Spaces;
    // metadata-only owner access must not be mistaken for content access.
    let mut race_objects = Vec::new();
    for t in [&revoke_first, &extend_first] {
        let published = reserve_and_fake_verify(&pg, t.owner, t.space).await;
        pg.commit_fake_space_upload(
            t.owner,
            FixtureCommitUpload {
                space_id: t.space,
                upload_id: published.upload_id,
                operation_id: UploadOperationId::new(),
            },
            u64::try_from(head(t.space).await.3).unwrap(),
        )
        .await
        .unwrap();
        race_objects.push((t.space, published.objects[0].object_id, published));
    }
    let published = reserve_and_fake_verify(&pg, joined.owner, joined.space).await;
    pg.commit_fake_space_upload(
        joined.owner,
        FixtureCommitUpload {
            space_id: joined.space,
            upload_id: published.upload_id,
            operation_id: UploadOperationId::new(),
        },
        u64::try_from(head(joined.space).await.3).unwrap(),
    )
    .await
    .unwrap();
    let old_upload = reserve_and_fake_verify(&pg, joined.owner, joined.space).await;
    // Native read tickets are fixed 90s; issue while the actual absolute
    // Space deadline still admits the whole ticket. They naturally expire
    // before/at the old deadline; no shortened TTL or fake clock.
    assert!(at().await + 90 <= joined.deadline);
    let old_owner = old_read(
        &pg,
        joined.owner,
        joined.space,
        published.objects[0].object_id,
        joined.deadline,
    )
    .await;
    let old_member = old_read(
        &pg,
        member,
        joined.space,
        published.objects[0].object_id,
        joined.deadline,
    )
    .await;
    let (owner_cut_before,member_cut_before):(i64,i64)=sqlx::query_as("SELECT app.space_fixture_lifecycle_read_cut_generation($1,$2),app.space_fixture_lifecycle_read_cut_generation($1,$3)").bind(joined.space.as_uuid()).bind(joined.owner.expected.account_id.as_uuid()).bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    let mut due = [&joined, &private, &revoke_first, &extend_first];
    let max = due.iter().map(|t| t.deadline).max().unwrap();
    wait_until(max).await;
    due.sort_by_key(|t| t.space.as_uuid());
    let before_upload = head(joined.space).await;
    assert!(!before_upload.4);
    let still_live:bool=sqlx::query_scalar("SELECT u.state='reserved' AND o.state='uploaded' AND o.retain_until>date_trunc('second',clock_timestamp()) FROM app.space_item_uploads u JOIN app.space_upload_object_registry o USING(upload_id) WHERE u.upload_id=$1").bind(old_upload.upload_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert!(still_live);
    assert!(
        pg.commit_fake_space_upload(
            joined.owner,
            FixtureCommitUpload {
                space_id: joined.space,
                upload_id: old_upload.upload_id,
                operation_id: UploadOperationId::new()
            },
            u64::try_from(before_upload.3).unwrap()
        )
        .await
        .is_err()
    );
    for (index, t) in due.iter().enumerate() {
        // The due worker scans globally. Drain unrelated previously due fixture
        // rows only; our target is the next exact ordered candidate.
        for _ in 0..64 {
            let c = observer_candidate().await.unwrap();
            if c == t.space.as_uuid() {
                break;
            }
            assert!(!due.iter().any(|x| x.space.as_uuid() == c));
            assert!(pg.observe_due_fake_space_expiry().await.unwrap());
        }
        assert_eq!(observer_candidate().await, Some(t.space.as_uuid()));
        let h = head(t.space).await;
        assert!(!h.4);
        let input = op(t.space, h);
        let deadline = UnixSeconds::new(at().await + 120);
        let p = proof(t.owner, input, deadline, Uuid::new_v4()).await;
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(t.owner.expected.account_id.as_uuid())
        .execute(&mut *blocker)
        .await
        .unwrap();
        let owner = t.owner;
        let extend = {
            let pg = pg.clone();
            move || {
                tokio::spawn(
                    async move { pg.extend_fake_space(owner, input, deadline, Some(p)).await },
                )
            }
        };
        let observe = {
            let pg = pg.clone();
            move || tokio::spawn(async move { pg.observe_due_fake_space_expiry().await })
        };
        let (a, b) = if index % 2 == 0 {
            let a = extend();
            wait_registry_queue(1).await;
            let b = observe();
            wait_registry_queue(2).await;
            (a, b)
        } else {
            let b = observe();
            wait_registry_queue(1).await;
            let a = extend();
            wait_registry_queue(2).await;
            (a, b)
        };
        blocker.commit().await.unwrap();
        assert!(a.await.unwrap().is_err());
        assert!(b.await.unwrap().unwrap());
        let after = head(t.space).await;
        assert_eq!(after, (h.0, h.1 + 1, h.2 + 1, h.3, true, h.5));
    }
    let h = head(joined.space).await;
    let input = op(joined.space, h);
    let deadline = UnixSeconds::new(at().await + 120);
    let proof_id = Uuid::new_v4();
    assert!(
        pg.extend_fake_space(joined.owner, input, deadline, None)
            .await
            .is_err()
    );
    assert!(
        apply(&pg, member, input, deadline, Uuid::new_v4())
            .await
            .is_err()
    );
    assert!(
        apply(&pg, joined.secondary, input, deadline, Uuid::new_v4())
            .await
            .is_err()
    );
    let wrong = proof(
        joined.owner,
        input,
        UnixSeconds::new(deadline.get() + 1),
        Uuid::new_v4(),
    )
    .await;
    assert!(
        pg.extend_fake_space(joined.owner, input, deadline, Some(wrong))
            .await
            .is_err()
    );
    assert_eq!(head(joined.space).await, h);
    apply(&pg, joined.owner, input, deadline, proof_id)
        .await
        .unwrap();
    let extended = head(joined.space).await;
    assert_eq!(extended, (h.0, h.1 + 1, h.2 + 1, h.3, false, h.5));
    assert_eq!(durable_deadline(joined.space).await, deadline.get());
    let retry = FixtureLifecycleOperation {
        policy_version: PolicyVersion::new(u64::try_from(extended.1).unwrap()),
        ..input
    };
    assert!(
        apply(&pg, joined.owner, retry, deadline, proof_id)
            .await
            .is_err()
    );
    apply(&pg, joined.owner, retry, deadline, Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(head(joined.space).await, extended);
    assert_eq!(durable_deadline(joined.space).await, deadline.get());
    let counts:(i64,i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.space_fixture_expiry_extensions WHERE space_id=$1),(SELECT count(*) FROM app.space_fixture_extension_proof_uses WHERE space_id=$1 AND source_kind='applied'),(SELECT count(*) FROM app.space_fixture_extension_proof_uses WHERE space_id=$1 AND source_kind='exact_retry'),(SELECT count(*) FROM app.space_audit_log_entries WHERE space_id=$1 AND kind='space_extended')").bind(joined.space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(counts, (1, 1, 1, 1));
    // The durable lifecycle cut advances for both accounts independently
    // of naturally elapsed old ticket TTLs. Exact old bound generations
    // remain stale even if exception/retry logic ever consults the ledger.
    let (owner_cut_after,member_cut_after):(i64,i64)=sqlx::query_as("SELECT app.space_fixture_lifecycle_read_cut_generation($1,$2),app.space_fixture_lifecycle_read_cut_generation($1,$3)").bind(joined.space.as_uuid()).bind(joined.owner.expected.account_id.as_uuid()).bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert!(owner_cut_after > owner_cut_before && member_cut_after > member_cut_before);
    for (old, cut) in [
        (&old_owner, owner_cut_after),
        (&old_member, member_cut_after),
    ] {
        let bound:i64=sqlx::query_scalar("SELECT lifecycle_read_cut_generation FROM app.space_fixture_read_bindings WHERE ticket_id=$1").bind(old.flying.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert!(bound < cut);
    }
    assert_old_cut(&pg, &old_owner).await;
    assert_old_cut(&pg, &old_member).await;
    assert!(
        pg.commit_fake_space_upload(
            joined.owner,
            FixtureCommitUpload {
                space_id: joined.space,
                upload_id: old_upload.upload_id,
                operation_id: UploadOperationId::new()
            },
            u64::try_from(extended.3).unwrap()
        )
        .await
        .is_err()
    );
    let fresh = reserve_and_fake_verify(&pg, joined.owner, joined.space).await;
    pg.commit_fake_space_upload(
        joined.owner,
        FixtureCommitUpload {
            space_id: joined.space,
            upload_id: fresh.upload_id,
            operation_id: UploadOperationId::new(),
        },
        u64::try_from(extended.3).unwrap(),
    )
    .await
    .unwrap();
    fresh_read(
        &pg,
        joined.owner,
        joined.space,
        published.objects[0].object_id,
        deadline.get(),
    )
    .await;
    fresh_read(
        &pg,
        member,
        joined.space,
        published.objects[0].object_id,
        deadline.get(),
    )
    .await;
    // Device revoke vs extension, both actual queued orders. A stale proof
    // must not win after the device registry/Space fence changes.
    for (t, extension_first) in [(&revoke_first, false), (&extend_first, true)] {
        let h = head(t.space).await;
        let input = op(t.space, h);
        let d = UnixSeconds::new(at().await + 120);
        let p = proof(t.owner, input, d, Uuid::new_v4()).await;
        let rop = DeviceOperationId::new();
        let rproof = device_reauth(t.owner, rop, t.secondary.device_id, false);
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(t.owner.expected.account_id.as_uuid())
        .execute(&mut *blocker)
        .await
        .unwrap();
        let owner = t.owner;
        let secondary = t.secondary;
        let extend = {
            let pg = pg.clone();
            move || {
                tokio::spawn(async move { pg.extend_fake_space(owner, input, d, Some(p)).await })
            }
        };
        let revoke = {
            let pg = pg.clone();
            move || {
                tokio::spawn(async move {
                    pg.revoke_fake_device(owner, secondary.device_id, rop, rproof)
                        .await
                })
            }
        };
        let (a, b) = if extension_first {
            let a = extend();
            wait_registry_queue(1).await;
            let b = revoke();
            wait_registry_queue(2).await;
            (a, b)
        } else {
            let b = revoke();
            wait_registry_queue(1).await;
            let a = extend();
            wait_registry_queue(2).await;
            (a, b)
        };
        blocker.commit().await.unwrap();
        assert_eq!(a.await.unwrap().is_ok(), extension_first);
        assert_eq!(b.await.unwrap().unwrap(), FixtureDeviceMutation::Applied);
        let after = head(t.space).await;
        assert_eq!(after.2, h.2 + if extension_first { 2 } else { 1 });
        assert_eq!(after.4, !extension_first);
        assert!(after.5);
        let mut current = owner;
        current.expected.generation += 1;
        // SecurityEvent allows a current trusted owner to obtain metadata
        // View authority; it must not authorize provider content bytes.
        let mut revoked = secondary;
        revoked.expected.generation = current.expected.generation;
        assert!(pg.issue_fake_read_lease(revoked, t.space).await.is_err());
        let (_, object, original) = race_objects
            .iter()
            .find(|(space, _, _)| *space == t.space)
            .unwrap();
        if let Ok(lease) = pg.issue_fake_read_lease(current, t.space).await
            && let Ok(ticket) = pg
                .issue_fake_read_ticket(current, t.space, lease.lease_id, *object, 0, 100, false)
                .await
        {
            // The actual fresh-authority gate is stricter than metadata.
            assert!(
                pg.issue_fake_read_challenge(current, ticket.ticket_id)
                    .await
                    .is_err()
            );
            assert!(
                pg.permit_fake_read_chunk(ticket.ticket_id, 100)
                    .await
                    .is_err()
            );
            let egress:i64=sqlx::query_scalar("SELECT COALESCE(sum(egress_bytes),0)::bigint FROM app.space_fixture_read_progress WHERE ticket_id=$1").bind(ticket.ticket_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
            assert_eq!(egress, 0);
        }
        let mut fresh = original.clone();
        fresh.upload_id = duovault_domain::ids::UploadId::new();
        fresh.item_id = duovault_domain::ids::ItemId::new();
        fresh.reserve_operation = UploadOperationId::new();
        for object in &mut fresh.objects {
            object.object_id = Uuid::new_v4();
        }
        assert!(pg.reserve_fake_space_upload(current, fresh).await.is_err());
        let terminal: bool = sqlx::query_scalar(
            "SELECT status='revoked' FROM app.account_devices WHERE account_id=$1 AND device_id=$2",
        )
        .bind(owner.expected.account_id.as_uuid())
        .bind(secondary.device_id.as_uuid())
        .fetch_one(&mut admin().await)
        .await
        .unwrap();
        assert!(terminal);
    }
    // New invite on known absolute extension is clamped; when that actual
    // second deadline is reached the same worker observes the new episode.
    let h = head(private.space).await;
    let input = op(private.space, h);
    let d = UnixSeconds::new(at().await + 12);
    apply(&pg, private.owner, input, d, Uuid::new_v4())
        .await
        .unwrap();
    let first = head(private.space).await;
    let invite = issue(&pg, private.owner, private.space).await;
    let expires: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM expires_at)::bigint FROM app.space_invites WHERE invite_id=$1",
    )
    .bind(invite.invite.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert!(expires <= d.get());
    wait_until(d.get()).await;
    for _ in 0..64 {
        if head(private.space).await.4 {
            break;
        }
        assert!(pg.observe_due_fake_space_expiry().await.unwrap())
    }
    let second = head(private.space).await;
    assert_eq!(
        second,
        (first.0, first.1 + 1, first.2 + 1, first.3, true, first.5)
    );
    assert!(
        pg.issue_fake_read_lease(private.owner, private.space)
            .await
            .is_err()
    );
}

/// Characterize current fixture restriction behavior, not an endorsement
/// of locked-account ExtendSpace. CTO-AUTH-01 section 4 specifies LockAccount
/// revokes ordinary sessions; this test deliberately isolates the existing
/// real guarded account-head transition while the independently bound test
/// session remains live. No production lock/unlock route is exercised.
#[tokio::test]
async fn extension_characterizes_locked_owner_with_existing_fixture_session() {
    use duovault_domain::ids::EmailIdentityId;
    let pg = store().await;
    let timed = create_with_duration(&pg, false, 3).await;
    wait_until(timed.deadline).await;
    for _ in 0..64 {
        if observer_candidate().await == Some(timed.space.as_uuid()) {
            break;
        }
        assert!(pg.observe_due_fake_space_expiry().await.unwrap());
    }
    assert_eq!(observer_candidate().await, Some(timed.space.as_uuid()));
    assert!(pg.observe_due_fake_space_expiry().await.unwrap());
    let before = head(timed.space).await;
    assert!(before.4);
    let account = timed.owner.expected.account_id;
    let mut c = admin().await;
    let identity: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut c)
    .await
    .unwrap();
    let mut tx = c.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(account.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    super::otp_effects::fixture_apply_authority(
        &mut tx,
        account,
        EmailIdentityId::from_uuid(identity).unwrap(),
        "lock",
    )
    .await;
    tx.commit().await.unwrap();
    let source:(String,i64,bool,i64)=sqlx::query_as("SELECT l.state_kind,l.lock_epoch,a.revoked_at IS NULL AND a.expires_at>clock_timestamp(),(SELECT count(*) FROM app.space_fixture_account_read_cuts r WHERE r.account_id=l.account_id AND r.lock_epoch=l.lock_epoch AND r.mark_kind='account') FROM app.account_locks l JOIN app.account_auth_sessions a USING(account_id) WHERE l.account_id=$1 AND a.session_id=$2")
        .bind(account.as_uuid()).bind(timed.owner.session_id).fetch_one(&mut c).await.unwrap();
    assert_eq!(source, ("locked".into(), 1, true, 1));
    let input = op(timed.space, before);
    let deadline = UnixSeconds::new(at().await + 120);
    let proof_id = Uuid::new_v4();
    // Existing 8B does not map ExtendSpace into the restriction gate.
    // Record what that implementation does with a retained fixture session.
    apply(&pg, timed.owner, input, deadline, proof_id)
        .await
        .unwrap();
    assert_eq!(
        head(timed.space).await,
        (
            before.0,
            before.1 + 1,
            before.2 + 1,
            before.3,
            false,
            before.5
        )
    );
    assert_eq!(durable_deadline(timed.space).await, deadline.get());
    let row:(String,i64,i64)=sqlx::query_as("SELECT state_kind,lock_epoch,(SELECT count(*) FROM app.space_fixture_extension_proof_uses WHERE proof_id=$2) FROM app.account_locks WHERE account_id=$1")
        .bind(account.as_uuid()).bind(proof_id).fetch_one(&mut c).await.unwrap();
    assert_eq!(row, ("locked".into(), 1, 1));
    assert!(
        pg.issue_fake_read_lease(timed.owner, timed.space)
            .await
            .is_err(),
        "extension must not unlock account or grant read authority"
    );
}
