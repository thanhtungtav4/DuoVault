#[path = "space_read_account_cut_fixture.rs"]
mod account_cut;
#[path = "space_read_owner_debt_fixture.rs"]
mod owner_debt;
#[path = "space_read_purge_fixture.rs"]
mod purge;
#[path = "space_read_revocation_fixture.rs"]
mod revocation;

use super::{
    admin, space_fixture::new_space, space_upload_fixture::reserve_and_fake_verify, store,
};
use duovault_domain::ids::UploadOperationId;
use duovault_postgres::{FixtureCommitUpload, FixtureReadPresentation};
use uuid::Uuid;

async fn published(
    pg: &duovault_postgres::PgStore,
    actor: duovault_postgres::FixtureVerifiedDevice,
    space: duovault_domain::ids::SpaceId,
) -> Uuid {
    let upload = reserve_and_fake_verify(pg, actor, space).await;
    let expected_manifest_version = pg
        .fake_upload_manifest_version(actor, upload.objects[0].object_id)
        .await
        .unwrap();
    pg.commit_fake_space_upload(
        actor,
        FixtureCommitUpload {
            space_id: space,
            upload_id: upload.upload_id,
            operation_id: UploadOperationId::new(),
        },
        expected_manifest_version,
    )
    .await
    .unwrap();
    upload.objects[0].object_id
}
#[tokio::test]
async fn read_lease_challenge_burn_and_two_consumers_exact_one() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let object = published(&pg, owner, space).await;
    let lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    let ttl: i64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM expires_at-issued_at)::bigint FROM app.leases WHERE lease_id=$1",
    )
    .bind(lease.lease_id.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(ttl, 300);
    assert!(
        pg.renew_fake_read_lease(owner, space, lease.lease_id)
            .await
            .is_err()
    );
    let ticket = pg
        .issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let c = pg
        .issue_fake_read_challenge(owner, ticket.ticket_id)
        .await
        .unwrap();
    let bad = FixtureReadPresentation {
        ticket: ticket.ticket_id,
        challenge: c.challenge_id,
        proof: [0; 32],
        start: 0,
        len: 100,
    };
    assert!(pg.consume_fake_read_ticket(bad).await.is_err());
    assert!(
        pg.consume_fake_read_ticket(FixtureReadPresentation {
            proof: c.proof,
            ..bad
        })
        .await
        .is_err()
    );
    let state:(String,bool)=sqlx::query_as("SELECT t.state_kind,c.burned_at IS NOT NULL FROM app.account_access_ticket_entries t JOIN app.space_fixture_read_challenges c USING(ticket_id) WHERE t.ticket_id=$1").bind(ticket.ticket_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(state, ("issued".into(), true));
    let a = pg
        .issue_fake_read_challenge(owner, ticket.ticket_id)
        .await
        .unwrap();
    let b = pg
        .issue_fake_read_challenge(owner, ticket.ticket_id)
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        pg.consume_fake_read_ticket(FixtureReadPresentation {
            ticket: ticket.ticket_id,
            challenge: a.challenge_id,
            proof: a.proof,
            start: 0,
            len: 100
        }),
        pg.consume_fake_read_ticket(FixtureReadPresentation {
            ticket: ticket.ticket_id,
            challenge: b.challenge_id,
            proof: b.proof,
            start: 0,
            len: 100
        })
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let permit = pg
        .permit_fake_read_chunk(ticket.ticket_id, 40)
        .await
        .unwrap();
    assert!(
        pg.permit_fake_read_chunk(ticket.ticket_id, 60)
            .await
            .is_err()
    );
    assert!(pg.egress_fake_read_permit(permit.permit, 40).await.is_err());
    let served = pg.serve_fake_read_permit(permit.permit).await.unwrap();
    assert_eq!((served.start, served.len, served.object), (0, 40, object));
    assert!(pg.serve_fake_read_permit(permit.permit).await.is_err());
    assert!(pg.egress_fake_read_permit(permit.permit, 39).await.is_err());
    pg.egress_fake_read_permit(permit.permit, 40).await.unwrap();
    assert!(pg.egress_fake_read_permit(permit.permit, 40).await.is_err());
    let second = pg
        .permit_fake_read_chunk(ticket.ticket_id, 1_048_576)
        .await
        .unwrap();
    assert_eq!(second.len, 60);
    assert_eq!(
        pg.serve_fake_read_permit(second.permit)
            .await
            .unwrap()
            .start,
        40
    );
    pg.egress_fake_read_permit(second.permit, 60).await.unwrap();
    pg.finish_fake_read_ticket(ticket.ticket_id, true)
        .await
        .unwrap();
    pg.finish_fake_read_ticket(ticket.ticket_id, true)
        .await
        .unwrap();
    let final_state:(String,i64,i64)=sqlx::query_as("SELECT t.state_kind,p.granted_bytes,p.egress_bytes FROM app.account_access_ticket_entries t JOIN app.space_fixture_read_progress p USING(ticket_id) WHERE t.ticket_id=$1").bind(ticket.ticket_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(final_state, ("completed".into(), 100, 100));
}

async fn ticket_and_consume(
    pg: &duovault_postgres::PgStore,
    actor: duovault_postgres::FixtureVerifiedDevice,
    space: duovault_domain::ids::SpaceId,
    lease: duovault_domain::ids::LeaseId,
    object: Uuid,
) -> duovault_domain::ids::TicketId {
    let t = pg
        .issue_fake_read_ticket(actor, space, lease, object, 0, 100, false)
        .await
        .unwrap();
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
    t.ticket_id
}
#[tokio::test]
async fn read_member_grace_actual_marks_and_no_new_ticket() {
    read_member_grace(false).await;
}
#[tokio::test]
async fn w_from_join_live_departure_preserves_bounded_old_read_grace() {
    read_member_grace(true).await;
}
async fn read_member_grace(from_join: bool) {
    use super::space_fixture::{bound_candidate, confirm, confirm_input, issue};
    use duovault_domain::{
        ids::{LifecycleOperationId, MembershipOperationId, SensitiveOperationId},
        invite::UnixSeconds,
        lease::PolicyVersion,
        sensitive_action::{
            GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
        },
        space::Epoch,
    };
    use duovault_postgres::{FixtureMemberDeparture, fixture_departure_binding};
    let pg = store().await;
    let (owner, space) = if from_join {
        use duovault_domain::{
            lease::AccessMode,
            lifecycle::ExpiryBehavior,
            permission::MemberPermissions,
            space_config::{ExpiryStart, SpaceConfig, SpaceExpiry, UnknownDevicePolicy},
        };
        let (owner, cloud) = super::space_fixture::seed_actor(&pg).await;
        pg.bind_fake_verified_device(owner).await.unwrap();
        let mut create = super::space_fixture::create_input(cloud);
        create.config = SpaceConfig::new(
            MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: false,
                can_delete_space: false,
            },
            AccessMode::TimeLimited,
            Some(
                SpaceExpiry::new(600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess).unwrap(),
            ),
            true,
            false,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        pg.create_fake_space(owner, create).await.unwrap();
        (owner, create.space_id)
    } else {
        new_space(&pg).await
    };
    let member = bound_candidate(&pg).await;
    let invite = issue(&pg, owner, space).await;
    pg.consume_fake_invite(member, invite).await.unwrap();
    confirm(&pg, owner, confirm_input(invite, member))
        .await
        .unwrap();
    let object = published(&pg, owner, space).await;
    let lease = pg.issue_fake_read_lease(member, space).await.unwrap();
    let flying = ticket_and_consume(&pg, member, space, lease.lease_id, object).await;
    let issued = pg
        .issue_fake_read_ticket(member, space, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    let p = pg.permit_fake_read_chunk(flying, 40).await.unwrap();
    pg.serve_fake_read_permit(p.permit).await.unwrap();
    pg.egress_fake_read_permit(p.permit, 40).await.unwrap();
    let dep = FixtureMemberDeparture {
        space,
        owner: owner.expected.account_id,
        member: member.expected.account_id,
        membership_operation: MembershipOperationId::new(),
        lifecycle_operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(1).unwrap(),
        policy_version: PolicyVersion::new(2),
    };
    let now = UnixSeconds::new(super::now());
    let grant = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        owner.expected.account_id,
        Some(owner.device_id),
        SensitiveOperationId::from_uuid(dep.membership_operation.as_uuid()).unwrap(),
        SensitiveAction::RevokeMember {
            space,
            member: dep.member,
        },
        ReauthenticationMethod::VaultPassword,
        now,
        UnixSeconds::new(now.get() + 60),
        fixture_departure_binding(owner, dep, true),
        GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
    );
    pg.depart_fake_space_member(owner, dep, Some(grant))
        .await
        .unwrap();
    assert!(pg.issue_fake_read_lease(member, space).await.is_err());
    assert!(
        pg.issue_fake_read_ticket(member, space, lease.lease_id, object, 0, 1, false)
            .await
            .is_err()
    );
    let p = pg.permit_fake_read_chunk(flying, 60).await.unwrap();
    pg.serve_fake_read_permit(p.permit).await.unwrap();
    pg.egress_fake_read_permit(p.permit, 60).await.unwrap();
    pg.finish_fake_read_ticket(flying, true).await.unwrap();
    // Old issued read gets a fresh challenge after member removal, not a
    // fresh ticket. Charge is reserved at consume and never refunded.
    let c = pg
        .issue_fake_read_challenge(member, issued.ticket_id)
        .await
        .unwrap();
    pg.consume_fake_read_ticket(FixtureReadPresentation {
        ticket: issued.ticket_id,
        challenge: c.challenge_id,
        proof: c.proof,
        start: 0,
        len: 100,
    })
    .await
    .unwrap();
    let charge:(i64,i64)=sqlx::query_as("SELECT count(*),sum(charge_bytes)::bigint FROM app.account_access_ticket_mark_charges WHERE account_id=$1").bind(member.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(charge, (2, 200)); // full-range conservative reservations
}
#[tokio::test]
async fn read_locked_immediate_cut_after_serve_and_key_cutover() {
    use super::space_fixture::{add_secondary, device_reauth};
    use duovault_domain::ids::DeviceOperationId;
    let pg = store().await;
    let (mut owner, space) = new_space(&pg).await;
    let second = add_secondary(&pg, &mut owner).await;
    let object = published(&pg, owner, space).await;
    let lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    let flying = ticket_and_consume(&pg, owner, space, lease.lease_id, object).await;
    let permit = pg.permit_fake_read_chunk(flying, 100).await.unwrap();
    pg.serve_fake_read_permit(permit.permit).await.unwrap();
    let op = DeviceOperationId::new();
    pg.revoke_fake_device(
        owner,
        second.device_id,
        op,
        device_reauth(owner, op, second.device_id, false),
    )
    .await
    .unwrap();
    assert!(
        pg.egress_fake_read_permit(permit.permit, 100)
            .await
            .is_err()
    );
    assert!(pg.permit_fake_read_chunk(flying, 1).await.is_err());
    let state:(String,Option<String>,i64)=sqlx::query_as("SELECT t.state_kind,t.abort_cause,p.egress_bytes FROM app.account_access_ticket_entries t JOIN app.space_fixture_read_progress p USING(ticket_id) WHERE t.ticket_id=$1").bind(flying.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(
        state,
        ("aborted".into(), Some("revoked_immediate".into()), 0)
    );
    // Fresh other account, global key cutover after broker serve but before
    // egress. A different proxy sharing old version also cannot emit bytes.
    let (a, s) = new_space(&pg).await;
    let object = published(&pg, a, s).await;
    let lease = pg.issue_fake_read_lease(a, s).await.unwrap();
    let t = ticket_and_consume(&pg, a, s, lease.lease_id, object).await;
    let p = pg.permit_fake_read_chunk(t, 100).await.unwrap();
    pg.serve_fake_read_permit(p.permit).await.unwrap();
    let v = pg.rotate_fake_read_key_epoch().await.unwrap();
    assert!(v >= 2);
    assert!(pg.egress_fake_read_permit(p.permit, 100).await.is_err());
    pg.finish_fake_read_ticket(t, false).await.unwrap();
    let fresh = pg
        .issue_fake_read_ticket(a, s, lease.lease_id, object, 0, 100, false)
        .await
        .unwrap();
    assert!(
        pg.issue_fake_read_challenge(a, fresh.ticket_id)
            .await
            .is_ok()
    );
}
#[tokio::test]
async fn read_combined_cap_counts_work6_write_tickets_and_no_wrong_actor() {
    use duovault_domain::{
        ids::{ItemId, UploadId},
        upload::UploadObjectKind,
    };
    use duovault_postgres::{FixtureReserveUpload, FixtureUploadObject, FixtureWriteTicket};
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let object = published(&pg, owner, space).await;
    let lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    let pending = Uuid::new_v4();
    pg.reserve_fake_space_upload(
        owner,
        FixtureReserveUpload {
            space_id: space,
            upload_id: UploadId::new(),
            item_id: ItemId::new(),
            reserve_operation: UploadOperationId::new(),
            objects: vec![FixtureUploadObject {
                object_id: pending,
                kind: UploadObjectKind::Original,
                bytes: 4,
                digest: [42; 32],
            }],
        },
    )
    .await
    .unwrap();
    for index in 0..4 {
        pg.issue_fake_write_ticket(
            owner,
            FixtureWriteTicket {
                ticket_id: Uuid::new_v4(),
                object_id: pending,
                part_index: index,
                byte_offset: u64::from(index),
                byte_count: 1,
                body_digest: [42; 32],
            },
        )
        .await
        .unwrap();
    }
    assert!(
        pg.issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 1, false)
            .await
            .is_err()
    );
    let other = super::space_fixture::bound_candidate(&pg).await;
    for prefetch in [false, true] {
        assert!(
            pg.issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 1, prefetch)
                .await
                .is_err()
        );
        assert!(
            pg.issue_fake_read_ticket(other, space, lease.lease_id, object, 0, 1, prefetch)
                .await
                .is_err()
        );
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app.account_access_ticket_entries WHERE account_id=$1",
    )
    .bind(owner.expected.account_id.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    assert_eq!(count, 0);
}
#[tokio::test]
async fn read_proxy_crash_slot_released_after_real_ticket_deadline() {
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let object = published(&pg, owner, space).await;
    let lease = pg.issue_fake_read_lease(owner, space).await.unwrap();
    let mut tickets = Vec::new();
    for _ in 0..4 {
        let t = ticket_and_consume(&pg, owner, space, lease.lease_id, object).await;
        pg.permit_fake_read_chunk(t, 40).await.unwrap();
        tickets.push(t);
    }
    assert!(
        pg.issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 1, false)
            .await
            .is_err()
    );
    // Simulates process death by withholding finish. Test actual PG clock
    // full deadline, not a shortened policy or backdated row.
    let deadline:i64=sqlx::query_scalar("SELECT max(extract(epoch FROM expires_at))::bigint FROM app.account_access_ticket_entries WHERE account_id=$1").bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    let remaining = u64::try_from((deadline - super::now()).max(0) + 1).unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(remaining)).await;
    for t in tickets {
        assert!(pg.permit_fake_read_chunk(t, 1).await.is_err());
    }
    // Observe separately to prove deadline terminalization retains the
    // charged offsets before issue's eligible purge removes sidecars.
    pg.observe_fake_read_ticket_time(owner.expected.account_id)
        .await
        .unwrap();
    pg.observe_fake_read_ticket_time(owner.expected.account_id)
        .await
        .unwrap();
    let (aborted,granted):(i64,i64)=sqlx::query_as("SELECT count(*) FILTER(WHERE t.state_kind='aborted' AND t.abort_cause='deadline'),COALESCE(sum(p.granted_bytes),0)::bigint FROM app.account_access_ticket_entries t LEFT JOIN app.space_fixture_read_progress p USING(ticket_id) WHERE t.account_id=$1").bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!((aborted, granted), (4, 160));
    assert!(
        pg.issue_fake_read_ticket(owner, space, lease.lease_id, object, 0, 1, false)
            .await
            .is_ok()
    );
    let retained:(i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM app.account_access_ticket_entries WHERE account_id=$1),(SELECT count(*) FROM app.space_fixture_read_progress p JOIN app.space_fixture_read_bindings b USING(ticket_id) WHERE b.account_id=$1)").bind(owner.expected.account_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(retained, (1, 0));
}

#[tokio::test]
async fn timed_lease_clamped_to_independent_creation_deadline() {
    use super::space_fixture::{create_input, seed_actor};
    use duovault_domain::{
        lease::AccessMode,
        lifecycle::ExpiryBehavior,
        permission::MemberPermissions,
        space_config::{ExpiryStart, SpaceConfig, SpaceExpiry, UnknownDevicePolicy},
    };
    let pg = store().await;
    let (owner, cloud) = seed_actor(&pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let mut input = create_input(cloud);
    input.config = SpaceConfig::new(
        MemberPermissions {
            can_view: true,
            can_add: false,
            can_delete_own_items: false,
            can_delete_space: false,
        },
        AccessMode::TimeLimited,
        Some(SpaceExpiry::new(5, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess).unwrap()),
        true,
        false,
        UnknownDevicePolicy::Block,
    )
    .unwrap();
    pg.create_fake_space(owner, input).await.unwrap();
    let lease = pg
        .issue_fake_read_lease(owner, input.space_id)
        .await
        .unwrap();
    let deadline: i64 = sqlx::query_scalar("SELECT extract(epoch FROM created_at)::bigint+expiry_duration_secs FROM app.space_configurations WHERE space_id=$1")
        .bind(input.space_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    assert_eq!(lease.expires_at, deadline);
    let renewed = pg
        .renew_fake_read_lease(owner, input.space_id, lease.lease_id)
        .await
        .unwrap();
    assert_eq!(renewed.view_session_id, lease.view_session_id);
    assert_eq!(renewed.expires_at, deadline);
    assert!(
        pg.renew_fake_read_lease(owner, input.space_id, lease.lease_id)
            .await
            .is_err()
    );
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    assert!(
        pg.issue_fake_read_lease(owner, input.space_id)
            .await
            .is_err()
    );
    assert!(
        pg.renew_fake_read_lease(owner, input.space_id, renewed.lease_id)
            .await
            .is_err()
    );
}
