use super::{
    admin, now,
    otp_write::{random_tag, seed_login_account_at},
    store,
};
use duovault_domain::{
    device_registry::ExpectedDeviceBinding,
    ids::{
        CloudConnectionId, DeviceId, OtpChallengeId, OtpVerificationAttemptId,
        SpaceCloudMigrationOperationId, SpaceConfigOperationId, SpaceCreationOperationId, SpaceId,
    },
    invite::UnixSeconds,
    lease::AccessMode,
    lifecycle::DeleteMode,
    otp_passkey_defence::{
        AccountOtpDefence, OtpPurpose, OtpRecordOutcome, OtpVerificationOutcome,
    },
    permission::MemberPermissions,
    space_config::{SpaceConfig, UnknownDevicePolicy},
};
use duovault_postgres::{FixtureSpaceCreate, FixtureSpaceCreateOutcome, FixtureVerifiedDevice};
use sqlx::Connection;
use uuid::Uuid;

pub(super) async fn seed_actor(
    pg: &duovault_postgres::PgStore,
) -> (FixtureVerifiedDevice, CloudConnectionId) {
    seed_actor_with_audit(pg, 100).await
}

pub(super) async fn seed_actor_with_audit(
    pg: &duovault_postgres::PgStore,
    audit_cap: i64,
) -> (FixtureVerifiedDevice, CloudConnectionId) {
    let at = now();
    let (account, email) = seed_login_account_at(pg, audit_cap, at).await;
    let mut admin = admin().await;
    let primary: Uuid = sqlx::query_scalar(
        "SELECT primary_device_id FROM app.account_device_registries WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut admin)
    .await
    .unwrap();
    let primary = DeviceId::from_uuid(primary).unwrap();
    let cloud = CloudConnectionId::new();
    let storage = Uuid::new_v4();
    let op = Uuid::new_v4();
    let mut tx = admin.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_app")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO app.account_quota_ledgers(account_id,phase,max_tracked_entries,terminal_retention_seconds,generation,entries_created,entries_purged,entries_transferred_in,entries_transferred_out,markers_purged,reserve_writes,convert_writes,release_writes,hold_writes,migration_release_writes,space_release_writes,transfer_writes,purge_writes,close_writes,delete_writes,created_at,last_operation_at) VALUES($1,'open',1000,31536000,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,to_timestamp($2),to_timestamp($2))").bind(account.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_cloud_connections(cloud_connection_id,owner_account_id,storage_connection_id,provider,provider_account_ref_id,oauth_scope_binding_id,state_kind,created_at,last_event_at,generation,last_operation_id,last_operation_kind,last_operation_outcome,last_operation_recorded_at,last_operation_device_id,last_operation_base_generation,last_operation_resulting_generation,last_operation_resulting_state_kind) VALUES($1,$2,$3,'google_drive',$4,$5,'connected',to_timestamp($6),to_timestamp($6),1,$7,'create','applied',to_timestamp($6),$8,0,1,'connected')").bind(cloud.as_uuid()).bind(account.as_uuid()).bind(storage).bind(Uuid::new_v4()).bind(Uuid::new_v4()).bind(at).bind(op).bind(primary.as_uuid()).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO app.account_operation_ledger_entries(account_id,operation_id,sequence,fingerprint,family,kind,outcome,resulting_generation,recorded_at) VALUES($1,$2,2,$3,'cloud_connection','create','applied',1,to_timestamp($4))").bind(account.as_uuid()).bind(op).bind(random_tag().as_slice()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE app.account_operation_ledgers SET generation=3,entry_count=2,next_sequence=3,updated_at=to_timestamp($2) WHERE account_id=$1").bind(account.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let t = UnixSeconds::new(at);
    let mut otp = AccountOtpDefence::genesis(account, t);
    let challenge = OtpChallengeId::new();
    let attempt = OtpVerificationAttemptId::new();
    let _ = otp.issue(challenge, OtpPurpose::SignIn, email, t);
    let _ = otp.begin_verification(challenge, attempt, OtpPurpose::SignIn, email, t);
    let OtpRecordOutcome::Verified { assertion, .. } =
        otp.record_outcome(challenge, attempt, OtpVerificationOutcome::CodeMatched, t)
    else {
        panic!("fixture OTP")
    };
    let mut tx = pg.begin().await.unwrap();
    let session = tx
        .create_otp_session(assertion, random_tag(), 1)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let actor = FixtureVerifiedDevice {
        expected: ExpectedDeviceBinding {
            account_id: account,
            generation: 1,
            primary_device_id: primary,
        },
        session_id: session.session_id(),
        device_id: primary,
    };
    (actor, cloud)
}
pub(super) fn create_input(cloud: CloudConnectionId) -> FixtureSpaceCreate {
    let config = SpaceConfig::new(
        MemberPermissions {
            can_view: true,
            can_add: false,
            can_delete_own_items: false,
            can_delete_space: false,
        },
        AccessMode::Free,
        None,
        true,
        false,
        UnknownDevicePolicy::Block,
    )
    .unwrap();
    FixtureSpaceCreate {
        space_id: SpaceId::new(),
        operation_id: SpaceCreationOperationId::new(),
        config_operation_id: SpaceConfigOperationId::new(),
        storage_operation_id: SpaceCloudMigrationOperationId::new(),
        cloud_connection_id: cloud,
        config,
        delete_mode: DeleteMode::Recovery24h,
    }
}

#[tokio::test]
async fn space_genesis_real_bundle_exact_retry_and_owned_limit() {
    let pg = store().await;
    let (actor, cloud) = seed_actor(&pg).await;
    let account = actor.expected.account_id;
    let mut admin = admin().await;
    let input = create_input(cloud);
    assert!(
        pg.create_fake_space(actor, input).await.is_err(),
        "unbound OTP is not trusted"
    );
    pg.bind_fake_verified_device(actor).await.unwrap();
    let other = FixtureSpaceCreate {
        space_id: SpaceId::new(),
        operation_id: SpaceCreationOperationId::new(),
        config_operation_id: SpaceConfigOperationId::new(),
        storage_operation_id: SpaceCloudMigrationOperationId::new(),
        ..input
    };
    let (left, right) = tokio::join!(
        pg.create_fake_space(actor, input),
        pg.create_fake_space(actor, other)
    );
    let left = left.unwrap();
    let (winner, loser) = if left == FixtureSpaceCreateOutcome::Created {
        assert_eq!(right.unwrap(), FixtureSpaceCreateOutcome::OwnedLimitReached);
        (input, other)
    } else {
        assert_eq!(left, FixtureSpaceCreateOutcome::OwnedLimitReached);
        assert_eq!(right.unwrap(), FixtureSpaceCreateOutcome::Created);
        (other, input)
    };
    assert_eq!(
        pg.create_fake_space(actor, winner).await.unwrap(),
        FixtureSpaceCreateOutcome::AlreadyCreated
    );
    assert_eq!(
        pg.create_fake_space(actor, loser).await.unwrap(),
        FixtureSpaceCreateOutcome::OwnedLimitReached
    );
    let altered = FixtureSpaceCreate {
        delete_mode: DeleteMode::Immediate,
        ..winner
    };
    assert!(
        pg.create_fake_space(actor, altered).await.is_err(),
        "altered create intent must conflict"
    );
    let docs:i64=sqlx::query_scalar("SELECT count(*) FROM app.spaces s JOIN app.space_lifecycles l USING(space_id) JOIN app.space_configurations c USING(space_id) JOIN app.space_memberships m USING(space_id) JOIN app.space_invite_slots i USING(space_id) JOIN app.space_cloud_storages d USING(space_id) JOIN app.space_audit_logs al USING(space_id) JOIN app.space_operation_ledgers ol USING(space_id) WHERE s.owner_account_id=$1").bind(account.as_uuid()).fetch_one(&mut admin).await.unwrap();
    assert_eq!(docs, 1);
}

pub(super) async fn new_space(pg: &duovault_postgres::PgStore) -> (FixtureVerifiedDevice, SpaceId) {
    let (owner, cloud) = seed_actor(pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let input = create_input(cloud);
    assert_eq!(
        pg.create_fake_space(owner, input).await.unwrap(),
        FixtureSpaceCreateOutcome::Created
    );
    (owner, input.space_id)
}
pub(super) async fn bound_candidate(pg: &duovault_postgres::PgStore) -> FixtureVerifiedDevice {
    let (actor, _) = seed_actor(pg).await;
    pg.bind_fake_verified_device(actor).await.unwrap();
    actor
}
pub(super) async fn issue(
    pg: &duovault_postgres::PgStore,
    owner: FixtureVerifiedDevice,
    space: SpaceId,
) -> duovault_postgres::FixtureInviteProof {
    use duovault_domain::ids::{InviteId, JoinAttemptId};
    use duovault_postgres::{FixtureInviteIssue, FixtureInviteProof};
    let generation = pg.fake_invite_generation(owner, space).await.unwrap();
    let invite = InviteId::new();
    let digest = random_tag();
    let result = pg
        .issue_fake_invite(
            owner,
            FixtureInviteIssue {
                space,
                invite,
                expected_generation: generation,
                digest,
            },
        )
        .await
        .unwrap();
    assert_eq!(result.generation, generation + 1);
    FixtureInviteProof {
        space,
        owner: owner.expected.account_id,
        invite,
        attempt: JoinAttemptId::new(),
        digest,
        ip_tag: random_tag(),
    }
}
#[tokio::test]
async fn space_invite_two_candidates_single_winner_withdraw_reissue_reject_cancel() {
    use duovault_domain::{ids::JoinAttemptId, invite::JoinOutcome};
    use duovault_postgres::{FixtureInviteOutcome as O, FixturePendingAction as Action};
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let one = bound_candidate(&pg).await;
    let two = bound_candidate(&pg).await;
    let proof = issue(&pg, owner, space).await;
    let other = duovault_postgres::FixtureInviteProof {
        attempt: JoinAttemptId::new(),
        ..proof
    };
    let (a, b) = tokio::join!(
        pg.consume_fake_invite(one, proof),
        pg.consume_fake_invite(two, other)
    );
    let (winner, wproof, loser, lproof) = if a == Ok(O::Pending) {
        assert!(b.is_err());
        (one, proof, two, other)
    } else {
        assert_eq!(b.unwrap(), O::Pending);
        assert!(a.is_err());
        (two, other, one, proof)
    };
    assert_eq!(
        pg.consume_fake_invite(winner, wproof).await.unwrap(),
        O::Retry(JoinOutcome::Pending)
    );
    assert!(pg.consume_fake_invite(loser, lproof).await.is_err());
    assert!(
        pg.end_fake_pending(
            loser,
            wproof,
            winner.expected.account_id,
            Action::CandidateWithdraw
        )
        .await
        .is_err()
    );
    assert_eq!(
        pg.end_fake_pending(
            winner,
            wproof,
            winner.expected.account_id,
            Action::CandidateWithdraw
        )
        .await
        .unwrap(),
        O::Withdrawn
    );
    assert_eq!(
        pg.consume_fake_invite(winner, wproof).await.unwrap(),
        O::Retry(JoinOutcome::Withdrawn)
    );
    assert!(pg.consume_fake_invite(loser, lproof).await.is_err());
    let p2 = issue(&pg, owner, space).await;
    assert_eq!(pg.consume_fake_invite(loser, p2).await.unwrap(), O::Pending);
    assert_eq!(
        pg.end_fake_pending(owner, p2, loser.expected.account_id, Action::OwnerReject)
            .await
            .unwrap(),
        O::Rejected
    );
    let p3 = issue(&pg, owner, space).await;
    assert_eq!(
        pg.cancel_fake_invite(owner, space, p3.invite)
            .await
            .unwrap(),
        O::Cancelled
    );
    assert!(pg.consume_fake_invite(loser, p3).await.is_err());
    let mut conn = admin().await;
    let states:Vec<(String,Option<String>)>=sqlx::query_as("SELECT state,join_outcome FROM app.space_invites WHERE space_id=$1 ORDER BY generation,state,join_outcome").bind(space.as_uuid()).fetch_all(&mut conn).await.unwrap();
    assert_eq!(states.len(), 3);
    assert!(states.contains(&("consumed".into(), Some("withdrawn".into()))));
    assert!(states.contains(&("consumed".into(), Some("rejected".into()))));
    assert!(states.contains(&("cancelled".into(), None)));
    let member: Option<Uuid> = sqlx::query_scalar(
        "SELECT current_account_id FROM app.space_memberships WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert!(member.is_none());
}

#[tokio::test]
async fn space_pending_join_cap_expiry_releases_even_without_cleanup() {
    use duovault_domain::invite::JoinOutcome;
    use duovault_postgres::{FixtureInviteOutcome as O, FixturePendingAction as Action};
    let pg = store().await;
    let candidate = bound_candidate(&pg).await;
    let mut invites = Vec::new();
    for _ in 0..4 {
        let (owner, space) = new_space(&pg).await;
        invites.push((owner, issue(&pg, owner, space).await));
    }
    for (_, p) in &invites[..3] {
        assert_eq!(
            pg.consume_fake_invite(candidate, *p).await.unwrap(),
            O::Pending
        )
    }
    let fourth = invites[3].1;
    assert_eq!(
        pg.consume_fake_invite(candidate, fourth).await.unwrap(),
        O::JoinLimitReached
    );
    let (owner, expired) = invites[0];
    let mut conn = admin().await;
    let at: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    // Disposable historical fixture only; preserve exact created/expires range,
    // restore both guards before testing app-role decisions.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE duetvault_owner")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE app.space_invites DISABLE TRIGGER USER")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE app.space_invites SET created_at=to_timestamp($2)-interval '259201 seconds',expires_at=to_timestamp($2)-interval '1 second',consumed_at=to_timestamp($2)-interval '259200 seconds',updated_at=to_timestamp($2)-interval '259200 seconds' WHERE invite_id=$1").bind(expired.invite.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("ALTER TABLE app.space_invites ENABLE TRIGGER USER")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let state: String =
        sqlx::query_scalar("SELECT join_outcome FROM app.space_invites WHERE invite_id=$1")
            .bind(expired.invite.as_uuid())
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(state, "pending", "no cleaner has run");
    assert_eq!(
        pg.consume_fake_invite(candidate, fourth).await.unwrap(),
        O::Pending,
        "deadline releases capacity even before cleanup"
    );
    assert!(
        pg.end_fake_pending(
            owner,
            expired,
            candidate.expected.account_id,
            Action::OwnerReject
        )
        .await
        .is_err()
    );
    assert!(
        pg.end_fake_pending(
            candidate,
            expired,
            candidate.expected.account_id,
            Action::CandidateWithdraw
        )
        .await
        .is_err()
    );
    assert_eq!(
        pg.consume_fake_invite(candidate, expired).await.unwrap(),
        O::Retry(JoinOutcome::Expired)
    );
    let state: String =
        sqlx::query_scalar("SELECT join_outcome FROM app.space_invites WHERE invite_id=$1")
            .bind(expired.invite.as_uuid())
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(state, "expired");
}

#[tokio::test]
async fn space_confirm_real_domain_and_atomic_ledgers() {
    use duovault_domain::{
        ids::{
            LifecycleOperationId, MembershipOperationId, SensitiveOperationId, WatermarkAliasId,
        },
        lease::PolicyVersion,
        membership::VerifiedMemberKeyProvisionAssertion,
        sensitive_action::{
            GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
        },
        space::Epoch,
    };
    use duovault_postgres::{
        FixtureConfirmMember, FixtureInviteOutcome, fixture_confirm_member_binding,
    };
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let candidate = bound_candidate(&pg).await;
    let proof = issue(&pg, owner, space).await;
    assert_eq!(
        pg.consume_fake_invite(candidate, proof).await.unwrap(),
        FixtureInviteOutcome::Pending
    );
    let input = FixtureConfirmMember {
        space,
        candidate: candidate.expected.account_id,
        invite: proof.invite,
        attempt: proof.attempt,
        alias: WatermarkAliasId::new(),
        membership_operation: MembershipOperationId::new(),
        lifecycle_operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(1).unwrap(),
        policy_version: PolicyVersion::new(1),
    };
    let at = UnixSeconds::new(now());
    let until = UnixSeconds::new(at.get() + 60);
    let mint = || {
        (
            VerifiedMemberKeyProvisionAssertion::from_server_verification(
                space,
                owner.expected.account_id,
                owner.device_id,
                input.candidate,
                input.invite,
                input.attempt,
                input.epoch,
                input.policy_version,
                input.membership_operation,
                at,
                until,
            ),
            VerifiedReauthentication::from_server_verification_with_binding_and_session(
                owner.expected.account_id,
                Some(owner.device_id),
                SensitiveOperationId::from_uuid(input.membership_operation.as_uuid()).unwrap(),
                SensitiveAction::ConfirmMember {
                    space,
                    member: input.candidate,
                },
                ReauthenticationMethod::VaultPassword,
                at,
                until,
                fixture_confirm_member_binding(owner, input),
                GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
            ),
        )
    };
    let (p, r) = mint();
    pg.confirm_fake_space_member(owner, input, p, r)
        .await
        .unwrap();
    let mut conn = admin().await;
    let joined:(Uuid,i64,i64,i64)=sqlx::query_as("SELECT m.current_account_id,s.policy_version,s.membership_version,a.last_sequence FROM app.spaces s JOIN app.space_memberships m USING(space_id) JOIN app.space_audit_logs a USING(space_id) WHERE s.space_id=$1").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(joined, (input.candidate.as_uuid(), 2, 2, 2));
    let linked:i64=sqlx::query_scalar("SELECT count(*) FROM app.space_membership_operation_refs r JOIN app.account_operation_ledger_entries a USING(account_id,operation_id) JOIN app.space_operation_ledger_entries s ON r.space_id=s.space_id AND r.lifecycle_operation_id=s.operation_id WHERE r.space_id=$1 AND a.outcome='joined' AND s.kind='member_joined'").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(linked, 1);
    let (p, r) = mint();
    assert!(
        pg.confirm_fake_space_member(owner, input, p, r)
            .await
            .is_err(),
        "replay must not commit again"
    );
}

pub(super) async fn wait_registry_queue(count: i64) {
    let mut observer = admin().await;
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        loop {
            let waiting: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE usename='duetvault_app' AND datname=current_database() AND wait_event_type='Lock' AND query LIKE '%account_device_registries%'")
                .fetch_one(&mut observer).await.unwrap();
            if waiting >= count { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await.expect("observed queued registry transactions");
}

#[tokio::test]
async fn space_cancel_consume_both_commit_orders() {
    use duovault_postgres::FixtureInviteOutcome as O;
    let pg = store().await;
    for cancel_first in [true, false] {
        let (owner, space) = new_space(&pg).await;
        let candidate = bound_candidate(&pg).await;
        let proof = issue(&pg, owner, space).await;
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(owner.expected.account_id.as_uuid())
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch_cancel = || {
            let pg = pg.clone();
            tokio::spawn(async move { pg.cancel_fake_invite(owner, space, proof.invite).await })
        };
        let launch_consume = || {
            let pg = pg.clone();
            tokio::spawn(async move { pg.consume_fake_invite(candidate, proof).await })
        };
        let (cancel, consume) = if cancel_first {
            let a = launch_cancel();
            wait_registry_queue(1).await;
            let b = launch_consume();
            wait_registry_queue(2).await;
            (a, b)
        } else {
            let b = launch_consume();
            wait_registry_queue(1).await;
            let a = launch_cancel();
            wait_registry_queue(2).await;
            (a, b)
        };
        blocker.commit().await.unwrap();
        let (a, b) = (cancel.await.unwrap(), consume.await.unwrap());
        if cancel_first {
            assert_eq!(a.unwrap(), O::Cancelled);
            assert!(b.is_err());
        } else {
            assert_eq!(b.unwrap(), O::Pending);
            assert!(a.is_err());
        }
        let state: (String, Option<String>) =
            sqlx::query_as("SELECT state,join_outcome FROM app.space_invites WHERE invite_id=$1")
                .bind(proof.invite.as_uuid())
                .fetch_one(&mut conn)
                .await
                .unwrap();
        assert_eq!(
            state,
            if cancel_first {
                ("cancelled".into(), None)
            } else {
                ("consumed".into(), Some("pending".into()))
            }
        );
        assert!(pg.list_fake_spaces(candidate).await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn space_join_last_slot_both_commit_orders() {
    use duovault_postgres::FixtureInviteOutcome as O;
    let pg = store().await;
    for first in [0, 1] {
        let candidate = bound_candidate(&pg).await;
        let mut proofs = Vec::new();
        for _ in 0..4 {
            let (owner, space) = new_space(&pg).await;
            proofs.push(issue(&pg, owner, space).await);
        }
        for proof in &proofs[..2] {
            assert_eq!(
                pg.consume_fake_invite(candidate, *proof).await.unwrap(),
                O::Pending
            );
        }
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        sqlx::query(
            "SELECT account_id FROM app.account_quota_ledgers WHERE account_id=$1 FOR UPDATE",
        )
        .bind(candidate.expected.account_id.as_uuid())
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch = |index: usize| {
            let pg = pg.clone();
            let proof = proofs[index + 2];
            tokio::spawn(async move { pg.consume_fake_invite(candidate, proof).await })
        };
        let a = launch(first);
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            loop {
                let ready:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='duetvault_app' AND datname=current_database() AND wait_event_type='Lock' AND query LIKE '%account_quota_ledgers%')").fetch_one(&mut admin().await).await.unwrap();
                if ready {break;}
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await.unwrap();
        let b = launch(1 - first);
        wait_registry_queue(1).await;
        blocker.commit().await.unwrap();
        assert_eq!(a.await.unwrap().unwrap(), O::Pending);
        assert_eq!(b.await.unwrap().unwrap(), O::JoinLimitReached);
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM app.space_invites WHERE consumed_by_account_id=$1 AND join_outcome='pending'")
            .bind(candidate.expected.account_id.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(count, 3);
    }
}

pub(super) fn confirm_input(
    proof: duovault_postgres::FixtureInviteProof,
    candidate: FixtureVerifiedDevice,
) -> duovault_postgres::FixtureConfirmMember {
    use duovault_domain::{
        ids::{LifecycleOperationId, MembershipOperationId, WatermarkAliasId},
        lease::PolicyVersion,
        space::Epoch,
    };
    duovault_postgres::FixtureConfirmMember {
        space: proof.space,
        candidate: candidate.expected.account_id,
        invite: proof.invite,
        attempt: proof.attempt,
        alias: WatermarkAliasId::new(),
        membership_operation: MembershipOperationId::new(),
        lifecycle_operation: LifecycleOperationId::new(),
        epoch: Epoch::from_raw(1).unwrap(),
        policy_version: PolicyVersion::new(1),
    }
}
pub(super) async fn confirm(
    pg: &duovault_postgres::PgStore,
    owner: FixtureVerifiedDevice,
    input: duovault_postgres::FixtureConfirmMember,
) -> Result<(), duovault_postgres::StoreError> {
    use duovault_domain::{
        ids::SensitiveOperationId,
        membership::VerifiedMemberKeyProvisionAssertion,
        sensitive_action::{
            GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
        },
    };
    let at = UnixSeconds::new(now());
    let until = UnixSeconds::new(at.get() + 60);
    let p = VerifiedMemberKeyProvisionAssertion::from_server_verification(
        input.space,
        owner.expected.account_id,
        owner.device_id,
        input.candidate,
        input.invite,
        input.attempt,
        input.epoch,
        input.policy_version,
        input.membership_operation,
        at,
        until,
    );
    let r = VerifiedReauthentication::from_server_verification_with_binding_and_session(
        owner.expected.account_id,
        Some(owner.device_id),
        SensitiveOperationId::from_uuid(input.membership_operation.as_uuid()).unwrap(),
        SensitiveAction::ConfirmMember {
            space: input.space,
            member: input.candidate,
        },
        ReauthenticationMethod::VaultPassword,
        at,
        until,
        duovault_postgres::fixture_confirm_member_binding(owner, input),
        GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
    );
    pg.confirm_fake_space_member(owner, input, p, r).await
}

#[tokio::test]
async fn space_confirm_withdraw_both_commit_orders() {
    use duovault_postgres::{FixtureInviteOutcome as O, FixturePendingAction as Action};
    let pg = store().await;
    for confirm_first in [true, false] {
        let (owner, space) = new_space(&pg).await;
        let candidate = bound_candidate(&pg).await;
        let proof = issue(&pg, owner, space).await;
        assert_eq!(
            pg.consume_fake_invite(candidate, proof).await.unwrap(),
            O::Pending
        );
        let input = confirm_input(proof, candidate);
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        let common = owner
            .expected
            .account_id
            .as_uuid()
            .min(candidate.expected.account_id.as_uuid());
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(common)
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch_confirm = || {
            let pg = pg.clone();
            tokio::spawn(async move { confirm(&pg, owner, input).await })
        };
        let launch_withdraw = || {
            let pg = pg.clone();
            tokio::spawn(async move {
                pg.end_fake_pending(candidate, proof, input.candidate, Action::CandidateWithdraw)
                    .await
            })
        };
        let (a, b) = if confirm_first {
            let a = launch_confirm();
            wait_registry_queue(1).await;
            let b = launch_withdraw();
            wait_registry_queue(2).await;
            (a, b)
        } else {
            let b = launch_withdraw();
            wait_registry_queue(1).await;
            let a = launch_confirm();
            wait_registry_queue(2).await;
            (a, b)
        };
        blocker.commit().await.unwrap();
        let (a, b) = (a.await.unwrap(), b.await.unwrap());
        if confirm_first {
            a.unwrap();
            assert!(b.is_err());
        } else {
            assert_eq!(b.unwrap(), O::Withdrawn);
            assert!(a.is_err());
        }
        let state:(String,Option<Uuid>,i64)=sqlx::query_as("SELECT i.join_outcome,m.current_account_id,s.membership_version FROM app.space_invites i JOIN app.space_memberships m USING(space_id) JOIN app.spaces s USING(space_id) WHERE i.invite_id=$1")
            .bind(proof.invite.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(
            state,
            if confirm_first {
                ("accepted".into(), Some(input.candidate.as_uuid()), 2)
            } else {
                ("withdrawn".into(), None, 1)
            }
        );
    }
}

pub(super) fn device_reauth(
    actor: FixtureVerifiedDevice,
    op: duovault_domain::ids::DeviceOperationId,
    target: DeviceId,
    enroll: bool,
) -> duovault_domain::sensitive_action::VerifiedReauthentication {
    device_reauth_at(actor, op, target, enroll, UnixSeconds::new(now()))
}
pub(super) fn device_reauth_at(
    actor: FixtureVerifiedDevice,
    op: duovault_domain::ids::DeviceOperationId,
    target: DeviceId,
    enroll: bool,
    at: UnixSeconds,
) -> duovault_domain::sensitive_action::VerifiedReauthentication {
    use duovault_domain::{
        ids::SensitiveOperationId,
        sensitive_action::{
            GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
        },
    };
    let until = UnixSeconds::new(at.get() + 60);
    VerifiedReauthentication::from_server_verification_with_binding_and_session(
        actor.expected.account_id,
        Some(actor.device_id),
        SensitiveOperationId::from_uuid(op.as_uuid()).unwrap(),
        if enroll {
            SensitiveAction::AddDevice { new_device: target }
        } else {
            SensitiveAction::RevokeDevice {
                target_device: target,
            }
        },
        ReauthenticationMethod::VaultPassword,
        at,
        until,
        duovault_postgres::fixture_device_grant_binding(actor, op, target, enroll),
        GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
    )
}
pub(super) async fn add_secondary(
    pg: &duovault_postgres::PgStore,
    actor: &mut FixtureVerifiedDevice,
) -> FixtureVerifiedDevice {
    add_secondary_with_host_hint(pg, actor, None).await
}
async fn add_secondary_with_host_hint(
    pg: &duovault_postgres::PgStore,
    actor: &mut FixtureVerifiedDevice,
    host_ahead_for_regression: Option<i64>,
) -> FixtureVerifiedDevice {
    use duovault_domain::{
        device_registry::{
            PendingDeviceBinding, VerifiedPendingDeviceRequestAssertion,
            VerifiedPrimaryDeviceApprovalAssertion,
        },
        ids::{DeviceOperationId, EmailIdentityId, PendingDeviceEnrollmentId},
        sensitive_action::GrantSessionBinding,
    };
    use duovault_postgres::{FixtureDeviceMutation, FixturePendingResult};
    let account = actor.expected.account_id;
    let email: Uuid = sqlx::query_scalar(
        "SELECT current_identity_id FROM app.account_email_changes WHERE account_id=$1",
    )
    .bind(account.as_uuid())
    .fetch_one(&mut admin().await)
    .await
    .unwrap();
    let at = super::fixture_positive_proof_at(host_ahead_for_regression).await;
    let email = EmailIdentityId::from_uuid(email).unwrap();
    let mut otp = AccountOtpDefence::genesis(account, at);
    let challenge = OtpChallengeId::new();
    let attempt = OtpVerificationAttemptId::new();
    let _ = otp.issue(challenge, OtpPurpose::SignIn, email, at);
    let _ = otp.begin_verification(challenge, attempt, OtpPurpose::SignIn, email, at);
    let OtpRecordOutcome::Verified { assertion, .. } =
        otp.record_outcome(challenge, attempt, OtpVerificationOutcome::CodeMatched, at)
    else {
        panic!("fixture OTP");
    };
    let mut tx = pg.begin().await.unwrap();
    let session = tx
        .create_otp_session(assertion, random_tag(), 1)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let candidate = DeviceId::new();
    let pending = PendingDeviceEnrollmentId::new();
    let binding = PendingDeviceBinding {
        fingerprint_digest: random_tag(),
        platform_digest: random_tag(),
        digest_version: 1,
    };
    // Session creation committed; observe a fresh server instant for the
    // next transaction, rather than reusing the OTP assertion timestamp.
    let at = super::fixture_positive_proof_at(host_ahead_for_regression).await;
    let until = UnixSeconds::new(at.get() + 60);
    let begin = VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
        account,
        pending,
        candidate,
        binding,
        at,
        until,
        GrantSessionBinding::from_server_session(session.session_id()).unwrap(),
    );
    assert_eq!(
        pg.begin_fake_device_pending(actor.expected, session.session_id(), begin)
            .await
            .unwrap(),
        FixturePendingResult::Created
    );
    actor.expected.generation += 1;
    // Begin stamped the registry with DB time; approval evidence observed
    // before that event is correctly refused, so observe it afresh.
    let at = super::fixture_positive_proof_at(host_ahead_for_regression).await;
    let until = UnixSeconds::new(at.get() + 60);
    let op = DeviceOperationId::new();
    let assertion = VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
        account,
        op,
        actor.device_id,
        candidate,
        pending,
        binding,
        at,
        until,
        GrantSessionBinding::from_server_session(actor.session_id).unwrap(),
    );
    assert_eq!(
        pg.approve_fake_device(
            *actor,
            session.session_id(),
            candidate,
            op,
            assertion,
            device_reauth_at(*actor, op, candidate, true, at)
        )
        .await
        .unwrap(),
        FixtureDeviceMutation::Applied
    );
    actor.expected.generation += 1;
    FixtureVerifiedDevice {
        expected: actor.expected,
        device_id: candidate,
        session_id: session.session_id(),
    }
}

#[tokio::test]
async fn space_device_revocation_locks_and_refences_both_members_without_departure() {
    use duovault_domain::ids::DeviceOperationId;
    use duovault_postgres::{FixtureDeviceMutation, FixtureInviteOutcome as O};
    let pg = store().await;
    let (mut owner, space) = new_space(&pg).await;
    let mut member = bound_candidate(&pg).await;
    let secondary = add_secondary(&pg, &mut owner).await;
    let other_secondary = add_secondary(&pg, &mut member).await;
    let proof = issue(&pg, owner, space).await;
    assert_eq!(
        pg.consume_fake_invite(member, proof).await.unwrap(),
        O::Pending
    );
    let input = confirm_input(proof, member);
    confirm(&pg, owner, input).await.unwrap();
    let mut conn = admin().await;
    let at = now();
    for actor in [secondary, other_secondary] {
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        let lease = Uuid::new_v4();
        sqlx::query("INSERT INTO app.leases(lease_id,session_id,space_id,account_id,device_id,generation,state,access_mode,issued_at,expires_at,renew_after,absolute_deadline,epoch,policy_version,created_at,updated_at) VALUES($1,$2,$3,$4,$5,1,'active','free',to_timestamp($6),to_timestamp($6+300),to_timestamp($6+150),to_timestamp($6+300),1,2,to_timestamp($6),to_timestamp($6))")
            .bind(lease).bind(actor.session_id).bind(space.as_uuid()).bind(actor.expected.account_id.as_uuid()).bind(actor.device_id.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO app.lease_lineage(session_id,lease_id,lineage_position,created_at) VALUES($1,$2,1,to_timestamp($3))")
            .bind(actor.session_id).bind(lease).bind(at).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }
    let before:(i64,i64,i64,i64)=sqlx::query_as("SELECT s.epoch,s.policy_version,s.generation,ol.next_sequence FROM app.spaces s JOIN app.space_operation_ledgers ol USING(space_id) WHERE s.space_id=$1")
        .bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
    let op = DeviceOperationId::new();
    assert_eq!(
        pg.revoke_fake_device(
            owner,
            secondary.device_id,
            op,
            device_reauth(owner, op, secondary.device_id, false)
        )
        .await
        .unwrap(),
        FixtureDeviceMutation::Applied
    );
    owner.expected.generation += 1;
    assert!(pg.list_fake_spaces(owner).await.unwrap()[0].locked);
    assert!(pg.list_fake_spaces(member).await.unwrap()[0].locked);
    assert!(pg.list_fake_spaces(secondary).await.is_err());
    let state:(bool,Uuid,i64,i64,i64,i64,i64)=sqlx::query_as("SELECT l.security_lock,m.current_account_id,s.epoch,s.policy_version,s.generation,ol.next_sequence,(SELECT count(*) FROM app.leases WHERE space_id=$1 AND state='active') FROM app.spaces s JOIN app.space_memberships m USING(space_id) JOIN app.space_lifecycles l USING(space_id) JOIN app.space_operation_ledgers ol USING(space_id) WHERE s.space_id=$1")
        .bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(
        state,
        (
            true,
            member.expected.account_id.as_uuid(),
            before.0,
            before.1 + 1,
            before.2 + 1,
            before.3 + 1,
            0
        )
    );
    // Exact replay is not a new event; the other account's next independent
    // device revocation fences again even though the Space was already Locked.
    assert_eq!(
        pg.revoke_fake_device(
            owner,
            secondary.device_id,
            op,
            device_reauth(owner, op, secondary.device_id, false)
        )
        .await
        .unwrap(),
        FixtureDeviceMutation::AlreadyApplied
    );
    let op2 = DeviceOperationId::new();
    assert_eq!(
        pg.revoke_fake_device(
            member,
            other_secondary.device_id,
            op2,
            device_reauth(member, op2, other_secondary.device_id, false)
        )
        .await
        .unwrap(),
        FixtureDeviceMutation::Applied
    );
    member.expected.generation += 1;
    let after:(bool,Uuid,i64,i64,i64,i64,i64)=sqlx::query_as("SELECT l.security_lock,m.current_account_id,s.epoch,s.policy_version,s.generation,ol.next_sequence,(SELECT count(*) FROM app.space_audit_log_entries WHERE space_id=$1 AND kind='security_lock_set') FROM app.spaces s JOIN app.space_memberships m USING(space_id) JOIN app.space_lifecycles l USING(space_id) JOIN app.space_operation_ledgers ol USING(space_id) WHERE s.space_id=$1")
        .bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
    assert_eq!(
        after,
        (
            true,
            member.expected.account_id.as_uuid(),
            before.0,
            before.1 + 2,
            before.2 + 2,
            before.3 + 2,
            1
        )
    );
    assert!(pg.list_fake_spaces(member).await.unwrap()[0].locked);
    assert!(pg.list_fake_spaces(other_secondary).await.is_err());
    // Unprivileged worker cannot mint membership or change the new policy fence.
    for q in [
        "SELECT count(*) FROM app.space_membership_operation_refs",
        "UPDATE app.spaces SET policy_version=policy_version+1 WHERE space_id=$1",
        "UPDATE app.space_lifecycles SET security_lock=false WHERE space_id=$1",
    ] {
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_worker")
            .execute(&mut *tx)
            .await
            .unwrap();
        let err = if q.starts_with("SELECT") {
            sqlx::query(q).execute(&mut *tx).await.unwrap_err()
        } else {
            sqlx::query(q)
                .bind(space.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap_err()
        };
        assert_eq!(
            err.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501")
        );
        tx.rollback().await.unwrap();
    }
}

#[tokio::test]
async fn space_invite_expired_superseded_and_current_single_use() {
    use duovault_postgres::FixtureInviteOutcome as O;
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let candidate = bound_candidate(&pg).await;
    let old = issue(&pg, owner, space).await;
    let mut conn = admin().await;
    let at: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    let mut tx = conn.begin().await.unwrap();
    // Plant a genuinely elapsed 72h invitation in the disposable DB;
    // all subsequent production guards are enabled, no mocked clock.
    sqlx::query("SET LOCAL ROLE duetvault_owner")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE app.space_invites DISABLE TRIGGER USER")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE app.space_invites SET created_at=to_timestamp($2)-interval '259200 seconds',expires_at=to_timestamp($2),updated_at=to_timestamp($2)-interval '259200 seconds' WHERE invite_id=$1").bind(old.invite.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
    sqlx::query("ALTER TABLE app.space_invites ENABLE TRIGGER USER")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(pg.consume_fake_invite(candidate, old).await.is_err());
    let replaced = issue(&pg, owner, space).await;
    let current = issue(&pg, owner, space).await;
    assert!(pg.consume_fake_invite(candidate, old).await.is_err());
    assert!(pg.consume_fake_invite(candidate, replaced).await.is_err());
    assert_eq!(
        pg.consume_fake_invite(candidate, current).await.unwrap(),
        O::Pending
    );
    let another = bound_candidate(&pg).await;
    assert!(pg.consume_fake_invite(another, current).await.is_err());
    let states: Vec<(Uuid, String, Option<String>)> = sqlx::query_as(
        "SELECT invite_id,state,join_outcome FROM app.space_invites WHERE space_id=$1",
    )
    .bind(space.as_uuid())
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert!(states.contains(&(old.invite.as_uuid(), "expired".into(), None)));
    assert!(states.contains(&(replaced.invite.as_uuid(), "superseded".into(), None)));
    assert!(states.contains(&(
        current.invite.as_uuid(),
        "consumed".into(),
        Some("pending".into())
    )));
}

#[tokio::test]
async fn space_confirm_expiry_at_database_deadline_and_both_orders() {
    use duovault_postgres::{FixtureInviteOutcome as O, FixturePendingAction as Action};
    let pg = store().await;
    for expiry_first in [false, true] {
        let (owner, space) = new_space(&pg).await;
        let candidate = bound_candidate(&pg).await;
        let proof = issue(&pg, owner, space).await;
        assert_eq!(
            pg.consume_fake_invite(candidate, proof).await.unwrap(),
            O::Pending
        );
        let input = confirm_input(proof, candidate);
        let mut conn = admin().await;
        if expiry_first {
            let at: i64 =
                sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                    .fetch_one(&mut conn)
                    .await
                    .unwrap();
            let mut tx = conn.begin().await.unwrap();
            sqlx::query("SET LOCAL ROLE duetvault_owner")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("ALTER TABLE app.space_invites DISABLE TRIGGER USER")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("UPDATE app.space_invites SET created_at=to_timestamp($2)-interval '259201 seconds',expires_at=to_timestamp($2)-interval '1 second',consumed_at=to_timestamp($2)-interval '259200 seconds',updated_at=to_timestamp($2)-interval '259200 seconds' WHERE invite_id=$1").bind(proof.invite.as_uuid()).bind(at).execute(&mut *tx).await.unwrap();
            sqlx::query("ALTER TABLE app.space_invites ENABLE TRIGGER USER")
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        let mut blocker = conn.begin().await.unwrap();
        let common = owner
            .expected
            .account_id
            .as_uuid()
            .min(candidate.expected.account_id.as_uuid());
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(common)
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch_confirm = || {
            let pg = pg.clone();
            tokio::spawn(async move { confirm(&pg, owner, input).await })
        };
        let launch_expiry = || {
            let pg = pg.clone();
            tokio::spawn(async move {
                pg.end_fake_pending(candidate, proof, input.candidate, Action::ObserveExpiry)
                    .await
            })
        };
        let (a, b) = if expiry_first {
            let b = launch_expiry();
            wait_registry_queue(1).await;
            let a = launch_confirm();
            wait_registry_queue(2).await;
            (a, b)
        } else {
            let a = launch_confirm();
            wait_registry_queue(1).await;
            let b = launch_expiry();
            wait_registry_queue(2).await;
            (a, b)
        };
        blocker.commit().await.unwrap();
        let (a, b) = (a.await.unwrap(), b.await.unwrap());
        if expiry_first {
            assert_eq!(b.unwrap(), O::Expired);
            assert!(a.is_err());
        } else {
            a.unwrap();
            assert!(b.is_err());
        }
        let state:(String,Option<Uuid>)=sqlx::query_as("SELECT i.join_outcome,m.current_account_id FROM app.space_invites i JOIN app.space_memberships m USING(space_id) WHERE invite_id=$1")
            .bind(proof.invite.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(
            state,
            if expiry_first {
                ("expired".into(), None)
            } else {
                ("accepted".into(), Some(input.candidate.as_uuid()))
            }
        );
    }
}

#[tokio::test]
async fn space_device_revocation_and_confirmation_both_commit_orders() {
    use duovault_domain::{ids::DeviceOperationId, lease::PolicyVersion};
    use duovault_postgres::{FixtureDeviceMutation, FixtureInviteOutcome as O};
    let pg = store().await;
    for revoke_first in [true, false] {
        let (mut owner, space) = new_space(&pg).await;
        let secondary = add_secondary(&pg, &mut owner).await;
        let candidate = bound_candidate(&pg).await;
        let proof = issue(&pg, owner, space).await;
        assert_eq!(
            pg.consume_fake_invite(candidate, proof).await.unwrap(),
            O::Pending
        );
        let input = confirm_input(proof, candidate);
        let op = DeviceOperationId::new();
        let actor = owner;
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(owner.expected.account_id.as_uuid())
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch_confirm = || {
            let pg = pg.clone();
            tokio::spawn(async move { confirm(&pg, actor, input).await })
        };
        let launch_revoke = || {
            let pg = pg.clone();
            tokio::spawn(async move {
                pg.revoke_fake_device(
                    actor,
                    secondary.device_id,
                    op,
                    device_reauth(actor, op, secondary.device_id, false),
                )
                .await
            })
        };
        let (a, b) = if revoke_first {
            let b = launch_revoke();
            wait_registry_queue(1).await;
            let a = launch_confirm();
            wait_registry_queue(2).await;
            (a, b)
        } else {
            let a = launch_confirm();
            wait_registry_queue(1).await;
            let b = launch_revoke();
            wait_registry_queue(2).await;
            (a, b)
        };
        blocker.commit().await.unwrap();
        let (a, b) = (a.await.unwrap(), b.await.unwrap());
        assert_eq!(b.unwrap(), FixtureDeviceMutation::Applied);
        owner.expected.generation += 1;
        if revoke_first {
            assert!(a.is_err());
            assert!(
                confirm(
                    &pg,
                    owner,
                    duovault_postgres::FixtureConfirmMember {
                        policy_version: PolicyVersion::new(2),
                        ..input
                    }
                )
                .await
                .is_err()
            );
        } else {
            a.unwrap();
        }
        let state:(bool,Option<Uuid>,i64,i64)=sqlx::query_as("SELECT l.security_lock,m.current_account_id,s.policy_version,s.membership_version FROM app.spaces s JOIN app.space_lifecycles l USING(space_id) JOIN app.space_memberships m USING(space_id) WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(
            state,
            if revoke_first {
                (true, None, 2, 1)
            } else {
                (true, Some(candidate.expected.account_id.as_uuid()), 3, 2)
            }
        );
    }
}

#[tokio::test]
async fn space_owner_revoke_and_member_leave_both_commit_orders() {
    use duovault_domain::{
        ids::{LifecycleOperationId, MembershipOperationId, SensitiveOperationId},
        lease::PolicyVersion,
        sensitive_action::{
            GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
        },
        space::Epoch,
    };
    use duovault_postgres::{
        FixtureInviteOutcome as O, FixtureMemberDeparture, fixture_departure_binding,
    };
    let pg = store().await;
    for revoke_first in [true, false] {
        let (owner, space) = new_space(&pg).await;
        let candidate = bound_candidate(&pg).await;
        let proof = issue(&pg, owner, space).await;
        assert_eq!(
            pg.consume_fake_invite(candidate, proof).await.unwrap(),
            O::Pending
        );
        confirm(&pg, owner, confirm_input(proof, candidate))
            .await
            .unwrap();
        let revoke = FixtureMemberDeparture {
            space,
            owner: owner.expected.account_id,
            member: candidate.expected.account_id,
            membership_operation: MembershipOperationId::new(),
            lifecycle_operation: LifecycleOperationId::new(),
            epoch: Epoch::from_raw(1).unwrap(),
            policy_version: PolicyVersion::new(2),
        };
        let leave = FixtureMemberDeparture {
            membership_operation: MembershipOperationId::new(),
            lifecycle_operation: LifecycleOperationId::new(),
            ..revoke
        };
        let at = UnixSeconds::new(now());
        let grant = || {
            VerifiedReauthentication::from_server_verification_with_binding_and_session(
                owner.expected.account_id,
                Some(owner.device_id),
                SensitiveOperationId::from_uuid(revoke.membership_operation.as_uuid()).unwrap(),
                SensitiveAction::RevokeMember {
                    space,
                    member: revoke.member,
                },
                ReauthenticationMethod::VaultPassword,
                at,
                UnixSeconds::new(at.get() + 60),
                fixture_departure_binding(owner, revoke, true),
                GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
            )
        };
        let mut conn = admin().await;
        let mut blocker = conn.begin().await.unwrap();
        let common = owner
            .expected
            .account_id
            .as_uuid()
            .min(candidate.expected.account_id.as_uuid());
        sqlx::query(
            "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
        )
        .bind(common)
        .execute(&mut *blocker)
        .await
        .unwrap();
        let launch_revoke = || {
            let pg = pg.clone();
            let g = grant();
            tokio::spawn(async move { pg.depart_fake_space_member(owner, revoke, Some(g)).await })
        };
        let launch_leave = || {
            let pg = pg.clone();
            tokio::spawn(async move { pg.depart_fake_space_member(candidate, leave, None).await })
        };
        let (a, b) = if revoke_first {
            let a = launch_revoke();
            wait_registry_queue(1).await;
            let b = launch_leave();
            wait_registry_queue(2).await;
            (a, b)
        } else {
            let b = launch_leave();
            wait_registry_queue(1).await;
            let a = launch_revoke();
            wait_registry_queue(2).await;
            (a, b)
        };
        blocker.commit().await.unwrap();
        let (a, b) = (a.await.unwrap(), b.await.unwrap());
        if revoke_first {
            a.unwrap();
            assert!(b.is_err());
        } else {
            b.unwrap();
            assert!(a.is_err());
        }
        let state:(Option<Uuid>,String,i64,i64,i64,i64)=sqlx::query_as("SELECT m.current_account_id,m.last_departure_cause,s.epoch,s.policy_version,s.membership_version,a.last_sequence FROM app.spaces s JOIN app.space_memberships m USING(space_id) JOIN app.space_audit_logs a USING(space_id) WHERE space_id=$1").bind(space.as_uuid()).fetch_one(&mut conn).await.unwrap();
        assert_eq!(
            state,
            (
                None,
                if revoke_first {
                    "revoked".into()
                } else {
                    "left_keep_items".into()
                },
                2,
                3,
                3,
                3
            )
        );
        assert!(pg.list_fake_spaces(candidate).await.unwrap().is_empty());
        // Prior participant cannot use a former proof to regain membership.
        assert_eq!(
            pg.consume_fake_invite(candidate, proof).await.unwrap(),
            O::Retry(duovault_domain::invite::JoinOutcome::Accepted)
        );
        assert!(pg.list_fake_spaces(candidate).await.unwrap().is_empty());
    }
}

#[derive(Clone, Copy)]
enum UnrelatedRegistryOperation {
    EndPending,
    Confirm,
    Depart,
}

async fn assert_unrelated_registry_denied(operation: UnrelatedRegistryOperation) {
    use duovault_domain::{
        ids::{LifecycleOperationId, MembershipOperationId, SensitiveOperationId},
        lease::PolicyVersion,
        sensitive_action::{
            GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
        },
        space::Epoch,
    };
    use duovault_postgres::{
        FixtureMemberDeparture, FixturePendingAction, fixture_departure_binding,
    };
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let candidate = bound_candidate(&pg).await;
    let unrelated = bound_candidate(&pg).await;
    let proof = issue(&pg, owner, space).await;
    pg.consume_fake_invite(candidate, proof).await.unwrap();
    let mut blocker = admin().await;
    let mut tx = blocker.begin().await.unwrap();
    sqlx::query(
        "SELECT account_id FROM app.account_device_registries WHERE account_id=$1 FOR UPDATE",
    )
    .bind(unrelated.expected.account_id.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    let limit = std::time::Duration::from_millis(500);
    let result = match operation {
        UnrelatedRegistryOperation::EndPending => tokio::time::timeout(
            limit,
            pg.end_fake_pending(
                owner,
                proof,
                unrelated.expected.account_id,
                FixturePendingAction::OwnerReject,
            ),
        )
        .await
        .map(|r| r.map(|_| ())),
        UnrelatedRegistryOperation::Confirm => {
            let wrong_confirm = confirm_input(proof, unrelated);
            tokio::time::timeout(limit, confirm(&pg, owner, wrong_confirm)).await
        }
        UnrelatedRegistryOperation::Depart => {
            let wrong_depart = FixtureMemberDeparture {
                space,
                owner: owner.expected.account_id,
                member: unrelated.expected.account_id,
                membership_operation: MembershipOperationId::new(),
                lifecycle_operation: LifecycleOperationId::new(),
                epoch: Epoch::INITIAL,
                policy_version: PolicyVersion::new(1),
            };
            let at = UnixSeconds::new(now());
            let reauth =
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    owner.expected.account_id,
                    Some(owner.device_id),
                    SensitiveOperationId::from_uuid(wrong_depart.membership_operation.as_uuid())
                        .unwrap(),
                    SensitiveAction::RevokeMember {
                        space,
                        member: wrong_depart.member,
                    },
                    ReauthenticationMethod::VaultPassword,
                    at,
                    UnixSeconds::new(at.get() + 60),
                    fixture_departure_binding(owner, wrong_depart, true),
                    GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
                );
            tokio::time::timeout(
                limit,
                pg.depart_fake_space_member(owner, wrong_depart, Some(reauth)),
            )
            .await
        }
    };
    tx.rollback().await.unwrap();
    assert!(
        matches!(result, Ok(Err(_))),
        "unrelated target must deny without waiting for registry"
    );
}
#[tokio::test]
async fn space_unrelated_registry_end_pending_denied_without_lock() {
    assert_unrelated_registry_denied(UnrelatedRegistryOperation::EndPending).await;
}
#[tokio::test]
async fn space_unrelated_registry_confirm_denied_without_lock() {
    assert_unrelated_registry_denied(UnrelatedRegistryOperation::Confirm).await;
}
#[tokio::test]
async fn space_unrelated_registry_depart_denied_without_lock() {
    assert_unrelated_registry_denied(UnrelatedRegistryOperation::Depart).await;
}

async fn pending_space_with_expiry(
    pg: &duovault_postgres::PgStore,
    start: duovault_domain::space_config::ExpiryStart,
    duration: i64,
) -> (
    FixtureVerifiedDevice,
    FixtureVerifiedDevice,
    duovault_postgres::FixtureInviteProof,
    i64,
) {
    use duovault_domain::{lifecycle::ExpiryBehavior, space_config::SpaceExpiry};
    let (owner, cloud) = seed_actor(pg).await;
    pg.bind_fake_verified_device(owner).await.unwrap();
    let candidate = bound_candidate(pg).await;
    let mut input = create_input(cloud);
    input.config = SpaceConfig::new(
        MemberPermissions {
            can_view: true,
            can_add: false,
            can_delete_own_items: false,
            can_delete_space: false,
        },
        AccessMode::TimeLimited,
        Some(SpaceExpiry::new(duration, start, ExpiryBehavior::CeaseAccess).unwrap()),
        true,
        false,
        UnknownDevicePolicy::Block,
    )
    .unwrap();
    pg.create_fake_space(owner, input).await.unwrap();
    let proof = issue(pg, owner, input.space_id).await;
    assert_eq!(
        pg.consume_fake_invite(candidate, proof).await.unwrap(),
        duovault_postgres::FixtureInviteOutcome::Pending
    );
    let deadline:i64=sqlx::query_scalar("SELECT extract(epoch FROM created_at)::bigint+expiry_duration_secs FROM app.space_configurations WHERE space_id=$1").bind(input.space_id.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
    (owner, candidate, proof, deadline)
}
async fn wait_db_second(target: i64) -> i64 {
    let mut conn = admin().await;
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let at: i64 =
                sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                    .fetch_one(&mut conn)
                    .await
                    .unwrap();
            if at >= target {
                break at;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap()
}
async fn confirm_state_fingerprint(
    space: SpaceId,
    invite: duovault_domain::ids::InviteId,
    candidate: duovault_domain::ids::AccountId,
) -> String {
    sqlx::query_scalar("SELECT md5(jsonb_build_array(to_jsonb(s),to_jsonb(m),to_jsonb(l),to_jsonb(i),to_jsonb(slot),to_jsonb(a),to_jsonb(h),to_jsonb(c))::text) FROM app.spaces s JOIN app.space_memberships m USING(space_id) JOIN app.space_lifecycles l USING(space_id) JOIN app.space_invites i USING(space_id) JOIN app.space_invite_slots slot USING(space_id) JOIN app.space_audit_logs a USING(space_id) JOIN app.space_operation_ledgers h USING(space_id) JOIN app.account_operation_ledgers c ON c.account_id=$3 WHERE s.space_id=$1 AND i.invite_id=$2").bind(space.as_uuid()).bind(invite.as_uuid()).bind(candidate.as_uuid()).fetch_one(&mut admin().await).await.unwrap()
}

#[tokio::test]
async fn space_confirmation_exact_creation_deadline_and_retry() {
    use duovault_domain::{lease::PolicyVersion, space_config::ExpiryStart};
    let pg = store().await;
    // A heavily scheduled runner can miss a one-second acceptance window.
    // Retry a bounded number of freshly seeded independent fixtures only if
    // real DB time proves the window was missed. The test MUST observe an
    // accepted join at deadline-1, not merely any earlier successful join.
    let mut witnessed = None;
    for _ in 0..4 {
        let (owner, candidate, proof, deadline) =
            pending_space_with_expiry(&pg, ExpiryStart::FromCreation, 10).await;
        let input = confirm_input(proof, candidate);
        if wait_db_second(deadline - 1).await != deadline - 1 {
            continue;
        }
        let result = confirm(&pg, owner, input).await;
        if result.is_ok() {
            let joined:i64=sqlx::query_scalar("SELECT extract(epoch FROM current_joined_at)::bigint FROM app.space_memberships WHERE space_id=$1").bind(proof.space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
            assert_eq!(joined, deadline - 1);
            witnessed = Some((owner, candidate, proof, deadline, input));
            break;
        }
        let actual: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        assert!(
            actual >= deadline,
            "a failed join before the deadline is not a scheduling miss"
        );
    }
    let (owner, candidate, proof, deadline, input) =
        witnessed.expect("must observe acceptance at exact deadline-1 within four fresh fixtures");
    assert!(wait_db_second(deadline).await >= deadline);
    let retry = duovault_postgres::FixtureConfirmMember {
        policy_version: PolicyVersion::new(2),
        ..input
    };
    let before =
        confirm_state_fingerprint(proof.space, proof.invite, candidate.expected.account_id).await;
    confirm(&pg, owner, retry).await.unwrap();
    assert_eq!(
        confirm_state_fingerprint(proof.space, proof.invite, candidate.expected.account_id).await,
        before
    );
    let (owner, candidate, proof, deadline) =
        pending_space_with_expiry(&pg, ExpiryStart::FromCreation, 10).await;
    let input = confirm_input(proof, candidate);
    assert!(wait_db_second(deadline).await >= deadline);
    let before =
        confirm_state_fingerprint(proof.space, proof.invite, candidate.expected.account_id).await;
    assert!(
        confirm(&pg, owner, input).await.is_err(),
        "pending request must not confirm at exact Space deadline"
    );
    assert_eq!(
        confirm_state_fingerprint(proof.space, proof.invite, candidate.expected.account_id).await,
        before,
        "denial must not mutate any head or invited relationship"
    );
    let (owner, candidate, proof, creation_plus_duration) =
        pending_space_with_expiry(&pg, ExpiryStart::FromJoin, 1).await;
    if now() < creation_plus_duration {
        assert!(wait_db_second(creation_plus_duration).await >= creation_plus_duration);
    }
    confirm(&pg, owner, confirm_input(proof, candidate))
        .await
        .unwrap();
}

#[tokio::test]
async fn space_direct_sql_consume_and_reissue_two_commit_orders() {
    use std::time::Duration;
    let pg = store().await;
    for consume_first in [true, false] {
        let (owner, space) = new_space(&pg).await;
        let candidate = bound_candidate(&pg).await;
        let proof = issue(&pg, owner, space).await;
        let sid = space.as_uuid();
        let old = proof.invite.as_uuid();
        let fresh = Uuid::new_v4();
        let owner_id = owner.expected.account_id.as_uuid();
        let candidate_id = candidate.expected.account_id.as_uuid();
        let attempt = proof.attempt.as_uuid();
        async fn consume(
            c: &mut sqlx::PgConnection,
            old: Uuid,
            sid: Uuid,
            candidate: Uuid,
            attempt: Uuid,
        ) -> Result<u64, sqlx::Error> {
            let n=sqlx::query("UPDATE app.space_invites SET generation=generation+1,state='consumed',code_digest=NULL,consumed_by_account_id=$2,join_attempt_id=$3,join_outcome='pending',updated_at=date_trunc('second',clock_timestamp()) WHERE invite_id=$1 AND state='active'").bind(old).bind(candidate).bind(attempt).execute(&mut *c).await?.rows_affected();
            if n == 1 {
                sqlx::query("UPDATE app.space_invite_slots SET generation=generation+1,current_invite_id=NULL,updated_at=date_trunc('second',clock_timestamp()) WHERE space_id=$1").bind(sid).execute(c).await?;
            }
            Ok(n)
        }
        async fn reissue(
            c: &mut sqlx::PgConnection,
            sid: Uuid,
            owner: Uuid,
            fresh: Uuid,
            cross_second: bool,
        ) -> Result<(), sqlx::Error> {
            // One actual event sample for all genesis timestamp axes. Delay
            // only the positive branch, so the other order still proves the
            // real lock wait rather than timing an artificial sleep.
            sqlx::query("WITH t AS MATERIALIZED (SELECT date_trunc('second',clock_timestamp()) AS at), pause AS MATERIALIZED (SELECT t.at,pg_sleep(CASE WHEN $5 THEN 1.1::double precision ELSE 0::double precision END) FROM t) INSERT INTO app.space_invites(invite_id,space_id,owner_account_id,generation,state,code_digest,created_at,expires_at,updated_at) SELECT $1,$2,$3,1,'active',$4,pause.at,pause.at+interval '60 seconds',pause.at FROM pause").bind(fresh).bind(sid).bind(owner).bind([9_u8;32].as_slice()).bind(cross_second).execute(&mut *c).await?;
            if cross_second {
                let exact: bool=sqlx::query_scalar("SELECT created_at=updated_at AND expires_at=created_at+interval '60 seconds' AND date_trunc('second',clock_timestamp())>created_at FROM app.space_invites WHERE invite_id=$1").bind(fresh).fetch_one(&mut *c).await?;
                assert!(
                    exact,
                    "real boundary must retain the one genesis sample and exact expiry"
                );
            }
            sqlx::query("UPDATE app.space_invite_slots SET generation=generation+1,current_invite_id=$2,updated_at=date_trunc('second',clock_timestamp()) WHERE space_id=$1").bind(sid).bind(fresh).execute(c).await?;
            Ok(())
        }
        let mut a = admin().await;
        let mut tx = a.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE duetvault_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        if consume_first {
            assert_eq!(
                consume(&mut tx, old, sid, candidate_id, attempt)
                    .await
                    .unwrap(),
                1
            );
            let mut other = tokio::spawn(async move {
                let mut b = admin().await;
                let mut t = b.begin().await.unwrap();
                sqlx::query("SET LOCAL ROLE duetvault_app")
                    .execute(&mut *t)
                    .await
                    .unwrap();
                match reissue(&mut t, sid, owner_id, fresh, false).await {
                    Ok(()) => t.commit().await,
                    Err(e) => {
                        t.rollback().await.unwrap();
                        Err(e)
                    }
                }
            });
            assert!(
                tokio::time::timeout(Duration::from_millis(150), &mut other)
                    .await
                    .is_err(),
                "reissue must wait while consume uncommitted"
            );
            tx.commit().await.unwrap();
            assert!(
                other.await.unwrap().is_err(),
                "raw issue must deny after pending commits"
            );
        } else {
            sqlx::query("UPDATE app.space_invites SET generation=generation+1,state='superseded',code_digest=NULL,updated_at=date_trunc('second',clock_timestamp()) WHERE invite_id=$1 AND state='active'").bind(old).execute(&mut *tx).await.unwrap();
            reissue(&mut tx, sid, owner_id, fresh, true).await.unwrap();
            let mut other = tokio::spawn(async move {
                let mut b = admin().await;
                let mut t = b.begin().await.unwrap();
                sqlx::query("SET LOCAL ROLE duetvault_app")
                    .execute(&mut *t)
                    .await
                    .unwrap();
                let n = consume(&mut t, old, sid, candidate_id, attempt)
                    .await
                    .unwrap();
                t.commit().await.unwrap();
                n
            });
            assert!(
                tokio::time::timeout(Duration::from_millis(150), &mut other)
                    .await
                    .is_err(),
                "consume must wait while replacement uncommitted"
            );
            tx.commit().await.unwrap();
            assert_eq!(other.await.unwrap(), 0);
        }
        let result:(i64,i64)=sqlx::query_as("SELECT count(*) FILTER(WHERE state='active'),count(*) FILTER(WHERE state='consumed' AND join_outcome='pending') FROM app.space_invites WHERE space_id=$1").bind(sid).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(result, if consume_first { (0, 1) } else { (1, 0) });
    }
}

#[tokio::test]
async fn secondary_enrollment_positive_proof_uses_db_clock_despite_future_host_hint() {
    let pg = store().await;
    let (mut actor, _) = new_space(&pg).await;
    let old = actor.expected.generation;
    let secondary = add_secondary_with_host_hint(&pg, &mut actor, Some(30)).await;
    assert_ne!(secondary.device_id, actor.device_id);
    assert_eq!(actor.expected.generation, old + 2);
}

#[tokio::test]
async fn n_last_operation_membership_leave_revoke_rejoin() {
    use duovault_domain::{
        ids::{LifecycleOperationId, MembershipOperationId, SensitiveOperationId},
        lease::PolicyVersion,
        sensitive_action::{
            GrantSessionBinding, ReauthenticationMethod, SensitiveAction, VerifiedReauthentication,
        },
        space::Epoch,
    };
    use duovault_postgres::{FixtureMemberDeparture, fixture_departure_binding};
    async fn fences(space: SpaceId) -> (Epoch, PolicyVersion) {
        let (e, p): (i64, i64) =
            sqlx::query_as("SELECT epoch,policy_version FROM app.spaces WHERE space_id=$1")
                .bind(space.as_uuid())
                .fetch_one(&mut admin().await)
                .await
                .unwrap();
        (
            Epoch::from_raw(u32::try_from(e).unwrap()).unwrap(),
            PolicyVersion::new(u64::try_from(p).unwrap()),
        )
    }
    async fn check(
        space: SpaceId,
        kind: &str,
        member: FixtureVerifiedDevice,
        method: Option<&str>,
        choice: Option<&str>,
    ) {
        let row: (String, uuid::Uuid, Option<String>, Option<String>, Option<String>) = sqlx::query_as("SELECT last_operation_kind,last_operation_member_account_id,last_operation_reauth_method,last_operation_leave_choice,last_operation_system_cause FROM app.space_memberships WHERE space_id=$1")
            .bind(space.as_uuid()).fetch_one(&mut admin().await).await.unwrap();
        assert_eq!(
            row,
            (
                kind.into(),
                member.expected.account_id.as_uuid(),
                method.map(str::to_owned),
                choice.map(str::to_owned),
                None
            )
        );
    }
    let pg = store().await;
    let (owner, space) = new_space(&pg).await;
    let first = bound_candidate(&pg).await;
    let second = bound_candidate(&pg).await;
    for (candidate, mode) in [(first, Some(false)), (second, Some(true)), (first, None)] {
        let invite = issue(&pg, owner, space).await;
        pg.consume_fake_invite(candidate, invite).await.unwrap();
        let (epoch, policy_version) = fences(space).await;
        let input = duovault_postgres::FixtureConfirmMember {
            epoch,
            policy_version,
            ..confirm_input(invite, candidate)
        };
        confirm(&pg, owner, input).await.unwrap();
        check(space, "join", candidate, None, None).await;
        assert_eq!(pg.list_fake_spaces(candidate).await.unwrap().len(), 1);
        let Some(revoke) = mode else { break };
        let (epoch, policy_version) = fences(space).await;
        let departure = FixtureMemberDeparture {
            space,
            owner: owner.expected.account_id,
            member: candidate.expected.account_id,
            membership_operation: MembershipOperationId::new(),
            lifecycle_operation: LifecycleOperationId::new(),
            epoch,
            policy_version,
        };
        let proof = if revoke {
            let at = super::fixture_positive_proof_at(None).await;
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    owner.expected.account_id,
                    Some(owner.device_id),
                    SensitiveOperationId::from_uuid(departure.membership_operation.as_uuid())
                        .unwrap(),
                    SensitiveAction::RevokeMember {
                        space,
                        member: departure.member,
                    },
                    ReauthenticationMethod::VaultPassword,
                    at,
                    UnixSeconds::new(at.get() + 60),
                    fixture_departure_binding(owner, departure, true),
                    GrantSessionBinding::from_server_session(owner.session_id).unwrap(),
                ),
            )
        } else {
            None
        };
        pg.depart_fake_space_member(if revoke { owner } else { candidate }, departure, proof)
            .await
            .unwrap();
        check(
            space,
            if revoke { "revoke" } else { "leave" },
            candidate,
            revoke.then_some("vault_password"),
            (!revoke).then_some("keep_items"),
        )
        .await;
        assert!(pg.list_fake_spaces(candidate).await.unwrap().is_empty());
    }
    assert!(pg.list_fake_spaces(second).await.unwrap().is_empty());
}
