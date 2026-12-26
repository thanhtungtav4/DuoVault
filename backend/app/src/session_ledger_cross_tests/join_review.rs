//! Regression complete_join: fake data, shared session/grant ledger.
use super::*;
use crate::atomic_grant::{PreparedGrantKind, ServerExpectedGrantBinding};
use crate::invite_endpoint::JoinExpectedBinding;
use crate::{
    CompleteJoinOutcome, ExpectedGrantUse, InviteEndpoint, InviteGenerationRateLimiter,
    InviteGenerationRateLimiterLimits, InviteIssueRateLimiter, InviteIssueRateLimiterLimits,
    ServerResolvedCompleteJoinAssertion, ServerResolvedInviteConsumeAssertion,
};
use duovault_domain::ids::{
    InviteId, JoinAttemptId, LifecycleOperationId, MembershipOperationId, SensitiveOperationId,
    WatermarkAliasId,
};
use duovault_domain::invite::{InviteState, JoinEligibility, JoinOutcome, SpaceJoinContext};
use duovault_domain::lease::{AccountState, DeviceState, MembershipState, PolicyVersion};
use duovault_domain::lifecycle::LifecycleSnapshot;
use duovault_domain::membership::VerifiedMemberKeyProvisionAssertion;
use duovault_domain::permission::DeviceContext;
use duovault_domain::sensitive_action::{
    AccountRestriction, DeviceTrustState, ReauthenticationMethod, RestrictionInitiator,
    SensitiveAction, SensitiveActionContext, SensitiveActionDenial, SensitiveActionGrant,
    SensitiveActionPolicy, SensitiveGrantBinding, SessionAuthentication, VerifiedReauthentication,
    authorize_sensitive_action,
};
use duovault_domain::space::{Epoch, Role};
use duovault_domain::status::SpaceStatus;
use std::sync::Barrier;
use std::thread;

struct Case {
    stores: Pair,
    owner: AuthenticatedScope,
    space: SpaceId,
    issue: InviteIssueRateLimiter,
    generation: InviteGenerationRateLimiter,
}

fn presenter(stores: &Pair) -> AuthenticatedScope {
    let (account, device, session) = (AccountId::new(), DeviceId::new(), new_session());
    genesis_bundle(stores, account, device);
    genesis_dev(stores, account, device);
    stores
        .bundle
        .register_session(account, device, session, at(0), at(3600))
        .unwrap();
    scope(account, device, session)
}

impl Case {
    fn new() -> Self {
        Self::with_audit_capacity(100)
    }

    fn with_audit_capacity(max_tracked_entries: u64) -> Self {
        let stores = pair(8);
        let owner = presenter(&stores);
        let space = SpaceId::new();
        stores
            .dev
            .insert_space_slot_with_audit_policy_for_test(
                &owner,
                VerifiedSpaceOwnershipAssertion::from_server_verification(
                    space,
                    owner.account_id(),
                ),
                fake_space_config_for_test(),
                DeleteMode::Recovery24h,
                duovault_domain::space_audit_log::SpaceAuditLogPolicy {
                    max_tracked_entries,
                },
                at(0),
            )
            .unwrap();
        Self {
            stores,
            owner,
            space,
            issue: InviteIssueRateLimiter::new(InviteIssueRateLimiterLimits::new(8).unwrap()),
            generation: InviteGenerationRateLimiter::new(
                InviteGenerationRateLimiterLimits::new(8).unwrap(),
            ),
        }
    }

    fn invites(&self) -> InviteEndpoint<'_> {
        InviteEndpoint::new(
            &self.stores.dev,
            &self.stores.bundle,
            &self.issue,
            &self.generation,
            3600,
        )
    }

    fn active(&self) -> (Join, AuthenticatedScope) {
        let candidate = presenter(&self.stores);
        let member = candidate.account_id();
        let (invite, attempt) = (InviteId::new(), JoinAttemptId::new());
        self.stores
            .dev
            .seed_active_invite_for_test(self.space, invite, at(100));
        (
            Join {
                member,
                invite,
                attempt,
                alias: WatermarkAliasId::new(),
                op: MembershipOperationId::new(),
                lifecycle: LifecycleOperationId::new(),
            },
            candidate,
        )
    }
    fn consume(&self, j: &Join, candidate: &AuthenticatedScope) {
        let consumed = self
            .invites()
            .consume_invite(
                candidate,
                ServerResolvedInviteConsumeAssertion::from_server_resolved_invite_consume(
                    self.space,
                    j.invite,
                    j.member,
                    j.attempt,
                    JoinEligibility::Eligible,
                    SpaceJoinContext {
                        status: SpaceStatus::DraftOrInvited,
                        participant_count: 1,
                    },
                ),
                at(200),
            )
            .unwrap();
        assert_eq!(consumed.generation(), 1);
    }

    fn pending(&self) -> Join {
        let (j, candidate) = self.active();
        self.consume(&j, &candidate);
        j
    }

    fn grant(
        &self,
        id: Uuid,
        action: SensitiveAction,
        binding: SensitiveGrantBinding,
        restriction: AccountRestriction,
    ) -> Result<SensitiveActionGrant, SensitiveActionDenial> {
        let account_id = self.owner.account_id();
        let device_id = Some(self.owner.device_id());
        authorize_sensitive_action(
            SensitiveActionContext {
                account_id,
                account_state: AccountState::Active,
                device_id,
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction,
            },
            action,
            Some(
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    account_id,
                    device_id,
                    SensitiveOperationId::from_uuid(id).unwrap(),
                    action,
                    ReauthenticationMethod::VaultPassword,
                    at(290),
                    at(590),
                    binding,
                    self.owner.session_id().session_binding(),
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(295),
        )
    }
}

struct Join {
    member: AccountId,
    invite: InviteId,
    attempt: JoinAttemptId,
    alias: WatermarkAliasId,
    op: MembershipOperationId,
    lifecycle: LifecycleOperationId,
}

impl Join {
    fn confirm(
        &self,
        c: &Case,
        policy: u64,
        expires: i64,
        grant: Option<&SensitiveActionGrant>,
    ) -> Result<(CompleteJoinOutcome, u64), &'static str> {
        self.confirm_at(c, policy, expires, grant, 300)
    }

    fn confirm_at(
        &self,
        c: &Case,
        policy: u64,
        expires: i64,
        grant: Option<&SensitiveActionGrant>,
        now: i64,
    ) -> Result<(CompleteJoinOutcome, u64), &'static str> {
        let owner = c.owner.account_id();
        let device = c.owner.device_id();
        let snapshot = LifecycleSnapshot {
            space_id: c.space,
            actor: owner,
            device_id: device,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            member_permissions: fake_space_config_for_test().member_permissions(),
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: owner,
            expected_member: (policy > 1).then_some(self.member),
            epoch: Epoch::from_raw(1).unwrap(),
            policy_version: PolicyVersion::new(policy),
            restriction: AccountRestriction::None,
        };
        let assertion = ServerResolvedCompleteJoinAssertion::from_server_resolved_complete_join(
            c.space,
            self.invite,
            owner,
            self.member,
            self.attempt,
            self.alias,
            JoinExpectedBinding {
                space_id: snapshot.space_id,
                actor: snapshot.actor,
                device_id: snapshot.device_id,
                expected_owner: snapshot.expected_owner,
                expected_member: snapshot.expected_member,
                epoch: snapshot.epoch,
                policy_version: snapshot.policy_version,
            },
            self.lifecycle,
            OperationIntentFingerprint::from_bytes([0x23; 32]),
            ServerExpectedGrantBinding::from_server_computation(binding(9, 1, 1)),
        );
        let provision = VerifiedMemberKeyProvisionAssertion::from_server_verification(
            c.space,
            owner,
            device,
            self.member,
            self.invite,
            self.attempt,
            snapshot.epoch,
            snapshot.policy_version,
            self.op,
            at(if policy > 1 { now } else { now - 10 }),
            at(expires),
        );
        c.invites()
            .complete_join(&c.owner, assertion, provision, grant, at(now))
            .map(|r| (r.outcome(), r.generation()))
            .map_err(|e| e.public_code())
    }

    fn action(&self, c: &Case) -> SensitiveAction {
        SensitiveAction::ConfirmMember {
            space: c.space,
            member: self.member,
        }
    }
}

// Dữ liệu giả phân biệt đề xuất, epoch, policy_version và phiên bản đích.
fn binding(tag: u8, policy: u64, generation: u64) -> SensitiveGrantBinding {
    let mut fence = [1; 32];
    fence[0..8].copy_from_slice(&policy.to_le_bytes());
    fence[8..16].copy_from_slice(&generation.to_le_bytes());
    SensitiveGrantBinding {
        param_digest: [tag; 32],
        fence_digest: fence,
        audience_digest: [3; 32],
        digest_version: 1,
    }
}

#[test]
fn join_red_grant_is_consumed_with_member_write() {
    let c = Case::new();
    let j = c.pending();
    let store = &c.stores.dev;
    let grants = store.grant_ledger_for_test();
    let action = j.action(&c);
    let grant = c
        .grant(
            j.op.as_uuid(),
            action,
            binding(9, 1, 1),
            AccountRestriction::None,
        )
        .unwrap();
    let before = store.inspect_account_ledger_for_test(j.member).unwrap();
    let prior_audit = store.inspect_space_audit_entries_for_test(c.space).unwrap();
    let barrier = Barrier::new(2);
    let attempt = || {
        barrier.wait();
        j.confirm(&c, 1, 590, Some(&grant))
    };
    let mut results = thread::scope(|s| {
        let first = s.spawn(attempt);
        [attempt(), first.join().unwrap()]
    });
    results.sort_by_key(Result::is_err);
    assert_eq!(
        results,
        [Ok((CompleteJoinOutcome::Joined, 2)), Err("invite.invalid")]
    );
    let state = || {
        (
            store
                .inspect_space_bundle_for_test(c.space, at(300))
                .unwrap(),
            store.inspect_account_ledger_for_test(j.member).unwrap(),
            store.inspect_space_audit_entries_for_test(c.space).unwrap(),
            store.inspect_join_effect_journal_for_test(c.space).unwrap(),
        )
    };
    let (bundle, ledger, audit, journal) = state();
    assert_eq!(
        (bundle.1, bundle.2, bundle.7),
        (Some(j.member), Some(j.member), 2)
    );
    assert_eq!(
        bundle.8,
        Some(InviteState::Consumed {
            by: j.member,
            attempt: j.attempt,
            outcome: JoinOutcome::Accepted
        })
    );
    assert_eq!(
        (ledger.2, audit.len(), journal.len()),
        (before.2 + 1, prior_audit.len() + 1, 4)
    );
    assert_eq!(
        audit.last().unwrap().2,
        duovault_domain::space_audit_log::SpaceAuditKind::Lifecycle(
            duovault_domain::lifecycle::LifecycleEventKind::MemberJoined
        )
    );
    assert_eq!(grants.len().unwrap(), 1);
    assert_eq!(
        j.confirm(&c, 2, 590, Some(&grant)),
        Ok((CompleteJoinOutcome::AlreadyJoined, 2))
    );
    assert_eq!(state(), (bundle, ledger, audit, journal));
    // Chỉ hỏi sổ với binding ban đầu, không thực hiện thêm thao tác nghiệp vụ.
    let expected = ExpectedGrantUse {
        account_id: c.owner.account_id(),
        device_id: Some(c.owner.device_id()),
        session_id: c.owner.session_id(),
        action,
        binding: binding(9, 1, 1),
        pending_email_change_retry: false,
    };
    assert_eq!(
        grants.prepare(&grant, expected, at(301)).unwrap().kind(),
        PreparedGrantKind::AlreadyConsumed {
            ack_candidate: true
        }
    );
}

#[test]
fn join_red_pending_email_must_deny() {
    let c = Case::new();
    let j = c.pending();
    let restriction = AccountRestriction::PendingEmailChangeWithoutOldEmail {
        initiator: RestrictionInitiator::Known(Some(c.owner.device_id())),
    };
    assert_eq!(
        c.grant(j.op.as_uuid(), j.action(&c), binding(9, 1, 1), restriction)
            .unwrap_err(),
        SensitiveActionDenial::AccountRestricted
    );
    let grant = c
        .grant(
            j.op.as_uuid(),
            j.action(&c),
            binding(9, 1, 1),
            AccountRestriction::None,
        )
        .unwrap();
    let store = &c.stores.dev;
    let state = || {
        (
            store
                .inspect_space_bundle_for_test(c.space, at(300))
                .unwrap(),
            store.inspect_account_ledger_for_test(j.member).unwrap(),
            store.inspect_space_audit_entries_for_test(c.space).unwrap(),
            store.inspect_join_effect_journal_for_test(c.space).unwrap(),
        )
    };
    let before = state();
    let grant_before = store.grant_ledger_for_test().export_snapshot().unwrap();
    for account in [c.owner.account_id(), j.member] {
        c.stores.bundle.set_pending_email_test_seam(
            account,
            Some(RestrictionInitiator::Known(Some(c.owner.device_id()))),
        );
        assert_eq!(j.confirm(&c, 1, 590, Some(&grant)), Err("invite.invalid"));
        assert_eq!(state(), before);
        assert_eq!(
            store.grant_ledger_for_test().export_snapshot().unwrap(),
            grant_before
        );
        c.stores.bundle.set_pending_email_test_seam(account, None);
    }
    assert_eq!(
        j.confirm(&c, 1, 590, Some(&grant)),
        Ok((CompleteJoinOutcome::Joined, 2))
    );
    assert_eq!(store.grant_ledger_for_test().len().unwrap(), 1);
}

#[test]
fn join_red_expired_key_rolls_back_pending_and_can_retry() {
    let c = Case::new();
    let j = c.pending();
    let store = &c.stores.dev;
    let state = || {
        (
            store
                .inspect_space_bundle_for_test(c.space, at(300))
                .unwrap(),
            store.inspect_account_ledger_for_test(j.member).unwrap(),
            store.inspect_space_audit_entries_for_test(c.space).unwrap(),
            store.inspect_join_effect_journal_for_test(c.space).unwrap(),
        )
    };
    let pending = state();
    let grant = c
        .grant(
            j.op.as_uuid(),
            j.action(&c),
            binding(9, 1, 1),
            AccountRestriction::None,
        )
        .unwrap();
    let grants = store.grant_ledger_for_test();
    let grant_before = grants.export_snapshot().unwrap();
    assert_eq!(j.confirm(&c, 1, 300, Some(&grant)), Err("invite.invalid"));
    assert_eq!(state(), pending);
    assert_eq!(grants.export_snapshot().unwrap(), grant_before);
    assert_eq!(
        j.confirm(&c, 1, 590, Some(&grant)),
        Ok((CompleteJoinOutcome::Joined, 2))
    );
}

#[test]
fn join_red_missing_grant_rejected() {
    let c = Case::new();
    let j = c.pending();
    assert_eq!(j.confirm(&c, 1, 590, None), Err("invite.invalid"));
}

#[test]
fn join_grant_mismatch_and_expiry_burn_without_member_mutation() {
    use crate::atomic_grant::GrantConsumptionOutcome;
    for expired in [false, true] {
        let c = Case::new();
        let j = c.pending();
        let store = &c.stores.dev;
        let state = || {
            (
                store
                    .inspect_space_bundle_for_test(c.space, at(300))
                    .unwrap(),
                store.inspect_account_ledger_for_test(j.member).unwrap(),
                store.inspect_space_audit_entries_for_test(c.space).unwrap(),
                store.inspect_join_effect_journal_for_test(c.space).unwrap(),
            )
        };
        let before = state();
        let grant = c
            .grant(
                j.op.as_uuid(),
                j.action(&c),
                if expired {
                    binding(9, 1, 1)
                } else {
                    binding(8, 1, 1)
                },
                AccountRestriction::None,
            )
            .unwrap();
        let now = if expired { 590 } else { 300 };
        assert_eq!(
            j.confirm_at(&c, 1, now + 290, Some(&grant), now),
            Err("invite.invalid")
        );
        assert_eq!(state(), before);
        let ledger = store.grant_ledger_for_test();
        let burned = ledger.export_snapshot().unwrap();
        assert_eq!(burned.0.len(), 1);
        assert_eq!(
            burned.0[0].outcome,
            if expired {
                GrantConsumptionOutcome::BurnedOutsideWindow
            } else {
                GrantConsumptionOutcome::BurnedMismatch
            }
        );
        let retry = c
            .grant(
                j.op.as_uuid(),
                j.action(&c),
                binding(9, 1, 1),
                AccountRestriction::None,
            )
            .unwrap();
        assert_eq!(j.confirm(&c, 1, 590, Some(&retry)), Err("invite.invalid"));
        assert_eq!(state(), before);
        assert_eq!(ledger.export_snapshot().unwrap(), burned);
    }
}

#[test]
fn join_grant_burn_precedes_unavailable_candidate_and_valid_grant_is_kept() {
    use crate::atomic_grant::GrantConsumptionOutcome;
    for kind in ["mismatch", "expired", "valid"] {
        let c = Case::new();
        let (mut j, _) = c.active();
        // The requested candidate has no stored bundle or ledger yet.
        j.member = AccountId::new();
        let store = &c.stores.dev;
        let state = || {
            (
                store
                    .inspect_space_bundle_for_test(c.space, at(300))
                    .unwrap(),
                store.inspect_account_ledger_for_test(j.member),
                store.inspect_space_audit_entries_for_test(c.space).unwrap(),
                store.inspect_join_effect_journal_for_test(c.space).unwrap(),
            )
        };
        let before = state();
        let ledger = store.grant_ledger_for_test();
        let grant_before = ledger.export_snapshot().unwrap();
        let grant = c
            .grant(
                j.op.as_uuid(),
                j.action(&c),
                binding(if kind == "mismatch" { 8 } else { 9 }, 1, 1),
                AccountRestriction::None,
            )
            .unwrap();
        let now = if kind == "expired" { 590 } else { 300 };
        assert_eq!(
            j.confirm_at(&c, 1, now + 290, Some(&grant), now),
            Err("invite.invalid")
        );
        assert_eq!(state(), before);
        let after = ledger.export_snapshot().unwrap();
        if kind == "valid" {
            assert_eq!(
                after, grant_before,
                "valid grant preserved when candidate resolution fails"
            );
            // The same intent and grant can succeed after candidate is available
            // and the active invite is consumed. No remint of the grant.
            let (device, session) = (DeviceId::new(), new_session());
            genesis_bundle(&c.stores, j.member, device);
            genesis_dev(&c.stores, j.member, device);
            c.stores
                .bundle
                .register_session(j.member, device, session, at(0), at(3600))
                .unwrap();
            let candidate = scope(j.member, device, session);
            let consumed = c
                .invites()
                .consume_invite(
                    &candidate,
                    ServerResolvedInviteConsumeAssertion::from_server_resolved_invite_consume(
                        c.space,
                        j.invite,
                        j.member,
                        j.attempt,
                        JoinEligibility::Eligible,
                        SpaceJoinContext {
                            status: SpaceStatus::DraftOrInvited,
                            participant_count: 1,
                        },
                    ),
                    at(310),
                )
                .unwrap();
            assert_eq!(consumed.generation(), 1);
            assert_eq!(
                j.confirm_at(&c, 1, 590, Some(&grant), 320),
                Ok((CompleteJoinOutcome::Joined, 2))
            );
            assert_eq!(ledger.len().unwrap(), 1);
        } else {
            assert_eq!(
                after.0.len(),
                grant_before.0.len() + 1,
                "invalid grant must burn despite missing candidate"
            );
            assert_eq!(
                after.0[0].outcome,
                if kind == "expired" {
                    GrantConsumptionOutcome::BurnedOutsideWindow
                } else {
                    GrantConsumptionOutcome::BurnedMismatch
                }
            );
            let retry = c
                .grant(
                    j.op.as_uuid(),
                    j.action(&c),
                    binding(9, 1, 1),
                    AccountRestriction::None,
                )
                .unwrap();
            assert_eq!(
                j.confirm_at(&c, 1, now + 290, Some(&retry), now),
                Err("invite.invalid")
            );
            assert_eq!(
                ledger.export_snapshot().unwrap(),
                after,
                "replay cannot overwrite burn"
            );
            assert_eq!(state(), before);
        }
    }
}

#[test]
fn join_active_invite_retains_grant_until_real_consume() {
    let c = Case::new();
    let (j, candidate) = c.active();
    let store = &c.stores.dev;
    let state = || {
        (
            store
                .inspect_space_bundle_for_test(c.space, at(300))
                .unwrap(),
            store.inspect_account_ledger_for_test(j.member).unwrap(),
            store.inspect_space_audit_entries_for_test(c.space).unwrap(),
            store.inspect_join_effect_journal_for_test(c.space).unwrap(),
        )
    };
    let before = state();
    let grants = store.grant_ledger_for_test();
    let grant_before = grants.export_snapshot().unwrap();
    let grant = c
        .grant(
            j.op.as_uuid(),
            j.action(&c),
            binding(9, 1, 1),
            AccountRestriction::None,
        )
        .unwrap();
    assert_eq!(j.confirm(&c, 1, 590, Some(&grant)), Err("invite.invalid"));
    assert_eq!(state(), before);
    assert_eq!(grants.export_snapshot().unwrap(), grant_before);
    c.consume(&j, &candidate);
    assert_eq!(
        j.confirm(&c, 1, 590, Some(&grant)),
        Ok((CompleteJoinOutcome::Joined, 2))
    );
    assert_eq!(grants.len().unwrap(), 1);
}

// One snapshot of every observable rollback destination, including exact
// ledger entry axes (not only its count) and the complete consumed-grant log.
// Tests below are single-threaded; observation itself does not mutate.
macro_rules! join4_state {
    ($c:expr, $j:expr) => {{
        let store = &$c.stores.dev;
        (
            store
                .inspect_space_bundle_for_test($c.space, at(300))
                .unwrap(),
            store
                .inspect_space_configuration_for_test($c.space, at(300))
                .unwrap(),
            store.inspect_account_ledger_for_test($j.member).unwrap(),
            store
                .inspect_account_ledger_entries_for_test($j.member)
                .unwrap(),
            store.inspect_space_audit_ledger_for_test($c.space).unwrap(),
            store
                .inspect_space_audit_entries_for_test($c.space)
                .unwrap(),
            store
                .inspect_join_effect_journal_for_test($c.space)
                .unwrap(),
            store.grant_ledger_for_test().export_snapshot().unwrap(),
        )
    }};
}

#[test]
fn join4_candidate_actual_locked_denies_without_partial_or_grant_burn() {
    use duovault_domain::account_lock::{
        AccountLockAuthority, AccountLockPasskeyState, AccountLockReason, AccountLockSnapshot,
    };
    use duovault_domain::ids::{AccountLockId, AccountLockOperationId};
    let c = Case::new();
    let (j, candidate) = c.active();
    c.consume(&j, &candidate);
    let grant = c
        .grant(
            j.op.as_uuid(),
            j.action(&c),
            binding(9, 1, 1),
            AccountRestriction::None,
        )
        .unwrap();
    let operation = AccountLockOperationId::new();
    let action = SensitiveAction::LockAccount;
    let lock_grant = authorize_sensitive_action(
        SensitiveActionContext {
            account_id: candidate.account_id(),
            account_state: AccountState::Active,
            device_id: Some(candidate.device_id()),
            device_trust: DeviceTrustState::TrustedPrimary,
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction: AccountRestriction::None,
        },
        action,
        Some(
            VerifiedReauthentication::from_server_verification_with_binding_and_session(
                candidate.account_id(),
                Some(candidate.device_id()),
                SensitiveOperationId::from_uuid(operation.as_uuid()).unwrap(),
                action,
                ReauthenticationMethod::VaultPassword,
                at(250),
                at(550),
                binding(7, 1, 1),
                candidate.session_id().session_binding(),
            ),
        ),
        SensitiveActionPolicy {
            max_reauthentication_window_secs: 300,
        },
        at(250),
    )
    .unwrap();
    c.stores
        .bundle
        .mutate_account_lock_for_test(candidate.account_id(), |lock, email| {
            lock.lock_account(
                operation,
                AccountLockId::new(),
                AccountLockReason::Precautionary,
                AccountLockAuthority::TrustedDevice(lock_grant),
                &AccountLockSnapshot {
                    account_id: candidate.account_id(),
                    account_state: AccountState::Active,
                    device_id: Some(candidate.device_id()),
                    device_trust: DeviceTrustState::TrustedPrimary,
                    restriction: AccountRestriction::None,
                    current_email_identity: email.current_email_identity(),
                    current_recovery_key_version: 1,
                    defensive_passkey_state: AccountLockPasskeyState::Active,
                },
                at(250),
            )
            .unwrap();
            assert!(matches!(
                lock.restriction(None),
                AccountRestriction::Locked { .. }
            ));
        });
    let before = join4_state!(c, j);
    assert_eq!(j.confirm(&c, 1, 590, Some(&grant)), Err("invite.invalid"));
    assert_eq!(join4_state!(c, j), before);
    c.stores
        .bundle
        .inspect_account_lock_for_test(candidate.account_id(), |lock| {
            assert!(matches!(
                lock.restriction(None),
                AccountRestriction::Locked { .. }
            ));
        });
}

#[test]
fn join4_full_audit_failure_preserves_exact_state_and_reuses_grant() {
    let c = Case::with_audit_capacity(1);
    let j = c.pending();
    let grant = c
        .grant(
            j.op.as_uuid(),
            j.action(&c),
            binding(9, 1, 1),
            AccountRestriction::None,
        )
        .unwrap();
    let before = join4_state!(c, j);
    assert_eq!(before.5.len(), 1);
    assert_eq!(j.confirm(&c, 1, 590, Some(&grant)), Err("invite.invalid"));
    assert_eq!(join4_state!(c, j), before);
    // Existing fixture restores a healthy audit genesis; exact same grant
    // and intent subsequently succeeds, proving denial was not poison/burn.
    c.stores
        .dev
        .replace_space_audit_log_for_test(c.space, at(0), None);
    assert_eq!(
        j.confirm(&c, 1, 590, Some(&grant)),
        Ok((CompleteJoinOutcome::Joined, 2))
    );
    assert_eq!(c.stores.dev.grant_ledger_for_test().len().unwrap(), 1);
}

#[test]
fn join4_ledger_fence_exhaustion_preserves_exact_state_and_reuses_grant() {
    let c = Case::new();
    let j = c.pending();
    let grant = c
        .grant(
            j.op.as_uuid(),
            j.action(&c),
            binding(9, 1, 1),
            AccountRestriction::None,
        )
        .unwrap();
    let fence = c
        .stores
        .dev
        .inspect_account_ledger_for_test(j.member)
        .unwrap()
        .0;
    c.stores.dev.set_ledger_fence_for_test(j.member, u64::MAX);
    let before = join4_state!(c, j);
    assert_eq!(before.2.0, u64::MAX);
    assert_eq!(j.confirm(&c, 1, 590, Some(&grant)), Err("invite.invalid"));
    assert_eq!(join4_state!(c, j), before);
    c.stores.dev.set_ledger_fence_for_test(j.member, fence);
    assert_eq!(
        j.confirm(&c, 1, 590, Some(&grant)),
        Ok((CompleteJoinOutcome::Joined, 2))
    );
    assert_eq!(c.stores.dev.grant_ledger_for_test().len().unwrap(), 1);
}

// Test harness only. The transition closure runs in the owning store's
// private test module, so no mutable authority accessor is introduced.
pub(crate) fn assert_join4_closed_candidate_denied(
    close: impl FnOnce(&DeviceRegistryBundleStore, &AuthenticatedScope),
) {
    let c = Case::new();
    let (j, candidate) = c.active();
    c.consume(&j, &candidate);
    let grant = c
        .grant(
            j.op.as_uuid(),
            j.action(&c),
            binding(9, 1, 1),
            AccountRestriction::None,
        )
        .unwrap();
    close(&c.stores.bundle, &candidate);
    let before = join4_state!(c, j);
    assert_eq!(j.confirm(&c, 1, 590, Some(&grant)), Err("invite.invalid"));
    assert_eq!(join4_state!(c, j), before);
}
