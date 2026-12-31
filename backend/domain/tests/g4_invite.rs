//! Two callers share a single aggregate. The mutex models the transaction boundary.
#![allow(clippy::unwrap_used)]
use duovault_domain::{
    ids::{AccountId, InviteId, JoinAttemptId, SpaceId},
    invite::{
        ConsumeOutcome, Invite, InviteDeadlineMode, InviteError, InviteState, JoinEligibility,
        JoinOutcome, SpaceJoinContext, UnixSeconds,
    },
    status::SpaceStatus,
};
use std::sync::{Barrier, Mutex};

#[test]
fn g4_one_invite_two_contenders_and_expiry() {
    let context = SpaceJoinContext {
        status: SpaceStatus::DraftOrInvited,
        participant_count: 1,
    };
    for offset in [-1, 0, 1] {
        let now = UnixSeconds::new(72 * 3600 + offset);
        let invite = Mutex::new(
            Invite::issue(
                InviteId::new(),
                SpaceId::new(),
                AccountId::new(),
                UnixSeconds::new(0),
                InviteDeadlineMode::FromJoin,
                context,
            )
            .unwrap(),
        );
        let start = Barrier::new(2);
        let mut results = std::thread::scope(|scope| {
            let workers = [0, 1].map(|_| {
                scope.spawn(|| {
                    let who = AccountId::new();
                    let attempt = JoinAttemptId::new();
                    start.wait();
                    let outcome = invite.lock().unwrap().consume(
                        who,
                        attempt,
                        JoinEligibility::Eligible,
                        context,
                        now,
                    );
                    (who, attempt, outcome)
                })
            });
            workers.map(|worker| worker.join().unwrap())
        });
        let mut current = invite.into_inner().unwrap();
        if offset >= 0 {
            for (_, _, result) in results {
                assert_eq!(result, Err(InviteError::Expired));
            }
            assert_eq!(current.consumed_at(), None);
            assert_eq!(current.state_at(now), InviteState::Expired);
            continue;
        }
        results.sort_by_key(|r| r.2.is_err());
        let [(by, attempt, first), (_, _, second)] = results;
        assert_eq!(first, Ok(ConsumeOutcome::Consumed));
        assert_eq!(second, Err(InviteError::AlreadyUsed));
        let pending = InviteState::Consumed {
            by,
            attempt,
            outcome: JoinOutcome::Pending,
        };
        assert_eq!(current.state_at(now), pending);
        assert_eq!(
            current.consume(by, attempt, JoinEligibility::Eligible, context, now),
            Ok(ConsumeOutcome::Retry {
                outcome: JoinOutcome::Pending
            })
        );
        assert_eq!(current.state_at(now), pending);
        assert_eq!(current.consumed_at(), Some(now));
    }
}
