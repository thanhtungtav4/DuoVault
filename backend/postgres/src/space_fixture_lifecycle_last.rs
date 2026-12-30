//! One complete SQL projection of the fixture domain's last lifecycle
//! operation. Every operation replacement assigns ALL columns in the same
//! guarded UPDATE as the lifecycle state; omitted parameters become NULL,
//! never inherit an earlier operation's arguments. Observation-only writes
//! that preserve the domain last operation preserve its exact projection.
use crate::StoreError;
use duovault_domain::lifecycle::{
    CloudPolicyState, DeleteMode, ExpiryBehavior, LastOperation, LifecycleOperationKind as Kind,
    OperationParameters as Params, RecipientCloudReadiness, RecordedOutcome,
};
use sqlx::{Postgres, postgres::PgArguments, query::Query};
use uuid::Uuid;

const INVALID: StoreError = StoreError::InvalidStoredState;

// The order is the bind order below. The only SQL interpolated is this
// fixed set of identifiers and internally assigned positional numbers.
const COLUMNS: [&str; 23] = [
    "last_operation_id",
    "last_operation_kind",
    "last_operation_actor_account_id",
    "last_operation_outcome",
    "last_operation_resulting_policy_version",
    "last_param_transfer_id",
    "last_param_member_account_id",
    "last_param_delete_mode",
    "last_param_new_deadline",
    "last_param_expiry_deadline",
    "last_param_expiry_behavior",
    "last_param_cloud_policy_state",
    "last_param_readiness_available_bytes",
    "last_param_readiness_required_bytes",
    "last_param_commit_total_bytes",
    "last_param_commit_used_after_bytes",
    "last_param_commit_limit_bytes",
    "last_param_commit_owned_spaces_before",
    "last_param_commit_max_owned_spaces",
    "last_param_within_owned_spaces",
    "last_param_within_max_owned_spaces",
    "last_param_within_used_bytes",
    "last_param_within_limit_bytes",
];

// Test-fixture inventory only; exposed under pg17_tests so the native
// catalog contract test can detect a new or missing last-operation column.
#[must_use]
pub fn fixture_lifecycle_last_operation_columns() -> &'static [&'static str] {
    &COLUMNS
}

pub(crate) fn assignments(first: usize) -> String {
    COLUMNS
        .iter()
        .enumerate()
        .map(|(offset, column)| {
            let index = first + offset;
            if matches!(offset, 8 | 9) {
                format!("{column}=to_timestamp(${index})")
            } else {
                format!("{column}=${index}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Default)]
struct Projection {
    id: Option<Uuid>,
    kind: Option<&'static str>,
    actor: Option<Uuid>,
    outcome: Option<&'static str>,
    policy: Option<i64>,
    transfer: Option<Uuid>,
    member: Option<Uuid>,
    delete_mode: Option<&'static str>,
    new_deadline: Option<i64>,
    expiry_deadline: Option<i64>,
    expiry_behavior: Option<&'static str>,
    cloud: Option<&'static str>,
    available: Option<i64>,
    required: Option<i64>,
    total: Option<i64>,
    used_after: Option<i64>,
    limit: Option<i64>,
    owned_before: Option<i64>,
    max_owned: Option<i64>,
    // ResolveOverLimit is not exposed by this fixture. Keep its columns in
    // the assignment inventory and always clear them on supported writes.
    within_owned: Option<i64>,
    within_max: Option<i64>,
    within_used: Option<i64>,
    within_limit: Option<i64>,
}

fn i(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| INVALID)
}

impl Projection {
    fn from_last(last: Option<LastOperation>) -> Result<Self, StoreError> {
        let Some(last) = last else {
            return Ok(Self::default());
        };
        let mut p = Self {
            id: Some(last.id.as_uuid()),
            actor: last.actor.map(duovault_domain::ids::AccountId::as_uuid),
            policy: Some(i(last.resulting_policy_version.get())?),
            outcome: Some(match last.outcome {
                RecordedOutcome::Applied => "applied",
                RecordedOutcome::NoChange if last.kind == Kind::SetSecurityLock => "no_change",
                RecordedOutcome::NoChange => return Err(INVALID),
            }),
            ..Self::default()
        };
        p.kind = Some(match (last.kind, last.parameters) {
            (Kind::RequestDelete, Params::None) => "request_delete",
            // Recover's removed-member parameter is stored in the paired
            // immutable system-departure reference, NOT this legacy column.
            (Kind::Recover, Params::None | Params::Member { .. }) => "recover",
            (Kind::CancelTransfer, Params::None) => "cancel_transfer",
            (Kind::SetSecurityLock, Params::None) => "set_security_lock",
            (Kind::RequestTransfer, Params::Transfer { transfer_id }) => {
                p.transfer = Some(transfer_id.as_uuid());
                "request_transfer"
            }
            (Kind::MemberJoined | Kind::MemberDeparted, Params::Member { member }) => {
                p.member = Some(member.as_uuid());
                if last.kind == Kind::MemberJoined {
                    "member_joined"
                } else {
                    "member_departed"
                }
            }
            (Kind::ChangeDeleteMode, Params::DeleteMode { mode }) => {
                p.delete_mode = Some(match mode {
                    DeleteMode::Immediate => "immediate",
                    DeleteMode::Recovery24h => "recovery_24h",
                });
                "change_delete_mode"
            }
            (Kind::ExtendSpace, Params::Extend { new_deadline }) => {
                p.new_deadline = Some(new_deadline.get());
                "extend_space"
            }
            (Kind::ObserveSpaceExpiry, Params::Expiry { deadline, behavior }) => {
                p.expiry_deadline = Some(deadline.get());
                p.expiry_behavior = Some(match behavior {
                    ExpiryBehavior::CeaseAccess => "cease_access",
                    ExpiryBehavior::DeleteSpace => "delete_space",
                });
                "observe_space_expiry"
            }
            (
                Kind::SetCloudLock,
                Params::CloudPolicy {
                    state: CloudPolicyState::Locked,
                },
            ) => {
                p.cloud = Some("locked");
                "set_cloud_lock"
            }
            (
                Kind::ClearCloudLock,
                Params::CloudPolicy {
                    state: CloudPolicyState::Restored,
                },
            ) => {
                p.cloud = Some("restored");
                "clear_cloud_lock"
            }
            (
                Kind::BeginTransferCopy,
                Params::BeginCopy {
                    readiness:
                        RecipientCloudReadiness::Ready {
                            available,
                            required,
                        },
                },
            ) => {
                p.available = Some(i(available.get())?);
                p.required = Some(i(required.get())?);
                "begin_transfer_copy"
            }
            (
                Kind::CommitTransfer,
                Params::Commit {
                    transfer_id,
                    total,
                    used_after,
                    limit,
                    owned_spaces_before_transfer,
                    max_owned_spaces,
                },
            ) => {
                p.transfer = Some(transfer_id.as_uuid());
                p.total = Some(i(total.get())?);
                p.used_after = Some(i(used_after.get())?);
                p.limit = Some(i(limit.get())?);
                p.owned_before = Some(i64::from(owned_spaces_before_transfer));
                p.max_owned = Some(i64::from(max_owned_spaces));
                "commit_transfer"
            }
            // No new operations/authority: preserve the current fixture's
            // rehydration vocabulary; reject unsupported kind/parameter pairs.
            _ => return Err(INVALID),
        });
        Ok(p)
    }

    fn bind<'q>(self, q: Query<'q, Postgres, PgArguments>) -> Query<'q, Postgres, PgArguments> {
        q.bind(self.id)
            .bind(self.kind)
            .bind(self.actor)
            .bind(self.outcome)
            .bind(self.policy)
            .bind(self.transfer)
            .bind(self.member)
            .bind(self.delete_mode)
            .bind(self.new_deadline)
            .bind(self.expiry_deadline)
            .bind(self.expiry_behavior)
            .bind(self.cloud)
            .bind(self.available)
            .bind(self.required)
            .bind(self.total)
            .bind(self.used_after)
            .bind(self.limit)
            .bind(self.owned_before)
            .bind(self.max_owned)
            .bind(self.within_owned)
            .bind(self.within_max)
            .bind(self.within_used)
            .bind(self.within_limit)
    }
}

pub(crate) fn bind<'q>(
    query: Query<'q, Postgres, PgArguments>,
    last: Option<LastOperation>,
) -> Result<Query<'q, Postgres, PgArguments>, StoreError> {
    Ok(Projection::from_last(last)?.bind(query))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn projection_assignment_inventory_has_unique_column_and_bind_per_position() {
        let cols = fixture_lifecycle_last_operation_columns();
        assert_eq!(cols.len(), 23);
        assert_eq!(
            cols.iter().copied().collect::<BTreeSet<_>>().len(),
            cols.len()
        );
        let rendered = assignments(7);
        let fields: Vec<_> = rendered.split(',').collect();
        assert_eq!(fields.len(), cols.len());
        for (index, (set, column)) in fields.iter().zip(cols).enumerate() {
            let expected = if matches!(
                *column,
                "last_param_new_deadline" | "last_param_expiry_deadline"
            ) {
                format!("{column}=to_timestamp(${})", index + 7)
            } else {
                format!("{column}=${}", index + 7)
            };
            assert_eq!(*set, expected);
        }
    }
}
