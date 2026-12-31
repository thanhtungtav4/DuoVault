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

    // Driver-level PG17 positional bind probe. Deliberately impossible as a
    // lifecycle head (all fields populated); SELECT only, no grant or write.
    // Each same-type SQL position exchange is equivalent to swapping those
    // two inputs to the actual bind() method. The baseline asserts the
    // independent field order, so an actual Rust bind swap also fails it.
    #[cfg(pg17_tests)]
    #[tokio::test]
    async fn v3_actual_pg_bind_all_same_type_pairs() {
        use sqlx::{Connection, PgConnection, Row};
        const TYPES: [&str; 23] = [
            "uuid", "text", "uuid", "text", "bigint", "uuid", "uuid", "text", "bigint", "bigint",
            "text", "text", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint", "bigint",
            "bigint", "bigint", "bigint", "bigint",
        ];
        fn probe() -> Projection {
            Projection {
                id: Some(Uuid::from_u128(0x11)),
                kind: Some("k-kind"),
                actor: Some(Uuid::from_u128(0x22)),
                outcome: Some("k-outcome"),
                policy: Some(105),
                transfer: Some(Uuid::from_u128(0x33)),
                member: Some(Uuid::from_u128(0x44)),
                delete_mode: Some("k-delete"),
                new_deadline: Some(109),
                expiry_deadline: Some(110),
                expiry_behavior: Some("k-expiry"),
                cloud: Some("k-cloud"),
                available: Some(113),
                required: Some(114),
                total: Some(115),
                used_after: Some(116),
                limit: Some(117),
                owned_before: Some(118),
                max_owned: Some(119),
                within_owned: Some(120),
                within_max: Some(121),
                within_used: Some(122),
                within_limit: Some(123),
            }
        }
        async fn query(conn: &mut PgConnection, order: &[usize; 23]) -> Vec<String> {
            let sql = format!(
                "SELECT {}",
                order
                    .iter()
                    .map(|&i| format!("(${0}::{1})::text", i + 1, TYPES[i]))
                    .collect::<Vec<_>>()
                    .join(",")
            );
            let row = probe()
                .bind(sqlx::query(&sql))
                .fetch_one(conn)
                .await
                .unwrap();
            (0..23)
                .map(|i| row.try_get::<String, _>(i).unwrap())
                .collect()
        }
        let expected = [
            "00000000-0000-0000-0000-000000000011",
            "k-kind",
            "00000000-0000-0000-0000-000000000022",
            "k-outcome",
            "105",
            "00000000-0000-0000-0000-000000000033",
            "00000000-0000-0000-0000-000000000044",
            "k-delete",
            "109",
            "110",
            "k-expiry",
            "k-cloud",
            "113",
            "114",
            "115",
            "116",
            "117",
            "118",
            "119",
            "120",
            "121",
            "122",
            "123",
        ]
        .map(str::to_owned);
        assert_eq!(expected.iter().collect::<BTreeSet<_>>().len(), 23);
        let url = std::env::var("DUETVAULT_TEST_PG17_APP_URL")
            .expect("isolated PG17 fixture is required");
        let mut conn = PgConnection::connect(&url).await.unwrap();
        let identity = std::array::from_fn(|i| i);
        assert_eq!(query(&mut conn, &identity).await, expected);
        let mut pairs = 0;
        for (i, kind) in TYPES.iter().enumerate() {
            for (j, other) in TYPES.iter().enumerate().skip(i + 1) {
                if kind != other {
                    continue;
                }
                let mut order = identity;
                order.swap(i, j);
                let result = query(&mut conn, &order).await;
                let mut swapped = expected.clone();
                swapped.swap(i, j);
                assert_eq!(result, swapped);
                assert_ne!(result, expected, "same-type position swap survived {i}/{j}");
                pairs += 1;
            }
        }
        assert_eq!(pairs, 107);
        println!(
            "V3 PG actual bind 23 pairwise-distinct positions, {pairs} same-type swaps rejected by baseline"
        );
    }

    use duovault_domain::{
        ids::{AccountId, LifecycleOperationId, TransferId},
        invite::UnixSeconds,
        lease::PolicyVersion,
        quota::ByteCount,
    };

    // Exhaustive semantic tags, including each nested closed readiness/cloud/
    // expiry/delete-mode variant: adding a new enum arm breaks this oracle.
    fn param_tag(p: Params) -> &'static str {
        match p {
            Params::None => "none",
            Params::Transfer { .. } => "transfer",
            Params::Member { .. } => "member",
            Params::DeleteMode { mode } => match mode {
                DeleteMode::Immediate => "immediate",
                DeleteMode::Recovery24h => "recovery",
            },
            Params::Extend { .. } => "extend",
            Params::Expiry { behavior, .. } => match behavior {
                ExpiryBehavior::CeaseAccess => "cease",
                ExpiryBehavior::DeleteSpace => "delete-space",
            },
            Params::CloudPolicy { state } => match state {
                CloudPolicyState::Locked => "cloud-locked",
                CloudPolicyState::Restored => "cloud-restored",
                CloudPolicyState::Unknown => "cloud-unknown",
            },
            Params::BeginCopy { readiness } => match readiness {
                RecipientCloudReadiness::Ready { .. } => "ready",
                RecipientCloudReadiness::NotConnected => "not-connected",
                RecipientCloudReadiness::CapacityUnknown => "capacity-unknown",
                RecipientCloudReadiness::CapacityInsufficient => "insufficient",
                RecipientCloudReadiness::Unknown => "readiness-unknown",
            },
            Params::Commit { .. } => "commit",
            Params::WithinLimit { .. } => "within",
        }
    }

    // Hand-written independent fixture vocabulary, not Projection::from_last.
    fn expected_tags(kind: Kind) -> &'static [&'static str] {
        match kind {
            Kind::RequestDelete | Kind::CancelTransfer | Kind::SetSecurityLock => &["none"],
            Kind::Recover => &["none", "member"],
            Kind::RequestTransfer => &["transfer"],
            Kind::BeginTransferCopy => &["ready"],
            Kind::CommitTransfer => &["commit"],
            Kind::ObserveSpaceExpiry => &["cease", "delete-space"],
            Kind::ExtendSpace => &["extend"],
            Kind::SetCloudLock => &["cloud-locked"],
            Kind::ClearCloudLock => &["cloud-restored"],
            Kind::MemberJoined | Kind::MemberDeparted => &["member"],
            Kind::ChangeDeleteMode => &["immediate", "recovery"],
            Kind::BeginAccountClosureTransfer
            | Kind::CloseAccountDeleteSpace
            | Kind::ResolveOverLimit
            | Kind::ClearSecurityLock => &[],
        }
    }

    #[test]
    fn all_lifecycle_kind_parameter_and_outcome_pairs_are_closed() {
        let kinds = [
            Kind::RequestDelete,
            Kind::Recover,
            Kind::RequestTransfer,
            Kind::CancelTransfer,
            Kind::BeginTransferCopy,
            Kind::CommitTransfer,
            Kind::BeginAccountClosureTransfer,
            Kind::CloseAccountDeleteSpace,
            Kind::ObserveSpaceExpiry,
            Kind::ExtendSpace,
            Kind::ResolveOverLimit,
            Kind::SetSecurityLock,
            Kind::ClearSecurityLock,
            Kind::SetCloudLock,
            Kind::ClearCloudLock,
            Kind::MemberJoined,
            Kind::MemberDeparted,
            Kind::ChangeDeleteMode,
        ];
        let transfer = TransferId::new();
        let member = AccountId::new();
        let parameters = [
            Params::None,
            Params::Transfer {
                transfer_id: transfer,
            },
            Params::Member { member },
            Params::DeleteMode {
                mode: DeleteMode::Immediate,
            },
            Params::DeleteMode {
                mode: DeleteMode::Recovery24h,
            },
            Params::Extend {
                new_deadline: UnixSeconds::new(101),
            },
            Params::Expiry {
                deadline: UnixSeconds::new(102),
                behavior: ExpiryBehavior::CeaseAccess,
            },
            Params::Expiry {
                deadline: UnixSeconds::new(103),
                behavior: ExpiryBehavior::DeleteSpace,
            },
            Params::CloudPolicy {
                state: CloudPolicyState::Locked,
            },
            Params::CloudPolicy {
                state: CloudPolicyState::Restored,
            },
            Params::CloudPolicy {
                state: CloudPolicyState::Unknown,
            },
            Params::BeginCopy {
                readiness: RecipientCloudReadiness::Ready {
                    available: ByteCount::new(101),
                    required: ByteCount::new(41),
                },
            },
            Params::BeginCopy {
                readiness: RecipientCloudReadiness::NotConnected,
            },
            Params::BeginCopy {
                readiness: RecipientCloudReadiness::CapacityUnknown,
            },
            Params::BeginCopy {
                readiness: RecipientCloudReadiness::CapacityInsufficient,
            },
            Params::BeginCopy {
                readiness: RecipientCloudReadiness::Unknown,
            },
            Params::Commit {
                transfer_id: transfer,
                total: ByteCount::new(41),
                used_after: ByteCount::new(83),
                limit: ByteCount::new(1009),
                owned_spaces_before_transfer: 2,
                max_owned_spaces: 7,
            },
            Params::WithinLimit {
                owned_spaces: 2,
                max_owned_spaces: 7,
                used: ByteCount::new(83),
                limit: ByteCount::new(1009),
            },
        ];
        assert_eq!(
            kinds.iter().collect::<std::collections::HashSet<_>>().len(),
            18
        );
        assert_eq!(
            parameters
                .iter()
                .map(|p| param_tag(*p))
                .collect::<BTreeSet<_>>()
                .len(),
            18
        );
        let mut accepted = 0;
        for kind in kinds {
            for parameters in parameters {
                for outcome in [RecordedOutcome::Applied, RecordedOutcome::NoChange] {
                    let tag = param_tag(parameters);
                    let expected = expected_tags(kind).contains(&tag)
                        && (outcome == RecordedOutcome::Applied || kind == Kind::SetSecurityLock);
                    let result = Projection::from_last(Some(LastOperation {
                        id: LifecycleOperationId::new(),
                        kind,
                        actor: Some(member),
                        parameters,
                        outcome,
                        resulting_policy_version: PolicyVersion::new(9),
                    }));
                    assert_eq!(result.is_ok(), expected, "{kind:?}/{tag}/{outcome:?}");
                    if expected {
                        accepted += 1;
                    } else {
                        assert!(matches!(result, Err(StoreError::InvalidStoredState)));
                    }
                }
            }
        }
        assert_eq!(accepted, 18);
        println!(
            "T1 checked 648 pairs: {accepted} admitted, {} rejected",
            648 - accepted
        );
    }

    #[test]
    fn readiness_and_commit_project_every_value_and_clear_other_parameters() {
        let transfer = TransferId::new();
        let actor = AccountId::new();
        let id = LifecycleOperationId::new();
        let last = |kind, parameters| LastOperation {
            id,
            kind,
            actor: Some(actor),
            parameters,
            outcome: RecordedOutcome::Applied,
            resulting_policy_version: PolicyVersion::new(19),
        };
        let ready = Projection::from_last(Some(last(
            Kind::BeginTransferCopy,
            Params::BeginCopy {
                readiness: RecipientCloudReadiness::Ready {
                    available: ByteCount::new(701),
                    required: ByteCount::new(103),
                },
            },
        )))
        .unwrap();
        assert_eq!(ready.id, Some(id.as_uuid()));
        assert_eq!(ready.kind, Some("begin_transfer_copy"));
        assert_eq!(ready.actor, Some(actor.as_uuid()));
        assert_eq!(ready.outcome, Some("applied"));
        assert_eq!(ready.policy, Some(19));
        assert_eq!(ready.available, Some(701));
        assert_eq!(ready.required, Some(103));
        assert!(ready.transfer.is_none());
        assert!(ready.member.is_none());
        assert!(ready.delete_mode.is_none());
        assert!(ready.new_deadline.is_none());
        assert!(ready.expiry_deadline.is_none());
        assert!(ready.expiry_behavior.is_none());
        assert!(ready.cloud.is_none());
        assert_eq!(
            [
                ready.total,
                ready.used_after,
                ready.limit,
                ready.owned_before,
                ready.max_owned,
                ready.within_owned,
                ready.within_max,
                ready.within_used,
                ready.within_limit
            ],
            [None; 9]
        );
        let committed = Projection::from_last(Some(last(
            Kind::CommitTransfer,
            Params::Commit {
                transfer_id: transfer,
                total: ByteCount::new(103),
                used_after: ByteCount::new(307),
                limit: ByteCount::new(1009),
                owned_spaces_before_transfer: 2,
                max_owned_spaces: 7,
            },
        )))
        .unwrap();
        assert_eq!(committed.id, Some(id.as_uuid()));
        assert_eq!(committed.kind, Some("commit_transfer"));
        assert_eq!(committed.actor, Some(actor.as_uuid()));
        assert_eq!(committed.outcome, Some("applied"));
        assert_eq!(committed.policy, Some(19));
        assert_eq!(committed.transfer, Some(transfer.as_uuid()));
        assert_eq!(committed.total, Some(103));
        assert_eq!(committed.used_after, Some(307));
        assert_eq!(committed.limit, Some(1009));
        assert_eq!(committed.owned_before, Some(2));
        assert_eq!(committed.max_owned, Some(7));
        assert!(committed.member.is_none());
        assert!(committed.delete_mode.is_none());
        assert!(committed.new_deadline.is_none());
        assert!(committed.expiry_deadline.is_none());
        assert!(committed.expiry_behavior.is_none());
        assert!(committed.cloud.is_none());
        assert_eq!(
            [
                committed.available,
                committed.required,
                committed.within_owned,
                committed.within_max,
                committed.within_used,
                committed.within_limit
            ],
            [None; 6]
        );
        // All unrestricted numeric values must still fit SQL BIGINT.
        for i in 0..3 {
            let mut bytes = [103, 307, 1009];
            bytes[i] = u64::MAX;
            let p = Params::Commit {
                transfer_id: transfer,
                total: ByteCount::new(bytes[0]),
                used_after: ByteCount::new(bytes[1]),
                limit: ByteCount::new(bytes[2]),
                owned_spaces_before_transfer: 2,
                max_owned_spaces: 7,
            };
            assert!(Projection::from_last(Some(last(Kind::CommitTransfer, p))).is_err());
        }
        for i in 0..2 {
            let mut bytes = [701, 103];
            bytes[i] = u64::MAX;
            let p = Params::BeginCopy {
                readiness: RecipientCloudReadiness::Ready {
                    available: ByteCount::new(bytes[0]),
                    required: ByteCount::new(bytes[1]),
                },
            };
            assert!(Projection::from_last(Some(last(Kind::BeginTransferCopy, p))).is_err());
        }
    }
}
