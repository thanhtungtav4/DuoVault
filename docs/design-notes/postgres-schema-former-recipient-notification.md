# PostgreSQL schema: former-recipient and pending notification kinds (slice 0027)

Status: DRAFT. Migration `0027_former_recipient_notification.sql` is
written but NOT APPLIED anywhere and NOT PARSER-VERIFIED: no real
PostgreSQL 17 apply ran in this slice. This note is not gate
evidence, raises no acceptance criterion and locks no cryptography.
Fake data only.

## Problem

Two persistence gaps against the domain
(`backend/domain/src/notification_delivery.rs`,
`backend/domain/src/lifecycle.rs`):

1. `PendingBegun` / `PendingCancelled` deliveries have no schema
   shape: the closed sets know neither the `pending_device` source
   nor the two pending variant kinds, and `cancelled_by` (candidate
   or primary) has no column.
2. H4: the lifecycle branch of `ck_notification_deliveries_kind_matrix`
   still admits every recipient class for every subkind, so a
   `former_member` delivery — which the domain never constructs —
   persists. The domain matrix is: `owner` / `member` for all 27
   subkinds, `former_owner` for exactly
   `transfer_committed`, `source_deletion_confirmed`,
   `source_deletion_failed`, `former_owner_email` for exactly 9
   subkinds (`account_closed_deleting_space`,
   `account_closure_transfer_started`, `transfer_copy_started`,
   `transfer_committed`, `transfer_timed_out`,
   `source_deletion_confirmed`, `source_deletion_failed`,
   `provider_deletion_failed`, `space_deleted`), and `former_member`
   for none. Persistence lagged the domain; this slice closes it.

Two subject-push exclusions also lagged: the domain forbids pushing
the subject device for `enrolled` / `revoked`, and forbids pushing
either the from or the to device for `primary_transferred`.

## Shape

The eighth append-after-grants slice and third ALTER slice, on the
0025/0026 pattern, with one target table:
`app.notification_deliveries`.

Preflight is fail-closed and exact: session/role/membership and
search path; 27 `duetvault_state.schema_migrations` rows including
0027 itself; the pre-state catalog of the one target table pinned by
definition hashes (constraints, indexes, user triggers, internal
referential triggers, columns) derived from the 0014 + 0025
migration text, so a drifted check definition, FK delete action,
index option, trigger timing, column collation or column ACL fails
closed; `md5(prosrc)` of `guard_notification_deliveries` (0025 body),
`validate_notification_delivery` and
`guard_notification_delivery_undeleted_refs` (0014 bodies), plus the
shared `guard_fail` pin; exact `relacl` / `nspacl` / `proacl`; no
`pg_rewrite` rule on the target; and the exact owner
`pg_default_acl` rows for schema `app`, so no auto-grant lands on
the altered table. A pre-existing `kind_pending_cancelled_by`
column fails the column pin, so the slice cannot apply twice over a
hand-added axis.

One new column, `kind_pending_cancelled_by text`, nullable, no
default, no backfill. Three constraints are replaced under the
`_0027 NOT VALID` → drop original → `VALIDATE` → rename protocol:
`ck_notification_deliveries_closed_sets` (adds source
`pending_device`, variants `pending_begun` / `pending_cancelled`;
keeps the `former_member` recipient literal),
`ck_notification_deliveries_kind_matrix` (pending branch, H4,
subject-push exclusions) and
`ck_notification_deliveries_kind_values` (the canceller axis:
present exactly when `variant_kind = 'pending_cancelled'`, values
`candidate` / `primary`, the whole check wrapped `IS TRUE` as
the kind matrix is: the canceller disjunction alone evaluates
to null for `pending_cancelled` with a null canceller and for
a null variant carrying a canceller, and a bare CHECK admits a
null result, so without the wrap both shapes would persist and
the dedupe key would carry a third, unattributed canceller row
beside candidate and primary). The `state`, `operation` and
`feasible_generation` constraints are untouched. The dedupe unique
index is dropped and recreated `NULLS NOT DISTINCT` with
`kind_pending_cancelled_by` added, so a candidate-cancelled and a
primary-cancelled delivery for the same pending id are distinct
rows, as the domain treats them.

The pending branch: `source_operation_id` carries the pending id,
`kind_subject_device_id` carries the candidate, `notify_target` /
`subkind` / `closure_outcome`, the from/to/primary/to-identity axes
and the four 0025 payload columns are NULL, the context account is
the recipient account, the recipient is `push_device` or
`email_identity`, and `recipient_device_id IS DISTINCT FROM
kind_subject_device_id` — the candidate device is never pushed its
own pending notice, while email to the account stays admissible.

H4 is tightened with no grandfathering: validation of the replaced
matrix fails the whole migration if a pre-existing row sits outside
the domain matrix (for example a stored `former_member` lifecycle
delivery). That is deliberate — such a row could never have been
constructed by the domain, and silently keeping it would keep the
gap. The operator remedy is to investigate and remove or correct
the row before re-running; the migration does not rewrite rows.

The guard is `CREATE OR REPLACE` of the 0025 body plus one genesis
invariant, `kind_pending_cancelled_by` immutable after insert, and
`REVOKE ALL ... FROM PUBLIC` re-asserted. Eligibility derivation is
unchanged: the guard's `former_member` eligibility arm stays
verbatim from 0025 but is unreachable, because the tightened matrix
admits no `former_member` row for it to judge. No new table,
function, trigger or grant; the worker role gains nothing.

## Residual

- No real PostgreSQL 17 apply ran in this slice. The pre-state
  definition hashes are derived from the 0014 + 0025 text on the
  deparse conventions proven by the 0025/0026 plants, but only a
  real apply confirms the deparse byte-for-byte; the disposable
  PG17 fixture now covers the chain to 0027 with 18 preflight
  plants for this slice plus, after the clean apply, real-row
  canceller plants in one rolled-back transaction (the two
  accepted counterparts and the two null-axis rows rejected by
  `kind_values` by name), ready for that run.
- Pending audit kinds are out of scope and wait on a separate
  domain decision; this slice adds no audit kind.
- `SendFormerMemberNotice` still has no consumer; fan-out,
  endpoint, recipient pinning at claim time and send-time
  eligibility remain caller-side and unbuilt.
- No gate is ticked, no acceptance criterion raised, no
  cryptography locked by this slice.
