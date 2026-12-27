# Notification claim expiry (0037)

Status: DRAFT, approved implementation direction, disposable fake-data verification only.
No new worker service, real provider, production delivery, gate or AC claim.

The claim lease is half-open: the current claim may record an outcome only
before its expiry; at the expiry instant it may be reclaimed or observed
under the existing retry/age/attempt rules. A rejected operation does not
consume an operation ID, increment generation, emit effects or mutate the
row. An exact retry of an already committed operation is still an
idempotent acknowledgement, not another provider send.

Migration 0037 replaces the exact guard from 0027 after checking old
function body, owner, safe search path, execution ACL and enabled row
trigger. No grant, table shape or historical row rewrite. Both the
operation instant and actual database clock must be on the correct side
of the expiry for an update: a future-dated reclaim or backdated outcome
cannot escape the lease. The domain takes a trusted server time; any
future worker adapter must sample database time under the row fence
rather than rely on a client clock or cached time. Historical committed
outcomes are not reinterpreted or revoked.

Suppressing a claimed row consumes the attempt and prevents later
delivery transitions from that claim. It is **not** proof that an email
or push already in flight was cancelled, recalled, delivered or read.
Late provider responses can be indeterminate; retry can duplicate a
send, so the eventual worker must use approved provider idempotency
mechanisms where available. No generic dispatch or provider implementation
is introduced by this slice.

Verification: exact before/at/after expiry domain cases, unchanged
rejections, exact retries, rehydrate of a reclaimed-at-boundary record,
and disposable PostgreSQL app/worker transitions including attempts to
backdate outcome and future-date reclaim. Test data and all execution
stay in the disposable runner. This is not external audit evidence.
