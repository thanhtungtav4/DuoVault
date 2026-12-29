# Work 8: open policy decisions (local proposal, not implementation)

**Pending Smith/user decision.** No new AC/gate, no actual provider/keys.
The current fixture preserves fail-closed access, data and quota until an
existing verified transition applies. These proposals do not change the
implemented state machine.

## RecoveryHold/DeletePending 30-day audited escape

CTO decisions §§3/12 count the state toward owned quota/slots, permit a
24-hour recovery window, require a maximum 30-day state duration plus an
*audited escape*, and leave the precise 24-hour-to-30-day escape policy
open. Verified provider deletion remains the only evidence for terminal
purge. At the exact DB-time due instant (anchored to actual delete request,
not extended by worker restart or retry), recommend a durable idempotent
escalation receipt scoped to Space, exact lifecycle generation/request,
owner, phase, due/observed seconds and unresolved object/quota counts.
Neither the receipt nor elapsed time authorizes deletion, releases quota,
reopens recovery or restores rights. Continue bounded verified cleanup and
surface an explicit manual resolution/Smith review. The proposed default
also continues counting the owned slot until verified terminal, and does
not assert compliance with the maximum duration on a failed purge. If
Smith instead intends an audited owned-slot exception after 30 days, define
that exact transition/authority separately; bytes and quota must remain
charged while unverified. No automatic release is implemented here.

Controls for the chosen policy: DB half-open 30-day boundary; recovery
still closes at 24 hours; one escalation receipt on exact retry/restart;
worker death, prior lease/fence and wrong scope; failed provider deletion
never marks terminal or refunds quota; verified deletion can finish before
or after escalation without duplicate release. Use valid synthetic
historical clock evidence, no disabled production guards.

## Retired source cleanup when destination Space already Deleted

`backend/domain/src/space_audit_log.rs` (post-Deleted source proof open
policy) and `backend/domain/src/lifecycle.rs` (terminal phase source
confirmation) prohibit creating new Space lifecycle/audit IDs or appending
Space ledger/audit after Deleted. Yet independently verified retired
source deletion still needs its own obligation confirmation, former/current
recipient notification and immutable evidence. Current fixture normal
source cleanup works before terminal destination deletion, but terminal
ordering remains deliberately fail-closed, not falsely completed. Do not
block destination deletion to manufacture a Space journal entry.

Recommended: a new typed terminal-source-cleanup receipt identity and
notification source class (distinct from LifecycleOperationId), permanent
exact `(space, transfer)` binding, original from/to accounts, actual terminal
phase/generation/`deleted_at`, independently verified source tombstones,
object count and byte total, and exact confirmation time. In the same
transaction rehydrate the actual Deleted lifecycle, require its pending
retired-source transfer, call the domain confirmation, clear that obligation
and persist only the newly approved terminal receipt. No new Space ledger
or audit entry, no destination access, no quota release a second time.
Notification H4 eligibility remains its closed event/recipient binding;
actual queue/dispatch cannot be asserted without typed source/dedupe
witness. A mutually exclusive normal lifecycle operation versus terminal
receipt reference makes run closure verifiable. Alternative: reuse the
immutable TransferId only in a distinct typed notification source with
expressly approved collision/recipient contract (not a fabricated
LifecycleOperationId). Absent approval, keep pending/fail-closed and report
unresolved source obligation.

Tests after approval: source cleanup before terminal destination deletion
(normal exact ledger once), terminal first then final source tombstone
(terminal receipt exactly once, zero new Space ledger/audit), partial and
wrong-source/provider evidence denied, process death/restart/duplicate
confirmation, former/current recipient/identity binding, no double quota
release and no purge of destination version via retired-source claim.
