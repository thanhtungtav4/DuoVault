# Local candidate: item, system membership and security revocation

This note records development-only, synthetic fixture evidence. It does not
promote an acceptance criterion, gate, production provider, or real device
proof. Device and sensitive-action proof is injected only in the test fixture.

## Item and membership boundaries

- Use the existing `ItemDeletion`, Space audit and Space operation-ledger
  aggregates; the app derives exact actor, item, account, device, session and
  immutable upload/object identity from locked rows. Owner action and own-item
  member authorization remain separate. Restore has its own typed test-only
  verification; it is not inferred from a generic deletion grant.
- Item state generation is included in each read binding and permit check.
  The existing read revocation ledger has no Item scope; a deleted/restored
  item's old generation denies both new issuance and old consumption, rather
  than claiming a broader Space lock or grace-period behavior.
- Item withdrawal on leave uses the real withdrawal effect before membership
  departure in the same transaction. Only the departing member's visible
  committed items are selected. No owner item is deleted and no partial set is
  silently accepted. The domain withdrawal choice is distinct from ordinary
  member delete permission.
- Provider deletion completion uses durable per-object verification jobs joined
  against committed registry rows; byte totals are server-derived. Partial or
  failed verification does not release quota. Terminal whole-Space deletion
  owns its corresponding quota release; item and Space paths do not both
  release the same allocation.
- Member-requested Space recovery and terminal deletion of a Space with a
  member record the real compound system-departure domain operation, using
  the actual locked member/device facts rather than impersonated proof. The
  causal lifecycle and membership operations have permanent exact-pair refs;
  historic replay reconstructs the original target from that ref. Membership,
  epoch/policy fencing, lease revocation and ledger/audit are atomic. Recovery
  is not evidence that a device rotated or re-encrypted DEK material.

## Device revoke independent of Space operation availability

The actual account device revoke and session change must not depend on a
historically unsupported or full Space ledger, or on an unrelated Space
phase allowing a domain security-lock action. Where supported the normal
real `set_security_lock` + audit + revoke behavior remains atomic. Where the
existing domain cannot record it, an append-only, same-transaction security
fence records the actual account/device operation and new Space policy fence,
not a fabricated `SecurityLockSet` or successful epoch rotation. SQL and app
fresh authority reject new content reads/leases, issued read permits, uploads,
write tickets, ordinary item mutation, new invites and transfer consideration
while the fence remains. Cleanup/cancel/verified deletion stays available.
No automatic fence clear or DEK rotation is claimed. Arbitrary SQL or storage
errors still abort the transaction; only validated domain-unavailable conditions
use this fallback.

## Real PostgreSQL 17 development evidence

- PostgreSQL 17.12 item isolated lane: 4/4; item role constraints, exact
  restore/replay, both blocked delete/read-issue orders, consume-before-delete
  zero egress, both blocked member-withdraw/upload-commit orders.
- PostgreSQL 17.12 compound system-departure lane: 3/3 at 0053 catalog pin;
  actual member-request recovery removes member, exact replay and stale
  old owner/member reads deny; terminal deletion with member uses app worker
  claim / synthetic verified receipt and exact release; recovery before the
  deadline vs expiry observed first. Deadline history was planted in an
  isolated admin transaction (deferred checks flushed and guard re-enabled),
  then the real worker observed current DB time; not a 24-hour wall-clock wait.
- PostgreSQL 17.12 security fallback lane: 3/3 at 0053 catalog pin; RecoveryHold,
  provider-delete-pending and Deleted phases, full valid Space operation
  ledger, unsupported valid history, both blocked orderings against issuance,
  forged app fallback and worker role denial. Normal Locked owner metadata
  behavior is not confused with ciphertext permission; fallback metadata
  leases are conservatively denied while list state reports locked.

Final combined Work8 migration/HTTP/CI evidence is tracked separately. These
are not claims of real provider, real PoP, production DEK rotation, G2, or AC.

## Transfer system departure and storage observation

The same compound departure adapter additionally recognizes the actual
`OwnershipTransferCommitted` system cause. It checks the current recipient's
primary account/device facts before the lifecycle action, and after the action
checks the Space and lifecycle both name that member as the new owner with
exact epoch/policy/membership generations. Its immutable operation pair is
separate from a user departure. The storage observer now has a separate
internal typed postcommit snapshot derived from the actual domain lifecycle:
Open without a member and Draft/Invited, or Locked(CloudQuotaOrPolicy) only
when the same CommitTransfer parameters created the current overlimit.
Ordinary cloud-migration authority is unchanged. Caller-declared statuses,
Active, SecurityLocked, expired, unknown and all other phases deny.

Local unit tests: real lifecycle commits (within quota, byte overlimit, owner
count overlimit) derive truthful statuses; a later security lock denies;
internal storage gate has a 16-case status/phase/evidence matrix, generic
snapshot rejection and exact retries. No real cloud or device proof.
