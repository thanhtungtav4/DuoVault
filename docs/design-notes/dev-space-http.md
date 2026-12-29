# Dev Space membership: PostgreSQL fixture integration

Work 5 follows the device/session association in migration 0047 (#111). Scope
is FR-04/FR-05/FR-06 and CTO-AUTH-01/CTO-SLOT-01: create, issue, consume,
confirm/reject, list and leave in local dev only. The normal executable remains
fail-closed until approved proof, key provisioning and provider boundaries
exist. Fixture tokens/digests are not production cryptographic choices.
No real provider, credentials, actual key distribution, AC or gate claim.

## Authority and transaction boundaries

- Verify separate device proof and live, same-account device association;
  never trust the provisional OTP UUID or elevate `otp_only`. Only primary
  creates/confirms/revokes. Current account restrictions, cloud state and
  device registry are read from PostgreSQL under locks, not request data.
- Registry heads for all involved accounts in UUID order (compatible with
  device revocation), operation/audit heads and quota heads in agreed order,
  then Space anchor and dependent aggregates. Re-read all identities,
  memberships and freshness after acquiring locks; stale proof fails.
- Create via `plan_production_space_creation`; atomic genesis includes
  lifecycle, configuration, membership, invite slot, cloud storage, audit,
  account and Space ledger records. No mock success with an incomplete bundle.
  Free account owned cap 1, joined cap 3; count live and pending reservations
  under account lock; no implicit upgrade or quota release.
- Separate durable rate-limit axes for creation, invite issue/generation and
  presentation. Reuse existing PG atomic hit storage and domain constants;
  fixture tags only, never raw IDs/secrets in logs. Presentation charges
  before resolving fixture proof; two axes atomic. Cancel is never rate-gated.
  Genuine exact create retry is read-only and bypasses admission.
- Invite slot references an active row only in SQL. Consumed pending/terminal
  rows remain durable; load the exact invite/attempt separately. Use the
  domain transitions and persist CAS with no second active/pending candidate.
  Consume reserves joined capacity, **not** membership, and burns the invite.
  Confirmation requires independently verified primary reauth and provision
  assertion; only fixture mimics it. Commit membership, lifecycle, invite
  outcome, audit, operation ledgers, quota and effects together. Leave/revoke
  must advance the fence/epoch, not pretend old ciphertext can be recalled.
- Expiry half-open at server time, no renewal of invite or pending deadline.
  CTO clarification (15:08 ICT): pending self-withdraw, expiry and owner
  rejection are distinct terminal reasons; release the joined slot atomically,
  expiry at the exact DB timestamp even before the cleaner runs. Confirm vs
  withdrawal/expiry has exactly one winning transition. No invite resurrection.
  Revoked device keeps membership, bumps fence/state version and sequence,
  locks affected Space pending actual trusted-device epoch/DEK rotation.
  Never assert rotation or unlock server-side. Normal (non-lost) revoke remains
  conservatively fail-closed pending Ember policy; no fake departure.

## Evidence to collect

Official disposable PG17 runner, fixture-only HTTP, two accounts with real
persisted sessions and trusted fixture proof, exact operation replay, concurrent
consumption and confirmation/rejection, expiry boundary, re-invite, capacity,
foreign account and stale device rejection; migration upgrade and catalog/ACL,
full workspace, clippy, fmt and secret scan. Test both commit orders with
observed locks (not just concurrent futures) where race is security critical.

## Verification boundary and security lock

The narrow PostgreSQL reader accepts the persisted open/locked fixture lifecycle
only; unsupported deletion, transfer, purge and historical target axes fail
closed. Migrations 0048–0050 remain append-only relative to reviewed 0047.
The independent 72-hour pending deadline starts at actual database consumption
rather than the invitation's issue time. SQL enforces the half-open clock at
the row write; the joined count excludes overdue pending rows even when no
terminalizer has run. Existing pre-decision in-memory tests now exercise
confirmation/rejection *before* this independent deadline, not unlimited lag.

The device-revocation transaction holds its account registry head before
enumerating all current owned/member spaces, locks those Space rows in UUID
order, and commits the security-lock bundle together with revocation,
session/relay effects, and account audit. The existing `SetSecurityLock`
lifecycle operation is distinct from departure. For the first security event,
the policy fence advances and a Space audit entry is appended; a subsequent
event in an already-locked Space records a separate lifecycle NoChange receipt
then performs the existing guarded external-policy-fence synchronization in the
same transaction. Every new event advances `spaces.generation` (current
fixture's state-version axis), `policy_version`, and the Space operation
ledger sequence. Exact device-operation retry adds none. Membership,
membership version, and epoch are preserved; the new DEK/epoch is NOT
claimed to have been created. Active Space leases are revoked and any still
unused invite is cancelled (or observed expired). A consumed pending attempt
cannot confirm while Locked; it may withdraw or expire under the distinct
terminal reasons, rather than forging an owner rejection. The present
fixture cannot clear the lock. Other lifecycle phases are intentionally not
handled by this adapter; Work 8 must extend that defensive path.

No signed feed, cache wipe delivery, notification dispatch for Space lock,
client re-encryption/purge, or signed manifest sequence/hash is demonstrated.
Work 6/7 must bind their upload/ticket and chunk permit to current
state generation, policy/epoch/membership/manifest fence and current actor,
and apply the H5 zero-new-byte rule to Locked. Work 8/9 must complete
notifications, defensive lifecycle phases and backup protection. The
ordinary fixture lease rows only demonstrate stored lease revocation, not a
real stream or byte bound (Ember 8.4 residual). No gate or AC is upgraded.

## Local evidence (2026-12-28)

- Real PostgreSQL 17.12 disposable loopback, all 50 migrations. Twelve native
  Space tests: both starter orders with observed PostgreSQL lock wait for
  cancel/consume, candidate confirm/withdraw, confirm/expiry at the database
  deadline, last free joined slot, device revoke/confirm, and member
  revoke/leave; exact replay and stale prior invite; expiry before cleanup;
  two independent device events on the same Space preserve membership/epoch,
  advance policy/state/receipt sequence, revoke both fake lease rows, and
  worker permissions deny mutation/read of restricted rows. Historical clock
  plants are test-only, with triggers enabled again before app operations.
- One actual loopback TCP journey against a single Axum fixture server and
  migrated PG17: two accounts plus unrelated account, create, issue, consume,
  confirm, scoped list, leave, re-invite, revoke, exact retry, and negative
  proof/foreign actor. Each response checked for `Cache-Control: no-store`.
  Only the test harness can install typed verified facts; the network request
  cannot choose them. Normal executable verifier always denies.
- Static SQL: 6,651 checks + 2,857 mutation controls; migration runner 103
  tests; docs AC checker unchanged (69 status rows) and 58 tool tests.
  No crypto or provider/network release claim.
- After integrating the exact native guard from #111, local ordinary Rust
  workspace 4,124 passed / 0 failures / 62 explicitly ignored without PG17.
  Full ordinary and fixture clippy with warnings denied, fmt, and full
  locked/offline Cargo metadata succeeded.
- On disposable real PostgreSQL 17.12 processes (not Docker CI), the same
  compiled Rust executables were listed and executed by the full native
  guard: **70 PostgreSQL + 13 app + 4 seed = 87/87**, exact listed names
  once, zero failures/ignores across selected shards. This includes Space
  12 native + 1 TCP; device 3 native + 2 HTTP; relay 5 native + 3 TCP;
  other OTP 12 and true expiry 1 (311.48 s); core 37; login 7; seed 4.
  Each Space/device/relay/OTP lane has a separate cluster because role and
  relay setup can affect other suites. Independent app selection against
  the test listing rejects a missing fixture module; guard unit tests 9/9.
  CI execution is separate; these are local synthetic fixture results.
- Repository default Docker PostgreSQL 17 migration/upgrade/reconnect suite
  passed with cached image: final 50/50 ledger, zero pending on reconnect,
  populated 0045–0050 history unchanged, executor checks and 11 role drift
  controls/clean migrated rotation. Historical pending-ID assertions track
  the exact remaining migration sequence rather than a stale final version.

## Follow-up review (local candidate; no policy promotion)

- Domain terminal join recording now receives the actual transaction time. It
  checks the same half-open pending expiry as `state_at`, rejecting Accepted,
  Rejected, or VerificationFailed at/after the deadline and clock rollback
  before consumption. Boundary-1 remains eligible; expiry observation remains
  an explicit distinct outcome. A regression on the previous signature
  reproduced acceptance after the virtual deadline.
- Pending end, confirmation, and departure first read the independently stored
  Space/invite/membership relationship without locking a caller-selected
  registry. An unrelated target is denied without waiting for its registry,
  even with valid fixture actor/proof. A current relationship or exact durable
  retry still proceeds through the canonical registry and locked state checks.
- **Proposal requiring policy decision:** if the device that consumed an invite
  is revoked while its pending join is still open, terminate only the pending
  attempt initiated by that exact device. Persist an immutable server-derived
  consuming device (and account/session binding as appropriate) at redemption,
  then serialize the revocation and terminal pending transition against owner
  confirmation. A revoked device must not be inferred from request or from
  another active device; consume-before-revoke and revoke-before-confirm need
  distinct tests and exact reservation-release behavior. This is a proposal,
  not enacted in this slice. Current consumed pending attempts can survive
  device revocation where the Space itself remains eligible; do not infer
  approval to cancel other pending attempts or broaden rights.
- Device revocation's cross-Space failure isolation (non-open phases, unknown
  adapter ledger family, exhausted Space ledger) is required in Work 8, not
  assumed proven here; do not represent successful revocation without durable
  session/device revocation and fail-closed Space authority.

Review regression evidence on local corrected ancestry:
- Previous exact source failed the new invitation deadline test; corrected
  test passes deadline−1, exact deadline and deadline+1, plus clock rollback.
- Three separate real PG17 old-source tests blocked on an unrelated registry
  (pending-end, confirm, depart): 0/3 passed. Corrected source: 3/3 in 0.91 s
  with the unrelated row still deliberately held. Existing valid races and
  exact retry controls remain green.
- Documentation attachment independently checked: old false, corrected true.
- Main squash tree equality proved: 40450cc and 64bf89e both tree
  5e2de268fa5e79b7f0c114d55f8cbdab82d6a1b4; local ancestry merge, no rebase.
  Exact final native guard 73 PostgreSQL +13 app +4 seed =90/90, zero
  failed/ignored; ordinary workspace 4125 passed, zero failed, 62 PG opt-in
  ignores. Locked metadata, fmt/clippy, Docs 58, guard 9, migration 103.
  No SQL or migration change from prior 50/50 catalog and upgrade evidence.

Ember follow-up: a consumed pending invite's separate 72-hour reservation
cannot extend the Space's absolute FromCreation deadline. Check independently
locked DB time after the durable exact-retry branch and before a new membership
transition. Actual PG17 test covers deadline−1 acceptance, exact deadline
denial with unchanged state/ledgers, exact acknowledgement after deadline,
and FromJoin unaffected. The old code reproduces late confirmation.
Residual fixture limitations: owner cancellation of an already expired
invitation is not exposed as a new successful cancellation; canonical
registry locks still precede some complete authority checks after relation
precheck; no general rate limiting outside the explicit fixture admission
rules. No production authorization or gate claim.
