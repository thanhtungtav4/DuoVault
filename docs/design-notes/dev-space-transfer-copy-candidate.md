# Work8 nonempty ownership transfer candidate

**Local fixture design, no production or AC claim.** CTO12/domain wins: recipient can receive above limit, then Space Locked and seven-day remediation while retaining all bytes. Old owner removed (not demoted to member); epoch and policy fence advance. Option B approved: durable destination version registry + real scoped fake-provider copy and exact verification; never fabricate Complete.

## Staging and linearization

1. Owner requests voluntary transfer via existing waiting adapter and its own primary session/re-auth. Recipient uses a *different* verified primary re-auth grant bound to the exact transfer operation, current device/session and current epoch/policy. Source/target connections and source objects read independently by app after locking participant registries, quota heads (stable account order), lifecycle/Space, cloud and manifest. Source Space stays readable until copy begins. No source authorization inferred from destination identity.
2. Before native domain `begin_transfer_copy`, require connected source/destination, real synthetic provider capacity response bound to destination exact connection, a complete source manifest (all present committed ciphertext versions, no live reserved uploads/migration hold), and no pending source obligation. Use the domain readiness evidence only after the actual provider measurement and independently computed source byte total match. Begin creates a durable run and exact destination rows with NEW random object IDs (one per immutable source object; unique globally with no reuse) in same transaction as lifecycle copy/epoch-policy snapshot, journal and audit; bytes cannot be sent before commit. Begin freezes writes and preserves source data. The fixture capacity represents no production provider entitlement.
3. Broker/worker has no DB credentials. App's authenticated internal CopyClaim returns a typed plan only for reserved durable destination rows and current run/lifecycle/fences. Per-object claim/fence/deadline enforced with PG CAS; worker resolves again before every source READ range, destination write/part/complete or HEAD. Source and destination connection/object/owner pairs come from DB, not client path. Read ranges <=1MiB; write new object only; independent destination HEAD verifies length and digest equality. `Verified` records only the exact current claim and observed size/digest after actual provider verification. Lost response retries same destination/part IDs and checks provider HEAD, never allocates new target or overwrites. No publish from a partial copy.
4. Cancel before publish is an actual domain cancellation + durable run fence and destination-only cleanup. Copy claims stale immediately. Uncreated, partial and verified-but-unpublished destination IDs are all purge obligations. Independent deletion worker can claim only exact destination rows in cancelled run and must verify provider tombstone before complete. Fake provider permanently tombstones object ID even when no object exists, so late write cannot revive purged bytes. Original committed source rows remain immutable and cannot be purged by cancellation. Do not expose begin route without this cleanup path.
5. Ownership commit must bind recipient's fresh commit re-auth, actual verified copy coverage, exact copy fence, current destination, and recomputed entitlement/capacity axes. Use native `commit_transfer_with_invite` in a single transaction with system membership departure and quota from/to paired domain transfer, current cloud-storage owner/destination mapping, config/invite rebind, manifest object mapping and source-cleanup reservation. Compare all immutable source/dest pairs again. Update phase/publish and source deletion eligibility only in that transaction. Never mutate 0051 committed object rows; new active read/write/purge resolver uses published destination-version records. Source cleanup operation can delete only retired source object IDs from a published run, never destination bytes or currently active manifest. Source failure leaves pending obligation; it cannot roll ownership back after verified publication.

## API boundary (internal fixture only)

`Claim{worker}` -> CopyPlan or null; `Resolve{worker,claim,fence}` -> exact CopyPlan; `Verified{worker,claim,fence,size,digest}` -> null on CAS. CopyPlan has claim/fence/deadline, transfer ID, source and destination typed connection/object/owner UUIDs, expected size/digest. Provider-origin capacity is a separate verified fixture input, never a request's capacity assertion.

Separate PurgePlan is claim/fence/deadline, transfer, exact endpoint, kind cancelled_destination or retired_source; same claim/resolve/complete protocol. A cancelled destination is not a committed source. Source purge is unreachable until publication. There is no generic delete capability.

## Remaining composite and explicit gates

- 0051 registry immutable guard binds to reserved upload, storage connection, bundle bytes, epoch/policy and unique(upload_id,kind); a separate 0054 version registry is additive. Current Work7 read and Work8 cleanup use original owner/storage; published version resolver must replace this assumption without breaking source tombstones.
- 0006 quota `transfer_space_accounting` requires both independently rehydrated complete ledgers with exact counters/markers/last fingerprint, no source Reserved or MigrationHeld, conflict checks on destination item/upload/reserve-op IDs, paired transfer-out/in markers even empty, and Used reclassification without truncation. 0008 config owner rebind, 0007 membership system_ownership_transfer_committed, 0035 spaces owner/membership synchronization, invite slot ownership and 0013 observe_ownership_transfer Idle→Idle all commit together.
- Neither preparing a source snapshot nor a verified destination copy is evidence of ownership change, quota release, source absence, real DEK rotation, AC27 or AC15. Final tests require actual provider TCP copy, recipient re-auth boundaries, both commit orders for stale/cancel/revoke, copy worker kill restart, destination-only recovery and source-only post-publish purge, old tickets denied and current destination readable, overlimit seven-day data retained, strict roles and exact catalog.

## Measured intermediate fixture evidence

At interim schema 54 fingerprint `16c9bdde8970b639ef6f8c392df3a53834249e172116269394e054a30611d920`, disposable PG17.12 native transfer suite 4/4 passed (zero failing/ignored, 1.98s): waiting read authority before freeze, concurrent request/cancel, device revoke in both orders, and nonempty durable destination identity before copy. Wrong worker/fence/digest, direct app namespace insertion, and worker registry SELECT/INSERT were refused. During copy source purge was unavailable; after actual owner cancellation only destination identities could be purged, and the original committed registry was unchanged. This native verification used synthetic receipts from the fixture verifier, not provider TCP. Subsequent publication, quota, notice and storage changes require a fresh exact pin and rerun.

The fixture copies ciphertext unchanged, but ownership commit rotates epoch. The post-transfer read adapter must not promote old-epoch ciphertext to a current-epoch read ticket or silently serve from retired source. Old source issue and permit are denied for published/complete runs; current destination purge uses the exact durable destination mapping. A destination read requires actual audited epoch/key reconciliation; no claim that byte-copy equals DEK rotation. New writes during copy remain fenced. The current bounded fixture's deferred aggregate validation runs once per changed object, giving quadratic work with many objects; conservative guards retained, no scale claim. A proven equivalent once-per-run validation plus same-transaction immutable destination insertion would need separate authorization, mutation tests and benchmark before release.

### Publication cross-row guard (candidate, not release evidence)

The `copying -> published` run update now verifies the existing compound
transaction rather than trusting its operation identifiers alone. It requires
exact source-to-postcommit Space epoch, policy, state, membership and manifest
fences; the new storage destination and former owner; an actual system departure
with the paired lifecycle receipt and current empty member; owner-rebound
configuration and empty invite slot; adjacent lifecycle/storage ledger entries
with exact applied generations/timestamps; paired actual account quota transfer
heads and transfer in/out markers, exact recipient Used item count/bytes and no
former-owner Used rows; actual recipient-authored transfer audit and the exact
immediate overlimit audit only if the commit produced overlimit. Object-level
verification and the existing coverage constraints are unchanged. The ordinary
`published -> complete` path additionally requires actual successful source
cleanup ledger/audit facts and every retired source object verified purged; no
recipient quota release is performed by that path. This does not decide the
unresolved later source-cleanup receipt policy for a Deleted Space.

Mutation controls pin the exact normalized statements and deliberately alter
membership-to-causal-operation binding, config/invite rebind, lifecycle ledger
generation, paired quota operation, recipient byte equality, former owner Used
absence, overlimit audit adjacency and ordinary source-cleanup ledger kind.
Each must reject; a comment-only change remains accepted. Direct PostgreSQL
role/compound positive evidence must be rerun on the final catalog after the
upstream migration chain is merged and re-pinned. No gate/AC claim.
