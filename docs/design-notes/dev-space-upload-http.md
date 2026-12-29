# Work 6 draft: fixture upload, broker and object registration

**Local fixture evidence only; no AC/gate or production claim.** Stacked
on local Work 5, pending cross-review and coordinated PR. ADR-0016 is Ember's proposal, unratified by Smith.

## Implemented foundation

- Migration 0051 adds immutable object ID registry and upload operation target
  refs, plus fixture-only write-part ticket rows. Ready pin measured on
  PostgreSQL 17.12. Existing 0009 upload and 0006 quota guards remain intact.
  New registry rows bind exact storage route, immutable upload size/kind/hash,
  epoch, policy, membership, manifest and Space state generation. An object
  can only be committed following full upload/manifest CAS; deletion claim
  cannot touch a committed object. Purged IDs remain tombstones.
- App fixture uses real domain reserve/admission and Space operation receipt,
  app owner quota reservation under lock, member contribution subcap, and
  durable registry rows in the same commit, before any provider bytes. Exact
  reserve replay checks opaque intent and durable ref; changed parameters fail.
- Write tickets are one-use per part, with bound actor/session/device/Space/
  object/byte range/hash and DB deadline <=90 seconds. PostgreSQL counts
  4/20/60 including existing signed-ticket rows. Malformed digest/length or
  wrong actor cannot consume; in-flight remains outstanding until terminal or
  deadline; full object completion requires every contiguous declared part to
  finish and exact expected provider ciphertext digest/size. Separate
  fixture ledger must be unified with Work7 shared ticket state before
  ordinary product use; real PoP/challenges/audience still unimplemented.
- Broker guard now allows Write/Overwrite only on server-verified durable
  ReservedNew object with exact Space/cloud connection. Unregistered and
  committed IDs are not writable; OrphanPendingDelete allows only
  background delete-only. No broker/provider database credential.
- Dev-only Cargo feature + APP_ENV=dev + explicit opt-in fake provider.
  Compose upload overlay has provider-only internal network and no exposed
  host ports. Fixed provider host, typed UUID paths, ephemeral distinct fake
  write/delete tokens, bounded HTTP. Provider does not read object bytes back,
  does not accept paths/names; verifies complete multipart size/hash and exact
  contiguous parts; immutable complete part/object, permanent tombstones,
  delete and re-check absence. Fake store is in-memory and bounded (max
  64 MiB per object, 128 MiB total, 1000 IDs); app metadata admission tests
  exercise 5 GiB limits without materializing multi-GiB files.

## Local checkpoint evidence, not completion

- PostgreSQL 17.12 disposable 51 migrations, exact pin currently
  9ecab0ac28a06c182e9d016513f8ece3479c603265208acac98f7cdd572ece80.
  Thirteen native focused tests include real quota/manifest CAS with actual lock
  wait in both orders, member and device revoke/commit both orders,
  logout denial, partial purge holds quota and exact purge release once,
  permanent ID nonreuse; expiry clock is deliberately planted only in
  the test with all normal triggers enabled again before application use.
  4/device+Space and 20/account were reached using independently guarded
  existing signed read rows plus fixture writes, and 60 finished writes
  still count within the rolling minute. The 21st combined issue is
  refused by the fixture write path. The DB owns the post-lock ticket
  clock (real second-rollover test), with exact deadline and no backdating.
  Bounded registry-only scan covers 16 + 1 scoped orphan candidates, repeated
  until empty and preserving a committed ID. Reverse shared-ticket enforcement
  is reserved for Work7; no production signed write path is enabled.
- Actual three-listener loopback TCP journey against migrated PG17:
  client → test app reserve/issue → broker consume over app-internal HTTP
  → fake provider exact multipart PUT and finalize+metadata → app finish,
  commit full CAS and durable audit/operation receipt. Two reserved uploads;
  winning publication remains committed and used, stale one cannot commit
  and is found by a bounded Space-scoped worker scan, provider
  delete+independent absence observed, closed with quota released; next
  sweep is empty. Wrong body, replay, unauthorized request/cleanup,
  committed deletion attempt and exact cleanup retry are checked. Distinct
  synthetic client, app/broker internal, cleanup, provider write/delete
  tokens; broker has no database credential or SQLx link.
- The broker uses the exact ReservedNew/OrphanPendingDelete allowlist and
  consumes one key-use permit into a fake in-memory counter before each
  provider operation (7 in the TCP journey). This is not durable production
  material audit. The provider unit TCP also verifies no overwrite or
  reused ID including after purge for its bounded process lifetime.
- Residual: real PoP/nonce/audience, one shared ledger in Work7, OAuth,
  actual provider credentials/streaming and late-write bounds, provider
  durable recovery/reconciliation, ownership-transfer cleanup, actual
  notification outbox emission, production key-use audit. The fixture
  supports connected cloud only, not degraded/migration/real provider.
  Product upload overlay is opt-in fake provider configuration with an
  internal-only network. Separate standalone `tools/db/run_upload_provider_compose.py`
  builds the dev image and starts only the disposable provider, publishes
  a random 127.0.0.1 port on a standalone Docker Desktop bridge, then runs
  the test app/broker listeners on the host against the Docker provider
  and a fresh Docker PG17 cluster. It does not start the product stack.
  The TCP verifier exists only in tests; ordinary executable has no such
  proof parser or route.
- Actual offline cached Docker image build passed with Rust +1.90.0.
  Standalone Compose fake provider healthy (local image ID
  `sha256:f8a819badac6d7ab2fd65cf4e8a6d15199e775a5ca1d64f48294848268bba503`);
  native uploads 13/13 + actual host TCP app/broker → Compose provider
  1/1 against disposable Docker PG17. The unique project container/network
  were removed in finally. Same image refuses enabled fake provider mode
  in both staging and production. Normal Compose has no fake provider,
  neither provider nor broker has a DB network or credential.
- After integrating Work5 and fixing the second-boundary race, exact
  local guard on final code passed **83 PostgreSQL + 14 app + 4 seed
  = 101/101** identities once, zero failed/ignored (real OTP expiry
  311.34s). Ordinary workspace 4,125 pass / 0 failure / 62 explicitly
  ignored without PG17, full locked metadata, docs58, guard9, ordinary
  and PG17/explicit-feature clippy, broker19 unit +6 doctests.
- Repository default Docker PostgreSQL 17 migration/upgrade/reconnect
  suite passed: 51 exact ledger, zero pending on reconnect, historical
  0045–0051 rows unchanged, 82 tables, 122 functions, 215 indexes and
  160 user triggers, exact app ACLs, executor tests and 11 role drift
  checks/clean rotation. Static text 6,664 checks + 2,867 mutation
  controls, migration runner 103/103; secret diff scan passed. CI
  execution is separate. No AC or gate is advanced.

## Ember draft race case coverage (not AC acceptance)

- 6.1/6.3/6.4: real member revoke vs commit and same-fence CAS both
  orders with observed PostgreSQL waiting locks; concurrent reserve does
  not exceed free quota. Existing committed object survives orphan scan.
- 6.2: stale fence rejects publication; actual epoch/DEK rotation,
  ciphertext re-encryption and promotion are not implemented here.
- 6.5: complete only exact contiguous parts/hash; partial multipart delete
  and verified absence in provider TCP unit; no same-ID reopen. No native
  process-kill/network interruption claim on this upload path.
- 6.6: actual 60/minute DB issuance bound and no duplicate object/commit.
  Injected provider 429/503 and measured retry/backoff are not proven;
  fake provider failures fail closed. No real provider policy claimed.
- 6.7: device revoke vs commit both orders; logout blocks consume, finish
  and publication, quota remains reserved. Account lock/closure races and
  actual byte cutoff belong to the subsequent account/stream work.
- 6.8: Locked via device revoke is exercised in both commit orders;
  scoped orphan sweep repeats to empty. Deleted/RecoveryHold lifecycle
  and legal retention remain Work8/9.
- 6.9/6.11: unrelated actor, exact immutable object binding, permanent
  registry tombstone, server-derived provider destination, exact
  manifest/quota retry. No provider path from request.
- 6.10: client metadata/GPS stripping and real ciphertext handling are
  outside this server fake-ciphertext fixture, and not claimed.
- 6.12: 24h historical deadline plant, fresh valid upload is not a
  purge candidate, committed ID excluded; claim/purge/close under
  canonical locks, retained quota until exact verify, 16+1 bounded scan
  rounds. No separate blocked worker-vs-commit deadline race in both
  orders is claimed beyond the stale/commit/revoke ordered tests above.

## Claude follow-up (local unmerged 0051 review correction)

The preceding checkpoint describes the original branch, not the current
schema. Current upload authority snapshots epoch, policy, membership and a
DB-owned `upload_state_version`. Only a pure manifest-head CAS preserves that
state counter; any other Space-head change advances it. The original manifest
snapshot is history, not upload expiry. Commit requires the caller's exact
`expected_manifest_version` and binds it into the operation fingerprint and
immutable commit witness. A losing CAS retains verified objects and reservation,
can refresh the expected manifest and retry without re-uploading, and is not an
orphan. Existing security/lifecycle, account/device/session, current owner and
storage authority checks still apply. Stale provider verification still must
satisfy the domain evidence window; no fabricated freshness or key proof.

Part reissue only follows an aborted or actually expired attempt, with exact
historical object/index/offset/length/digest and at most one nonaborted/finished
attempt. Aborted history still counts issuance; completed bundle counts only
one finished row per distinct part. Provider multipart retries acknowledge the
same bytes without capacity increment; completion re-acknowledges exact verified
multipart provenance and digest without rewriting bytes. Different material,
completed one-shot object and tombstoned IDs remain denied. Broker failure may
abort exactly its own matching in-flight attempt, never a finished attempt.

Cleanup rounds continue past individual failures and return aggregate counts
only. App-side scheduling backoff is bounded and durable, prioritizes candidates
never attempted, and cannot certify deletion or release quota. Both write and
signed ticket issuance queries limit historical scans to the previous 90 seconds
using the existing `(account_id,issued_at)` indexes; the original 60-second
rate ceiling is unchanged. User-initiated cancellation (`cancel_by_actor`) is
not exposed; reservation remains charged until deadline or a valid cleanup
transition. Real provider behavior and real PoP remain excluded.

Regression evidence: pre-fix PG17 manifest loser/orphan and exact aborted retry
both RED; provider real TCP 3 RED; real loopback sweep RED first failure stops
16-item batch. Corrected PG17 upload suite 16/16 incl exact DB 90-second deadline,
owner commit between member upload parts, both manifest and revocation commit
orders, 16+1 durable backoff, no quota duplication. Actual app/broker/provider
TCP journey passed independent failure between provider PUT and Finish and
between provider complete and Uploaded, followed by exact retry. Provider TCP
4/4 and sweep TCP 1/1 green. Schema51 catalog pin measured
`a34e525202a83a5d98aaa366d2e4d57079106e4cc933d295c75337339b2251cf`,
83 tables,124 functions,218 indexes,162 user triggers. No AC or gate raised.

Ember follow-up for this unmerged migration: the original 0049 migration
remains immutable. Its existing invitation transition guard is replaced in
0051 with the same exact vocabulary and validation, taking an exclusive Space
row on insertion and consume-to-pending, before the separate DB-clock/pending
check and unique-index wait. Real two independent direct SQL app-role
transactions reproduce the old consume-first race (both committed pending +
active) and now require one winner in each order; no disabled triggers. Exact
Space expiry test requires a persisted join timestamp at deadline−1, allows
bounded fresh-fixture rescheduling only after an observed missed real DB
second, and verifies fresh denial without mutation at/after deadline. No
clock override or acceptance by skipping the witness.

All three `pg17_tests` build scripts reject the fixture enablement environment
variable in release profile even if its value is empty. The standalone script
behavior matrix proves 21/21 cases, six old release/present cases red, no value
printed; ordinary release without the variable and debug test builds remain
unchanged. The fixture manifest refresh reads only the current authenticated
uploader's exact reserved object and its current security fence; it reveals the
current manifest version without updating state or refreshing verification.

A sweep 204 means no candidate is *due in this round*, not that all bytes
are erased: delayed failures may still hold quota until a later verified
round. The worker must schedule subsequent rounds; no refund is implied.

Frozen corrected branch verification (all fixtures synthetic): locked metadata,
format, warning-denied workspace/fixture/feature Clippy; ordinary 4,130 passed,
0 failed, 62 PG17 opt-ins ignored; dev broker 23 unit + 6 doctests. Exact PG17
receipt 91 native + 14 app + 4 seed = 109/109 listed once, 0 failed/ignored
(OTP expiry 310.28s, upload 16/16 126.61s, Space 17/17). Final static 6,670
checks / 2,873 mutations; docs 59, guard 9, migration runner 103, Docker PG17
51 exact ledger and zero reconnect pending, existing history preserved,
executor and 11 role drift controls/clean rotation. Current catalog exact
`a34e525202a83a5d98aaa366d2e4d57079106e4cc933d295c75337339b2251cf`.
The local Compose fake provider release image `sha256:242ed162fc635a0bf1bc9ed0ea2e6c52f0be753c605cdd043e2d2bee7f0f3a4f`
refuses enabled mode in staging and production (network disabled). Evidence
is local, subject to Ember/Smith review, no new AC/gate status.
Actual rebuilt Compose provider + TCP app/broker + disposable Docker PG17
also passed native upload 16/16 and HTTP 1/1; project container and network
were removed after the run. No remote image publication.

Final pre-publication authority review caught an independent-account check:
member account lock could leave its existing session live while manifest
refresh/prepare/mark had only checked registry trust, identity and session.
All these fixture app paths now require active account and no restriction
under the same account-head locks (matching write issue's SQL idle policy),
including exact uploaded receipt retry. Internal abort remains a bounded
terminal attempt failure, not a byte grant. Real PG17 regression old lock
RED, corrected lock/pending email/closed head with session demonstrably live,
and actual logout, deny refresh/prepare/mark for pending and uploaded
objects without changing Space, operation/audit, upload/object, quota rows.
No external data/provider; DB role remains the trusted internal fixture
boundary and any direct-SQL expansion of these actor predicates requires
separate review; no production API claim.
Final correction receipt: locked metadata, fmt, Clippy and ordinary/feature
workspace repeat GREEN (4,130 + 23 + 6, 0 failed, 62 PG opt-ins), exact PG17
92 native + 14 app + 4 seed = 110/110 once, zero failures/ignores; upload
17/17 (127.21s), rebuilt Compose native upload 17/17 (131.32s) and TCP
journey 1/1 (0.62s), disposable resources removed. Docs59, guard9, migration
103 repeated; migration0051 and static/runner scripts are byte-identical
to the full Docker/catalog/static proof above. No production authorization,
AC/gate or real provider claim.

Post-review Finish acknowledgement: an already-finished exact
`ticket + ciphertext digest + byte count` returns ACK under the existing
scope/session locks, without updating generation, timestamps or receipt.
Different digest/size remains denied. The broker retries only Finish once
before Abort; it does not re-consume the ticket or repeat provider writes.
Native PG17 regression was RED against the prior adapter and GREEN after
correction, including an independently hashed unchanged ticket row. The real
loopback app/broker/provider journey intentionally interrupts the HTTP body
*after* the actual PG Finish transaction commits; the retry ACKs the same row
without mutation. Five independent TCP broker cases cover normal, before/after
commit response failures and a twice-failed bounded attempt. The actual Cargo
custom profile inheriting release also rejects the fixture environment
variable even when empty (three build scripts, four scenarios each).
Migration 0051 is unchanged byte-for-byte. The Work5 squash tree was verified
identical before recording its ancestry, then `a2c0c16` was merged normally.
Work8's DB-enforced lifecycle-to-upload generation fence is an explicit
integration condition: all write-invalidating lifecycle transitions must
advance the Space upload state in the same transaction, including
request-transfer/cancel and lock/unlock; neither this PR nor this fixture
claims the future Work8 transition implementation or AC/gate promotion.
Final post-review full local verification: metadata locked, fmt and
warning-denied workspace/fixture/dev-upload Clippy; ordinary 4,146 passed,
0 failed, 62 explicit PG opt-ins; dev broker 28 unit + 6 doctests. Exact
native PG17 inventory 92 +14 +4 = 110/110 names once, zero failed/ignored
(OTP expiry 311.31s; upload 17/17 129.20s, TCP 1/1 0.46s). Docs60,
runner guard9, migration tests103, static 6670/2873 all passed; Docker
migration fresh/reconnect/historical/roles passed with exact schema51 and
catalog pin unchanged (83 tables/124 functions/218 indexes/162 triggers).
Rebuilt local-only fake provider image
`sha256:2f9e09004da80fc88aed00a1f78ef65d24ac9047b406ea702c1cc13a3dbf7bd1`:
actual Compose + disposable PG17 upload native17/17 131.10s and
app/broker TCP1/1 0.67s including post-commit response loss; disposable
container/network removed afterward.
