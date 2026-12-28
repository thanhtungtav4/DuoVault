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
