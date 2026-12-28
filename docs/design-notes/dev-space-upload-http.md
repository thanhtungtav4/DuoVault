# Work 6 draft: fixture upload, broker and object registration

**Partial checkpoint only; no PR, no AC/gate or production claim.** Stacked
on local Work 5. ADR-0016 is Ember's proposal, unratified by Smith.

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
  c0f1cc4c8eacc062365d2116c099c065b2c7492e14ab2a0020205ed67f9c4130.
  Native focused tests include real quota/manifest CAS with actual lock
  wait in both orders, member and device revoke/commit both orders,
  logout denial, partial purge holds quota and exact purge release once,
  permanent ID nonreuse; expiry clock is deliberately planted only in
  the test with all normal triggers enabled again before application use.
  4/device+Space and 20/account were reached using independently guarded
  existing signed read rows plus fixture writes, and 60 finished writes
  still count within the rolling minute. The 21st combined issue is
  refused by the fixture write path. Reverse shared-ticket enforcement
  is reserved for Work7; no production signed write path is enabled.
- Actual three-listener loopback TCP journey against migrated PG17:
  client → test app reserve/issue → broker consume over app-internal HTTP
  → fake provider exact multipart PUT and finalize+metadata → app finish,
  commit full CAS and durable audit/operation receipt. Two reserved uploads;
  winning publication remains committed and used, stale one cannot commit
  and is claimed, provider delete+independent absence observed, closed
  with quota released. Wrong body, replay, unauthorized request/cleanup,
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
  Compose overlay is opt-in fake provider configuration, not proof of
  a deployed app/broker journey. The TCP verifier exists only in tests;
  ordinary executable has no such proof parser or route.
- Full guard/CI, final workspace/static tests and updated Work5 ancestry
  are checked separately before any PR. No AC or gate is advanced.
