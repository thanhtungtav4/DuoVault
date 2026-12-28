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

- PG17.12 disposable fresh 51 migrations, exact pin currently
  c0f1cc4c8eacc062365d2116c099c065b2c7492e14ab2a0020205ed67f9c4130.
  Three focused native cases pass: exact reserve and altered digest refusal,
  competing nearly-full quota, single-use write ticket, wrong proof does not
  consume, overlapping part refused, complete only after every part, wrong
  receipt refused. Native receipt is synthetic until broker path is connected.
- Fake provider actual TCP unit journey passes: wrong-token write/delete,
  single-write, multipart incomplete/digest failure, verified purge, no ID
  reuse. Broker 19 unit + 6 doctests with feature pass.
- Missing: real app↔broker internal TCP path and verified provider receipt;
  commit orchestration (domain helper drafted, but SQL quota convert + manifest
  CAS + upload audit + item publish not yet wired); orphan claim/verified release
  worker, stale/revoke race and both commit orders, full 4/20/60 test matrix,
  actual HTTP+PG17 end-to-end, Compose build/runtime evidence, full lint/static
  test. No push until these are complete and Work5 branch is updated.
