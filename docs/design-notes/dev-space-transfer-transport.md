# Dev-only Space transfer copy/cleanup transport

This local fixture is not provider integration, a production worker, real PoP,
G2, or a release gate. It copies only synthetic opaque bytes using two distinct
loopback fake providers. App internal API is the only durable authority; the
broker fixture has no DB credential, arbitrary endpoint URL or client-supplied
object path. Each operation rechecks an exact app-issued exclusive claim and
its nonrenewable deadline. The app owns durable destination reservation,
capacity admission, transfer/cancel/publication/retired-source ordering, and CAS.

## Explicit API and credentials

Enable broker `dev-transfer` (implies dev-read and dev-lifecycle-worker).
`fake_provider::transfer_capable_router(write, delete, read)` exposes only
authenticated fixture routes in addition to the prior fake object API. Source
and destination providers must be different fixed loopback listeners. Every
fake key is typed connection UUID + object UUID. Source read and destination
write credentials are separate; copy worker holds no delete token. Purge worker
holds only distinct source/delete and destination/delete tokens and its app
token, no read or write token. No real credentials or provider account.

App paths use exact tagged JSON:

- POST `/internal/dev/transfer-copy`: `claim {worker}` -> nullable
  `CopyPlan {claim,fence,deadline,transfer,space,source,destination,size,digest}`;
  `resolve {worker,claim,fence}` -> exact same immutable plan;
  `verified {worker,claim,fence,size,digest}` -> JSON null, after app CAS.
- POST `/internal/dev/transfer-purge`: `claim {worker}` -> nullable
  `PurgePlan {claim,fence,deadline,transfer,space,endpoint,kind}`;
  `resolve {worker,claim,fence}` -> exact same plan;
  `complete {worker,claim,fence,object}` -> JSON null after app CAS.
  `kind=cancelled_destination|retired_source`; the app alone authorizes retired
  source after publication; worker selects only the corresponding listener and
  delete credential. Every endpoint is `{connection,object,owner}`.
- Capacity observation uses exact authenticated
  GET `/internal/fake/v1/capacity/{connection}`, response
  `{connection,available_bytes}` within fake global 128 MiB memory budget (0
  at row cap); lower explicit fixture capacity is the same enforced write
  bound, not a mocked success. It is not a real provider quota promise.
  The app derives destination and required bytes from current durable PG
  facts and contacts a separate loopback capacity verifier with its own
  internal token; app holds no provider credentials. App must bind observation
  to exact destination and transfer/admission snapshot.

Transfer copy always streams source ranges at most 1 MiB. Object cap 64 MiB
and <=64 parts. It compares exact HTTP 206 length/range/total/content-type,
accumulates SHA-256 and compares against app's committed source digest.
Destination is the exact durable fresh UUID, never a caller ID. The first
claim fence (1) requires no provider object. Reclaimed fences (>1) can resume
only exact previously stored part hashes/lengths checked by independent
authenticated status; wrong/tombstoned/unexpected status denies. Every write is
write-once; no overwrite. Complete uses exact part count, full size/hash;
independent GET copy-status must confirm the complete destination's digest,
size, connection and object after provider completion. A lost verified CAS
can resume from the same complete object on a newly fenced claim; there is no
same-step blind retry.

Purge uses DELETE 204 + independent explicit exact-ID authenticated
`verification` state absent. Generic 404, missing row, ambiguity or wrong
echo never counts as confirmed. Provider tombstone rejects any late reuse of
the UUID in the live fake provider. Between Resolve and actual provider
operation cancellation may win; app durable registered destination and purge
CAS fence the orphan, never treat stale Verified as published. Provider storage
is in-memory only, so provider process restart is not durable tombstone or
remote quota evidence. Real provider behavior, key-use audit persistence,
production worker scheduling, and network authentication remain residual.
Copied ciphertext still belongs to the old cryptographic epoch. Metadata
publication/ownership accounting does not prove a new DEK, manifest or grant;
new-owner app byte read is intentionally checked only for denial, not success.
Raw fake provider bytes are inspected solely by the fixture to verify retention.

## Local child process

`cargo build -p duovault-token-broker --bin duovault-dev-transfer-worker --features dev-transfer --locked --offline`

Child requires APP_ENV=dev and DOT_FIXTURE_TRANSFER_WORKER=1. Use env_clear;
all other child settings use DOT_FIXTURE_TRANSFER_ prefix: MODE copy|purge,
APP_ADDR, SOURCE_ADDR, DESTINATION_ADDR, INTERNAL_TOKEN, WORKER_ID, optional
AFTER_VERIFY_DELAY_MS <=30000 and MAX_STEPS 1..16. Copy requires SOURCE_READ and
DESTINATION_WRITE; purge requires SOURCE_DELETE and DESTINATION_DELETE.
DB/other fixture credential variables, opposite material, non-loopback, no
opt-in, staging/prod are refused. No credentials in argv/logs.

The child emits generic markers fixture transfer copy/purge verified
after actual provider verification and before app CAS, allowing explicit
SIGKILL/restart. Mock-app TCP integration is separately labelled from real
PG17 app integration. All test bytes are synthetic.
