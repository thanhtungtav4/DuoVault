# Dev device registry: real PostgreSQL, fixture-only proof

Work 4 is stacked on the reviewed dev relay slice because revocation and relay
invalidation must share a transaction and schema 0044–0046. No upstream branch
or production route is changed. `DEVICE_REGISTRY_ENABLED` is false by default;
non-dev true refuses startup. Even in dev, the executable denies before
reading body bytes. Only the disposable PG17 harness constructs typed proof.
ADR-0010 is proposed; no real PoP, attestation, key provisioning or scope
promotion is implied by these fixtures.

## Candidate vs trusted device

0033's OTP session device UUID is freshly allocated for each login and is not
an enrolled-device identity. Pending begin requires current same-account OTP
session, a separate verified candidate assertion with exact pending axes and
session binding, and the domain's policy and clock checks. Only the candidate's
own pending status can be read through that proof. List/approve/revoke require
separate trusted proof, current DB trust and the appropriate grant; OTP alone
cannot perform those operations. Pending begin commits the head and immutable
begin reference plus the domain-selected recipient snapshot atomically. No
recipient delivery is dispatched by this slice.

**Coordinator-reviewed (Claude), awaiting Smith's approval:** migration 0047 separates the pending-session
association from the durable approved session/device association. Both foreign
keys include the account; one immutable approved device per session. A pending
candidate ID is independently issued from verified proof and never inferred
from 0033's provisional OTP UUID. The pending mapping is inserted beside the
exact begin reference in the same transaction, not retroactively reconstructed.
An already-bound session cannot begin another candidate in this adapter. Exact
retry/status/approval require the same pending, session and candidate mapping.
Approval binds only the session that actually began the pending request, with
separate primary proof and reauthentication; verified existing-device proof
can bind a later session. Neither association changes `otp_only`. No historical
backfill. Expired session retention can cascade only after the parent session
has been lawfully deleted; begin-reference history is preserved. The app role
has neither UPDATE nor DELETE on the association tables.

## Transaction and revocation fence

Registry head lock first, then account operation ledger and audit heads,
account restrictions/identity, session, then relevant transfer rows. Read DB
clock after acquiring the session lock, so a session expiring while blocked
cannot authorize a transition. Domain checks exact pending identity, proof,
method, grant window and expected binding. Revoke persists all applicable
side-effects together; destination relay ends immediately in the domain,
with durable pending cleanup (physical deletion remains separately fenced).
Revoked source access is denied but stored bytes for a live destination remain
as required by CTO-RELAY. No deletion acknowledgement comes from mere intent.
This fixture refuses revocation if the account owns or belongs to any Space
or the target has an active lease: the real rotation/cache effects of Work5
are not wired yet. Work5 must share the registry lock order when introducing
membership/lease operations and wire those effects before claiming that path.
No unsafe partial revocation. Device provisioning and proof grants are fixture
only. For an in-flight part where domain sent_bytes is still zero, domain
cleanup remains not_required, but the storage reservation stays reserved and
bytes cannot commit after revocation. Only fenced erase releases storage. The fixture cannot establish the safety of production key provisioning.

## Local evidence so far (not AC/gate evidence)

- Official disposable runner, PG17 bootstrap+47 migrations, native 3/3 and HTTP
  2/2: current OTP → pending, exact fresh retry, foreign session denial;
  independent fixture PoP/reauth → bind/list/approve/revoke, approved association
  immutability and late/wrong binding refusals, approval vs revoke race, DB
  deferred revoke guard, expiry cascade, two bound sessions revoked atomically.
- Populated upgrade through 0047 on disposable PG17: exact existing relay
  rows/counters, refs/directives and a prior OTP session preserved; zero
  historical bindings; reconnect has zero pending migrations.
- Full official database runner on PostgreSQL 17.12 / Docker 29.10.1
  returned exit 0: exact ledger 47, reconnect 0 pending, 77 app tables,
  115 functions, 202 indexes, 152 non-internal triggers, exact ACL, executor
  checks, and 11 DB-role drift cases plus clean rotation.
- Static checker: 6639 checks and 2836 mutation fixtures passed; migration
  runner 75/75 and docs/CI 58/58; public-code registry 52/52.
- Rust workspace 3965 passed, 0 failed, 62 fixture-only ignored by default;
  production and PG17-fixture clippy pass with warnings denied.
- Native PG17 CI guard (#111): compile the exact test executables once,
  compare each shard's `--list` and actual named results to the whole
  PostgreSQL test list (no omission, duplicate, ignored, failed, or measured
  test). App fixture selectors and seed have their own exact expected lists.
  CI separately requires the final receipt after all verified partitions.
  Eight unit tests include missing/duplicate tests, wrong filtered counts,
  empty lists, malformed receipts and nonzero process exit. The historical
  55 + 3 split also checks against the same executable's list (58 exact).
- Shards use independently migrated disposable PG17 clusters, not simply
  separate DB names: role mutations are cluster-global. The real challenge
  expiry case has its own cluster and retains the actual 311-second wait;
  the other 12 OTP cases can advance independently. Relay native -> HTTP and
  device native -> HTTP keep their respective ordering. App/seed do not get
  the worker secret. No arbitrary DSN or real service.
- Final full `--postgres-tests` exit 0 on the local Mac: 37 core + 12 OTP +
  1 real expiry + 5 relay + 3 device = 58 native; 2 device HTTP + 3 relay
  HTTP (including six real SIGKILL boundaries) + 7 login + 4 seed = 74/74.
  Exact final receipt; no failed/ignored/duplicate. Whole run 348 seconds
  locally (expiry 311.76s, remaining OTP 223.11s overlapping; prior local
  unsplit 55-test native group alone 563.39s). This is not a GitHub runner
  performance measurement.
- Real opaque disk and PG17: destination revoke during reserved upload cuts
  session and transfer together, late published part cannot commit, credit not
  refunded, cleanup erases then releases; source revoke after Stored keeps
  ciphertext for live destination and records primary wipe pending, source
  access denied. Destination receipt/cancel/cleanup still works.
- Actual OTP issue/verification is exercised in pending HTTP test; trusted HTTP
  test uses domain fixture assertions to create real PostgreSQL sessions. No
  real-device PoP, attestation, key provision, worker delivery or release claim.
