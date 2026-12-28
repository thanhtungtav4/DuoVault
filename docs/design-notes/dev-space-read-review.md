# Dev Space read fixture: review follow-up

Local integration of the exact reviewed Work7 history and Work6 final
`4970b25` by a real merge, with immutable 0051 retained. 0052 is still
provisional and not merged. No real PoP, provider or G2 claim.

## Retention and cut invariants

* Actual domain observe and terminal purge precede issue. A read binding,
  challenge, progress and permit can be deleted only through the exact
  eligible terminal signed-ticket parent deletion in that transaction;
  independent deferred child constraints prove the parent is absent.
  Preserve permanent refs, revocation marks, served/charge records and H1.
  No DELETE grant to worker/public, no arbitrary sidecar delete/cascade.
* Historical issue-rate validation groups same-second issues and maintains
  a half-open moving window; outstanding validation examines only the
  preceding unexpired window (at most 120 candidate rows for a valid
  60/minute, <=90-second history). Terminal sequence is computed once;
  same-second ordering and existing mark predicates are unchanged. Other
  historical mark validations retain their existing semantics and are not
  claimed universally linear. Read issue keeps ticket entries bounded by
  actual terminal purge; all synchronous fixture ledger loads fail closed
  over 4096 rows per historical entry/mark/served/charge family, a fixture
  work bound, not a new domain allowance. Mark child queries are batched.
  Permanent evidence is not compacted or refunded; production indexing,
  history repair/compaction and load measurement remain separate review.
* Device/member authority cut commits even if a known invalid/unrepresentable
  read journal, exact CAS or scoped ticket guard refuses the mark. A nested
  SQL savepoint isolates only the ticket journal; force its named deferred
  validators before releasing it. Unknown DB/I/O/timeout and unrelated
  integrity failures are not swallowed. Append-only reconciliation debt
  binds exact same-transaction native source operation, Space fence and
  affected account. No false mark, no invented grace; old affected tickets
  fail closed before every challenge/consume/permit/serve/egress, also at
  direct fixture sidecar mutation guards. New exact fence is not blocked
  by debt alone; an unsupported ledger still denies new issuance.
* Canonical participant discovery locks sorted accounts; only a newly
  discovered participant triggers <=3 fresh transactions before consuming
  the proof. No retry on stale proof, other errors or ambiguous commit.
* Combined issue retains the same 4/20/60 limits and uses the 90-second
  indexed candidate window in both signed/write branches; current 0051
  preflight pin is unchanged. Client prefetch label adds no rights, range,
  slot or budget. Co-online actual presence integration remains denied.

## Independent account source cut

Existing validated account lock and closure heads now append an exact
source cut (`account`/`account_unlock`, operation, generation, lock epoch)
with their own transaction. The source witness is not a fabricated
signed-ticket journal mark; Work9's actual account API must apply the
native Account/AccountUnlock effects with the same canonical transaction,
including session/relay effects, and reconcile unsupported ledger without
opening authority. Work7 contributes a DB-enforced monotonic cut independent
of that future API: every issued read binding captures the account lock
`lock_epoch` and closure `generation`, and all subsequent byte-authority
operations require those exact snapshots and current unlocked/active state
under locks. A state reversal cannot authorize an old snapshot.

0020 requires a real 24h unlock wait; a lawful account lock-to-unlock inside
90 seconds cannot be constructed. Do not shorten it, disable guards, or
backdate account state. The signed-ticket domain's isolated simulated-time
Account/AccountUnlock regression proves old terminal tickets never revive
when unlock supersedes lock. Real PG tests exercise actual guarded lock/close
while the issued and in-flight tickets are still nominally valid, verify
durable source witness and zero new egress, and test mismatch on the exact
monotonic comparator independently of time. Work9 owns real account unlock
and closure orchestration; this is not a production account API or AC claim.

Work8 item deletion must make current `present`/item generation mandatory
for fresh read authority when deletion transitions become available; existing
Work7 issue already checks `present`. Work9 preserves this contract and the
account marker/fence. See the transport note for actual socket deadline and
receiver-buffer limitation. No production attestation, gate promotion or
real provider/credential usage.

## Regressions (local synthetic)

Detached old integration `05b5dfd` with test-only additions, unchanged old
schema/adapter: actual PG17 terminal parent purge RED (23503 FK after real
91.71s), unsupported signed Write history RED (member leave rolled back),
and defensively locked member RED (fresh lease was still issued while
account remained Active). Corrected targeted native 7/7 includes same
history leave + device revoke committing, old read byte permits denied,
actual two Spaces with issued/in-flight tickets and two native marks, both
participant lock orders and three-retry limit, account lock/close source
cut with still-live auth session, and all three co-online variants denied.
Existing registry/lease access must not lose AccountRestriction's independent
Locked axis. Exact source eligibility was retained; a SQLx rollback-to-savepoint
without release left later outer source rows under a subxid. Fixed with
explicit fixed-name rollback **and release** before durable debt and source
writes; no relaxed transaction provenance or fabricated mark.
Domain access-ticket suite 44/44, including 384-row old-pair oracle
comparison and same-second/rate/expiry/terminal sequence boundaries.
Actual proxy last-frame capped nonreader old RED / new GREEN; registry
contract unchanged (52/52) with whole-item test probe gating, production
zero-sized no-op. Full proxy fixture package 34/34, warning-denied Clippy.

Final migration-only local checks: 0052 preflight exact 0051
`a34e525202a83a5d98aaa366d2e4d57079106e4cc933d295c75337339b2251cf`,
actual disposable PG17 catalog52
`fec6f5457fd2d454a6fb2c6b56c2643079a39ee8b5d1077e41b1aafd52e2ad33`
(91 tables, 143 functions, 232 indexes, 187 user triggers); fresh/reconnect,
populated history, executor and 11 role drift controls green. Static 6719
checks /2898 mutation cases; migration runner 103 cases. No migration0051
changes. Full native/ordinary suite receipt follows after completion.

Full final local receipt: official Work6 correction `000cc73` and main
`535ab85` have identical tree `d31b3c7b8540d9ee633289be4aaed3726ce291f5`
(diff exit 0). The authorized ancestry-only merge keeps tested source tree
`a96e9dc1472acec3abd399e8e099f03a0c32cdbf` byte-identical; locked metadata
passed again. Exact native guard on PG17.12 covered 127/127 names once
(107 PostgreSQL, 16 app, 4 seed), zero failures or ignores. Read native
14/14, actual 301-ticket retention 1/1, actual TCP read 2/2 including child
kill/restart; all other native groups passed. The crash/expiry test checks
four old granted/in-flight rows before the next issue triggers purge, then
checks old sidecars absent, permanent references retained, one new issued
ticket and denied old replay/zero bytes. Ordinary workspace 4160 passed,
0 failed, 62 PG opt-ins ignored; explicit dev-upload 34/34 and dev-read
34/34 including doctests/child tests; total 4228 passed. Format, locked
metadata, workspace/all-targets/PG-fixture/feature warning-denied Clippy,
Docs 60/60 and native guard 9/9 passed; AC matrix unchanged. Disposable PG
and fake transport evidence only; no real PoP, provider or G2 claim.

## Final reviewer timing correction

The transaction's exact authoritative event clock is captured once. Real
participant/Space and ticket-journal lock waits can legitimately outlast a
short receipt wall-clock window, without changing that event, its source
operation or the recorded security cut. The provisional 0052 receipt guard
now retains the upper wall-clock bound and all existing exact same-transaction
head, lifecycle event, source ledger, device/audit/membership and deferred
validation checks, but no redundant lower two-second wall-clock bound. No
mid-transaction clock refresh or changed lock/statement timeout.

Actual PG17.12 review baseline `ec3076b` with test-only additions: device
revocation and member leave each refused with SQLSTATE 55000 after observed
real row lock waits of 1.1 + 2.2 seconds (old RED, 3.92s and 3.87s); each
individual wait is below the existing three-second lock timeout. The first
case holds both UUID-sorted Space rows in separate blocker transactions; the
second holds the later audit and signed-ticket heads, after the event clock
was sampled. Each wait is observed via the actual blocking backend PID. No
clock manipulation, no limit relaxation. Same scenarios after the narrow
correction both passed (3.94s each): durable debt receipt at original event
time at least three seconds before release, both Spaces cut, old delivered
byte count remains zero, departed membership removed. These are local fake
fixture observations. New actual catalog52
`624bd7fcb5aee53b41b8e3e289c4c2bd7a890839ba81f4c9bd04e7ff6296be0d`,
91 tables, 143 functions, 232 indexes and 187 user triggers unchanged; the
0051 preflight pin is unchanged. The review baseline receipt above describes
the earlier exact source tree before this one-line provisional migration fix.

Residuals for later production design review (not acceptance claims):

- `observe_fake_read_ticket_time` does not independently check affected-row
  count on entry UPDATE. The existing accepted fixture transaction remains
  unchanged in this review patch.
- The signed-ticket revocation marks and charge/served accounting rows are
  intentionally retained; a sufficiently long history above the 4,096-row
  fixture bound can deny new reads. A conservation-preserving compaction and
  migration plan is needed before production, not unguarded deletion.
- `space_fixture_view_sessions` are permanent fixture witnesses referencing
  auth sessions; an explicit scoped terminal-retention plan is needed before
  auth-session history deletion can remove those references.
- Reviewed the other short wall-clock guards: ticket issue, challenge,
  progress, permit/key epoch and upload object mutation use their independent
  short freshness windows; none is a later receipt on the device/member
  revocation path. Existing wider source/audit clock checks and all admission,
  lock, source and capability checks stay unchanged.

Final corrected exact local suite: PG17 native guard 129/129 (109 PostgreSQL,
16 app, 4 seed, each listed test once, zero failed/ignored). Read native
16/16, actual TCP read 2/2 (101.04s, real proxy kill/restart), actual 301-ticket
retention 1/1 (329.76s), all other groups green. PG fixture warning-denied
Clippy, locked metadata, fmt, Docs60/60 and exact native guard9/9 passed.
Static 6719/2901 (three added negative receipt-provenance/future controls),
migration runner103/103, actual Docker PG17 fresh/reconnect, populated history
and 11 role drift controls green; AC matrix unchanged. Ordinary workspace
normal pre-push checks are required on the exact final commit.
