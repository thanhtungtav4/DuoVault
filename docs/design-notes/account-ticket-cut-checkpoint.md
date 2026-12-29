# Account ticket cut — local checkpoint, not complete Work9A

This candidate is the independent security slice on verified Work8B
`0ec00ba3a57a92048113be41c79ab6206213b6ef`. Prior account-email and
account-lock WIP are unchanged. No real lock/unlock HTTP or device proof,
account closure route or archive compaction is introduced.

- 0061 binds new upload reservations and view sessions to database-derived
  actor and owner lock epochs and closure generations. The snapshot is
  immutable, and historical absent snapshots are not inferred. Positive
  upload paths and view lease use at ticket mint check the pinned current
  authority; terminal cleanup remains regulated by the preceding guards.
- 0062 attaches a **pending journal obligation**, not a successful signed
  ticket mark, to the existing exact source-cut witness. It records the
  current signed journal sequence watermark under its head lock. Common
  new signed ticket (all operation kinds), fixture write-ticket and
  view/lease admissions deny unresolved obligations. Existing signed
  entry table has mandatory Space ID; no non-Space ticket route exists.
- Expiry receipts are append-only and source-keyed. A receipt cannot
  synthesize a mark or change a watermark: it checks the original entries
  for observed terminal states and expiration/rate boundaries, write
  tickets, and live permit/challenge evidence. Missing source, duplicate
  insert, premature receipt deny. An exact empty-journal source can be
  closed without inventing a mark or changing the locked account.
- Unlock remains denied while an unresolved obligation exists.
  This is conservative pending final policy/adapter review. No grant or
  shortcut for unlock initiation, 24-hour wait, proof, or real clock.

## Evidence and residuals

PG17 synthetic local controls: the old baseline fails the independently
checked account-authority regression; the same test succeeds with 0061.
With 0062 both real lock and closure source-cut fixtures prove exact
watermark, deny early expiry receipt with active signed tickets and deny
old read authority. Empty-journal closure, wrong source and duplicate
receipt controls pass. Full migration apply/resume validates eleven
independent lanes, exact catalog and prior ACL drift controls. Catalog
fingerprints: 0061 `f53b64d932b22f2f59155123bdedb174675066bbfaa6c623ddcab6864c695ec8`,
0062 `10fb59fbe2436884619dfbc902f29c461f8c20bf23c3637a14bdc12f6266a964`.

**Not a completed 9A:** the existing code at this base has no authorized
native account-lock/closure adapter that can actually invoke Account or
AccountUnlock journal transitions. Thus pending obligations are not
claimed as classified savepoint debts or completed marks. The real
account-only journal operation contract, exact named-guard failure
classification, quarantine/alert and bounded expiry-observation worker,
large-history escape, actual post-unlock late-receipt versus new ticket,
owner read runtime extension beyond existing checks, and non-Space
issuance integration require separate reviewed work/evidence. No 24-hour
backdate, clock bypass or invented audit was used. No archive, backup,
receipt retention, overlimit or security-unlock policy changed. Never
treat this checkpoint as evidence for AC or gate promotion.

Full candidate verification (local Mac): PG17 apply 11/11 + native
170 PostgreSQL, 27 app, 4 seed (201 exact names, zero failed/ignored),
137.84 + 645.25 seconds; static 6897 checks and 3006 mutations;
migration runner 75/75; workspace 4175 passed, zero failed, 62
opt-in ignored, 121.82 seconds; clippy all-targets locked green
12.86 seconds; fmt and metadata locked green.

The common admission predicate is specifically unresolved-cut denial,
not a replacement for all prior raw signed-row/view account authority
checks. Once an expiry receipt closes the obligation, the existing
application and binding-state checks still govern. Independent raw
common signed/lease authority after receipt requires separate review.
