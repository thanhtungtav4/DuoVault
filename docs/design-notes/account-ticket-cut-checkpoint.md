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

## Final 8B base integration and legal receipt ordering (29/12)

Smith policy: **all unresolved account cut debt must be settled before
unlock**, old receipt replay cannot cut newer tickets, real account
unlock retains the 24-hour cancellation window. No production security
unlock was approved.

The original checkpoint is preserved at
`e24753ece65a063a25300767287aa2a9d989d1f9`. A distinct local integration
starts from final 8B `ff23249699ac9c7243033be4c7b83595817d176c` and merges
that checkpoint normally with no conflicts. 8B final prefixes 56–58 are
preserved. Actual fresh PostgreSQL catalog 60/61/62 remeasured byte-exact
to their existing pins: 60
`7f5059d7e72771eea86d87dd906b47be69536eac11646c35c86b5618d3f6bb95`,
61/62 as listed above. No new migration here.

New legal PG17 test
`space_upload_fixture::account_cut_receipt_waits_for_actual_write_window_and_terminal`
passed in 89.97 seconds using the actual database deadline and 60-second
rate window. A pending obligation rejects the receipt both before expiry
and after elapsed time if the write ticket is not observed terminal.
The existing app-role terminal abort then permits the exact expiry
receipt; its source watermark and locked account remain unchanged,
with no invented mark. Duplicate receipt rejects, no new timestamp or
authority effect. A separate account's newer write ticket still
consumes and finishes successfully. This last control is scope isolation,
**not** a substitute for same-account post-unlock evidence. Existing
empty-journal test and 3 account-cut cases also passed, targeted 5/5.
No fake time, no unlock or reauth shortcut, no new authority route.

## Native adapter and typed debt lifecycle — proposal, not implementation

A future reviewed caller should use the existing bound trusted actor
(for lock), typed AccountLockAuthority and actual AccountLock::lock_account,
or typed AccountClosure::confirm_closure for the separately approved
closure flow. Canonical registry, audit and account head locks then
session/affected authority and ticket head; real exact typed operation,
audit/outbox, session revoke and cut witness in the same transaction.
No ordinary revoked/OTP-only session used as an unlock capability.
No new account/Space or user-controlled proof source.

The current account access ticket domain mark accepts a SpaceFence even
for Account/AccountUnlock. Approve an explicit typed AccountCutFence
(lock_epoch, closure_generation, exact source kind/op/generation,
cutoff sequence) in the domain/persistence contract before calling it;
do not invent a Space ID or silently infer a fence. The current
StoreError::Rejected retains only SQLSTATE and the generic guard_fail()
has no named diagnostic. Strict named-guard classification cannot be
truthfully done yet. Review a narrow named diagnostic contract and retain
that identity at the ticket-only savepoint boundary; the default on
unknown constraint/timeout/ACL/FK/I/O/other errors remains real error,
not debt. Do not broaden the existing generic 55000 classifier.

Proposed typed states and transitions:
* PendingJournal: exact source witness has committed; not a mark/failure.
* ClassifiedDebt: only exact recognized bounded-history condition or
  named ticket guard diagnostic on the authorized journal attempt.
* Quarantined: invalid/CAS discrepancy, alarm with no positive issuance,
  no silent retry. Exact source mark-kind/generation/epoch retained.
* SettledByJournal: immediate actual same-source native journal mark,
  exact authority sequence and no fabricated audit.
* SettledByExpiry: immutable original-source evidence of terminal rows,
  expired TTL+rate windows, no live permit/challenge. No new mark;
  original watermark never advances. Exact historical replay must not
  mutate a newer ticket or indicate a new successful receipt.

Unresolved states block all signed/write/lease mint, unlock itself.
Pending/closure/unlock authority is not inferred from a late journal
event; a late receipt is a historical record, not a new cutoff.
A bounded expiry-observation/drain worker must be designed to progress
when the existing loader rejects >4096 historical rows, and classified
quarantine must produce a real operational alarm. Review separately:
typed account-only contract, native authority adapter/transaction
binding and diagnostic identity, bounded expiry drain, full actual
lock/unlock after the real 24h window, post-unlock new ticket survives
old exact-receipt replay, every issuance path including any future
non-Space route. Domain simulated-time tests are independent evidence,
not real database lock/unlock. No production lock/unlock adapter or
additional read permit/consume trigger is introduced in this checkpoint.

## Receipt adapter follow-up (WIP, not native account mutation)

Separate local branch from the immutable integrated checkpoint
`dd7c08675b4648db5ca5f0aea520e0ee34aec992`. The fixture-only
`account_cut_reconciliation_fixture` maps the exact immutable 0062
obligation and source witness to an account-scoped fence. The source is
typed Lock(AccountLockOperationId) or Closure(AccountClosureOperationId)
rather than a Space ID. Validate generation, source-specific lock epoch
parity, mark kind and bounded cutoff; the closure generation is the exact
existing source generation. This is a mapping of the present obligation
schema, **not** the eventual signed-ticket-domain mark representation.

Under the registry, lock/closure head and ticket head locks, the adapter
checks the exact source key and existing receipt. It inserts only the
existing guarded expiry receipt and rechecks the original fence and
observation time. Existing exact receipt returns AlreadyRecorded without
any INSERT, ticket mutation, advancement of cutoff, new audit, or
source-account authority. A missing/mismatched source or generic SQL
guard refusal remains an error, not a classified debt or a success.
There is no production route. The adapter is internal/test-fixture
only; it does not itself establish actor authority or perform lock,
closure, unlock, ticket marking, terminal observation, quarantine or
background drain. It cannot make a pending account eligible before
0062's database evidence guard accepts the receipt.

Existing actual PG test cases have been extended (source changes only,
not yet compiled or executed on this branch): wrong typed source,
early and elapsed-but-unterminated refusal through the adapter, exact
two-transaction receipt with one Recorded and one AlreadyRecorded,
raw duplicate constraint refusal retained; replay immutable source
and receipt times; unrelated newer account retains its existing
write authority. Same-account post-unlock replay remains unverified.
No time shortcut is introduced. Raw old checkpoint evidence remains
valid only for its exact commit.

### Remaining reviewed contract and implementation

* Native lock MUST execute AccountAccountLock::lock_account with current
  typed grant/snapshot and the existing full effects: audit+notification
  routed to actual recipients, real same-transaction operation row,
  session revocation, pending-enrollment cancellation, email freeze and
  exact journal/debt. Missing any mandatory effect is a real refusal or
  rollback, not a partial success. Pending-enrollment system authority
  must be tied to a fresh native lock receipt, never a manufactured
  primary/candidate. No old dirty adapter is imported.
* Native closure MUST execute AccountClosure::confirm_closure with a
  current primary DeleteAccount grant and complete verified plan and
  cloud connection inventory, actual mandatory effects and durable
  source operation. It cannot use OTP-only authority, synthetic
  closure evidence, or a partial inventory. Resolve the retained
  transfer/cleanup/email/notification policies if incomplete; no fake
  audit or new route. The current receipt fixture does not establish
  closure authority.
* Immediate journal mark requires an additive, explicit account fence
  representation in signed-ticket domain and persistence. Existing
  RevocationMarkRecord requires SpaceFence and 0018's fence columns
  are mandatory; neither the account epoch nor a source operation may
  masquerade as Space metadata. Preserve historical old-format
  records and exact retry semantics; new account fence is bound to
  real source operation, generation, lock/closure axis, source commit
  time and immutable cutoff. Migration/rehydration and exact catalog
  measurements need review and actual PG tests before integrating.
* Classified debt: exact bounded-history overflow can be recognized
  independently by the existing bounded probe; generic 55000 and
  InvalidStoredState do not identify a specific account journal
  condition. Define a narrow named diagnostic (closed typed reason,
  no leaking raw driver/DB text), verify identity at ticket-only
  savepoint, quarantine with durable operational alert, and treat
  unknown timeout/FK/ACL/I/O/other failures as errors. No catch-all
  debt mapping. An invalid/corrupt journal remains denied, not
  automatically purged or forged into valid history.
* A bounded drain must observe only original pre-cut candidates,
  handle history beyond 4096 without attempting to load the whole
  ledger, enforce real DB time and terminal/expiry/rate windows,
  preserve every immutable marker and accounting reference, and never
  modify later candidates or backdate a mark. The receipt adapter is
  a final observation of already terminal evidence, not such a drain.
  Use a separately approved exact bounded domain/storage observation
  contract with no positive issue while pending; receipt closes only
  its exact source. Over-cap/corrupt history stays unresolved until
  actual progress or quarantined; no synthetic proof.
* Claude's review of dd7 found pre-0062 historical cuts absent an
  obligation and an owner-debt/member-old-view lease check. Both
  remain separate pending review; recommend fail-closed preflight for
  unresolved legacy cuts, without fabricating a cutoff. The owner
  view/lease issue must not be addressed by retrying the previously
  denied broad read/consume/progress change.

Smith's "Xử lý xong mới mở" and real 24-hour window remain unchanged.
There is no production security unlock implementation or self-approved
authority. Do not claim 9A complete or promote any gate.

### Legacy preflight follow-up (WIP)

For a pre-0062 committed account cut with no defensible historical ticket
cutoff, the proposed still-unmerged 0062 preflight rejects an affected
account that is currently locked, unlock_pending, or closed. It does not
synthesize a cutoff from today's counter, create an obligation for old
history, or claim an expiry/mark receipt. This is a migration refusal,
not an account recovery flow. The check holds table locks on the account authority heads and their
source-cut table until the new trigger commits, so an old writer cannot
slip between the data check and trigger installation. No other migration
or catalog object is changed. Only the data-check DO statement's static pin changes; actual
PG catalog and migration behavior still require independent measurement.

A dedicated disposable prefix61 test is added to the existing fresh-chain
lane after the ordinary fixture's successful new-chain test. It commits
a synthetic guarded lock head and exact operation row (not a real native
account domain adapter), verifies the original source witness, attempts
0062 and requires its specific generic preflight refusal, unchanged
migration ledger61, original source and absent new tables. No unlock is
attempted. Before the fix, the same legacy source is not considered by
the preflight. Actual old-RED/new-GREEN execution is pending. Static
mutation controls independently pin the legacy source, locked/pending
and closed predicates. The runtime regression targets the locked source;
actual closed and unlock_pending cases are not claimed as executed.

A blocked legacy closed/locked account may require a separately reviewed
historical reconciliation/upgrade decision (especially irreversible
closure). An operator should halt the migration and review the affected
history with the project authority; no deleting cuts, bypassing preflight,
forcing account-state changes or pretending the old cut was settled.
No production unlock or alteration of 24h policy. Owner-debt/member
old-view raw lease remains separate unresolved review; no broad guard
or test for that previously blocked operation appears in this change.

### Scoped execution evidence (29/12/2026)

The source checkpoint `76fdc7ad4b293d90808214b3404f2950a4d213ff`
was checked in its approved, dedicated offline Cargo target with actual
PG17 disposable fixtures. The new regression run against exact parent
`ad18a34` was RED: the old preflight accepted a committed prefix61
locked-account legacy cut. Independent observation after the old upgrade
found one source cut, zero obligations and pending=false, without any
unlock attempt. The same regression was GREEN on the candidate: exact
preflight refusal, original source unchanged, ledger61 and both new
obligation/receipt tables absent. The locked source is the tested
runtime case; closed/unlock_pending remain static controls, not claimed
runtime coverage. Fresh 1..62 and reconnect 62 applied/0 pending matched
actual app-role catalog fingerprint
`10fb59fbe2436884619dfbc902f29c461f8c20bf23c3637a14bdc12f6266a964`.

The two exact PG17 upload-receipt cases listed and executed (2 passed,
0 failed/ignored; 90.13 seconds with the actual write-ticket deadline).
The adapter rejects premature/unterminated evidence and wrong typed
source, acknowledges exact replay without changing receipt/cut, and
serializes concurrent receipts to one Recorded and one AlreadyRecorded.
An unrelated newer account's ticket remains usable; this is not proof
of same-account behavior after lawful unlock. Cargo metadata/check and
scoped strict Clippy with `pg17_tests` configured also passed offline.
No owner-debt raw lease guard change/test, native lock/closure, journal
mark, quarantine/drain or security-unlock integration was performed.
No gate or AC is promoted by these scoped checks.

### Bước D2 — dữ liệu lịch sử trước prefix 61

Bốn cụm PG17 tạm độc lập kiểm prefix 60 có dữ liệu, áp 0061, rồi
thử áp 0062. Seed khóa/đang chờ mở/đóng chỉ là hình chứng cứ cấu
trúc của schema cũ: không gọi luồng unlock/closure, không sửa giờ
24h. Đối chiếu toàn bộ row lịch sử đầu nguồn, cut, operation/history,
ledger và tài khoản đối chứng không bị ảnh hưởng. Ba trạng thái
hạn chế có cut thật đều bị từ chối đúng preflight, ledger 61, không
có bảng nghĩa vụ/receipt và dữ liệu nguyên vẹn. Ca không bị ảnh
hưởng áp 62, kết nối lại 0 pending, fingerprint catalog và owner/ACL
app/worker/PUBLIC của hai bảng đúng, không suy diễn nghĩa vụ.
Không mở đường tắt nâng cấp: thiếu cutoff lịch sử vẫn cần review.

### Bước D3 — fence account riêng, không backdate

Domain `RevocationFence` phân biệt `Space`, `LegacyAccount` (giữ đúng
fingerprint space lịch sử, không suy cutoff) và `Account(AccountCutFence)`
với loại nguồn, ID operation typed, generation, account lock epoch hoặc
closure generation, cutoff. Mark thật chỉ khi `sequence=cutoff+1`,
source operation là ticket-operation fingerprint exact và giờ cam kết
khớp giờ mark; retry cùng source/time không mutate, mark mới muộn không
được diễn giải lại cutoff. Migration 0063 nullable hóa năm cột fence
space chỉ cho typed account, giữ constraint matrix, FK nguồn và chính
xác same-transaction xmin+source time; guard cũ vẫn chạy. Không nới
quyền, không triển khai mở khóa/đóng tài khoản.
PG17 thật: fingerprint 491742feb281f3933a01974a3a6a10ee131bb34a83215239d136883f413e10dd,
113/207/283/271 (bảng/hàm/index/trigger), test old mark unchanged,
typed source chính xác được ghi, 5 bundle sai nguồn/generation/cutoff/
legacy mới/nguồn đã commit đều rollback. Domain test access_ticket 46/46,
runner 75/75, static exact 0063 + 8 mutation + comment, recfield 592 và
row-lock 2 đều đạt. Native compile và receipt 2/2, device revocation
1/1. Full static cần chạy lại ở checkpoint cuối khi chain ổn định.
Typed source writer chưa wired native lock ở checkpoint này; không
tuyên bố adapter hoàn chỉnh.

### Bước D4 — diagnostic đóng và cách ly bền

Migration 0064 thêm alert append-only theo exact nguồn và disposition;
giữ được alert drain đầu cùng quarantine sau. Bounded-history vượt 4096
và non-read unsupported là hai lý do dữ liệu được DB kiểm độc lập;
`InvalidRecord` từ rehydrate domain là quarantine (không phải lỗi CAS
generic). Lỗi SQLSTATE 55000/ACL/FK/timeout/I/O hoặc trạng thái không rõ
không trở thành thành công của native lock: ticket savepoint rollback,
lỗi thật truyền ra. Worker gặp lỗi chưa phân loại trên nguồn đã commit
có thể cách ly `manual_review` trong giao dịch riêng, không lặp vô hạn
và không ghi receipt. Quarantine chặn luôn receipt dù đã hết hạn, giữ
pending cho quy trình review chưa được duyệt. Known drain vẫn chờ bằng
chứng thật. Không có luồng unlock hoặc closure mới.

PG17 thật 0064 fingerprint c9573524ae2b8ae70ea26e4e528d342844127031f146dace1f9f095053093a16,
114/209/284/273. Điều kiện phân loại unit 1/1; native PG17 2/2:
quarantine source rỗng, hai transaction app thật sự đợi registry lock,
retry đúng không đổi alert, reason không có evidence từ chối; history
non-read hợp lệ nhận drain rồi thêm quarantine, giữ hai alert, vé và
nguồn giữ nguyên. Receipt bị từ chối khi quarantine. Runner75, static
exact 0064 + 7 controls + comment, recfield598,row-lock2 pass.
Full static của checkpoint D3 chạy chồng lên thay inventory D4 nên báo
5 fail recfield inventory lỗi thời; không tính là xanh, cần chạy riêng
trên cây cuối. Native source savepoint đã có, chưa wired lock tới đây.

### D5 — Native trusted-device lock (fixture only)

The new fixture transaction consumes a fresh exact session-bound trusted-device
reauthentication and calls the domain lock operation. It writes the dedicated
immutable lock operation, exact account audit and actual recipient outbox,
typed ticket mark or classified durable diagnostic, revokes every live session,
and cancels the live pending enrollment. A pending email change remains
byte-identical and is frozen by the locked compound restriction. The initiating
device is denied when that email change is pending. No unlock, closure,
cancel-unlock, defensive-pair or recovery-key fixture route is added.

Migration 0065 explicitly distinguishes a system-cancelled pending enrollment
from device-authored cancellation. The new nullable source has an FK to the
immutable account lock operation; the update and deferred guards prove the
exact source, time, account, resulting head and same transaction. Existing
device actor rules are preserved. The older non-fixture bundle format refuses
to encode this new authority axis rather than discard it. Catalog measured
on PG17: 5ff0bbd856c94b7f2d7bf26f63422497f6da29d637a52fe00b6f791bbc5d1eb2.

Four disposable native tests exercise exact lock replay, actual two blocked
registry transactions, live pending cancellation, forged source denial,
session revocation, real old read denial, pending email freeze with a
non-initiating trusted device, native unsupported-history savepoint diagnostic,
and full rollback after explicit effect-boundary faults or a real full audit.
A typed journal mark is not itself clearance of all old write/read sidecars:
the source obligation remains pending until the authorized worker records
sufficient evidence. No acceptance or gate is claimed.

### D7 — Source-bound bounded expiry worker (fixture only)

A worker invocation handles at most 64 due write rows **or** 64 due signed
rows, with independently committed units. Write rows are selected under the
account registry and acquire ordered Space/lifecycle/upload/object locks
before their terminal update; the signed head is not held in that transaction.
The next invocation derives progress from terminal rows, not a process cursor.

0066 adds the closed `observe_cut_batch` mutation and immutable
`account_ticket_cut_drain_batches` proof. The DB selects exactly the first
64 still-live, actually expired signed entries no later than the original
source cutoff, using its own clock under registry/lock/closure/head locks.
The selected rows must all transition to actual expiry (or deadline abort)
in that transaction, with exact head generation; no other rows may change
under this mutation. Ordinary `observe_time` still requires **all** due
account entries, and its old guard is not relaxed. The worker never makes a
late mark or advances cutoff. Receipt insertion still uses 0062's real
terminal, TTL, rate-window, permit and challenge checks, and independently
refuses quarantined sources. A source already settled is read-only replay.
The waiting deadline is derived from existing records. A runnable-source
query skips earlier waiting/quarantined sources. An unknown failure returns
an error and attempts durable quarantine in a separate transaction, never a
success/receipt; inability to persist quarantine is itself an error.

The new closed mutation retains existing signed-ledger DB validation,
including its historical scan cost. It avoids unbounded Rust rehydration and
caps selected/changed rows, but does not claim constant-size DB validation
or history compaction (9B not authorized). Catalog measured PG17:
d7d12bca3f065426096a03120a126739f51b3cbaa02c91fa452c624e1ba78582.
The existing independent pending/unlock source is processed by receipt
conditions too, but no new unlock or closure operation/route is implemented
or tested. No late receipt after a legal same-account unlock can be claimed
until Smith approves that separate 24-hour lifecycle test.

### D6A — Owner debt admission hardening (Smith-approved fixture scope)

0067 replaces only the existing shared INSERT-only cut-issue function:
signed and write tickets, view sessions, and leases all reject unresolved
actor **or owner** account debt. Candidate owner is read before taking
both registries in ascending account order, followed by ordered lock and
closure heads; the actual Space owner is re-read under a share lock and a
changed owner refuses the admission. An earlier view epoch stamp with a
different owner likewise refuses rather than acquiring a third registry.
Existing INSERT triggers and all terminal UPDATE/expiry/purge operations
remain unchanged. No account state is opened or closed.

PG17 red on 0066: member-only current actor with owner-only pending debt
could insert a new member lease and a new signed ticket; the view already
refused the owner's locked state. The opposing two-space raw admissions did
not both wait on the first registry. PG17 green on 0067: all three tests
passed, including actual opposing blocked transactions and explicit member
write-ticket refusal, lease terminal cleanup and write abort cleanup.
We do not simulate an unlocked owner with outstanding debt or claim an
approved unlock lifecycle; the predicate checks debt independently of state.
Exact measured PG17 catalog:
efde00946592a97c8474c6403361eb3e50b796fa844ac66ae929934a3c25605e.

Historical D7 residual (superseded by F1 for closed transient outcomes): if a batch commits but its response is lost and a
transport failure is returned, the conservative unknown-error policy may
quarantine its still-pending source until reviewed. It cannot claim a
receipt or resume authority on that uncertainty.

### F1 / F2: transient drain diagnostics

The fixture drain's closed transient failures are SQLSTATE `40P01`, `40001`,
`55P03`, `57014`, and `StoreError::Unavailable`; none is terminal evidence.
The failed call returns the original error. A later exact-source call reads
committed state, including the receipt if the previous commit response was lost.
Unclassified failures continue the existing quarantine path, and invalid-source
or guard errors are not converted to success. The new append-only 0068 retry
journal is source-specific operational evidence, never a receipt or quarantine;
three total recorded failures for one source cap automatic scheduling after
those records commit (not a global cap on concurrently preselected calls). Attempt
3 is a persistent warning; the selector prefers fewer attempts and waits two
seconds times the previous attempt before selecting again. Waiting or paused
sources cannot block other runnable sources. An explicitly requested exact-source
fixture call may still settle after contention clears, without clearing any
warning or removing a quarantine. This is a lifetime source budget rather than
an unbounded consecutive-error reset, intentionally conservative. Diagnostic
writers serialize on a source-scoped advisory lock without taking the contested
registry/head. The diagnostic table never enters admission/receipt predicates.
A database outage may also prevent recording the diagnostic: return the original
transient error and emit a redacted warning, never invent durable evidence. A
source already settled/quarantined while the failure was being handled need not
record another diagnostic. Source operation provenance is checked, but the app
role asserts the closed error category; it cannot be independently proven by a
separate transaction. False reports can pause scheduling, not authorize access.

F2: 0064's `source_xmin=pg_current_xact_id()::xid` equality detects an
outer-transaction source; rows inserted under SAVEPOINT have a subtransaction
xmin, not the outer xid. The same proof is not valid for such rows. Release the
mark savepoint before writing the documented diagnostic and keep the original
source creation in the outer transaction (existing path). A sub-xid does not
match that equality; do not rely on it as a generic same-transaction witness.
The same-xid cut-source creation guards in 0062 already refuse a source created
under a nested savepoint, so the supported adapter cannot produce such an
obligation. 0064's manual-review rejection of a source from the outer transaction
is not itself a general subtransaction-proof test; do not extend source creation
without re-evaluating it. No authorization is derived from these diagnostics.
The 0064 historical guard is not changed here.

### Quyết định về dấu và pending

Claude đã quyết định giữ điều kiện pending hiện tại, vốn yêu cầu biên nhận hết hạn ngay cả khi đã ghi dấu thu hồi thật. Điều kiện này giữ chặn bảo thủ đối với các loại bằng chứng liên quan khác. Việc ghi dấu không tự tạo biên nhận, không tự mở quyền và không thay predicate pending trong F6.

### F4 / F5 follow-up (lịch sử, thay thế bởi F6)

The closed transient set also includes SQLSTATE class `08`, `57P01`, `57P02`,
`57P03`, and `53300`, all recorded as `unavailable` (same journal schema).
These are changes to availability classification, never authorization. At
attempt three the automatic scheduler waits 900 seconds from the immutable
third observed_at, not forever. Earlier attempts keep short cooldown; lower
retry counts sort first. Once the long cooldown elapses the exhausted source
can be selected at lowest priority. An already committed warning remains
immutable. Additional failures after the third cannot advance its clock or
add more rows; subsequent scheduler calls can select it again after the one
cooldown expires, so this is not a new periodic backoff mechanism. The caller
must pace repeated polling; the persistent warning is not removed. This is the
reviewed Rust-only scope; no new diagnostic schema or receipt authority.

### F6 — retry sau khi cạn

0070 lưu tối đa một mốc lỗi gần nhất cho mỗi nguồn đã có ba lần thử. Guard lấy giờ DB, từ chối xóa và không cho thay định danh hay lùi mốc. Ba dòng retry cũ vẫn bất biến. Khi một lần thử tiếp theo lỗi tạm thời, giao dịch chẩn đoán riêng cập nhật mốc mà không khóa registry/head. Selector nghỉ lại 900 giây từ mốc này và ưu tiên nguồn lâu chưa thử trong cùng mức attempt. Mốc là dữ liệu vận hành, không là receipt hay thay đổi pending, quarantine hoặc admission. Nếu không ghi được chẩn đoán, caller vẫn nhận lỗi gốc và có cảnh báo; không thể dựa vào mốc chưa ghi để bảo đảm nghỉ.

Kiểm thử thời gian thực dùng nhánh fixture cooldown 5 giây để quan sát lỗi sau cooldown, nghỉ lại và xoay vòng. Đường mặc định truyền 900 giây; chưa chờ đủ 900 giây thật trong các ca F6 này. Không thay cơ chế mở khóa hoặc đóng tài khoản.

### G1: equivalent history inversion predicate (0069)

The old predicate reports a pair of non-NULL sequence/time rows with strictly
increasing seq and decreasing time. For each distinct non-NULL sequence with
non-NULL times, group its minimum and maximum time. If adjacent sequence
groups are ordered with earlier maximum <= later minimum, transitivity makes
all earlier/later pairs ordered. Conversely any adjacent group violation
selects actual rows attaining the extrema with strictly increasing sequences,
so is an old inversion. Equal times remain valid; rows of identical seq are
not compared by this predicate, and the independent duplicate-sequence check
continues to reject them. NULL axes are excluded exactly as the old strict
SQL comparisons did. The migration replaces only this predicate in
`validate_account_access_tickets`; the other function bytes, three deferred
per-row trigger calls, generic guard rejection, history batch256, and ACL
remain unchanged. No fixture guards, deadlines, or history boundary were
relaxed. Fixed-seed PG17 differential tests extract the actual migration
predicates and compare 655 cases against an independent pairwise oracle;
four mutations are distinguished. Isolated native history ran all three
4095/4096/4097 assertions and exact fresh-pool reconciliation in 101.49s
(previous unchanged fixture 2026.44s). At 4096 and 4097, real single-mark
statement and deferred COMMIT under explicit statement_timeout=5s and
lock_timeout=3s measured 2/8 ms and 2/9 ms respectively. These are specific
Mac/PG17 local measurements, not a general latency bound or CI receipt.

### K — Immediate account cut across existing Space read views (fixture only, 0071)

The relevant-account predicate now includes the reader **and** the current
Space owner. The immutable view stamp binds the owner at view issuance plus
both accounts' lock/closure generations. Every positive chunk/egress reads the
current Space owner under the same transaction's canonical registry/account
head locks and compares the exact view stamp with a fresh pair snapshot.
Either account not unlocked/active, an unresolved account cut, missing
stamp, moved owner, or unknown state is fail-closed. Ordinary member
departure is not an account cut; existing member/device charge and grace
rules remain unchanged.

The database replaces the existing live-read guard in the new migration,
not any historical file. Positive binding/challenge/consume/permit/progress
mutations use the same view gate; no-binding signed read and signed
non-read consume additionally require the live account pair. Non-read
successful completion is also denied during a cut because this historical
journal has no independent evidence of zero-byte completion. Exact abort,
deadline observation, challenge burn and terminal purge remain cleanup,
not authority. The direct trigger path may already hold its target row;
canonical registry/head/Space acquisition uses NOWAIT rather than a
reverse-order wait. The Rust path takes the sorted pair and both heads
before the dependent cloud/Space/session/ticket rows. On a changed owner
candidate, deny instead of extending the lock set after obtaining
dependent rows. Normal same-pair access remains supported.

The owner's immutable expiry source does not certify terminal member
authority while a pre-source member binding, unburned challenge or
issued/served permit is still within its real deadline. One shared
read-only deadline predicate is used by the receipt guard, worker Waiting
and due selector; it does not mutate the member's journal or manufacture
closure/burn/egress evidence. Wait is bounded by the actual ticket/sidecar
deadline (terminal parent does not keep the binding alive; unburned or
unsettled sidecars conservatively wait for their own deadline). A current
owner may conservatively wait for old views on that Space; a former owner
still retains its original stamped pre-source views until the deadline.
No post-source new grant is included. The receipt holds the affected
registry/head; all positive operations serialize on that registry, and the
receipt/worker never takes a member row lock to inspect these deadlines.

**Byte/authority path inventory (fixture scope):**

| Path | Gate or reason outside this cut |
| --- | --- |
| Lease issue / renewal / new read ticket; preview and prefetch | Rust actor_view checks owner eligibility; lease load checks exact view/account stamp; 0061/0067 guard view and admission, 0071 strengthens current view and read-binding gate. Preview/optimized/original ticket object kinds share the same gate, prefetch is not a bypass. An isolated signed lease row is not byte authority without a valid view and binding. |
| Challenge, consume, permit, broker serve, egress, including after restart | space_fixture_read::lock_scope/fresh_authority and 0071 DB positive triggers; app dev_read_http maps denial before grant, fake_read_broker claims one use before provider range, dev_read_proxy requests Egress immediately before yielding one bounded chunk. Restart reads durable scope, does not restore cached authority. Challenge burn/finish/abort/expiry can still clean. |
| Space ownership/cloud migration member reads | Same current view/binding gate; old owner view and old transfer source/object/connection fail current scope after publish; existing lifecycle/transfer/source guard retained. |
| Internal provider-to-provider transfer copy and purge worker | Worker-only ciphertext movement, no member read ticket or client plaintext route. Copy authority already requires live source/destination account state, lifecycle/fence and recipient session; purge is cleanup. Not a substitute for member read authority or proof of production key custody. |
| Vault relay transfer / preview | Separate account/transfer/destination binding and relay reader/lease/fence guards, no Space owner or member-read view. Relay upload preview is non-authorizing; this migration does not change vault relay policy or claim a new relay security gate. |

The egress linearization point is the guarded DB commit, before yielding
a chunk. A commit of the owner cut first denies the next authorization; a
chunk authorization committed first is counted as already authorized.
The fixture does not claim it can recall bytes previously delivered or
prove deployed socket timing from a store test. Proxy deadline and
per-chunk online authorization remain separate from provider IO and
production deployment evidence.

### L — Follow-up boundaries after 0071 (fixture scope)

- Historical signed non-read entries have no immutable account/owner epoch
  stamp, unlike Space view/read bindings. 0071 gates their positive consume
  and completed transitions on the live pair (including the current owner
  and unresolved obligations); abort remains cleanup. This does not prove
  the historical entry could never match a later otherwise authorized
  account/owner state after a future unlock, nor does it make the legacy
  non-read journal a new production byte/admission path. Any future native
  non-read issuance must bind the appropriate authority epochs/owner and
  preserve the immutable cutoff; no change to unlock or new route here.
- The application role can invoke `app.space_fixture_live_pair_snapshot`
  directly. This fixture grant exposes a bounded owner/account-head
  projection for a supplied actor/Space and takes canonical locks; it is
  not an authenticated user-facing query and not a proof of membership.
  Review grant scope, caller-supplied identities, enumeration/lock pressure
  and production API boundaries before promotion. Never expose this helper
  as a route or treat its success alone as a byte authorization.
- The direct trigger path uses NOWAIT for the canonical registry/head/Space
  acquisition because the dependent target row may already be locked.
  Contention therefore refuses a positive mutation (SQLSTATE 55P03) rather
  than waiting in reverse lock order. This is fail-closed availability
  behavior, not a guarantee of eventual success or a latency benchmark.
  Any retry must re-evaluate the current authorization; no blind retry.
- The unlocked-owner + pending-debt case in K is an explicit synthetic
  predicate in a disposable PG17 transaction, rolled back; it does not
  assert reachability through the guarded 0065 unlock transition, a real
  unlock, or completion of account closure/production security unlock.
- A view's four account counters and owner ID describe account authority,
  not the Space's historical transfer epoch. If the original owner returns
  and both accounts' counters are unchanged, the account-view predicate
  alone can match again. A legal ownership transfer requires the Space
  epoch and policy to strictly advance (0001 guard, 0017 lifecycle, 0054/0060
  transfer bundle), retires old source objects and leases, and has its own
  read lifecycle cut. The old view/ticket/permit must not authorize another
  chunk on that basis alone; an actual same-epoch owner change is not an
  allowed transition. The 90-second signed TTL is an independent bound,
  not a substitute for these fences.
- The receipt guard uses the canonical registry/head locks and real DB
  observation time. READ COMMITTED is the native adapter's normal
  transaction isolation; a stale REPEATABLE READ/SERIALIZABLE snapshot
  must never synthesize a positive expiry receipt. A missing obligation,
  guard refusal or serialization failure is not completion. Use a fresh
  transaction and re-evaluate actual deadlines; this note does not add a
  new isolation-dependent write path or a production proof.
  The real fixture A→B and guarded B→A same-epoch/epoch-rollback attempts
  are distinct evidence from a read-only projection of the original
  account stamp. On this snapshot a legitimate attempted rejoin of A
  after retired-source cleanup is also refused by the lifecycle operation
  matrix (SQLSTATE 23514); a successful second ownership transfer through
  that adapter was therefore not exercised. This is a separate functional
  residual, not a security guarantee to rely on or permission to change
  the lifecycle matrix in this test-only follow-up.

### M — complete lifecycle last-operation projection

The L rejoin failure above is historical evidence on the L snapshot, not
an intended prohibition. M replaces partial last-operation assignments in
the fixture adapters with a single projection of the domain's typed last
operation. Each existing guarded UPDATE writes all five operation columns
and all eighteen parameter columns atomically with the lifecycle state;
inapplicable parameters are NULL. Observations retain the domain's exact
last operation, including its recorded outcome. The legacy recovery
member reference remains in the paired immutable system-departure
record, not the last-param member column. A native catalog contract
compares this inventory to the fully applied PG17 schema. No CHECK,
migration, authority rule or production route changes.

Actual post-transfer third-party join and former-owner rejoin both
succeed and rehydrate for an exact retry on the M fixture. The former
owner can submit the reverse-transfer request, but a successful second
copy/publication is outside this fixture's first-storage-genesis scope;
the guarded reverse attempt does not move ownership, can be cancelled,
and the original read authorization remains cut. This is not evidence
of a completed round-trip transfer or a change to the proof/authority
requirements for future transfer support.

### L/M follow-up — projection boundary

The four last_param_within_* columns are in the assignment inventory so
supported writes clear them, not because the fixture implements
ResolveOverLimit. That operation (and its WithinLimit fingerprint) is
not supported by the native fixture projection; no new authority to
resolve over-limit is inferred. Closure evidence in L is synthetic
fixture evidence only, not a production account-closure path or a
claim that unlock/closure has been implemented. The transfer tests check
both readiness amounts and every persisted commit parameter individually;
unsupported kind/parameter combinations fail closed.
