# Dev Space lifecycle followup — local fixture review

> **Local final candidate — actual catalog pins remeasured; local verification complete.** Merged
> main `ec97db0` via Claude `2f9b69d` contributes the exact worker-clock migration 0055; the
> former 8B clock 0058 had a byte-identical function body and is removed.
> Only unmerged files moved: delete mode 55→56, cloud migration 56→57,
> provider failure 57→58; expiry 59 and transaction genesis 60 retain numbers.
> Internal delete-mode constraint names now use suffix 0056; later DROP
> references renamed consistently without changing predicates. Main 0001–0055 remains byte-exact. Actual disposable PG17.12
> catalog fingerprints measured sequentially on the reordered chain:
> 55 `a2b72824b32effa245d0474a6ed2d3313772cec7a50f4d8c50512bfc72b6f120`;
> 56 `22b29ac5e1b8424ea53dc580291765e367cfab32dca5a059027adc8accecebfe`;
> 57 `675ebbec1e2e7d0a42bce220cc1a671ecee9362855f6e97cc32610d2665b7e7b`;
> 58 `a961634f45fb2b38a986b2e795df40af4de7723e394999c55e8b00ffaf9ebd62`;
> 59 `7a590b6118e122f2aef7adfe12f1e5c9f6911784a12d46902ddb76579ded9899`;
> 60 `7f5059d7e72771eea86d87dd906b47be69536eac11646c35c86b5618d3f6bb95`
> (111 tables, 193 functions, 279 indexes, 257 user triggers).
> Prefixes 56–58 changed only because the constraint names changed; prefixes
> 59–60 independently measure identical prior catalog after those constraints
> are dropped, not an inference from commutativity. Historical evidence below belongs to the
> prior numbering/tree and does not attest this merge. Original `fa7bb87`
> and its dirty test remain untouched. No remote, gate, policy or AC claim.

Status: local candidate stacked on exact Work8 checkpoint `ac84ab2`; no
remote, merge, AC or gate claim. All identities, provider bytes and proof
assertions below are disposable fixtures. Migration 0055–0058 is provisional
until the actual approved merge order is established. Earlier migrations
are byte-unchanged. Exact PostgreSQL 17.12 prefix58 catalog:
`73dd088cdda25a84898b28036abdcb6b21502c45c96c7236c1628d72981a793d`
(108 tables, 184 functions, 272 indexes, 249 user triggers).

## Final local verification after the actual main merge

Base `2f9b69d78d2b7dafa57e28fc6c15f01d5fdc1ffb` contains main
`ec97db042386b1610b4ba1e2c609c433a01d4e00` and both main fixture
clock corrections plus the worker pooled-readiness fixture. Old
migrations 0001–0055 remain byte-exact. Local final candidate passed
PG17 apply/resume 11/11 exact lanes (128.10s), native 169 PostgreSQL +
27 app + 4 seed = 200 exact tests once (642.02s), 0 failed/ignored;
static 6868 controls, 2992 mutations (399.55s); workspace 4175 passed,
0 failed, 62 opt-in ignored (121.26s), clippy all targets locked
13.43s, fmt and metadata locked, runner 75/75 and native guard 16/16,
docs CI guard 3/3.

**ExtendSpace characterization, not approval:** the new independent
PG17 test uses real 3-second expiry and an existing real guarded lock
source transition with a still-live bound fixture session to isolate
the current restriction mapping. Current fixture accepts extension,
advances the policy/upload fence, leaves the account locked, and denies
new read lease. CTO-AUTH-01 §4 specifies that real LockAccount revokes
ordinary sessions. There is no claim that a production locked actor can
authenticate or that the current extension interaction is approved;
Smith decides this policy, and neither domain nor SQL policy changed.

Residuals: one cloud migration per Space in this fixture; a Space with
that history cannot transfer ownership in this implementation. Cloud
migration only covers begin/abort/verified purge, not an actual copy;
the final purge requires both cloud connections. FromJoin deadline
after member departure remains unknown and fails closed. Existing
provider/security/overlimit and post-Deleted source receipt open
decisions remain unchanged. No AC or gate promotion, no push or merge.

## Authority transition matrix

| Pair / transition | Actual fixture evidence | RED / residual distinction |
|---|---|---|
| Request/cancel ownership transfer | Existing actual native `waiting_request_cancel_never_revives_old_upload_fence`, `request_and_cancel_in_one_transaction_require_two_distinct_head_advances`: distinct and same-tx bumps, stale verified upload denied. | Generic old lifecycle-only head control accepted a row and rolled back; not a separate old-code RED for every pair. |
| Cloud quota lock/clear | Existing actual TCP `fixture_cloud_policy_tcp_lock_clear_old_read_and_upload_never_revive`, same fake drive actual zero→verified restored capacity, stale issued/in-flight read and old upload denied, fresh lawful read/write. | Separate actual authority distinction; no real provider or security unlock. |
| RecoveryHold/recover | Existing real PG native before-24h recover and stale upload deny, direct deadline tamper deny. | Physical 24h expiry-first not run; native domain simulated boundary only, no clock seam. |
| Overlimit/resolve | Existing actual verified ownership composite enters overlimit, source verified cleanup, device revoke preserves quota lock. | ResolveOverLimit absent closed sensitive grant mapper, Smith-open; no manufactured clear. |
| Expiry/extend | Approved native PG17 fixture only. Actual `space_extension_fixture::extension_real_elapsed_authority_and_both_race_orders` 124.73s: four real 110s deadline Spaces, both expiry/revoke transaction orders, all-account cut, no old issued/in-flight byte egress or old verified upload revival, lawful fresh read/write/invite, real second expiry. `space_expiry_extension_guard_fixture` 2/2 exact raw controls. | Prior adapter absent; raw generation1 RED corrected exact native genesis0→1. Earlier long fixture-only assumption failures corrected without changing TTL/session horizon/owner metadata policy. Old fixed90s tickets naturally expire; durable owner+member generations independently prove fence cut. Real proof/PoP not claimed. |
| Delete-mode actual pair | `space_delete_mode_fixture::delete_mode_change_cuts_old_verified_upload_and_preserves_manifest_until_fresh_commit`: Recovery24h→Immediate→Recovery24h each exactly +1 nonmanifest fence, old verified upload denied, fresh commit lawful. `delete_mode_member_denied_exact_member_notice_and_raw_source_forgery_denied`: member denied, exact member notice, forged source denied. | Old adapter unsupported; not an independent old-code RED. True mode changes only, same-mode new operation denied rather than fake success. Native grant maps ChangeSpaceConfiguration→ChangeDeleteMode, exact session/mode/operation/fence + paired account and Space ledger/audit. |
| Manual cloud migration begin/abort/verified cleanup | `dev_cloud_migration_http::fixture_cloud_migration_tcp_begin_abort_verified_cleanup_old_upload_never_revives`: native Begin→Abort before copy bytes→actual fake destination DELETE and independent authenticated verification→native ConfirmCleanup Idle, native quota Held→Released only after proof, exact pending notices, stale write denied/fresh postterminal succeeds. Actual TCP owner/member source bytes in all lawful phases; pre-Begin issued/served source reads remain valid because source authority did not change, destination denied. Native `raw_cloud_migration_axes_witness_and_roles_fail_closed` direct wrong alias/session/member/source/witness/deferred provenance/role negatives, rollback only. | Old storage witness already denied stale writes; old idle-only source-read guard would deny active source (static, not old actual RED). First manual pre-copy abort slice only; no full copy/progress/ownership commit/second migration, no real provider reauth or dispatch. |
| Account lock/unlock/close | Existing Work7 real PG account cuts; subsequent account API separate Work9. | Lawful unlock waits24h, no short fake unlock. Old upload account epoch binding separate Work9. |
| Security lock/unlock | Actual native and independent fallback security revoke cuts below. | Real DEK/key reconciliation and G2/clear path not available, no fabricated unlock. |
| Other one-way phase/owner/member | Existing exact lifecycle/storage one-use witness, actual verified owner publish and system departure, verified deletion and quota release only after confirmed purge. | Generic future Frozen/domain absent not exercised. |

## Device revoke — state independent

Existing Work8 actual native valid full ledger, unsupported history, mixed
normal+unsupported Space, RecoveryHold, DeletePending, Deleted, lawful
observed expiry, waiting/copy, actual overlimit and retained source cleanup
obligation, verified old-source deletion, all content cuts and no fabricated
audit. New explicit controls:

- `space_security_fallback_fixture::device_revoke_while_cloud_quota_locked_preserves_policy_and_all_content_cuts`:
  genuine native cloud policy lock via scoped synthetic capacity fixture
  (separate existing actual fake-provider TCP capacity proof); revoke commits,
  cloud flag retained, effective security and exact policy/upload fence +1,
  old permit egress0 and verified upload denied.
- `dev_lifecycle_http::fixture_lifecycle_tcp_definitive_failure_mixed_space_revoke_zero_new_bytes`:
  fake provider explicitly configured for actual present registered object and
  exact episode/claim/fence, independent authenticated verification, native
  DefinitiveFailure keeps DeletePending/progress and source bytes, quota/slot
  retained, no DELETE or completion claim. Real device revoke across failed
  owner Space + normal participant Space: both old permits 0 new bytes, old
  upload denied, exact retry no extra event. Native direct source forgery and
  mismatched receipt negative; generic transport/unverified failure is not
  definitive. Later confirmed cleanup remains separate, no auto terminal.
- Actual second cloud TCP case revokes real secondary in both Copying and
  AbortedCleanupPending, preserves exact migration phase/Held quota/source/
  destination cleanup obligation, effective security and old egress0. No fake
  unfreeze or security unlock.

Active lawful audit-purged historical fixture remains mandatory BLOCK until
an approved real historical time seam; no disabled guard or backdating.
Closure-specific retained provider/retained copy, post-Deleted source receipt
policy, actual security unlock and overlimit sensitive grant
remain separate decisions. Cloud migration domain explicitly freezes ordinary
membership/config/file/ownership/delete/closure changes until verified
cleanup; exact composition policy Smith-open. Device security revocation is
independent and does not invent an ordinary membership/closure exception.

## Authoritative worker clock

Controlled old exact checkpoint PG17.12: actual app role holds exact object
row lock, samples DB whole-second, waits to next actual DB second, then makes
copy claim, copy verification, cancelled destination purge claim or purge
receipt CAS. Four target statements reject 55000; rollback-only guard
controls, not proof of provider bytes. New additive 0058 uses one actual
locked-row trigger time for worker lease/event; proposed timestamp still
recent and not future, proposed lease exactly +120s, receipt time matches
proposal; null/wrong input denied. Actual old lease expiry, exact phase,
source, recipient auth and CAS checks unchanged. Adapter consumes RETURNING
actual generation/time/deadline and uses actual source-cleanup event.

Actual isolated GREEN6/6: four controlled boundary cases, raw wrong 121s
lease and wrong receipt time denied, actual 120s expiry late native and raw
receipt denied without mutation. Existing native transfer16/16 and TCP4/4
actual regressions passed on the same clock guard body. No separate old RED
for retired-source purge, which shares exact stamp branch.

Separate actual batch reservation clock control: exact prefix58 two committed
objects, native BeginTransferCopy inserts first reservation, then observed DB
whole-second reaches started_at+3, second INSERT fails55000 and entire run
rolls back to waiting (old RED). Additive 0060 DB stamps full xid8 immutable
run genesis, historical NULL/no default, only same-transaction native
reservation with exact started_at and source/ledger/head may cross 2s.
Actual new GREEN1/1 plus full clock7/7 including real120s late receipt
denial. Same-source savepoint probes reject supplied stamp, wrong time,
future time and wrong run, late transaction INSERT denied, worker role
42501, immutable stamp mutation denied. No UPDATE clock/lease change.
Catalog confirms nullable xid8/no default; no inferred historical run.
No actual persisted old transfer-run upgrade plant claimed.

The historical owner-composite SQL fixture also had a separate stale
transaction timestamp at invite acceptance. Controlled actual prefix52
old consumes after actual real second and old acceptance rejects55000;
corrected fresh DB acceptance preserves original incomplete transfer
COMMIT55000/no mutation, complete accepted and same-owner control. Only
fixture timestamp changed, no old migration or invitation policy change.

Local exact PG17 native guard: 157 PostgreSQL + 24 app + 4 seed, 185/185 listed names exactly once, zero failures or ignored. Docker full, static 6842/2973 controls, PG fixture strict Clippy, broker/proxy all-feature strict Clippy and 82 tests, Docs60, runner103, guard11, fmt and metadata locked all passed. Ordinary strict workspace Clippy passed; all ordinary unit/integration groups completed (3259 passed, 0 failed, 62 PG opt-ins ignored), then ordinary doctests were deliberately paused at the boundary to transfer the shared build target to the higher-priority Work10. Full ordinary doctest receipt remains pending. ExtendSpace later approved and tested in separate local slice; only exact owner-primary synthetic server-verified one-use proof, no normal route. Current trusted owner may lawfully obtain metadata lease during SecurityEvent lock, but exact committed-object challenge/permit byte path stays denied, revoked secondary denied, and fresh upload denied. Final full suite will be rerun after remaining approved slices. This note does not claim release readiness or other Smith decisions.

## Reordered queue and voluntary copy cloud-lock controls

On the reordered prefix60 catalog, the first native transfer run passed 19/20;
`copying_cloud_lock_clear_never_revives_old_claim_and_owner_can_cancel`
reproduced actual SQLSTATE23514 at the native cancel, with a separate isolated
PG log identifying `space_lifecycles.ck_space_lifecycles_last_operation_matrix`.
Only the obsolete `last_param_cloud_policy_state` field is reset when replacing
the operation record with request/cancel; actual cloud policy lock, generation,
authority, fences, and all SQL constraints are unchanged. The final targeted
actual test passed both cancel-while-locked and cancel-after-clear branches:
old copy claim permanently denied, cancel preserves existing cloud lock flag,
verified destination-only purge, source registry/quota/ownership unchanged,
then a fresh lawful request uses a different destination object. No old-run
automatic resume or reauthorization. Test-only corrections decode numeric
quota bytes exactly and qualify the transfer run identity in a joined query.

`bounded_copy_queue_cursor_crosses_batch_and_wraps_distinct_runs` was green on
actual reordered PG17. Five stale runs cross the four-run traversal bound;
a replacement worker UUID with a shared app store makes progress, while two
fresh app-store instances each restart the in-memory cursor and cannot reach
the healthy run in that first bounded call. This is an explicit process restart
residual, not a durable scheduler guarantee. Holding the first lawful object
lease allows later object progress; an invalid object mapping within one Space
cannot be manufactured through legitimate fixture authority, so no claim that
all per-object invalid mappings are skipped. A production durable per-object
next-attempt mechanism remains a design decision; no new authority or generic
exception swallowing added.

The expanded prefix60 clock lane passed 10/10 on actual PG17 (129.83s),
including A's six boundary controls (both purge directions) and B's same-tx
batch genesis control. Full final suite and ordinary checks still pending.
