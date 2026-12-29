# Synthetic Space lifecycle integration review (local candidate)

This is a local fixture candidate, not an acceptance or release claim. The
reviewed Work7 branch was merged by history (no migration 0051 change), and
provisional 0053/54 were applied on PostgreSQL 17.12. The actual final catalog
fingerprint is `6c0b74634df86bc3f0dbd21667a1a07ad3aa935fdd0339e86549f26cbd2fa8c2`
(104 tables, 171 functions, 258 indexes, 229 user triggers). No real provider
credentials, user data, device attestation, key rotation proof or G2 claim.

## Authority transition matrix

| Scope | Implementation and local evidence | Remaining distinction |
|---|---|---|
| Write-affecting Space transitions | `0054_space_transfer_fixture.sql:608,663,694,726`: genuine non-manifest head version, transaction-local single-use witness, exact source and deferred cleanup; actual app-role raw negative controls and rollback/reconnect in `space_upload_fence_fixture.rs:65`. | Future distinct lifecycle phase is covered by the generic phase comparison; Frozen is not represented by the present domain. |
| Request/cancel ownership transfer | Actual native separate transactions and one atomic pair with two distinct head advances; old upload refused, fresh upload valid (`space_transfer_fixture.rs:1015,1094`). | No fabricated read cut when domain retains lawful source view. |
| Cloud policy lock/clear | Actual synthetic provider TCP capacity observation bound to current exact owner/Space/cloud/storage/fence (`space_fixture_cloud_policy.rs:102`). Applied typed domain read-cut generation in 0053, checked per chunk; same provider full then verified erase then clear. Actual old read/old upload denied, fresh lawful read/upload succeeds (`dev_transfer_http.rs:1367`). | Only the explicit fake provider-full condition, no production classification or actual security unlock. |
| Expiry | Actual real-second expiry both orders; legal timed lease/ticket before actual 110s Space expiry, device revoke preserves expiry, previously reserved upload denied (`space_lifecycle_fixture.rs:275,332`, `space_security_fallback_fixture.rs:672`). | Ticket naturally expires by Space deadline; no claim it remains live after expiry. ExtendSpace is explicitly not supported in this candidate. |
| Recovery hold and recover | Actual PG hold/recover and stale upload denied; actual before-deadline 24h hold recovery and direct deadline-tamper denied (`space_lifecycle_fixture.rs:87`, `space_system_departure_fixture.rs:315`). | Native domain simulated exact 24h boundary is separate; actual PG expiry-first after real 24h remains unrun. No backdated fixtures or disabled guard. |
| Overlimit / owner publication | Actual verified nonempty transfer and atomic paired quota/member/owner/storage publication, exact overlimit observation and retired source verification. | Separate actual resolve-over-limit fixture route and real entitlement proof unavailable; no fabricated clear. |
| Cloud storage authority | Nonmanifest witness applies to storage authority axes as well. A shared lifecycle/storage version is allowed only for exact verified owner publication with matching run, source/destination and final operation receipts. Historical prefix52 owner subset positive preserved, final54 incomplete subset denied, actual verified native composite positive. | No fake cloud migration adapter or actual migration begin/abort pair. |
| Account lock / close | Prior Work7 monotonic account read-cut guards and exact regression suites remain intact. | Work9 must apply real account operations, session revocation and exact account/Space upload authority binding. No short unlock or stored-session resurrection claim. |
| Security lock/clear | Real native or independent minimal permanent device fence; applied security-lock source read cut. | Actual security unlock and DEK/key reconciliation unavailable; no fabricated clear. |
| One-way transitions / delete mode | Generic phase, owner/member, policy/epoch, expiry, delete-mode axes are guarded. Actual verified deletion and quota release after provider verification. | No new delete-mode mutation route; conservative fence on any actual transition. |

## Device revocation and deletion

Actual tests cover RecoveryHold, DeletePending, already-inaccessible Deleted,
voluntary waiting/copy, actual overlimit, actual expiry and pending retired
source. They preserve actual state membership/obligations and cut old content.
Mixed Spaces and unsupported journal history are exercised with real PG17;
full ledger is constructed via test-only server-owned genesis capacity20 and
20 actual legal domain operations, not a bypassed constraint. The normal
capacity remains unchanged. See `space_security_fallback_fixture.rs:192,265,
504,584,672` and `space_transfer_fixture.rs:291,993,1002,1010,1150`.

The narrow minimal path does not depend on loading a complete unsupported
aggregate. Active valid audit with a real retention-purged prefix remains a
mandatory unrun case; no user-approved valid historical clock fixture is
available. Retained copy/source/provider closure-specific states and definitive
provider failure journaling remain unavailable actual adapter paths; no invented
stored states or terminal claim. The existing wider security source time bound
is unchanged and needs separate review if operational data warrants it.

Actual deletion worker Claim invokes one bounded independent operational audit
scan for an overdue 30-day episode, with exact earlier native episode, no
inferred history, observed DB time, provider progress and immutable receipt.
No automatic quota/owned-slot release, reopen, terminal assertion or notification;
verified cleanup remains independently runnable. Actual early/future-date raw
negatives and early worker no-receipt checks pass. No actual 30-day historical
expiry run. See 0053:218,241,255, `space_fixture_deletion_worker.rs:56` and
`dev_lifecycle_http.rs:86`.

Retired source cleanup uses exact sorted current/historical participant locks,
verified source-only purge and current former-contact eligibility; actual
notification receipt race both orders, no real external send. The policy for a
retired-source receipt after destination Deleted remains open: no invented
post-Deleted lifecycle or audit operation. The nonempty copied ciphertext is
not promoted to new-epoch read authority without real key reconciliation. The
per-object deferred coverage cost remains conservative; no scale claim.

## Local verification receipt

Actual full native guard 171/171 (146 PostgreSQL, 21 app, 4 seed, names once,
zero failed/ignored). Actual transfer16/16, security5/5 including 110s expiry,
read16/16 and 301-ticket retention, actual TCP transfer/cloud4/4, lifecycle
worker kill/restart1/1 after real 120s claim expiry, prior read TCP2/2 and all
other groups passed. The two subsequent fixture-only lint changes bundle
unchanged source-cleanup event fields and remove a constant-true fallback
argument; SQL, event scopes, guards and authority are identical. Affected final
native security5/5 + transfer16/16 and actual transfer TCP4/4 passed again.
Warning-denied fixture/workspace/all-feature Clippy, Docs60/60, exact guard11/11,
static6799/2948, migration runner103/103, actual Docker PG17 exact catalog/ACL,
fresh/reconnect/populated upgrade, historical owner and role drift controls
passed. Ordinary workspace 4173 passed, 0 failed, 62 explicitly ignored PG opt-ins;
explicit token-broker all-features47/47 and proxy all-features34/34 (including
child and doctests), total4254 passed, 0 failed. No gate/AC change, no remote
publication. These local fixture checks do not close the stated review residuals.
