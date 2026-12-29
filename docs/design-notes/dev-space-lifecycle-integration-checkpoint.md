# Local Work8 integration checkpoint (not final)

Real merge of published Work7 `ec3076b` into Work8 `e4b89e4` preserves both
histories. This checkpoint is local only and precedes the final Work7 review
correction. Do not publish, mark acceptance criteria or claim release readiness.
Provisional migrations 0053/54 are not merged or immutable release artifacts.

Actual isolated PG17.12 prefix/catalog applies. Provisional final fingerprint
`1819f91aaf303a60e21fa7e6162eb20a79189a6e6a0a7a34286ded63fb1cdf3f`
(104 tables, 169 functions, 258 indexes, 224 triggers). Old detached exact
`e4b89e4`, raw test-only additions: request-without-head actual RED (old raw
statement accepted 1 row, transaction rolled back; no old commit claim).
New raw same-transaction test GREEN 1/1 incl pure manifest denial, subtransaction
rollback, direct witness mutation denial, two distinct head bumps, cleanup
on commit/reconnect. Actual native request/cancel GREEN 2/2 incl both real
transactions and atomic pair +2, old upload denied. More tests still pending.

The nonmanifest head witness uses full top transaction xid8, one use per
lifecycle/storage authority change, and deferred deletion at commit. A shared
head version for both axes is permitted only for exact typed ownership composite
with final published run binding. No genuine provider/PoP/G2/AC claim.

Work8 further pending: final Work7 correction merge and repin; all native/TCP,
static/ordinary checks; supported phase/minimal device revocation incl mixed
Spaces; test-only genuine fake capacity cloud-policy lock/clear is incomplete
(unregistered Rust adapter checkpoint, no actual provider or normal API yet);
expiry extension policy explicitly HOLD, no active extension semantics; audit
purged valid historical fixture seam unresolved; actual 30d due historical
fixture unavailable, no fake clock; approved operational escalation only
retains quota/owned slot, no auto terminal/release. Account lock/unlock upload
binding is Work9's exact source authority contract, not fabricated here. Terminal
retired-source receipt after Deleted remains policy-open; no invented ledger.
