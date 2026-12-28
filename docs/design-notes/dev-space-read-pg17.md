# Work 7 — local PG17 fixture read authority

Not production access, real PoP, provider OAuth, G2, or gate/AC evidence. This slice is stacked on Work 6; normal executable still denies and does not register fixture proof parsers. See [transport note](dev-space-read-transport.md) for wire and storage-process boundaries.

## Durable authority

- App owns actual domain Lease and AccountAccessTickets rehydration, mutations and DB transaction. A view-session sidecar permanently binds its original authenticated, device-bound session and absolute deadline. Independent configuration provides expiry from creation or first join. Time-limited leases clamp to it, and renew uses the same session and lineage. SQL row generation is per-row CAS (new row 1), domain generation is lineage position; superseded row cannot be replayed. A rejoin with ambiguous first-join anchor and co-online presence modes fail closed. No lease/ticket is inferred from unbound OTP.
- A signed read entry is stored alongside an immutable sidecar with exact registered committed object, digest, size, version, Space state version and synthetic key version. Scope is independently derived through app, not caller/provider URL. Read and write both enforce the shared live 4 / rolling 20 / prefetch 60 caps; terminal expiry frees live slots without refund.
- A random fixture proof is bound to the exact ticket, range and one-use challenge. Consume first commits challenge burn (including wrong/expired proof), then CASes issued ticket; failed proof cannot consume the ticket. This is not a real cryptographic PoP protocol.
- App creates one bounded permit for the next chunk, broker independently claims it once, app independently authorizes egress once after fetch. SQL and adapter check state/deadline/session/key before further egress. Permit and progress sums are durable. No cached permit or provider credential in proxy. No PostgreSQL credential/dependency in proxy/broker. Fixed-size 1 MiB maximum. Slot expiry is durable across proxy process death.
- Member departure marks the old account ledger atomically in actual membership transaction; eligible old reads receive actual domain grace and conservative full-range H1 reservation, not new lease/ticket. Immediate security lock on device revoke fences both current participants under deterministic registry lock order and marks both ledgers. Every chunk also rechecks auth session/account/cloud and actual committed object; synthetic key cutover aborts new egress. Already authorized/OS-buffered bytes cannot be recalled.

## Actual local tests

PG17 17.12 disposable isolated clusters, actual app-role connections:

- Six native tests, including wrong-proof burn and two-consumer exact-one, single-use permit/serve/egress, cross-workflow outstanding cap, member departure grace and new-ticket denial, immediate device security lock and key cut, actual 90s expiry with 4 abandoned slots, and five-second independent TimeLimited deadline with renewal and old-row denial.
- Full inherited Space suite caught confirm-first revocation regression when the new Work7 participant prelock included current members only. It failed closed, but did not complete device revocation. Include already-pending invite candidate/owner in the same sorted lock discovery; the inherited real two-order test passes afterward (0.55 s). An unexpected newly introduced participant still returns denial/retry rather than taking an out-of-order lock.
- Actual TCP app/broker/provider and two independent proxy instances: exact ciphertext, wrong challenge proof 404 and 0 bytes, one actual winner, four concurrent slow member reads, actual membership departure, no fresh lease/ticket, measured remaining client bytes at most 8,388,676 vs 12,582,980 reserved H1 bytes (both below 256 MiB). Separate socket in same scenario loses synthetic key version after one chunk: exactly 1 MiB total egress, no further bytes.
- Actual separate proxy fixture child SIGKILL and restart: four streams die after first actual chunk, four durable in-flight rows, replay/slot 5 denied, genuine 90-second deadline frees slot before worker observation, terminalization marks four aborted, no refund. This is not a mocked restart.
- Migration 0052 extends scoped fixture facts/guards and app-only grants; no worker/proxy/broker database rights widened. Catalog pin includes six tables, 130 functions, 224 indexes, 169 triggers.

## Remaining scope / honest limits

- Existing presence domain needs actual session/presence authority and ADR CoOnlineExit behavior; unsupported modes deny (no fabricated presence). From-join after ambiguous departure/rejoin likewise denies until durable immutable anchor is available. Additional design required for production account closure/lock mark scheduling (fresh account/session checks already deny), device departure history and old ticket purge/production retention. Fixture challenge/binding rows retain permanent evidence; no delete grant widened. Ticket lifetime remains fixed at 90 seconds; if lease has less than 90 seconds remaining, issue is denied and client must renew where appropriate. No dynamic shortening of the signed ticket contract.
- Fake epoch version is not real DEK rotation; H1 conservative accounting is bytes authorized/handoff and client-observed bound, not a proof of socket-byte recall. Actual process-kill slot deadline and short transport deadline are measured; no claimed deployed proxy latency/cutoff. No external provider or real user data/service contacted.

## Exact final local suite

Code checkpoint `df74b48a5fade97b2e1dbae76a3a88ed47fcdc87`, Work6 ancestor `954737cb6d732794f764c81c93fb103b5a92f7a4`. No remote push. The final rerun after fixing participant prelock completed:

- PG17 guard: **89 native + 16 app + 4 seed = 109/109** exact listed names once, zero failed/ignored; includes full inherited Space 12/12, native read 6/6 and app read TCP 2/2 (104.32 s).
- Ordinary Rust workspace 4,134 passed, zero failed, 62 explicit PG opt-in ignores; locked metadata, fmt, workspace clippy and PG17/feature clippy all pass.
- SQL static 6,689 checks + 2,879 mutation fixtures pass; actual Docker PG17 52 migrations fresh, reconnect 0 pending, populated 0045–0052 upgrade exact including historical rows with no inferred read/device binding. Schema fingerprint `45c1f9f621a7a6ea115cb19ff80eda014df7ab902e82d2ef478fa08c9a667492`; ACL/catalog, migration executor and 11 role drift controls pass.
- Docs 58/58, exact native guard regressions 9/9, AC matrix unchanged. Staged secret scan and normal pre-commit/commit-msg hooks passed. No production/gate claims.

## Local integration checkpoint (not final Work7 review correction)

Published old review branch `497bdf423d1aeaff64fdd6050be3e4d88cc042aa`
remains unchanged. The separate local integration branch normally merged
Work6 `ce218678d6d1d4b818dd497ad1cdbc881784c608`; read provider retains distinct
read credentials and bounded exact range while preserving multipart retry
semantics. The shared issuance guard scans only the previous 90 seconds in
both branches. Actual schema52 pin `2a380be08bac051be4b285e6ed7e8852a9262a4fde18bec0c0c46f070d75045e`,
89 tables /132 functions /227 indexes /171 user triggers. Locked metadata,
fmt, workspace/feature/PG fixture clippy, ordinary+explicit feature 4,200
passed (zero failed, 62 opt-ins ignored), exact native 98+16+4=118/118
zero failed/ignored including actual read TCP 2/2 101.72s, Docker fresh52,
reconnect0, populated upgrade and role/executor checks, static6695/2886,
docs59 guard9 migration103. No remote integration push, no AC/gate.
Claude's later review blockers on purge, revoke resilience, participant
retry and multi-Space marks remain OPEN; this checkpoint is integration
proof only, not a claim of final review acceptance.
