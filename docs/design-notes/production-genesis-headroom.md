# Minimum headroom for newly persisted genesis

Status: DRAFT. Implementation direction approved for new production genesis.
No new public route, no production account or space created; fake data only.

The pure structural planners and storage rehydration continue to accept
their existing valid policies, including deliberately tiny fixtures.
The new production planners call the same authority-checked, side-effect
free genesis plan and then inspect the resulting bundle before handing it
to persistence. They refuse inadequate post-genesis capacity using existing
generic invalid-policy errors. A failed plan returns no bundle for writing.

| Aggregate | Minimum capacity remaining after genesis |
| --- | --- |
| Account audit | Two free tracked entries, aligned with the existing OTP admission headroom |
| Space audit | One free tracked entry |
| Account or space operation ledger | One free ordinary slot and one reserved emergency slot |

The named minimums do not round the existing 5% emergency lane, extend any
upper cap, or change normal/emergency record admission. With the current
5% floor, the smallest policy with a nonzero emergency lane is 20; after
one account or two space genesis entries there is still ordinary headroom.
Account audit genesis needs at least three total entries and space audit
genesis at least two. This is a minimum guard, not a recommended capacity
or a guarantee that later operations never run out of space.

The actual feature-gated local PG dev seed now exercises the production
account planner with its existing CTO policies. Account/space HTTP business
creation and the real space persistence adapter are not wired yet: when
added, they must use the production planner for a new genesis after exact
retry lookup and before any persistent write. In-memory dev facades and
low-level fixture insert helpers intentionally retain the structural path.
Already committed exact retries depend on the stored opaque intent, not
these server limits; existing rows/rehydration, closure audit override,
grants and migrations are unchanged.

Boundary tests cover below/at the minimum, CTO maximum, no ordinary slot
despite a reserve, the deliberate tiny structural plans and unchanged exact
retry classification.
