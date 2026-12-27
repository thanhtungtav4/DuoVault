# Local PostgreSQL worker connection boundary

Status: DRAFT, disposable PostgreSQL 17 tests only. This slice does not
introduce a worker executable, provider, notification dispatch, a generic
SQL API, remote database support or an externally deployed credential.

The worker gets its own sealed configuration from WORKER_DATABASE_URL,
with an explicit local target/role/password/port and plaintext mode *only*
for this TLS-disabled local build. There is no application connection
string fallback. The Compose target is postgres:5432/duovault; loopback
nondefault ports accept only the canonical or two existing disposable
database names. The new pool has a small separate concurrency bound and
a distinct application name. As with the app pool, the PostgreSQL role
must be exact, non-administrative, non-owner, no membership, and use the
empty search path. Worker startup additionally requires the exact
catalog fingerprint; every physical pool connection and every readiness
check rechecks it. Existing PgStore remains app-only. The worker cannot
obtain app StoreTransaction or raw query capability. Only generic,
sanitized failures cross the boundary.

The disposable runner generates an independent worker password only for
the backend worker tests; it is not placed into app or seed test
environments, nor into application configuration or a production image.
The role bootstrap and grants stay unchanged. The native tests check
the actual role, cross-role refusals, worker DML limits and catalog/role
drift on an existing pool and fresh startup. Drift changes exist only
inside the test cluster and are reverted.

A future queue mutation adapter must recheck the fence inside its
transaction, sample database time under the row lock, and obey the
half-open claim rules of migration 0037. Connect/readiness success alone
is not dispatch authority. Current and former recipient resolution is
source-specific; do not emit a real provider request before authoritative
eligibility and the approved replay/uncertain-delivery protocol are
implemented. No external provider credentials, gate or AC promoted here.
