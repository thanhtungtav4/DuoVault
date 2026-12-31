# Worker safe expiry sweep (local fake-data path)

Status: DRAFT. No real sink, notification claim, provider dispatch, worker executable,
new grant, schema migration or production route. A read-only aggregate is not an alert.

The isolated local worker observes at most one due delivery per transaction.
It rechecks worker role and catalog inside the transaction, samples whole-second
database time, selects an available row with FOR UPDATE SKIP LOCKED and checks
generation. The static SQL covers only pending/retry rows strictly past age, or
non-final claimed rows past age with an expired half-open lease. It does not
touch live claims or expired final claims. A valid transition writes the
existing observe-time fingerprint and terminal expired state, preserving the
attempt count, and acknowledges only after commit. Unknown commit returns
unavailability. A later sweep cannot expire the same terminal row again.
No provider effect, raw query endpoint or identifier result is exposed.

Final-attempt dead-letter remains intentionally blocked until an approved real
operations sink. A separate read-only count of existing durable dead-letter
rows contains no IDs, does not acknowledge or purge rows, and is only a foundation
for future approved monitoring. The worker has no INSERT outbox permission.
No assertion of successful operations alert or external delivery.

Migration 0074 adds the expiry outbox. The local worker adapter accepts a
trusted internal sink and never returns the raw delivery ID. Only the sink's
internal deduplication ledger uses the stable versioned key; operations-facing
payloads, logs and metric labels must not contain it. The adapter reads a
committed pending alert, releases its database lock before publication, and
commits the exact ACK only after the sink reports durable acceptance of the
same key. Sink errors or failed ACKs do not settle pending work. A lost reply
can cause another submission with the same key; exactly-once visible delivery
requires durable receiver deduplication and authenticated acceptance, including
across worker restarts. The trusted worker DB role is still privileged to ACK;
the adapter is not a database proof that the external receiver sent a message.
No concrete sink, provider, recipient, production loop or delivery claim is
introduced. Dead-letter dispatch, retries/backoff and recipient configuration
remain outside this slice.

Tests use disposable PG17, actual app and worker roles, genuine DB wall-clock
boundaries, guard-valid historical fixture rows, retry age, live and final claims,
concurrent sweeps, locked skip and durable count. Raw fixture claim/dead-letter
setup uses existing SQL guards solely to exercise pre-existing states; no
product path is opened. No gate or AC change.
