"""Actual app/worker SQL transitions in the disposable PG17 runner only."""
import contextlib
from lock_privilege_checks import (
    INSTANT, checked, notification_begin, notification_claim,
    notification_parent, notification_ref, notification_result, uid,
)


def outcome(delivery, n, at):
    return f"""UPDATE app.notification_deliveries SET generation=3,
        state_kind='delivered',claim_id=NULL,claimed_at=NULL,claim_expires_at=NULL,
        terminal_at={at},last_operation_kind='record_outcome',last_operation_id='{uid(n+500)}',
        last_operation_at={at},last_eligibility_class=NULL,last_observed_at=NULL,
        last_claim_expires_at=NULL,last_outcome_kind='delivered',last_jitter_seconds=0,
        resulting_generation=3 WHERE delivery_id='{delivery}';"""


def reclaim(delivery, n, at):
    return f"""UPDATE app.notification_deliveries SET generation=3,attempt_count=2,
        claim_id='{uid(n+600)}',claimed_at={at},claim_expires_at={at}+interval '30 seconds',
        last_operation_kind='claim',last_operation_id='{uid(n+700)}',
        last_operation_at={at},last_claim_id='{uid(n+600)}',last_observed_at={at},
        last_attempt=2,last_claim_expires_at={at}+interval '30 seconds',
        last_reclaimed_attempt=1,resulting_generation=3 WHERE delivery_id='{delivery}';"""


def observe_dead_letter(delivery, n, at):
    return f"""UPDATE app.notification_deliveries SET generation=3,state_kind='dead_letter',
        claim_id=NULL,claimed_at=NULL,claim_expires_at=NULL,terminal_at={at},
        failure_kind='claim_expired_unknown_outcome',
        last_operation_kind='observe_time',last_operation_id='{uid(n+800)}',
        last_operation_at={at},last_claim_id=NULL,last_eligibility_class=NULL,
        last_observed_at=NULL,last_attempt=NULL,last_claim_expires_at=NULL,
        last_attempts_done=1,resulting_generation=3 WHERE delivery_id='{delivery}';"""


def reject(s, sql, delivery):
    checked(s, "SAVEPOINT expiry_denied;")
    s.send(sql)
    if not any("55000" in e for e in s.errors):
        raise RuntimeError(f"0037 expected guard rejection, got {s.errors}")
    checked(s, "ROLLBACK TO SAVEPOINT expiry_denied; RELEASE SAVEPOINT expiry_denied;")
    if notification_result(s, delivery) != ["2|claimed|1"]:
        raise RuntimeError("0037 rejected transition mutated claim")


def check(session):
    # The 0034 notification fixture already committed its fake account.
    # No superuser bypass: app creates rows and worker transitions them.
    with contextlib.closing(session()) as s:
        checked(s, "\\set VERBOSITY verbose")
        for n, expired, single in (
            (4000, False, False), (4001, True, False),
            (4002, False, True), (4003, True, True),
        ):
            delivery = uid(n)
            notification_begin(s, "app")
            # Backdated fixture timestamps stay inside the existing 300s guard.
            # Durations are real; no time override or trigger disable.
            parent = notification_parent(delivery, n).replace(
                INSTANT, f"({INSTANT}-interval '90 seconds')")
            if single:
                parent = parent.replace("3,10,100,10,30,86400", "1,10,100,10,30,86400")
            checked(s, parent)
            checked(s, notification_ref(delivery, backup=True))
            checked(s, "COMMIT;")
            notification_begin(s, "worker")
            claim = notification_claim(delivery, n)
            if expired:
                claim = claim.replace(INSTANT, f"({INSTANT}-interval '31 seconds')")
            checked(s, claim)
            checked(s, "COMMIT;")
            notification_begin(s, "worker")
            expected = "t" if expired else "f"
            if checked(s, f"SELECT clock_timestamp()>=claim_expires_at FROM app.notification_deliveries WHERE delivery_id='{delivery}';") != [expected]:
                raise RuntimeError("0037 fixture not on required side of lease boundary")
            # At the exact lease endpoint and after it, even if the supplied
            # timestamp lies inside the generic 60s future clock window.
            reject(s, outcome(delivery, n, "claim_expires_at"), delivery)
            reject(s, outcome(delivery, n, "(claim_expires_at+interval '1 second')"), delivery)
            if expired:
                # Backdated outcome cannot evade the real DB clock fence.
                reject(s, outcome(delivery, n, "(claim_expires_at-interval '1 second')"), delivery)
                if single:
                    reject(s, observe_dead_letter(delivery, n, "(claim_expires_at-interval '1 second')"), delivery)
                    checked(s, observe_dead_letter(delivery, n, "claim_expires_at"))
                    expected_state = ["3|dead_letter|1"]
                else:
                    reject(s, reclaim(delivery, n, "(claim_expires_at-interval '1 second')"), delivery)
                    checked(s, reclaim(delivery, n, "claim_expires_at"))
                    expected_state = ["3|claimed|1"]
            else:
                # A future-dated reclaim/observation cannot expire a live lease.
                if single:
                    reject(s, observe_dead_letter(delivery, n, "claim_expires_at"), delivery)
                else:
                    reject(s, reclaim(delivery, n, "claim_expires_at"), delivery)
                checked(s, outcome(delivery, n, INSTANT))
                expected_state = ["3|delivered|1"]
            checked(s, "COMMIT;")
            notification_begin(s, "worker")
            if notification_result(s, delivery) != expected_state:
                raise RuntimeError("0037 committed state differs")
            checked(s, "ROLLBACK;")
        print("0037 worker claim: real DB clock + half-open timestamps, early/late/backdated rejected; four exact committed transitions", flush=True)
