"""Real DML role regressions for slice 0034, only inside the PG17 fixture."""
import contextlib

ACCOUNT = "a4040000-0000-4000-8000-000000000001"
DEVICE = "23232323-2323-4232-8232-232323232323"  # same as registry genesis helper
SPACE = "a4040000-0000-4000-8000-000000000002"
INSTANT = "pg_catalog.date_trunc('second', pg_catalog.transaction_timestamp())"
DIGEST = "pg_catalog.decode(pg_catalog.repeat('01',32),'hex')"


def uid(n):
    return f"a4040000-0000-4000-8000-{n:012d}"


def space_statements():
    """A real space genesis: empty invite slot and two ledger entries."""
    return [
        f"""INSERT INTO app.spaces (space_id,owner_account_id,generation,epoch,
            policy_version,membership_version,manifest_version,created_at,updated_at)
            VALUES ('{SPACE}','{ACCOUNT}',1,1,1,1,1,{INSTANT},{INSTANT});""",
        f"""INSERT INTO app.space_invite_slots (space_id,owner_account_id,generation,
            created_at,updated_at) VALUES ('{SPACE}','{ACCOUNT}',1,{INSTANT},{INSTANT});""",
        f"""INSERT INTO app.space_operation_ledgers (space_id,generation,entry_count,
            next_sequence,max_tracked_entries,created_at,updated_at)
            VALUES ('{SPACE}',3,2,3,200000,{INSTANT},{INSTANT});""",
        *[f"""INSERT INTO app.space_operation_ledger_entries (space_id,operation_id,sequence,
            fingerprint,family,kind,outcome,resulting_generation,recorded_at)
            VALUES ('{SPACE}','{uid(10+i)}',{i},{DIGEST},'space','create','created',1,{INSTANT});"""
          for i in (1, 2)],
    ]


def ticket_head(generation, sequence, kind, operation, ticket=None):
    ticket_sql = "NULL" if ticket is None else f"'{ticket}'"
    return f"""UPDATE app.account_access_tickets SET generation={generation},
        next_sequence={sequence+1},last_event_at={INSTANT},
        last_mutation_kind='{kind}',last_mutation_operation_id='{operation}',
        last_mutation_sequence={sequence},last_mutation_ticket_id={ticket_sql}
        WHERE account_id='{ACCOUNT}';"""


def ref(operation):
    return f"""INSERT INTO app.account_access_ticket_refs (account_id,operation_id)
        VALUES ('{ACCOUNT}','{operation}');"""


def ticket_statements():
    """Owner before 0034, app after 0034: real issue/consume and two marks."""
    ticket, lease, session = uid(20), uid(21), uid(22)
    issue, consume, grace, immediate = (uid(i) for i in (23, 24, 25, 26))
    return [
        (None, f"""INSERT INTO app.leases (lease_id,session_id,space_id,account_id,
          device_id,generation,state,access_mode,issued_at,expires_at,renew_after,
          absolute_deadline,epoch,policy_version,created_at,updated_at)
          VALUES ('{lease}','{session}','{SPACE}','{ACCOUNT}','{DEVICE}',1,'active',
          'free',{INSTANT},{INSTANT}+interval '300 seconds',
          {INSTANT}+interval '150 seconds',{INSTANT}+interval '300 seconds',
          1,1,{INSTANT},{INSTANT});"""),
        (None, f"""INSERT INTO app.lease_lineage (session_id,lease_id,lineage_position,
          created_at) VALUES ('{session}','{lease}',1,{INSTANT});"""),
        (None, f"""INSERT INTO app.account_access_tickets (account_id,generation,
          next_sequence,created_at,last_event_at,policy_ttl_secs,policy_max_range_bytes,
          policy_max_outstanding_per_device_space,policy_max_outstanding_per_account,
          policy_max_issued_per_minute,policy_post_revocation_max_bytes_per_device_space,
          policy_post_revocation_max_bytes_per_account) VALUES ('{ACCOUNT}',1,1,
          {INSTANT},{INSTANT},90,67108864,4,20,60,268435456,1342177280);"""),
        ("guard_account_access_tickets", ticket_head(2, 1, "issue", issue, ticket)),
        (None, f"""INSERT INTO app.account_access_ticket_entries (
          account_id,sequence,ticket_id,device_id,lease_id,space_id,item_id,object_kind,
          object_version,ciphertext_digest,object_ciphertext_size,operation_kind,purpose_kind,
          range_start,range_len,audience_digest,fence_epoch,fence_policy_version,
          fence_membership_version,fence_manifest_version,fence_state_version,issued_at,
          expires_at,state_kind,issue_operation_id)
          VALUES ('{ACCOUNT}',1,'{ticket}','{DEVICE}','{lease}','{SPACE}','{uid(27)}',
          'original',1,{DIGEST},1024,'read','interactive',0,100,{DIGEST},
          1,1,1,1,1,{INSTANT},{INSTANT}+interval '90 seconds','issued','{issue}');"""),
        (None, f"""INSERT INTO app.account_access_ticket_refs (account_id,ticket_id)
          VALUES ('{ACCOUNT}','{ticket}');"""),
        (None, ref(issue)),
        (None, ticket_head(3, 2, "consume", consume, ticket)),
        (None, f"""UPDATE app.account_access_ticket_entries SET state_kind='in_flight',
          consume_sequence=2,consume_operation_id='{consume}',consume_body_digest={DIGEST},
          consume_challenge_digest={DIGEST},consume_observed_at={INSTANT},
          consume_valid_until={INSTANT}+interval '90 seconds',consumed_at={INSTANT},state_at={INSTANT}
          WHERE account_id='{ACCOUNT}' AND ticket_id='{ticket}';"""),
        (None, ref(consume)),
        (None, ticket_head(4, 3, "mark_revocation", grace)),
        (None, f"""INSERT INTO app.account_access_ticket_revocation_marks (
          account_id,sequence,operation_id,scope_kind,scope_device_id,fence_epoch,
          fence_policy_version,fence_membership_version,fence_manifest_version,
          fence_state_version,recorded_at) VALUES ('{ACCOUNT}',3,'{grace}','device',
          '{DEVICE}',1,1,1,1,1,{INSTANT});"""),
        ("guard_account_access_ticket_mark_served",
         f"""INSERT INTO app.account_access_ticket_mark_served
          (account_id,mark_sequence,ticket_id,served_bytes)
          VALUES ('{ACCOUNT}',3,'{ticket}',20);"""),
        ("guard_account_access_ticket_mark_charges",
         f"""INSERT INTO app.account_access_ticket_mark_charges (account_id,mark_sequence,
          ticket_id,device_id,space_id,membership_version,epoch,charge_bytes)
          VALUES ('{ACCOUNT}',3,'{ticket}','{DEVICE}','{SPACE}',1,1,80);"""),
        (None, ref(grace)),
        (None, ticket_head(5, 4, "mark_revocation", immediate)),
        (None, f"""INSERT INTO app.account_access_ticket_revocation_marks (
          account_id,sequence,operation_id,scope_kind,fence_epoch,fence_policy_version,
          fence_membership_version,fence_manifest_version,fence_state_version,recorded_at)
          VALUES ('{ACCOUNT}',4,'{immediate}','account',1,1,1,1,1,{INSTANT});"""),
        ("guard_account_access_ticket_entries",
         f"""UPDATE app.account_access_ticket_entries SET state_kind='aborted',
          abort_cause='revoked_immediate',state_at={INSTANT}
          WHERE account_id='{ACCOUNT}' AND ticket_id='{ticket}';"""),
        (None, ref(immediate)),
    ]


def backup_statements():
    return [
        (None, f"""INSERT INTO app.account_vault_backups (account_id,generation,created_at,
          last_event_at,state_kind,next_sequence,pruned_through_sequence,last_operation_id,
          last_operation_kind,last_operation_outcome,last_operation_device_id)
          VALUES ('{ACCOUNT}',1,{INSTANT},{INSTANT},'not_configured',1,0,'{uid(30)}',
          'create','applied','{DEVICE}');"""),
        ("guard_account_vault_backups", f"""UPDATE app.account_vault_backups SET
          generation=2,last_event_at={INSTANT},state_kind='enabled',state_since={INSTANT},
          settings_mode='manual',settings_network='wifi_only',destination_id='{uid(31)}',
          destination_kind='google_drive',last_operation_id='{uid(32)}',
          last_operation_kind='configure' WHERE account_id='{ACCOUNT}';"""),
        (None, f"""INSERT INTO app.account_operation_ledger_entries
          (account_id,operation_id,sequence,fingerprint,family,kind,outcome,
           resulting_generation,recorded_at)
          VALUES ('{ACCOUNT}','{uid(32)}',2,{DIGEST},'vault_backup','configure',
           'applied',2,{INSTANT});"""),
        (None, f"""UPDATE app.account_operation_ledgers SET generation=3,entry_count=2,
          next_sequence=3,updated_at={INSTANT} WHERE account_id='{ACCOUNT}';"""),
    ]


def checked(s, sql):
    rows = s.send(sql)
    if s.errors:
        raise RuntimeError(f"unexpected fixture error: {s.errors}")
    return rows


def check_roles(session, genesis, before):
    """Before: exact 42501 at each affected guard; owner repeats and validates.
    After: all statements as app, including genuine deferred validations.
    Never disable triggers or alter ACLs.
    """
    with contextlib.closing(session()) as s:
        checked(s, "\\set VERBOSITY verbose")
        checked(s, "BEGIN; SET LOCAL search_path = ''; SET LOCAL ROLE "
                   + ("duetvault_owner;" if before else "duetvault_app;"))
        for statement in genesis(ACCOUNT) + space_statements():
            checked(s, statement)
        seen = []
        for label, sql in ticket_statements() + backup_statements():
            if before and label:
                checked(s, "SAVEPOINT denied; SET LOCAL ROLE duetvault_app;")
                s.send(sql)
                if not any("42501" in error and "permission denied" in error
                           for error in s.errors):
                    raise RuntimeError(f"{label}: expected permission error, got {s.errors}")
                checked(s, "ROLLBACK TO SAVEPOINT denied; RELEASE SAVEPOINT denied;"
                           "SET LOCAL ROLE duetvault_owner;")
                print(f"0034 before: {label} rejected with 42501", flush=True)
            checked(s, sql)
            if label:
                seen.append(label)
                if not before:
                    print(f"0034 after: {label} app write accepted", flush=True)
        checked(s, "SET CONSTRAINTS ALL IMMEDIATE;")
        if len(seen) != 5 or len(set(seen)) != 5:
            raise RuntimeError("0034 role regression coverage changed")
        checked(s, "ROLLBACK;")
        print("0034 ticket/backup bundle validators accepted, rolled back", flush=True)


PLANTS_0034 = [
    ("old guard body",
     "CREATE OR REPLACE FUNCTION app.guard_account_access_ticket_entries() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$ BEGIN RETURN NEW; END; $$;"),
    ("old guard ACL",
     "GRANT EXECUTE ON FUNCTION app.guard_account_vault_backups() TO duetvault_app;"),
    ("old guard search_path",
     "ALTER FUNCTION app.guard_account_access_ticket_mark_charges() SET search_path TO app;"),
    ("old guard disabled",
     "ALTER TABLE app.account_access_tickets DISABLE TRIGGER trg_account_access_tickets_guard;"),
    ("old guard overload",
     "CREATE FUNCTION app.guard_account_access_tickets(integer) RETURNS integer "
     "LANGUAGE sql AS $$ SELECT 1 $$;"),
]


def check_worker(session, genesis, before):
    """Worker can claim a valid delivery, not perform the five app writes.

    Before 0034 the app gets 42501. After it, a child in the same
    top-level parent transaction succeeds even within a child savepoint.
    """
    with contextlib.closing(session()) as s:
        checked(s, "\\set VERBOSITY verbose")
        checked(s, "BEGIN; SET LOCAL ROLE duetvault_owner; SET LOCAL search_path='';")
        for sql in genesis(ACCOUNT) + space_statements():
            checked(s, sql)
        delivery, operation, claim = uid(60), uid(61), uid(62)
        checked(s, f"""INSERT INTO app.notification_deliveries (
            delivery_id,source_kind,source_operation_id,closure_outcome,
            recipient_kind,recipient_account_id,recipient_closure_id,context_kind,
            context_account_id,policy_max_attempts,policy_initial_backoff_seconds,
            policy_max_backoff_seconds,policy_jitter_percent,policy_claim_ttl_seconds,
            policy_max_delivery_age_seconds,policy_terminal_retention_seconds,
            occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation)
            VALUES ('{delivery}','account_closure','{operation}','some_objects_undeleted',
            'retained_closure_contact','{ACCOUNT}','{uid(63)}','account','{ACCOUNT}',
            3,10,100,10,30,86400,86400,{INSTANT},{INSTANT},'pending',0,{INSTANT},1);""")
        checked(s, f"""INSERT INTO app.notification_delivery_undeleted_refs
            (delivery_id,ref_kind) VALUES ('{delivery}','backup');""")
        checked(s, "SET CONSTRAINTS ALL IMMEDIATE; SET CONSTRAINTS ALL DEFERRED;")
        checked(s, "SAVEPOINT notification_debt; SET LOCAL ROLE duetvault_app;")
        s.send(f"""INSERT INTO app.notification_delivery_undeleted_refs VALUES
            ('{delivery}','owned_space','{SPACE}');""")
        if before:
            if not any("42501" in e and "notification_deliveries" in e for e in s.errors):
                raise RuntimeError("0034 original notification guard did not reject with 42501")
            checked(s, "ROLLBACK TO SAVEPOINT notification_debt;")
        elif s.errors:
            raise RuntimeError(f"0034 same-transaction child rejected: {s.errors}")
        checked(s, "RELEASE SAVEPOINT notification_debt;")
        print(f"0034 {'before: notification 42501' if before else 'after: notification child accepted'}",
              flush=True)
        checked(s, "SET LOCAL ROLE duetvault_worker;")
        checked(s, f"""UPDATE app.notification_deliveries SET generation=2,
            state_kind='claimed',attempt_count=1,next_attempt_at=NULL,claim_id='{claim}',
            claimed_at={INSTANT},claim_expires_at={INSTANT}+interval '30 seconds',
            last_operation_id='{uid(64)}',last_operation_kind='claim',
            last_operation_at={INSTANT},last_claim_id='{claim}',
            last_eligibility_class='former_recipient_notice',last_observed_at={INSTANT},
            last_attempt=1,last_claim_expires_at={INSTANT}+interval '30 seconds',
            resulting_generation=2 WHERE delivery_id='{delivery}';""")
        checked(s, "SET CONSTRAINTS ALL IMMEDIATE;")
        if checked(s, f"SELECT generation,state_kind FROM app.notification_deliveries "
                       f"WHERE delivery_id='{delivery}';") != ["2|claimed"]:
            raise RuntimeError("0034 worker did not claim the delivery")
        for table in ("account_access_tickets", "account_access_ticket_entries",
                      "account_access_ticket_mark_served", "account_access_ticket_mark_charges",
                      "account_vault_backups"):
            checked(s, "SAVEPOINT worker_denied;")
            s.send(f"INSERT INTO app.{table} DEFAULT VALUES;")
            if not any("42501" in e and "permission denied" in e for e in s.errors):
                raise RuntimeError(f"0034 worker privilege unexpectedly changed: {table}")
            checked(s, "ROLLBACK TO SAVEPOINT worker_denied; RELEASE SAVEPOINT worker_denied;")
        checked(s, "ROLLBACK;")
        print("0034 worker real claim accepted; app-only writes denied, rolled back", flush=True)


def notification_parent(delivery, n):
    return f"""INSERT INTO app.notification_deliveries (
        delivery_id,source_kind,source_operation_id,closure_outcome,
        recipient_kind,recipient_account_id,recipient_closure_id,context_kind,
        context_account_id,policy_max_attempts,policy_initial_backoff_seconds,
        policy_max_backoff_seconds,policy_jitter_percent,policy_claim_ttl_seconds,
        policy_max_delivery_age_seconds,policy_terminal_retention_seconds,
        occurred_at,created_at,state_kind,attempt_count,next_attempt_at,generation)
        VALUES ('{delivery}','account_closure','{uid(n+100)}','some_objects_undeleted',
        'retained_closure_contact','{ACCOUNT}','{uid(n+200)}','account','{ACCOUNT}',
        3,10,100,10,30,86400,86400,{INSTANT},{INSTANT},'pending',0,{INSTANT},1);"""


def notification_ref(delivery, backup=False):
    if backup:
        return f"INSERT INTO app.notification_delivery_undeleted_refs (delivery_id,ref_kind) VALUES ('{delivery}','backup');"
    return f"INSERT INTO app.notification_delivery_undeleted_refs VALUES ('{delivery}','owned_space','{SPACE}');"


def notification_claim(delivery, n):
    return f"""UPDATE app.notification_deliveries SET generation=2,state_kind='claimed',attempt_count=1,
        next_attempt_at=NULL,claim_id='{uid(n+300)}',claimed_at={INSTANT},claim_expires_at={INSTANT}+interval '30 seconds',
        last_operation_id='{uid(n+400)}',last_operation_kind='claim',last_operation_at={INSTANT},
        last_claim_id='{uid(n+300)}',last_eligibility_class='former_recipient_notice',last_observed_at={INSTANT},
        last_attempt=1,last_claim_expires_at={INSTANT}+interval '30 seconds',resulting_generation=2 WHERE delivery_id='{delivery}';"""


def notification_begin(s, role):
    checked(s, f"BEGIN; SET LOCAL ROLE duetvault_{role}; SET LOCAL search_path=''; SET LOCAL statement_timeout='8s';")


def notification_result(s, delivery):
    return checked(s, f"""SELECT generation,state_kind,(SELECT count(*) FROM app.notification_delivery_undeleted_refs
        WHERE delivery_id='{delivery}') FROM app.notification_deliveries WHERE delivery_id='{delivery}';""")


def reject_notification(s, delivery):
    s.send(notification_ref(delivery))
    if not any("55000" in error for error in s.errors) or any("42501" in error for error in s.errors):
        raise RuntimeError(f"0034 notification expected guard 55000, got {s.errors}")


def check_notification_xmin(session, genesis):
    """Actual COMMIT order regression, on a network-isolated disposable PG17."""
    with contextlib.ExitStack() as st:
        admin, app, worker = [st.enter_context(contextlib.closing(session())) for _ in range(3)]
        for s in (app, worker):
            checked(s, "\\set VERBOSITY verbose")
        notification_begin(admin, "owner")
        for stmt in genesis(ACCOUNT) + space_statements():
            checked(admin, stmt)
        checked(admin, "COMMIT;")
        # Separate committed parent/ref genesis per order. All performed
        # using the real app role and actual deferred COMMIT validators.
        ds = [uid(n) for n in (1000, 1001, 1002, 1003)]
        for delivery, n in zip(ds, (1000, 1001, 1002, 1003)):
            notification_begin(app, "app")
            if checked(app, "SHOW transaction_isolation;") != ["read committed"]:
                raise RuntimeError("0034 unexpected transaction isolation")
            checked(app, notification_parent(delivery, n))
            checked(app, notification_ref(delivery, backup=True))
            checked(app, "COMMIT;")
            if notification_result(admin, delivery) != ["1|pending|1"]:
                raise RuntimeError("0034 genesis COMMIT state differs")
        print("0034 notification: app genesis parent+child COMMIT accepted (read committed)", flush=True)

        # b: already committed parent is refused, with no need to wait for a worker.
        notification_begin(app, "app")
        reject_notification(app, ds[0])
        checked(app, "ROLLBACK;")
        if notification_result(admin, ds[0]) != ["1|pending|1"]:
            raise RuntimeError("0034 later child leaked")
        print("0034 notification: later transaction rejected 55000", flush=True)

        # c: all original orderings. The insert is rejected immediately,
        # so the old deferred-validator interleave cannot be reached.
        for delivery, n in zip(ds[1:], (1001, 1002, 1003)):
            notification_begin(app, "app")
            reject_notification(app, delivery)
            if n == 1001:
                checked(app, "ROLLBACK;")
            notification_begin(worker, "worker")
            if checked(worker, "SHOW transaction_isolation;") != ["read committed"]:
                raise RuntimeError("0034 worker isolation changed")
            checked(worker, notification_claim(delivery, n))
            checked(worker, "COMMIT;")
            if n != 1001:
                if notification_result(admin, delivery) != ["2|claimed|1"]:
                    raise RuntimeError("0034 overlap leaked before app finishes")
                # A failed app transaction cannot reach the old deferred
                # validator/barrier. Exercise both ROLLBACK and attempted
                # COMMIT with the worker already committed.
                checked(app, "ROLLBACK;" if n == 1002 else "COMMIT;")
            if notification_result(admin, delivery) != ["2|claimed|1"]:
                raise RuntimeError("0034 worker ordering allowed new child")
            print(f"0034 notification: old order {n-1000} blocked child, worker claimed exactly one ref",
                  flush=True)
        notification_begin(app, "app")
        reject_notification(app, ds[3])
        checked(app, "ROLLBACK;")
        if notification_result(admin, ds[3]) != ["2|claimed|1"]:
            raise RuntimeError("0034 post-claim insert leaked")

        # d: new parent written in a savepoint has a subxid, not top-level xid.
        notification_begin(app, "app")
        checked(app, "SAVEPOINT parent_sp;")
        checked(app, notification_parent(uid(1010), 1010))
        if checked(app, f"SELECT xmin = pg_catalog.pg_current_xact_id()::pg_catalog.xid FROM app.notification_deliveries WHERE delivery_id='{uid(1010)}';") != ["f"]:
            raise RuntimeError("0034 savepoint parent did not have a subxid")
        reject_notification(app, uid(1010))
        checked(app, "ROLLBACK;")
        if notification_result(admin, uid(1010)):
            raise RuntimeError("0034 rejected savepoint parent persisted")
        print("0034 notification: parent in savepoint fails closed (55000)", flush=True)

        notification_begin(app, "app")
        checked(app, "SAVEPOINT parent_sp;")
        checked(app, notification_parent(uid(1013), 1013))
        checked(app, "RELEASE SAVEPOINT parent_sp;")
        reject_notification(app, uid(1013))
        checked(app, "ROLLBACK;")
        if notification_result(admin, uid(1013)):
            raise RuntimeError("0034 released parent savepoint persisted")
        print("0034 notification: released parent savepoint also fails closed (55000)", flush=True)

        # e: top-level parent + child inside a savepoint, commit both.
        notification_begin(app, "app")
        checked(app, notification_parent(uid(1011), 1011))
        checked(app, "SAVEPOINT child_sp;")
        checked(app, notification_ref(uid(1011), backup=True))
        checked(app, "RELEASE SAVEPOINT child_sp;")
        checked(app, "COMMIT;")
        if notification_result(admin, uid(1011)) != ["1|pending|1"]:
            raise RuntimeError("0034 child savepoint COMMIT did not persist exactly one ref")
        print("0034 notification: parent outside, child inside savepoint COMMIT accepted", flush=True)

        # f: same xmin after owner claim UPDATE, still rejected by generation/state.
        notification_begin(app, "owner")
        checked(app, notification_parent(uid(1012), 1012))
        checked(app, notification_ref(uid(1012), backup=True))
        checked(app, notification_claim(uid(1012), 1012))
        if checked(app, f"""SELECT generation,state_kind,xmin = pg_catalog.pg_current_xact_id()::pg_catalog.xid
            FROM app.notification_deliveries WHERE delivery_id='{uid(1012)}';""") != ["2|claimed|t"]:
            raise RuntimeError("0034 owner generation test did not isolate matching xmin")
        checked(app, "SET LOCAL ROLE duetvault_app;")
        reject_notification(app, uid(1012))
        checked(app, "ROLLBACK;")
        print("0034 notification: generation 2 with matching xmin rejected 55000", flush=True)
