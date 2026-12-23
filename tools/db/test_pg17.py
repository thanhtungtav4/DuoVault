#!/usr/bin/env python3
"""Fresh, network-isolated PG17 integration fixture. No input DSN or external database."""
import base64
import contextlib
from pathlib import Path
import subprocess
import sys
import time
import uuid

DB = Path(__file__).resolve().parents[2] / "backend" / "db"
sys.path.insert(0, str(DB))
import migration_runner as runner  # noqa: E402

DATABASE = "duetvault_fixture"
IMAGE = "postgres:17"
MIGRATOR = "duetvault_migrator"
# The fixture lagged the chain at 22 while slices 0023 and 0024
# landed; bump it to the chain end (0025) so a fresh apply proves
# the whole chain again. Catalog totals below move with it:
# 0023/0024 add five tables, seven functions, fourteen indexes
# (explicit plus PK/unique constraint indexes) and ten triggers,
# and 0025 is an ALTER slice with no net table, function, index
# or trigger change. No assertion is loosened: every total stays
# an exact equality, and the ACL/catalog checks grow to cover
# the 0023-0025 objects. Before 0025 applies, the plant checks
# below apply the chain to 0024, plant one definition drift at
# a time on the four 0025 target tables (check/FK/unique
# constraint definition including a column cast to text with
# a quoted integer and a column cast to date, index option/
# predicate including a predicate cast/opclass/expression,
# trigger timing/WHEN/UPDATE OF/deferrable, guard_fail and
# the two pinned notification function bodies, table/schema/
# function/column ACL, rewrite rule, column collation, a
# domain app.text column type, dropped column) inside a
# transaction
# with the 0025 state row inserted, and require the 0025
# preflight to reject it; each plant rolls back, so the clean
# 0025 apply that follows proves the unplanted catalog passes.
LAST_MIGRATION = 25
FACTS = """SELECT to_regnamespace('migration') IS NOT NULL,
    to_regclass('migration.applied_migrations') IS NOT NULL,
    to_regnamespace('app') IS NOT NULL;"""


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, **kwargs)


@contextlib.contextmanager
def fixture():
    # No host port, disk volume, DSN or credential. Only the new container's
    # local socket is used; loopback readiness excludes the temporary init server.
    cid = docker("run", "--detach", "--rm", "--network", "none",
                 "--tmpfs", "/var/lib/postgresql/data:rw,size=384m",
                 "-e", f"POSTGRES_DB={DATABASE}", "-e", "POSTGRES_HOST_AUTH_METHOD=trust",
                 IMAGE, capture_output=True, text=True).stdout.strip()
    try:
        for _ in range(60):
            result = subprocess.run(["docker", "exec", cid, "pg_isready", "-q",
                                     "-h", "127.0.0.1", "-U", "postgres", "-d", DATABASE])
            if result.returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("fresh PG17 did not become ready")
        yield cid
    finally:
        docker("stop", "-t", "3", cid, stdout=subprocess.DEVNULL)


def psql(cid, user, on_error_stop=True):
    return ["docker", "exec", "-i", cid, "psql", "-XqAt",
            "-v", f"ON_ERROR_STOP={1 if on_error_stop else 0}",
            "-v", "SHOW_CONTEXT=errors", "-P", "pager=off", "-U", user, "-d", DATABASE]


class Session:
    def __init__(self, cid, on_error_stop=True):
        self.proc = subprocess.Popen(psql(cid, MIGRATOR, on_error_stop),
                                     stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, encoding="utf-8")

    def send(self, query):
        marker = "dot_fixture_" + uuid.uuid4().hex
        self.proc.stdin.write(query + "\n\\echo " + marker + "\n")
        self.proc.stdin.flush()
        rows = []
        for raw in self.proc.stdout:
            row = raw.rstrip("\n")
            if row == marker:
                return rows
            rows.append(row)
        raise RuntimeError(f"psql stopped: {self.proc.wait()}")

    def bind(self, sql, params):
        # These command arguments are solely decimal version / runner-validated
        # ASCII filename / hex digest. PG17 psql sends them as wire parameters.
        for p in params:
            require(str(p).isascii() and all(c.isalnum() or c in "._" for c in str(p)),
                    "unexpected manifest parameter")
        return self.send(sql.removesuffix(";") + "\n\\bind " +
                         " ".join(str(p) for p in params) + "\n\\g")

    def close(self):
        self.proc.stdin.close()
        self.proc.stdout.close()
        self.proc.wait(timeout=10)


def plan(s):
    files = runner.discover_migrations(DB / "migrations")
    (facts,) = s.send(FACTS)
    parts = facts.split("|")
    require(len(parts) == 3 and all(v in ("t", "f") for v in parts), "catalog facts")
    schema, state, app = (v == "t" for v in parts)
    if not state:
        # Pre-read gate only when no state table exists (fresh
        # creation shape, baseline_forbidden, or migration schema
        # without its table).  Never pass a placeholder applied
        # count of 0 for an existing state table before reading
        # its rows: state + app + 0 is inconsistent_state, so a
        # placeholder would condemn a healthy ledger.  When state
        # exists, the inventory assert runs first, rows are read,
        # and plan_migrations checks the real row count.
        runner.assert_no_baseline(state, app, 0,
                                  migration_schema_exists=schema)
    if not any((schema, state, app)):
        s.send("BEGIN;\n" + runner.STATE_SCHEMA_DDL + "\nCOMMIT;")
        return plan(s)
    s.send(runner.STATE_INVENTORY_ASSERT_SQL)
    applied = []
    for row in s.send(runner.STATE_READ_STATEMENT):
        v, n, h, at = row.split("|")
        applied.append(runner.AppliedMigration(int(v), n, h, at))
    return runner.plan_migrations(files, applied, state_table_exists=state,
                                  app_schema_exists=app, migration_schema_exists=schema)


def run(cid, expected_pending, final=True):
    with contextlib.closing(Session(cid)) as s:
        s.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
        pending = plan(s).pending
        require([m.version for m in pending] == list(expected_pending),
                "unexpected pending migrations")
        for m in pending:
            begin, insert, source, verify = runner.build_apply_steps(m)
            s.send("\n".join(runner.SESSION_SETUP_STATEMENTS[:-1]))
            s.send(begin.sql)
            s.bind(insert.sql, insert.parameters)
            data = (DB / "migrations" / source.source_name).read_bytes()
            require(runner.validate_file_bytes(m.name, data) == source.source_sha256, m.name)
            # gexec sends this single result as one unmodified simple-query
            # message, including the file's own BEGIN/COMMIT. No psql splitting.
            b64 = base64.b64encode(data).decode("ascii")
            print(f"applying {m.name}", flush=True)
            s.send(f"SELECT convert_from(decode('{b64}', 'base64'),'UTF8')\n\\gexec")
            rows = s.bind(verify.sql, verify.parameters)
            require(rows == [f"{m.version}|{m.name}|{m.sha256}"], "post-commit row mismatch")
        complete = plan(s)
        if not final:
            # Stopped before the last migration so the plant
            # checks can prove its preflight rejects definition
            # drift; the ledger and pending set stay exact.
            require(len(complete.applied) == LAST_MIGRATION - 1
                    and [m.version for m in complete.pending] == [LAST_MIGRATION],
                    "pre-plant ledger mismatch")
            require(s.send(runner.ADVISORY_UNLOCK_STATEMENT) == ["t"], "unlock failed")
            print(f"applied now={len(pending)}; exact ledger={LAST_MIGRATION - 1}; "
                  f"pending={LAST_MIGRATION} for plant checks", flush=True)
            return
        require(len(complete.applied) == LAST_MIGRATION and not complete.pending, "ledger mismatch")
        # Final catalog/grants, not just 19 success messages.
        stats = s.send("""SELECT count(*),
            count(*) FILTER (WHERE has_table_privilege('duetvault_app',oid,'SELECT')),
            count(*) FILTER (WHERE has_table_privilege('duetvault_app',oid,'INSERT'))
            FROM pg_class WHERE relnamespace='app'::regnamespace AND relkind='r';""")
        require(stats == ["58|58|58"], "table inventory or app grants mismatch")
        require(s.send("""SELECT count(*) FROM pg_proc
            WHERE pronamespace='app'::regnamespace;""") == ["86"], "function inventory")
        require(s.send("""SELECT has_schema_privilege('duetvault_app','migration','USAGE'),
            has_schema_privilege('duetvault_worker','migration','USAGE');""") == ["f|f"],
                "unexpected migration-schema grants")
        require(s.send("""SELECT
            (SELECT count(*) FROM pg_class
                WHERE relnamespace='app'::regnamespace AND relkind='i'),
            (SELECT count(*) FROM pg_trigger AS t
                JOIN pg_class AS c ON c.oid=t.tgrelid
                WHERE c.relnamespace='app'::regnamespace AND NOT t.tgisinternal);""")
            == ["159|116"], "index or user-trigger inventory mismatch")
        check_append_acl(s)
        print("catalog: 58 app tables; 86 functions; 159 indexes; 116 user triggers; 0020-0025 ACL/catalog exact; state schema private",
              flush=True)
        require(s.send(runner.ADVISORY_UNLOCK_STATEMENT) == ["t"], "unlock failed")
        print(f"applied now={len(pending)}; exact ledger={LAST_MIGRATION}; pending=0", flush=True)


def check_append_acl(s):
    """Check the newly added objects separately from the historical total."""
    rows = s.send("""SELECT relname,
            relowner = 'duetvault_owner'::regrole,
            has_table_privilege('duetvault_app',oid,'UPDATE'),
            has_table_privilege('duetvault_app',oid,'DELETE'),
            has_table_privilege('duetvault_app',oid,'TRUNCATE, REFERENCES, TRIGGER, MAINTAIN'),
            has_table_privilege('duetvault_worker',oid,'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN'),
            has_table_privilege('public',oid,'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN'),
            NOT EXISTS (SELECT 1 FROM aclexplode(nullif(relacl, '{}'::aclitem[])) AS acl
                WHERE acl.grantor <> relowner OR acl.is_grantable
                    OR acl.grantee NOT IN (relowner, 'duetvault_app'::regrole))
        FROM pg_class
        WHERE relnamespace='app'::regnamespace AND relkind='r'
          AND relname IN ('account_locks', 'account_lock_operations',
                'account_unlock_initiate_history', 'account_recovery_key_attempts',
                'account_recovery_key_attempt_refs', 'account_otp_defences', 'account_otp_defence_refs',
                'account_vault_transfers', 'account_vault_transfer_operations',
                'account_relay_admissions', 'account_relay_admission_ledgers',
                'account_relay_admission_meters')
        ORDER BY relname COLLATE "C";""")
    require(rows == [
        "account_lock_operations|t|f|f|f|f|f|t",
        "account_locks|t|t|f|f|f|f|t",
        "account_otp_defence_refs|t|f|f|f|f|f|t",
        "account_otp_defences|t|t|f|f|f|f|t",
        "account_recovery_key_attempt_refs|t|f|f|f|f|f|t",
        "account_recovery_key_attempts|t|t|f|f|f|f|t",
        "account_relay_admission_ledgers|t|t|f|f|f|f|t",
        "account_relay_admission_meters|t|t|f|f|f|f|t",
        "account_relay_admissions|t|f|f|f|f|f|t",
        "account_unlock_initiate_history|t|f|t|f|f|f|t",
        "account_vault_transfer_operations|t|f|f|f|f|f|t",
        "account_vault_transfers|t|t|f|f|f|f|t",
    ], "0020-0024 table ownership or grants mismatch: " + repr(rows))
    funcs = s.send("""SELECT proname,
            proowner = 'duetvault_owner'::regrole,
            has_function_privilege('duetvault_app',oid,'EXECUTE'),
            has_function_privilege('duetvault_worker',oid,'EXECUTE'),
            has_function_privilege('public',oid,'EXECUTE'),
            NOT EXISTS (SELECT 1 FROM aclexplode(nullif(proacl, '{}'::aclitem[])) AS acl
                WHERE acl.grantor <> proowner OR acl.is_grantable OR acl.grantee <> proowner)
        FROM pg_proc WHERE pronamespace='app'::regnamespace AND pronargs=0
            AND proname IN ('guard_account_locks', 'guard_account_lock_operations',
                'guard_account_unlock_initiate_history', 'validate_account_lock',
                'guard_account_recovery_key_attempts', 'guard_account_recovery_key_attempt_refs',
                'validate_account_recovery_key_attempts', 'guard_account_otp_defences',
                'guard_account_otp_defence_refs', 'validate_account_otp_defences',
                'guard_account_vault_transfers', 'guard_account_vault_transfer_operations',
                'validate_account_vault_transfers',
                'guard_account_relay_admission_ledgers', 'guard_account_relay_admissions',
                'guard_account_relay_admission_meters', 'validate_account_relay_admissions')
        ORDER BY proname COLLATE "C";""")
    require(funcs == [f"{name}|t|f|f|f|t" for name in (
        "guard_account_lock_operations", "guard_account_locks",
        "guard_account_otp_defence_refs", "guard_account_otp_defences",
        "guard_account_recovery_key_attempt_refs", "guard_account_recovery_key_attempts",
        "guard_account_relay_admission_ledgers", "guard_account_relay_admission_meters",
        "guard_account_relay_admissions", "guard_account_unlock_initiate_history",
        "guard_account_vault_transfer_operations", "guard_account_vault_transfers",
        "validate_account_lock", "validate_account_otp_defences",
        "validate_account_recovery_key_attempts", "validate_account_relay_admissions",
        "validate_account_vault_transfers",
    )], "0020-0024 function ownership or grants mismatch: " + repr(funcs))
    check_0025_catalog(s)


def check_0025_catalog(s):
    """Slice 0025 ALTER end state: exact columns, constraints,
    dedupe key and replaced-function ACL, nothing left _0025."""
    cols = s.send("""SELECT c.relname || '.' || a.attname || ':' || ty.typname
        FROM pg_attribute AS a
        JOIN pg_class AS c ON c.oid = a.attrelid
        JOIN pg_type AS ty ON ty.oid = a.atttypid
        WHERE c.relnamespace = 'app'::regnamespace
          AND a.attnum > 0 AND NOT a.attisdropped
          AND NOT a.attnotnull AND NOT a.atthasdef
          AND a.attidentity = '' AND a.attgenerated = ''
          AND (c.relname, a.attname) IN (
            ('account_audit_log_entries', 'recovery_purpose'),
            ('account_audit_log_entries', 'recovery_consecutive_failures'),
            ('account_audit_log_entries', 'recovery_attempt_expired'),
            ('account_audit_log_entries', 'recovery_previous_consecutive_failures'),
            ('account_audit_log_entries', 'recovery_key_version'),
            ('account_audit_log_entries', 'otp_purpose'),
            ('account_audit_log_entries', 'otp_suppressed_burns'),
            ('account_audit_log_entries', 'otp_attempt_expired'),
            ('account_audit_log_entries', 'otp_previous_failed_attempts'),
            ('account_audit_log_entries', 'account_lock_reason'),
            ('account_audit_log_entries', 'account_lock_authority'),
            ('account_audit_logs', 'last_operation_recovery_purpose'),
            ('account_audit_logs', 'last_operation_recovery_consecutive_failures'),
            ('account_audit_logs', 'last_operation_recovery_attempt_expired'),
            ('account_audit_logs', 'last_operation_recovery_previous_consecutive_failures'),
            ('account_audit_logs', 'last_operation_recovery_key_version'),
            ('account_audit_logs', 'last_operation_otp_purpose'),
            ('account_audit_logs', 'last_operation_otp_suppressed_burns'),
            ('account_audit_logs', 'last_operation_otp_attempt_expired'),
            ('account_audit_logs', 'last_operation_otp_previous_failed_attempts'),
            ('account_audit_logs', 'last_operation_account_lock_reason'),
            ('account_audit_logs', 'last_operation_account_lock_authority'),
            ('notification_deliveries', 'kind_recovery_consecutive_failures'),
            ('notification_deliveries', 'kind_otp_purpose'),
            ('notification_deliveries', 'kind_otp_suppressed_burns'),
            ('notification_deliveries', 'kind_account_lock_phase'))
        ORDER BY 1 COLLATE "C";""")
    require(cols == [
        "account_audit_log_entries.account_lock_authority:text",
        "account_audit_log_entries.account_lock_reason:text",
        "account_audit_log_entries.otp_attempt_expired:bool",
        "account_audit_log_entries.otp_previous_failed_attempts:int8",
        "account_audit_log_entries.otp_purpose:text",
        "account_audit_log_entries.otp_suppressed_burns:int8",
        "account_audit_log_entries.recovery_attempt_expired:bool",
        "account_audit_log_entries.recovery_consecutive_failures:int8",
        "account_audit_log_entries.recovery_key_version:int8",
        "account_audit_log_entries.recovery_previous_consecutive_failures:int8",
        "account_audit_log_entries.recovery_purpose:text",
        "account_audit_logs.last_operation_account_lock_authority:text",
        "account_audit_logs.last_operation_account_lock_reason:text",
        "account_audit_logs.last_operation_otp_attempt_expired:bool",
        "account_audit_logs.last_operation_otp_previous_failed_attempts:int8",
        "account_audit_logs.last_operation_otp_purpose:text",
        "account_audit_logs.last_operation_otp_suppressed_burns:int8",
        "account_audit_logs.last_operation_recovery_attempt_expired:bool",
        "account_audit_logs.last_operation_recovery_consecutive_failures:int8",
        "account_audit_logs.last_operation_recovery_key_version:int8",
        "account_audit_logs.last_operation_recovery_previous_consecutive_failures:int8",
        "account_audit_logs.last_operation_recovery_purpose:text",
        "notification_deliveries.kind_account_lock_phase:text",
        "notification_deliveries.kind_otp_purpose:text",
        "notification_deliveries.kind_otp_suppressed_burns:int8",
        "notification_deliveries.kind_recovery_consecutive_failures:int8",
    ], "0025 payload columns mismatch: " + repr(cols))
    cons = s.send("""SELECT conname FROM pg_constraint AS con
        JOIN pg_class AS c ON c.oid = con.conrelid
        WHERE c.relnamespace = 'app'::regnamespace
          AND con.convalidated
          AND conname IN (
            'ck_account_audit_log_entries_source_kind',
            'ck_account_audit_log_entries_kind',
            'ck_account_audit_log_entries_sub_axes',
            'ck_account_audit_log_entries_axes_matrix',
            'ck_account_audit_log_entries_value_sets',
            'ck_account_audit_log_entries_value_bounds',
            'ck_account_audit_logs_operation_source_kind',
            'ck_account_audit_logs_operation_entry_kind',
            'ck_account_audit_logs_operation_sub_axes',
            'ck_account_audit_logs_operation_matrix',
            'ck_account_audit_logs_operation_value_sets',
            'ck_account_audit_logs_operation_value_bounds',
            'ck_notification_deliveries_closed_sets',
            'ck_notification_deliveries_kind_matrix',
            'ck_notification_deliveries_kind_values')
        ORDER BY conname COLLATE "C";""")
    require(cons == [
        "ck_account_audit_log_entries_axes_matrix",
        "ck_account_audit_log_entries_kind",
        "ck_account_audit_log_entries_source_kind",
        "ck_account_audit_log_entries_sub_axes",
        "ck_account_audit_log_entries_value_bounds",
        "ck_account_audit_log_entries_value_sets",
        "ck_account_audit_logs_operation_entry_kind",
        "ck_account_audit_logs_operation_matrix",
        "ck_account_audit_logs_operation_source_kind",
        "ck_account_audit_logs_operation_sub_axes",
        "ck_account_audit_logs_operation_value_bounds",
        "ck_account_audit_logs_operation_value_sets",
        "ck_notification_deliveries_closed_sets",
        "ck_notification_deliveries_kind_matrix",
        "ck_notification_deliveries_kind_values",
    ], "0025 validated constraints mismatch: " + repr(cons))
    require(s.send("""SELECT count(*) FROM pg_constraint AS con
        JOIN pg_class AS c ON c.oid = con.conrelid
        WHERE c.relnamespace = 'app'::regnamespace
          AND conname LIKE '%\\_0025';""") == ["0"],
        "0025 constraint name left behind")
    dedupe = s.send("""SELECT array_agg(a.attname::text ORDER BY k.ord)
        FROM pg_index AS ix
        JOIN pg_class AS ic ON ic.oid = ix.indexrelid
        JOIN pg_class AS t ON t.oid = ix.indrelid
        CROSS JOIN LATERAL unnest(
            string_to_array(ix.indkey::text, ' ')::integer[])
            WITH ORDINALITY AS k(attnum, ord)
        JOIN pg_attribute AS a
            ON a.attrelid = t.oid AND a.attnum = k.attnum
        WHERE ic.relnamespace = 'app'::regnamespace
          AND ic.relname = 'uq_notification_deliveries_dedupe'
          AND ix.indisunique AND ix.indnullsnotdistinct
          AND ix.indpred IS NULL AND ix.indexprs IS NULL;""")
    require(dedupe == ["{source_kind,source_operation_id,notify_target,"
                        "variant_kind,subkind,kind_subject_device_id,"
                        "kind_from_device_id,kind_to_device_id,"
                        "kind_primary_device_id,kind_to_identity_id,"
                        "closure_outcome,kind_recovery_consecutive_failures,"
                        "kind_otp_purpose,kind_otp_suppressed_burns,"
                        "kind_account_lock_phase,recipient_kind,"
                        "recipient_account_id,recipient_device_id,"
                        "recipient_identity_id,recipient_closure_id}"],
            "0025 dedupe index mismatch: " + repr(dedupe))
    funcs = s.send("""SELECT proname,
            proowner = 'duetvault_owner'::regrole,
            has_function_privilege('public', oid, 'EXECUTE')
        FROM pg_proc WHERE pronamespace = 'app'::regnamespace
          AND pronargs = 0 AND proname IN (
            'guard_account_audit_logs', 'guard_account_audit_log_entries',
            'validate_account_audit_log', 'guard_notification_deliveries')
        ORDER BY proname COLLATE "C";""")
    require(funcs == [f"{name}|t|f" for name in (
        "guard_account_audit_log_entries", "guard_account_audit_logs",
        "guard_notification_deliveries", "validate_account_audit_log",
    )], "0025 replaced function ACL mismatch: " + repr(funcs))


# One planted definition drift per case, each on a 0025 target
# table or a pinned function/schema, applied as the owner
# inside a transaction that also carries the 0025 state row.
# The 0025 file must fail its preflight (the transaction stays
# aborted, so the probe after the file returns no row); the
# plant then rolls back and the ledger must still hold exactly
# the 24 applied rows. A plant that itself fails to apply is
# caught by the 'planted' probe before the file is sent, so a
# broken plant cannot masquerade as a preflight rejection.
PLANTS_0025 = [
    ("check constraint definition widened",
     "ALTER TABLE app.account_audit_logs "
     "DROP CONSTRAINT ck_account_audit_logs_phase;\n"
     "ALTER TABLE app.account_audit_logs "
     "ADD CONSTRAINT ck_account_audit_logs_phase CHECK "
     "(phase IN ('open', 'closed', 'finished', 'deleted', "
     "'planted'));"),
    ("check constraint not validated",
     "ALTER TABLE app.account_audit_logs "
     "DROP CONSTRAINT ck_account_audit_logs_phase;\n"
     "ALTER TABLE app.account_audit_logs "
     "ADD CONSTRAINT ck_account_audit_logs_phase CHECK "
     "(phase IN ('open', 'closed', 'finished', 'deleted')) "
     "NOT VALID;"),
    ("foreign key delete action changed",
     "ALTER TABLE app.account_audit_logs "
     "DROP CONSTRAINT fk_account_audit_logs_account;\n"
     "ALTER TABLE app.account_audit_logs "
     "ADD CONSTRAINT fk_account_audit_logs_account "
     "FOREIGN KEY (account_id) REFERENCES app.accounts "
     "(account_id) ON DELETE CASCADE ON UPDATE NO ACTION;"),
    ("unique constraint key columns changed",
     "ALTER TABLE app.notification_delivery_undeleted_refs "
     "DROP CONSTRAINT uq_notification_delivery_undeleted_refs_key;\n"
     "ALTER TABLE app.notification_delivery_undeleted_refs "
     "ADD CONSTRAINT uq_notification_delivery_undeleted_refs_key "
     "UNIQUE NULLS NOT DISTINCT (delivery_id, ref_kind);"),
    ("index ordering option changed",
     "DROP INDEX app.ix_notification_deliveries_claim_expiry;\n"
     "CREATE INDEX ix_notification_deliveries_claim_expiry "
     "ON app.notification_deliveries (claim_expires_at DESC) "
     "WHERE state_kind = 'claimed';"),
    ("index predicate narrowed",
     "DROP INDEX app.ix_notification_deliveries_due;\n"
     "CREATE INDEX ix_notification_deliveries_due "
     "ON app.notification_deliveries "
     "(next_attempt_at, delivery_id) "
     "WHERE state_kind = 'pending';"),
    ("index opclass and collation changed",
     "DROP INDEX app.uq_notification_deliveries_dedupe;\n"
     "CREATE UNIQUE INDEX uq_notification_deliveries_dedupe "
     "ON app.notification_deliveries ("
     "source_kind text_pattern_ops, source_operation_id, "
     "notify_target, variant_kind, subkind, "
     "kind_subject_device_id, kind_from_device_id, "
     "kind_to_device_id, kind_primary_device_id, "
     "kind_to_identity_id, closure_outcome, recipient_kind, "
     "recipient_account_id, recipient_device_id, "
     "recipient_identity_id, recipient_closure_id) "
     "NULLS NOT DISTINCT;"),
    ("index expression planted",
     "DROP INDEX app.ix_notification_deliveries_claim_expiry;\n"
     "CREATE INDEX ix_notification_deliveries_claim_expiry "
     "ON app.notification_deliveries "
     "((lower(state_kind))) "
     "WHERE state_kind = 'claimed';"),
    ("trigger timing narrowed",
     "DROP TRIGGER trg_account_audit_logs_guard "
     "ON app.account_audit_logs;\n"
     "CREATE TRIGGER trg_account_audit_logs_guard "
     "BEFORE INSERT ON app.account_audit_logs "
     "FOR EACH ROW EXECUTE FUNCTION "
     "app.guard_account_audit_logs();"),
    ("trigger when clause planted",
     "DROP TRIGGER trg_account_audit_logs_guard "
     "ON app.account_audit_logs;\n"
     "CREATE TRIGGER trg_account_audit_logs_guard "
     "BEFORE INSERT OR UPDATE OR DELETE "
     "ON app.account_audit_logs FOR EACH ROW "
     "WHEN (NEW.phase IS NOT NULL) "
     "EXECUTE FUNCTION app.guard_account_audit_logs();"),
    ("trigger update-of column planted",
     "DROP TRIGGER trg_account_audit_logs_guard "
     "ON app.account_audit_logs;\n"
     "CREATE TRIGGER trg_account_audit_logs_guard "
     "BEFORE INSERT OR UPDATE OF phase OR DELETE "
     "ON app.account_audit_logs FOR EACH ROW "
     "EXECUTE FUNCTION app.guard_account_audit_logs();"),
    ("constraint trigger initially immediate",
     "DROP TRIGGER trg_account_audit_logs_valid "
     "ON app.account_audit_logs;\n"
     "CREATE CONSTRAINT TRIGGER trg_account_audit_logs_valid "
     "AFTER INSERT OR UPDATE ON app.account_audit_logs "
     "DEFERRABLE INITIALLY IMMEDIATE FOR EACH ROW "
     "EXECUTE FUNCTION app.validate_account_audit_log();"),
    ("guard_fail body replaced",
     "CREATE OR REPLACE FUNCTION app.guard_fail() "
     "RETURNS void LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("table acl widened",
     "GRANT DELETE ON app.account_audit_logs "
     "TO duetvault_worker;"),
    ("column acl planted",
     "GRANT SELECT (phase) ON app.account_audit_logs "
     "TO duetvault_worker;"),
    ("schema acl widened",
     "GRANT CREATE ON SCHEMA app TO duetvault_worker;"),
    ("function acl widened",
     "GRANT EXECUTE ON FUNCTION "
     "app.guard_account_audit_logs() TO duetvault_app;"),
    ("rewrite rule planted",
     "CREATE RULE planted_rule AS ON INSERT "
     "TO app.account_audit_logs DO INSTEAD NOTHING;"),
    ("column collation changed",
     "ALTER TABLE app.account_audit_log_entries "
     "ALTER COLUMN enrollment_method TYPE text "
     "COLLATE \"C\";"),
    ("check constraint column cast to text with quoted "
     "integer planted",
     "ALTER TABLE app.account_audit_logs "
     "DROP CONSTRAINT ck_account_audit_logs_policy;\n"
     "ALTER TABLE app.account_audit_logs "
     "ADD CONSTRAINT ck_account_audit_logs_policy CHECK "
     "(max_tracked_entries::text >= '1' "
     "AND max_tracked_entries <= 50000 "
     "AND retention_seconds BETWEEN 1 AND 31536000);"),
    ("check constraint column cast to date planted",
     "ALTER TABLE app.account_audit_logs "
     "DROP CONSTRAINT ck_account_audit_logs_last_occurred;\n"
     "ALTER TABLE app.account_audit_logs "
     "ADD CONSTRAINT ck_account_audit_logs_last_occurred "
     "CHECK (last_occurred_at::date >= created_at::date);"),
    ("index predicate cast planted",
     "DROP INDEX app.ix_notification_deliveries_claim_expiry;\n"
     "CREATE INDEX ix_notification_deliveries_claim_expiry "
     "ON app.notification_deliveries (claim_expires_at) "
     "WHERE claim_expires_at::date IS NOT NULL;"),
    ("validate_notification_delivery body replaced",
     "CREATE OR REPLACE FUNCTION "
     "app.validate_notification_delivery() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("guard_notification_delivery_undeleted_refs body "
     "replaced",
     "CREATE OR REPLACE FUNCTION "
     "app.guard_notification_delivery_undeleted_refs() "
     "RETURNS trigger LANGUAGE plpgsql SET search_path = '' "
     "AS $$\nBEGIN\n"
     "    RAISE EXCEPTION 'planted' USING ERRCODE = '55000';\n"
     "END;\n$$;"),
    ("validate_notification_delivery acl widened",
     "GRANT EXECUTE ON FUNCTION "
     "app.validate_notification_delivery() "
     "TO duetvault_app;"),
    ("guard_notification_delivery_undeleted_refs acl widened",
     "GRANT EXECUTE ON FUNCTION "
     "app.guard_notification_delivery_undeleted_refs() "
     "TO duetvault_worker;"),
    ("column domain app.text planted",
     "CREATE DOMAIN app.text AS text;\n"
     "ALTER TABLE app.account_audit_logs "
     "ALTER COLUMN phase TYPE app.text;"),
    ("dropped column planted",
     "ALTER TABLE app.notification_delivery_undeleted_refs "
     "ADD COLUMN planted_axis text;\n"
     "ALTER TABLE app.notification_delivery_undeleted_refs "
     "DROP COLUMN planted_axis;"),
]


def check_fixture_shape():
    # Fail closed before Docker starts if the fixture lags the
    # migration chain again (it sat at 22 while 0023-0025
    # landed) or if the 0025 plant inventory silently shrinks
    # or duplicates a label: the docs state 28 plants, and a
    # dropped plant would otherwise only change the printed
    # count at the end of a green run.
    files = runner.discover_migrations(DB / "migrations")
    require(files[-1].version == LAST_MIGRATION == 25,
            "fixture LAST_MIGRATION lags the migration chain")
    labels = [label for label, _plant in PLANTS_0025]
    require(len(labels) == 28 and len(set(labels)) == 28,
            "0025 plant inventory shrank or duplicated a label")


def check_0025_preflight_plants(cid):
    files = runner.discover_migrations(DB / "migrations")
    migration = [m for m in files if m.version == LAST_MIGRATION][0]
    _begin, insert, source, _verify = runner.build_apply_steps(migration)
    data = (DB / "migrations" / source.source_name).read_bytes()
    require(runner.validate_file_bytes(migration.name, data)
            == source.source_sha256, migration.name)
    b64 = base64.b64encode(data).decode("ascii")
    with contextlib.closing(Session(cid, on_error_stop=False)) as s:
        s.send("\n".join(runner.SESSION_SETUP_STATEMENTS))
        for label, plant in PLANTS_0025:
            print(f"plant check: {label}", flush=True)
            s.send("BEGIN;")
            s.send(plant)
            s.bind(insert.sql, insert.parameters)
            require(s.send("SELECT 'planted';") == ["planted"],
                    f"plant itself failed: {label}")
            s.send(f"SELECT convert_from(decode('{b64}', 'base64'),'UTF8')\n\\gexec")
            probe = s.send("SELECT 'applied';")
            s.send("ROLLBACK;")
            require(probe == [],
                    f"0025 preflight accepted plant: {label}")
            require(s.send(
                "SELECT count(*) FROM migration.applied_migrations;")
                == [str(LAST_MIGRATION - 1)],
                f"plant left state behind: {label}")
        require(s.send(runner.ADVISORY_UNLOCK_STATEMENT) == ["t"],
                "unlock failed")
    print(f"plant checks: {len(PLANTS_0025)} definition drifts "
          "rejected by the 0025 preflight, each rolled back",
          flush=True)


def main():
    check_fixture_shape()
    print(f"Python {sys.version.split()[0]}", flush=True)
    docker("version", "--format", "Docker client={{.Client.Version}} server={{.Server.Version}}")
    with fixture() as cid:
        docker("image", "inspect", IMAGE, "--format", "{{json .RepoDigests}}")
        cmd = psql(cid, "postgres")
        version = subprocess.check_output([*cmd, "-c", "SHOW server_version_num;"], text=True)
        require(170000 <= int(version) < 180000, "PG major must be 17")
        subprocess.run([*cmd, "-c", "SELECT version();"], check=True)
        subprocess.run([*cmd, "-f", "-"], input=(DB / "bootstrap/0000_roles.sql").read_bytes(),
                       check=True)
        print("bootstrap 0000 applied separately", flush=True)
        run(cid, range(1, LAST_MIGRATION), final=False)
        check_0025_preflight_plants(cid)
        run(cid, [LAST_MIGRATION])
        run(cid, ())


if __name__ == "__main__":
    main()
