#!/usr/bin/env python3
"""DuetVault migration runner: discovery, validation and planning.

This module is deliberately *not* an executor.  It uses only the
Python standard library, opens no database connection, no socket and
no driver, and accepts no credential of any kind.  Its CLI can only
``plan`` (the default) and ``verify`` a plan against an applied-state
JSON file exported by an operator.  There is no ``apply`` command,
and there is no force / skip / baseline / repair / down path anywhere
in this module: every inconsistency fails closed with a distinct
error instead of producing a plan.

What lives here is the pure-logic contract the executor
(``migration_executor.py``, which drives psql) must follow; the
"future G1 executor" in the comments below is that module:

* ``discover_migrations`` reads exactly one directory, non-recursively,
  and accepts only ``NNNN_name.sql`` files forming the contiguous
  sequence 0001, 0002, ... with no symlink, duplicate, gap or
  version 0000.  Bootstrap ``0000_roles.sql`` lives outside
  ``migrations/`` and is never discovered, planned or run by this
  runner; it is run once by a cluster/database administrator, whose
  credential the runner never holds.
* ``validate_file_bytes`` checks the byte envelope of one file
  (strict UTF-8, LF only, no BOM/NUL or other C0 control except
  tab, exactly one ``BEGIN;`` line and one ``COMMIT;`` line in
  top-level code -- lines inside a dollar-quoted body or block
  comment do not count -- with ``COMMIT;`` as the last non-empty
  line, no other transaction control in any spelling including
  two-phase commit, no session-state statements that could drop
  the advisory lock or the pinned role (``pg_advisory_unlock*``,
  ``SET ROLE``, ``RESET ALL``, ``COPY``, ``DISCARD ALL``), no
  unterminated dollar quote, no psql meta-commands and no
  backslash in top-level code) and returns the SHA-256 of the raw
  bytes.  Nothing is normalised before hashing: changing one byte,
  even in a comment, changes the checksum.
* ``plan_migrations`` requires the applied state to be an exact
  prefix 1..k of the discovered files, matching name and checksum.
  Any drift raises a distinct error and yields no plan.
* ``SESSION_SETUP_STATEMENTS``, ``STATE_SCHEMA_DDL``,
  ``STATE_INVENTORY_ASSERT_SQL`` and ``build_apply_steps`` describe,
  as data, what the future executor must do on one pinned session.
  ``GRANDFATHER_PREFLIGHT_COUNT_SQL`` plus the pure
  ``evaluate_grandfather_preflight_counts`` are the same kind of
  contract for the G1 grandfather count.  Nothing here executes
  them.

The state schema/table in ``STATE_SCHEMA_DDL`` is expected exactly
by migration 0019's preflight (one table, its PK index, four
columns, four constraints, owner-only ACL, and the 19 applied rows
1..19 including 0019's own row, which the executor inserts in the
same transaction before sending the file).  The executor
(``migration_executor.py``; no apply path or driver exists in this
module) must follow this order on one pinned session:
connect as ``duetvault_migrator``, ``SET ROLE duetvault_owner``,
pin ``search_path=''``, take the advisory lock, then read the
three catalog presence facts (``migration_schema_exists``,
``state_table_exists``, ``app_schema_exists``) as separate facts.
Whenever the state table exists -- first run, resume with empty,
partial or complete rows, and after any reconnect -- it must run
``STATE_INVENTORY_ASSERT_SQL`` under the lock BEFORE reading or
trusting any state row and before planning: structure, owner,
ACLs and side-effect objects (trigger/rule/policy/FK/publication/
statistics/inheritance/extra objects) are asserted exact, exactly
as in 0019's state-inventory IF, before ``STATE_READ_STATEMENT``
is allowed to feed the plan; row count, names and checksums are
then the plan's check, 0019 re-asserts inventory plus its 19
rows at its own point, and append-after-grants slices from
0020 on re-assert the exact applied rows including their own
(26 rows at 0026) in their own preflight.  A planted state
table with all 26 rows but an unknown
owner, or a trigger that plants rows, therefore fails as
``inconsistent_state`` before any row is believed, never as a
skipped chain discovered only at 0019.  It may create the state
schema/table only when ``migration_schema_exists`` is False AND
``state_table_exists`` is False AND ``app_schema_exists`` is False
AND the applied set is empty, in its own separate atomic
transaction; it then re-runs the inventory assert, re-reads the
state, re-plans, and applies 0001 with its state row in one
transaction.  A resumed fresh database (state table present,
schema ``app`` absent, applied empty) proceeds without recreating
state, after the assert.  Schema ``app`` present with no state
table is ``baseline_forbidden``; schema ``migration`` present with
its table absent is ``inconsistent_state``.  State table and
schema ``app`` both present with an empty applied set is likewise
``inconsistent_state``: ``app`` can only exist after 0001 committed
together with its state row, so an empty ledger beside it is
planted or truncated state, never a resume.  ``applied_count`` in
``assert_no_baseline`` is the real row count read after
``STATE_INVENTORY_ASSERT_SQL`` has passed; passing a placeholder
0 before reading the rows of an existing state table is forbidden
(a pre-read gate may only run when the state table is absent).
None of these shapes, and no assert failure, may be repaired,
backfilled or baselined, and
state may never live in ``public``/``app`` or be created after
0019.  The offline JSON contract in this module is deliberately
not extended with the ``migration``-schema fact; the executor
passes it to ``plan_migrations`` directly.  Running 0001..0026
by hand (for example in psql) is no longer valid: without
executor-created state, 0019 and every append-after-grants
slice after it fail their preflights on purpose.  Slice 0019
is immutable; a slice after it carries its own preflight and
its own ACL block for its own objects, and this runner grants
nothing on new objects.  See
``docs/design-notes/postgres-migration-runner.md``.

A plan is not a guarantee.  It is computed from files and an exported
JSON snapshot at one instant; the executor must re-discover,
re-validate and re-plan under the advisory lock on the live database
before applying anything.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence, Tuple

__all__ = [
    "ADVISORY_LOCK_KEY",
    "ADVISORY_LOCK_KEY_SOURCE",
    "ADVISORY_UNLOCK_STATEMENT",
    "GRANDFATHER_PREFLIGHT_COUNT_SQL",
    "INSERT_STATE_STATEMENT",
    "SESSION_SETUP_STATEMENTS",
    "STATE_READ_STATEMENT",
    "STATE_INVENTORY_ASSERT_SQL",
    "STATE_SCHEMA_DDL",
    "VERIFY_STATE_STATEMENT",
    "AppliedMigration",
    "AppliedState",
    "ApplyStep",
    "MigrationFile",
    "Plan",
    "assert_no_baseline",
    "build_apply_steps",
    "checksum_bytes",
    "discover_migrations",
    "evaluate_grandfather_preflight_counts",
    "load_applied_json",
    "main",
    "parse_applied_json",
    "plan_migrations",
    "render_plan_json",
    "validate_file_bytes",
]

# ---------------------------------------------------------------------------
# Constants pinned by the design note
# ---------------------------------------------------------------------------

#: Advisory lock key, pinned.  Derivation: the first eight bytes of
#: SHA-256("duetvault:migration-runner:v1") interpreted as a signed
#: big-endian 64-bit integer (the digest starts 1f96732bb7919f34...).
#: It is a constant, not recomputed at runtime, so a future refactor
#: cannot silently change the lock two runners contend for.  The test
#: suite recomputes the derivation and compares.
ADVISORY_LOCK_KEY = 2276133293282926388
ADVISORY_LOCK_KEY_SOURCE = "duetvault:migration-runner:v1"

#: Session setup for the future executor, in order, on ONE dedicated
#: connection (never a transaction-mode pooler: the advisory lock and
#: SET ROLE are session state).  The executor must stop at the first
#: error (the ON_ERROR_STOP equivalent).  Before every migration
#: file the executor re-runs the SET ROLE, the pins and the verifies
#: below (not the lock, which is already held), because a file could
#: change session state; SET ROLE duetvault_owner therefore applies
#: to every file, not just the first.  ``client_encoding`` and
#: ``session_replication_role``
#: are verified only, never SET: a session that arrives with a
#: different encoding or with replication role ``replica`` (which
#: would silently disable triggers) is the wrong session, and fixing
#: it up would mask exactly the drift the check exists to catch.
#: ``pg_try_advisory_lock`` fails immediately instead of waiting: a
#: second runner must stop and let an operator look, not queue up and
#: apply against state it planned before waiting.
SESSION_SETUP_STATEMENTS: Tuple[str, ...] = (
    "DO $$\n"
    "BEGIN\n"
    "    IF session_user <> 'duetvault_migrator' THEN\n"
    "        RAISE EXCEPTION 'migration runner: unexpected session_user';\n"
    "    END IF;\n"
    "END\n"
    "$$;",
    "SET ROLE duetvault_owner;",
    "DO $$\n"
    "BEGIN\n"
    "    IF session_user <> 'duetvault_migrator'\n"
    "        OR current_user <> 'duetvault_owner' THEN\n"
    "        RAISE EXCEPTION 'migration runner: unexpected role';\n"
    "    END IF;\n"
    "END\n"
    "$$;",
    "SET search_path TO '';",
    "SET TimeZone TO 'UTC';",
    "DO $$\n"
    "BEGIN\n"
    "    IF current_setting('search_path') <> pg_catalog.quote_ident('') THEN\n"
    "        RAISE EXCEPTION 'migration runner: search_path is not empty';\n"
    "    END IF;\n"
    "    IF current_setting('TimeZone') <> 'UTC' THEN\n"
    "        RAISE EXCEPTION 'migration runner: TimeZone is not UTC';\n"
    "    END IF;\n"
    "    IF current_setting('client_encoding') <> 'UTF8' THEN\n"
    "        RAISE EXCEPTION 'migration runner: client_encoding is not UTF8';\n"
    "    END IF;\n"
    "    IF current_setting('session_replication_role') <> 'origin' THEN\n"
    "        RAISE EXCEPTION\n"
    "            'migration runner: session_replication_role is not origin';\n"
    "    END IF;\n"
    "END\n"
    "$$;",
    "DO $$\n"
    "BEGIN\n"
    "    IF NOT pg_catalog.pg_try_advisory_lock(2276133293282926388) THEN\n"
    "        RAISE EXCEPTION 'migration runner: advisory lock is held';\n"
    "    END IF;\n"
    "END\n"
    "$$;",
)

#: Explicit unlock for the end of a run.  Disconnecting the session
#: also releases the lock; the executor must do one or the other and
#: must check the unlock returned true if it unlocks explicitly.
ADVISORY_UNLOCK_STATEMENT = (
    "SELECT pg_catalog.pg_advisory_unlock(2276133293282926388);"
)

#: State schema DDL, as data only; nothing here executes it.  The
#: future G1 executor runs exactly this, in its own separate atomic
#: transaction, only on a truly fresh database
#: (``migration_schema_exists`` False, ``state_table_exists`` False,
#: ``app_schema_exists`` False, applied empty), under ``SET ROLE
#: duetvault_owner`` with ``search_path=''`` and the advisory lock
#: held -- so the schema and table are owned by the owner by
#: construction, with no AUTHORIZATION or ALTER OWNER restatement.
#: PUBLIC gets nothing and there is no grant to app, worker or
#: migrator (the migrator reaches it only by SET ROLE to the owner,
#: which is already owner-equivalent).  Migration 0019's preflight
#: asserts this exact inventory and the 19 state rows; running the
#: chain by hand without executor-created state fails 0019 on
#: purpose.  The name/sha256 CHECKs anchor with PostgreSQL
#: ``\A``/``\Z``, not ``^``/``$``: ``$`` can match before a
#: trailing newline, which would let a name or checksum carrying
#: ``\n`` into the table.
STATE_SCHEMA_DDL = """\
CREATE SCHEMA migration;
REVOKE ALL ON SCHEMA migration FROM PUBLIC;
CREATE TABLE migration.applied_migrations (
    version integer NOT NULL,
    name text NOT NULL,
    sha256 text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT pk_applied_migrations PRIMARY KEY (version),
    CONSTRAINT ck_applied_migrations_version CHECK (version >= 1),
    CONSTRAINT ck_applied_migrations_name
        CHECK (name ~ '\\A[0-9]{4}_[a-z0-9]+(_[a-z0-9]+)*\\.sql\\Z'),
    CONSTRAINT ck_applied_migrations_sha256
        CHECK (sha256 ~ '\\A[0-9a-f]{64}\\Z')
);
REVOKE ALL ON TABLE migration.applied_migrations FROM PUBLIC;
"""

#: State inventory assert, as data only; nothing here executes it.
#: The future G1 executor MUST run exactly this statement under the
#: advisory lock, on the pinned session, BEFORE it reads or trusts
#: any state row and before it plans -- on every run where the state
#: table exists, including a resume with empty, partial or complete
#: applied rows, and again after creating fresh state and after any
#: reconnect/unknown-commit re-read.  Safe order: session setup and
#: lock, read the three catalog presence facts (schema ``migration``,
#: state table, schema ``app``), run this assert, only then
#: ``STATE_READ_STATEMENT``, then plan.  Reading rows first would
#: trust a possibly planted table: a fake state table carrying all
#: 20 rows but owned by an unknown role, or carrying a trigger that
#: plants/rewrites rows on the executor's inserts, must fail here
#: before any row is believed, not at 0019 after the chain was
#: skipped on its word.
#:
#: The assert is the exact state-inventory IF of migration 0019
#: (schema/table/index/row+array-type inventory, owner, owner-only
#: ACLs, four columns, four constraints by exact deparse, the one
#: ``clock_timestamp()`` default, and no trigger, rewrite rule,
#: policy, inheritance, foreign key, extended statistics or extra
#: object in schema ``migration``), plus the adjacent 0019 asserts
#: that touch state (schema ownership, publication by table, by
#: schema and ``puballtables``, TOAST table/index owner and ACL)
#: and the bootstrap side-effect bans (event trigger, subscription
#: in this database).  It deliberately does NOT read the state rows:
#: row count, version/name prefix and checksums are the plan's job
#: (0019 re-asserts the 19 version:name rows at its own point and
#: append-after-grants slices from 0020 re-assert the exact rows
#: including their own), so this statement
#: contains no ``FROM migration.applied_migrations``, no INSERT, no
#: GRANT/REVOKE and no DDL -- it can only raise.  Any raise is
#: ``inconsistent_state``: stop, never repair, baseline, backfill,
#: drop-and-recreate or edit rows/objects to make it pass.
#:
#: Fresh-database shape: schema ``migration`` and the state table
#: both absent passes (after the role/side-effect checks) so the
#: executor can apply its creation gate -- create state only when
#: ``migration_schema_exists`` is False AND ``state_table_exists``
#: is False AND ``app_schema_exists`` is False AND the applied set
#: is empty, in its own atomic transaction, then re-run this assert
#: before reading rows.  Schema present with the table absent (or
#: the reverse, which cannot occur without the schema) raises
#: ``inconsistent_state`` here and must never be completed by
#: creating the missing half.  Schema ``app`` present with no state
#: is ``baseline_forbidden`` at the gate/plan, not repaired here.
STATE_INVENTORY_ASSERT_SQL = """\
DO $$
DECLARE
    owner_oid oid;
    migrator_oid oid;
    app_oid oid;
    worker_oid oid;
    app_schema_oid oid;
    migration_schema_oid oid;
    state_table_oid oid;
BEGIN
    SELECT oid INTO owner_oid FROM pg_roles
        WHERE rolname = 'duetvault_owner';
    SELECT oid INTO migrator_oid FROM pg_roles
        WHERE rolname = 'duetvault_migrator';
    SELECT oid INTO app_oid FROM pg_roles
        WHERE rolname = 'duetvault_app';
    SELECT oid INTO worker_oid FROM pg_roles
        WHERE rolname = 'duetvault_worker';
    SELECT oid INTO app_schema_oid FROM pg_namespace
        WHERE nspname = 'app';
    SELECT oid INTO migration_schema_oid FROM pg_namespace
        WHERE nspname = 'migration';
    SELECT oid INTO state_table_oid FROM pg_class
        WHERE relnamespace = migration_schema_oid
            AND relname = 'applied_migrations';
    IF owner_oid IS NULL OR migrator_oid IS NULL
        OR app_oid IS NULL OR worker_oid IS NULL THEN
        RAISE EXCEPTION
            'inconsistent_state: duetvault migration state '
            'inventory failed';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_event_trigger)
        OR EXISTS (
            SELECT 1 FROM pg_subscription
            WHERE subdbid = (SELECT oid FROM pg_database
                WHERE datname = current_database()))
        OR EXISTS (SELECT 1 FROM pg_publication
            WHERE puballtables) THEN
        RAISE EXCEPTION
            'inconsistent_state: duetvault migration state '
            'inventory failed';
    END IF;
    IF migration_schema_oid IS NULL
        AND state_table_oid IS NULL THEN
        RETURN;
    END IF;
    IF migration_schema_oid IS NULL
        OR state_table_oid IS NULL THEN
        RAISE EXCEPTION
            'inconsistent_state: duetvault migration state '
            'inventory failed';
    END IF;
    IF NOT EXISTS (
            SELECT 1 FROM pg_namespace
            WHERE oid = migration_schema_oid
                AND nspowner = owner_oid)
        OR EXISTS (
            SELECT 1 FROM pg_namespace
            WHERE nspowner IN (migrator_oid, app_oid, worker_oid)
                OR (nspowner = owner_oid
                    AND oid <> migration_schema_oid
                    AND (app_schema_oid IS NULL
                        OR oid <> app_schema_oid))) THEN
        RAISE EXCEPTION
            'inconsistent_state: duetvault migration state '
            'inventory failed';
    END IF;
    IF (SELECT array_agg(relname::text
            ORDER BY relname COLLATE "C")
        FROM pg_class
        WHERE relnamespace = migration_schema_oid
            AND relkind = 'r') IS DISTINCT FROM
                ARRAY['applied_migrations']
        OR EXISTS (
            SELECT 1 FROM pg_class
            WHERE oid = state_table_oid
                AND (relowner <> owner_oid OR relrowsecurity
                    OR relforcerowsecurity
                    OR relpersistence <> 'p'
                    OR relreplident <> 'd'
                    OR relispartition OR relhassubclass))
        OR (SELECT array_agg(relname::text
                ORDER BY relname COLLATE "C")
            FROM pg_class
            WHERE relnamespace = migration_schema_oid
                AND relkind = 'i') IS DISTINCT FROM
                    ARRAY['pk_applied_migrations']
        OR NOT EXISTS (
            SELECT 1 FROM pg_index AS ix
            JOIN pg_class AS ic ON ic.oid = ix.indexrelid
            JOIN pg_constraint AS con ON con.conindid = ic.oid
            WHERE ic.relnamespace = migration_schema_oid
                AND ic.relname = 'pk_applied_migrations'
                AND ic.relowner = owner_oid
                AND ix.indrelid = state_table_oid
                AND ix.indisprimary AND ix.indisunique
                AND ix.indisvalid AND ix.indisready
                AND ix.indislive AND ix.indpred IS NULL
                AND con.conrelid = state_table_oid
                AND con.contype = 'p'
                AND con.conname = 'pk_applied_migrations')
        OR EXISTS (
            SELECT 1 FROM pg_class
            WHERE relnamespace = migration_schema_oid
                AND relkind NOT IN ('r', 'i'))
        OR EXISTS (SELECT 1 FROM pg_proc
            WHERE pronamespace = migration_schema_oid)
        OR (SELECT array_agg(typname::text
                ORDER BY typname COLLATE "C")
            FROM pg_type
            WHERE typnamespace = migration_schema_oid)
            IS DISTINCT FROM
                ARRAY['_applied_migrations',
                    'applied_migrations']
        OR NOT EXISTS (
            SELECT 1 FROM pg_type AS rt
            JOIN pg_type AS arr ON arr.typelem = rt.oid
            WHERE rt.typnamespace = migration_schema_oid
                AND rt.typname = 'applied_migrations'
                AND rt.typrelid = state_table_oid
                AND rt.typowner = owner_oid
                AND arr.typnamespace = migration_schema_oid
                AND arr.typname = '_applied_migrations'
                AND arr.typowner = owner_oid)
        OR EXISTS (SELECT 1 FROM pg_collation
            WHERE collnamespace = migration_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_operator
            WHERE oprnamespace = migration_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_opclass
            WHERE opcnamespace = migration_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_opfamily
            WHERE opfnamespace = migration_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_conversion
            WHERE connamespace = migration_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_ts_config
            WHERE cfgnamespace = migration_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_ts_dict
            WHERE dictnamespace = migration_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_ts_parser
            WHERE prsnamespace = migration_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_ts_template
            WHERE tmplnamespace = migration_schema_oid)
        OR EXISTS (SELECT 1 FROM pg_extension
            WHERE extnamespace = migration_schema_oid)
        OR (SELECT array_agg(at.attnum || ':' || at.attname
                    || ':' || format_type(at.atttypid,
                        at.atttypmod)
                    || ':' || at.attnotnull || ':'
                    || CASE WHEN at.attcollation = 0
                        THEN '-'
                        ELSE (SELECT cn.nspname || '.'
                                || co.collname || ':'
                                || co.collprovider::text || ':'
                                || co.collisdeterministic
                            FROM pg_collation AS co
                            JOIN pg_namespace AS cn
                                ON cn.oid = co.collnamespace
                            WHERE co.oid = at.attcollation)
                        END
                ORDER BY at.attnum)
            FROM pg_attribute AS at
            WHERE at.attrelid = state_table_oid
                AND at.attnum > 0
                AND NOT at.attisdropped) IS DISTINCT FROM
                    ARRAY['1:version:integer:true:-',
                        '2:name:text:true:'
                        'pg_catalog.default:d:true',
                        '3:sha256:text:true:'
                        'pg_catalog.default:d:true',
                        '4:applied_at:'
                        'timestamp with time zone:true:-']
        OR EXISTS (
            SELECT 1 FROM pg_attribute AS at
            WHERE at.attrelid = state_table_oid
                AND at.attnum > 0
                AND (at.attisdropped
                    OR at.attgenerated <> ''
                    OR at.attidentity <> ''
                    OR at.attacl IS NOT NULL))
        OR (SELECT count(*) FROM pg_attrdef AS d
            WHERE d.adrelid = state_table_oid) <> 1
        OR NOT EXISTS (
            SELECT 1 FROM pg_attrdef AS d
            JOIN pg_attribute AS at
                ON at.attrelid = d.adrelid
                AND at.attnum = d.adnum
            WHERE d.adrelid = state_table_oid
                AND at.attname = 'applied_at'
                AND pg_get_expr(d.adbin, d.adrelid)
                    = 'clock_timestamp()')
        OR (SELECT array_agg(con.conname || ':' || con.contype::text
                    || ':' || pg_get_constraintdef(con.oid)
                ORDER BY con.conname COLLATE "C")
            FROM pg_constraint AS con
            WHERE con.conrelid = state_table_oid)
            IS DISTINCT FROM
                ARRAY[
                    'ck_applied_migrations_name:c:'
                    'CHECK ((name ~ ''\\A[0-9]{4}_[a-z0-9]+'
                    '(_[a-z0-9]+)*\\.sql\\Z''::text))',
                    'ck_applied_migrations_sha256:c:'
                    'CHECK ((sha256 ~ '
                    '''\\A[0-9a-f]{64}\\Z''::text))',
                    'ck_applied_migrations_version:c:'
                    'CHECK ((version >= 1))',
                    'pk_applied_migrations:p:'
                    'PRIMARY KEY (version)']
        OR EXISTS (
            SELECT 1 FROM pg_constraint AS con
            WHERE con.conrelid = state_table_oid
                AND (NOT con.convalidated
                    OR con.connoinherit IS DISTINCT FROM (con.contype = 'p')
                    OR NOT con.conislocal
                    OR con.coninhcount <> 0))
        OR EXISTS (SELECT 1 FROM pg_trigger AS t
            WHERE t.tgrelid = state_table_oid)
        OR EXISTS (SELECT 1 FROM pg_rewrite AS rw
            WHERE rw.ev_class = state_table_oid)
        OR EXISTS (SELECT 1 FROM pg_policy AS p
            WHERE p.polrelid = state_table_oid)
        OR EXISTS (
            SELECT 1 FROM pg_inherits AS inh
            WHERE inh.inhparent = state_table_oid
                OR inh.inhrelid = state_table_oid)
        OR EXISTS (
            SELECT 1 FROM pg_constraint AS con
            WHERE con.contype = 'f'
                AND (con.conrelid = state_table_oid
                    OR con.confrelid = state_table_oid))
        OR EXISTS (
            SELECT 1 FROM pg_statistic_ext AS se
            WHERE se.stxnamespace = migration_schema_oid
                OR se.stxrelid = state_table_oid)
        OR EXISTS (
            SELECT 1 FROM pg_namespace AS msn
            CROSS JOIN LATERAL aclexplode(
                nullif(msn.nspacl, '{}'::aclitem[])) AS a
            WHERE msn.oid = migration_schema_oid
                AND (a.grantee <> owner_oid
                    OR a.grantor <> owner_oid))
        OR EXISTS (
            SELECT 1 FROM pg_class AS msc
            CROSS JOIN LATERAL aclexplode(
                nullif(msc.relacl, '{}'::aclitem[])) AS a
            WHERE msc.relnamespace = migration_schema_oid
                AND (a.grantee <> owner_oid
                    OR a.grantor <> owner_oid))
        OR EXISTS (
            SELECT 1 FROM pg_type AS mst
            CROSS JOIN LATERAL aclexplode(
                nullif(mst.typacl, '{}'::aclitem[])) AS a
            WHERE mst.typnamespace = migration_schema_oid
                AND (a.grantee <> owner_oid
                    OR a.grantor <> owner_oid))
        OR EXISTS (
            SELECT 1 FROM pg_publication_namespace
            WHERE pnnspid = migration_schema_oid)
        OR EXISTS (
            SELECT 1 FROM pg_publication_rel AS pr
            WHERE pr.prrelid = state_table_oid)
        OR EXISTS (
            SELECT 1 FROM pg_class AS st
            JOIN pg_class AS tc ON tc.oid = st.reltoastrelid
            WHERE st.oid = state_table_oid
                AND st.reltoastrelid <> 0
                AND (tc.relowner <> owner_oid
                    OR tc.relkind <> 't'
                    OR tc.relnamespace <> (SELECT oid
                        FROM pg_namespace
                        WHERE nspname = 'pg_toast')
                    OR EXISTS (
                        SELECT 1 FROM aclexplode(
                            nullif(tc.relacl,
                                '{}'::aclitem[])) AS a
                        WHERE a.grantee <> owner_oid
                            OR a.grantor <> owner_oid)))
        OR EXISTS (
            SELECT 1 FROM pg_class AS st
            JOIN pg_index AS tix
                ON tix.indrelid = st.reltoastrelid
            JOIN pg_class AS tic ON tic.oid = tix.indexrelid
            WHERE st.oid = state_table_oid
                AND st.reltoastrelid <> 0
                AND (tic.relowner <> owner_oid
                    OR tic.relnamespace <> (SELECT oid
                        FROM pg_namespace
                        WHERE nspname = 'pg_toast')
                    OR EXISTS (
                        SELECT 1 FROM aclexplode(
                            nullif(tic.relacl,
                                '{}'::aclitem[])) AS a
                        WHERE a.grantee <> owner_oid
                            OR a.grantor <> owner_oid))) THEN
        RAISE EXCEPTION
            'inconsistent_state: duetvault migration state '
            'inventory failed';
    END IF;
END
$$;
"""

#: How the executor (or an operator exporting JSON for ``verify``)
#: reads the applied state, under the advisory lock for the executor
#: and only after ``STATE_INVENTORY_ASSERT_SQL`` has passed on that
#: run: rows from an unasserted table must never feed a plan.  An
#: operator export for offline ``verify`` carries no such proof,
#: which is why offline plans are not guarantees.
STATE_READ_STATEMENT = (
    "SELECT version, name, sha256, applied_at\n"
    "FROM migration.applied_migrations\n"
    "ORDER BY version;"
)

#: Parameterised state insert, run inside the runner transaction
#: before the migration file is sent (see build_apply_steps).
#: ``applied_at`` defaults to clock_timestamp() at insert time, which
#: is inside the transaction and therefore before the commit instant;
#: it records when the apply began, not when it committed.
INSERT_STATE_STATEMENT = (
    "INSERT INTO migration.applied_migrations (version, name, sha256)\n"
    "VALUES ($1, $2, $3);"
)

#: Post-commit verification read for one applied migration.
VERIFY_STATE_STATEMENT = (
    "SELECT version, name, sha256\n"
    "FROM migration.applied_migrations\n"
    "WHERE version = $1;"
)

#: Grandfather preflight count, as data only; nothing here
#: executes it.  One read-only SELECT statement (the second
#: SELECT keyword is the prescribed scalar ``min(begun_at)``
#: subquery), no parameters, every table schema-qualified so it
#: runs under the pinned ``search_path=''``, returning exactly
#: one row of two counts and no account/device identifier.
#:
#: Executor contract (future G1 executor; no executor exists in
#: this module and there is no CLI command for this): run this
#: only once the applied prefix includes 0032, on the pinned
#: session under the advisory lock, after
#: ``STATE_INVENTORY_ASSERT_SQL`` and after planning, before the
#: first real enroll / backup-restore promote traffic and
#: before any claim that the grandfather residual is closed.
#: If 0032 is applied in the same run, that means after all of
#: 0032's ``build_apply_steps`` have completed, ``verify_state``
#: included -- never immediately after the initial plan, which
#: merely schedules 0032 while the applied prefix does not yet
#: include it.  Re-read the applied state and re-plan first if
#: that is what it takes to establish that the prefix now
#: includes 0032; a plan made before 0032 was applied is not
#: evidence that it has been.
#: Require exactly one result row, pass both counts to
#: ``evaluate_grandfather_preflight_counts``, and stop on any
#: error, a missing or extra row, a NULL count or a count
#: above zero: never backfill, repair or baseline to make it
#: pass.  A count above zero is Smith's decision plus a
#: separate provenance slice, not an in-place fix.  The
#: advisory lock excludes other runners, not application
#: writers, so a count taken earlier proves nothing about
#: the population at opening: re-run it at G1 opening,
#: before any device traffic is admitted.  The 0032
#: guard/matrix is intended to stop the grandfather
#: population growing once 0032 is applied; that claim is
#: not proven until the PostgreSQL 17 evidence below.
#: Until this has run on real PostgreSQL 17 against the
#: real population and had Dot cross-review, the residual
#: stays open; a zero here
#: only proves no grandfather-unsupported head remains, not
#: that every head loads (partial/invalid heads fail closed
#: separately in the validator/derivation and are deliberately
#: not counted here).
#:
#: Predicate, exact: a head counts as grandfather enroll only
#: with kind ``enroll``, all four pending axes NULL, all eight
#: promote axes NULL (cross-axis: a non-NULL promote axis is a
#: partial/invalid head, not grandfather), reauth NULL, and a
#: non-legacy-provable candidate -- the ``account_devices``
#: row joined on both account and the last-operation target
#: device, with ``enrolled_at`` at or after the earliest begin
#: ref of the same account, compared as timestamptz directly
#: (no flooring/truncation).  An absent candidate, or a device
#: row belonging to another account, does not count.  A head
#: counts as grandfather backup-restore promote only with
#: kind ``promote``, transfer path ``backup_restore``, all
#: eight promote axes NULL, all four pending axes NULL
#: (cross-axis again) and reauth exactly ``recovery_key`` --
#: never a shared reauth-IS-NULL test, which would count the
#: backup branch as zero forever (fail-open); a wrong or NULL
#: reauth there is invalid, not grandfather, and not counted.
#: Neither branch filters on device status, generation,
#: enrollment method or actor: grandfather-ness does not
#: depend on them and filtering would only hide heads.
GRANDFATHER_PREFLIGHT_COUNT_SQL = """\
SELECT
    count(*) FILTER (
        WHERE head.last_operation_kind = 'enroll'
            AND head.last_operation_pending_id IS NULL
            AND head.last_operation_pending_fingerprint_digest IS NULL
            AND head.last_operation_pending_platform_digest IS NULL
            AND head.last_operation_pending_digest_version IS NULL
            AND head.last_operation_snapshot_sequence IS NULL
            AND head.last_operation_begin_operation_id IS NULL
            AND head.last_operation_complete_operation_id IS NULL
            AND head.last_operation_manifest_digest IS NULL
            AND head.last_operation_restore_completed_at IS NULL
            AND head.last_operation_latest_complete_sequence IS NULL
            AND head.last_operation_writing_present IS NULL
            AND head.last_operation_newer_complete_all_unusable IS NULL
            AND head.last_operation_reauth_method IS NULL
            AND candidate.enrolled_at >= (
                SELECT min(begun_at)
                FROM app.account_pending_device_begin_refs
                WHERE account_id = head.account_id)
    ) AS grandfather_enroll_count,
    count(*) FILTER (
        WHERE head.last_operation_kind = 'promote'
            AND head.last_operation_transfer_path = 'backup_restore'
            AND head.last_operation_snapshot_sequence IS NULL
            AND head.last_operation_begin_operation_id IS NULL
            AND head.last_operation_complete_operation_id IS NULL
            AND head.last_operation_manifest_digest IS NULL
            AND head.last_operation_restore_completed_at IS NULL
            AND head.last_operation_latest_complete_sequence IS NULL
            AND head.last_operation_writing_present IS NULL
            AND head.last_operation_newer_complete_all_unusable IS NULL
            AND head.last_operation_pending_id IS NULL
            AND head.last_operation_pending_fingerprint_digest IS NULL
            AND head.last_operation_pending_platform_digest IS NULL
            AND head.last_operation_pending_digest_version IS NULL
            AND head.last_operation_reauth_method = 'recovery_key'
    ) AS grandfather_backup_promote_count
FROM app.account_device_registries AS head
LEFT JOIN app.account_devices AS candidate
    ON candidate.account_id = head.account_id
    AND candidate.device_id = head.last_operation_target_device_id;
"""

# No ^/$ anchors: every use is fullmatch(), so a trailing newline
# (which $ would match before) can never sneak a name or checksum
# past validation.
_MIGRATION_NAME_RE = re.compile(r"([0-9]{4})_([a-z0-9]+(?:_[a-z0-9]+)*)\.sql")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")

#: Fail-closed size caps.  The largest current migration is well under
#: 200 KiB, so 2 MiB is more than 11x headroom; a file beyond the cap
#: is drift or an accident, not a migration to plan.  The cap is also
#: the lexer memory bound: at the old 16 MiB cap a 12 MiB dollar body
#: peaked at hundreds of MiB RSS in validation (masked copies plus
#: per-line splits); the envelope now avoids list-of-characters and
#: per-line copies and the cap keeps the worst case small.  Raising
#: the cap is a reviewed change with a fresh memory measurement.
#: The applied-state export is a few rows.
MAX_MIGRATION_BYTES = 2 * 1024 * 1024
MAX_APPLIED_JSON_BYTES = 1024 * 1024

# Exit codes.  Usage, drift and IO failures are distinct so an
# operator script can tell "you typed it wrong" from "the database
# state does not match the files" from "a file could not be read".
EXIT_OK = 0
EXIT_USAGE = 2
EXIT_DRIFT = 3
EXIT_IO = 4
EXIT_INVALID = 5


# ---------------------------------------------------------------------------
# Errors: every failure mode is a distinct, catchable type
# ---------------------------------------------------------------------------


class MigrationRunnerError(Exception):
    """Base class.  ``code`` is a stable machine-readable label."""

    code = "migration_runner_error"


class UsageError(MigrationRunnerError):
    code = "usage"


class MigrationIOError(MigrationRunnerError):
    code = "io_error"


class DiscoveryError(MigrationRunnerError):
    code = "discovery_error"


class SymlinkMigrationError(DiscoveryError):
    code = "symlink_not_allowed"


class UnexpectedEntryError(DiscoveryError):
    code = "unexpected_entry"


class InvalidMigrationNameError(DiscoveryError):
    code = "invalid_migration_name"


class ZeroVersionError(DiscoveryError):
    code = "zero_version"


class DuplicateVersionError(DiscoveryError):
    code = "duplicate_version"


class MissingFirstVersionError(DiscoveryError):
    code = "missing_first_version"


class VersionGapError(DiscoveryError):
    code = "version_gap"


class InvalidMigrationFileError(MigrationRunnerError):
    code = "invalid_migration_file"


class EmptyMigrationFileError(InvalidMigrationFileError):
    code = "empty_file"


class MigrationTooLargeError(InvalidMigrationFileError):
    code = "file_too_large"


class BomError(InvalidMigrationFileError):
    code = "bom_not_allowed"


class CarriageReturnError(InvalidMigrationFileError):
    code = "carriage_return_not_allowed"


class NulByteError(InvalidMigrationFileError):
    code = "nul_byte_not_allowed"


class ControlCharacterError(InvalidMigrationFileError):
    code = "control_character_not_allowed"


class InvalidUtf8Error(InvalidMigrationFileError):
    code = "invalid_utf8"


class MissingFinalNewlineError(InvalidMigrationFileError):
    code = "missing_final_newline"


class BeginCountError(InvalidMigrationFileError):
    code = "begin_count"


class CommitCountError(InvalidMigrationFileError):
    code = "commit_count"


class CommitNotLastError(InvalidMigrationFileError):
    code = "commit_not_last"


class ForbiddenTransactionControlError(InvalidMigrationFileError):
    code = "forbidden_transaction_control"


class RollbackForbiddenError(ForbiddenTransactionControlError):
    code = "rollback_forbidden"


class EndStatementForbiddenError(ForbiddenTransactionControlError):
    code = "end_statement_forbidden"


class TwoPhaseCommitForbiddenError(ForbiddenTransactionControlError):
    code = "two_phase_commit_forbidden"


class ForbiddenSessionStatementError(InvalidMigrationFileError):
    code = "forbidden_session_statement"


class PsqlMetaCommandError(InvalidMigrationFileError):
    code = "psql_meta_command_forbidden"


class UnterminatedDollarQuoteError(InvalidMigrationFileError):
    code = "unterminated_dollar_quote"


class InvalidMigrationSetError(MigrationRunnerError):
    code = "invalid_migration_set"


class InvalidAppliedStateError(MigrationRunnerError):
    code = "invalid_applied_state"


class DriftError(MigrationRunnerError):
    """Applied state does not match the files.  No plan is produced."""

    code = "drift"


class DuplicateAppliedMigrationError(DriftError):
    code = "duplicate_applied_migration"


class NonPrefixAppliedError(DriftError):
    code = "applied_not_prefix"


class MissingAppliedFileError(DriftError):
    code = "missing_applied_file"


class AppliedNameMismatchError(DriftError):
    code = "applied_name_mismatch"


class ChecksumDriftError(DriftError):
    code = "checksum_drift"


class BaselineForbiddenError(DriftError):
    code = "baseline_forbidden"


class InconsistentStateError(DriftError):
    code = "inconsistent_state"


class GrandfatherPreflightInvalidCountError(MigrationRunnerError):
    """A grandfather preflight count was not a non-negative int."""

    code = "grandfather_preflight_invalid_count"


class GrandfatherPreflightNonemptyError(MigrationRunnerError):
    """Grandfather-unsupported heads exist; stop, never repair."""

    code = "grandfather_preflight_nonempty"


# ---------------------------------------------------------------------------
# Value types
# ---------------------------------------------------------------------------


def _short_repr(value: object) -> str:
    text = repr(value)
    return text if len(text) <= 80 else text[:77] + "..."


def _os_error(exc: OSError) -> str:
    """Errno/strerror only: str(exc) embeds the filename, and a
    user-supplied path may be a DSN typed into the wrong option.
    Paths are never echoed into errors (and so never into stderr).
    """
    if exc.errno is not None:
        return "errno %d: %s" % (exc.errno, exc.strerror or "io error")
    return "io error"


def _line_number(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _check_catalog_facts(state_table_exists, app_schema_exists,
                         migration_schema_exists=None) -> None:
    for field, value in (("state_table_exists", state_table_exists),
                         ("app_schema_exists", app_schema_exists),
                         ("migration_schema_exists",
                          migration_schema_exists)):
        if value is not None and not isinstance(value, bool):
            raise InvalidAppliedStateError(
                "%s must be true, false or absent" % field)


def _first_duplicate(versions) -> Optional[int]:
    """First version (in list order) that occurs more than once."""
    return next((v for v in versions if versions.count(v) > 1), None)


def _check_version_name_sha(version: object, name: object, sha256: object,
                            error_type: type) -> None:
    # Values are never echoed: on the applied-state path they come
    # from an operator-exported JSON file, and file content must not
    # land in stderr/log via an error message.
    if isinstance(version, bool) or not isinstance(version, int):
        raise error_type("version must be an integer")
    if version < 1 or version > 9999:
        raise error_type("version out of range 1..9999")
    if not isinstance(name, str) or not _MIGRATION_NAME_RE.fullmatch(name):
        raise error_type("invalid migration name")
    if int(name[:4]) != version:
        raise error_type(
            "migration name does not carry version %04d" % version)
    if not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256):
        raise error_type("sha256 must be 64 lowercase hex chars")


@dataclass(frozen=True)
class MigrationFile:
    """One discovered migration file.  Carries no SQL content."""

    version: int
    name: str
    sha256: str
    size_bytes: Optional[int] = None

    def __post_init__(self) -> None:
        _check_version_name_sha(self.version, self.name, self.sha256,
                                InvalidMigrationFileError)
        if self.size_bytes is not None and (
                isinstance(self.size_bytes, bool)
                or not isinstance(self.size_bytes, int)
                or self.size_bytes < 0):
            raise InvalidMigrationFileError(
                "size_bytes must be a non-negative integer or None")


@dataclass(frozen=True)
class AppliedMigration:
    """One row of migration.applied_migrations, as exported."""

    version: int
    name: str
    sha256: str
    applied_at: Optional[str] = None

    def __post_init__(self) -> None:
        _check_version_name_sha(self.version, self.name, self.sha256,
                                InvalidAppliedStateError)
        if self.applied_at is not None and (
                not isinstance(self.applied_at, str)
                or not self.applied_at
                or any(ord(ch) < 0x20 or 0xD800 <= ord(ch) <= 0xDFFF
                       for ch in self.applied_at)):
            raise InvalidAppliedStateError(
                "applied_at must be a non-empty string or None")


@dataclass(frozen=True)
class AppliedState:
    """Applied rows plus, when known, catalog presence facts.

    ``state_table_exists`` / ``app_schema_exists`` are the facts the
    executor reads from the catalog under the advisory lock (or an
    operator records in the export).  ``None`` means unknown, which
    disables the baseline check; an executor must always pass real
    booleans, run ``STATE_INVENTORY_ASSERT_SQL`` before reading
    any row, and pass schema ``migration`` presence as its own
    catalog fact to ``plan_migrations`` (schema present, table
    absent is ``inconsistent_state`` and must never be repaired);
    that fact is deliberately not part of this offline JSON
    contract.
    """

    migrations: Tuple[AppliedMigration, ...] = ()
    state_table_exists: Optional[bool] = None
    app_schema_exists: Optional[bool] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "migrations", tuple(self.migrations))
        _check_catalog_facts(self.state_table_exists,
                             self.app_schema_exists)


@dataclass(frozen=True)
class Plan:
    """A validated plan: exact applied prefix plus pending files."""

    files: Tuple[MigrationFile, ...]
    applied: Tuple[AppliedMigration, ...]
    applied_files: Tuple[MigrationFile, ...]
    pending: Tuple[MigrationFile, ...]

    def __post_init__(self) -> None:
        for field in ("files", "applied", "applied_files", "pending"):
            object.__setattr__(self, field, tuple(getattr(self, field)))


@dataclass(frozen=True)
class ApplyStep:
    """One abstract executor step.  Describing it executes nothing."""

    kind: str
    sql: Optional[str]
    parameters: Tuple[object, ...]
    source_name: Optional[str]
    source_sha256: Optional[str]
    note: str


# ---------------------------------------------------------------------------
# File envelope validation and checksum
# ---------------------------------------------------------------------------


def checksum_bytes(data: bytes) -> str:
    """SHA-256 of the raw bytes.  No normalisation of any kind."""
    return hashlib.sha256(data).hexdigest()


# Dollar-quote tag: empty ($$) or an unquoted-identifier-like tag.
# PostgreSQL tags follow identifier rules (a letter or underscore,
# then letters/digits/underscores, non-ASCII letters included) and
# cannot contain '$'; an ASCII-only tag pattern would mis-lex a
# $é$...$é$ string and could hide statement boundaries.
_DOLLAR_TAG_RE = re.compile(r"\$(?:[^\W\d$]\w*)?\$")
_ROLLBACK_WORD_RE = re.compile(r"\bROLLBACK\b", re.IGNORECASE)
_META_RE = re.compile(r"^[^\S\n]*\\", re.MULTILINE)
# Every C0 control except tab and newline (CR and NUL have their own
# errors and are checked first).  PostgreSQL treats form feed as
# whitespace and PostgreSQL 17 also vertical tab, so "\fEND;" is a
# real END to the server while an anchor that only skips space/tab
# would not see it at statement position.  Rejecting the whole C0
# range (in code, strings and comments alike) closes that class
# instead of chasing each whitespace spelling.
_CONTROL_RE = re.compile(r"[\x01-\x08\x0b\x0c\x0e-\x1f]")
# Two-phase commit ends/exports the runner transaction just as
# surely as COMMIT, so it is banned at any position in top-level
# code and inside dollar-quoted bodies, in every spelling (split
# lines and comment-separated keywords included: comments are
# masked to spaces before scanning, so \s+ spans them).  A plain
# PREPARE <name> AS ... prepared statement is not two-phase commit
# and stays allowed.  ROLLBACK PREPARED is also caught earlier by
# the anywhere-ROLLBACK rule; it is spelled out here so the ban
# does not depend on that rule.
_TWO_PHASE_RE = re.compile(
    r"\b(?:PREPARE\s+TRANSACTION|COMMIT\s+PREPARED"
    r"|ROLLBACK\s+PREPARED)\b",
    re.IGNORECASE)
# Session-state statements that would break the executor contract
# from inside a file: SET ROLE / SET SESSION AUTHORIZATION / RESET
# ALL|ROLE drop the pinned duetvault_owner role, DISCARD ALL also
# releases advisory locks, and COPY ... FROM STDIN / TO PROGRAM
# (any COPY, fail-closed: a column literally named "copy" is
# rejected) reads stdin or runs a program.  Scanned in top-level
# code and inside dollar-quoted bodies with comments/strings
# masked, so mentions in comments or string literals stay allowed
# (0019 mentions SET ROLE in comments).  Dynamic SQL built as a
# string (EXECUTE 'SET ROLE ...') is a documented residual: this
# envelope is a lexer, not a parser, and migration content is
# reviewed code.
_SESSION_STATEMENT_RE = re.compile(
    r"\bSET\s+(?:(?:SESSION|LOCAL)\s+)?"
    r"(?:ROLE|SESSION\s+AUTHORIZATION)\b"
    r"|\bRESET\s+(?:ALL|ROLE|SESSION\s+AUTHORIZATION)\b"
    r"|\bDISCARD\s+ALL\b"
    r"|\bCOPY\b",
    re.IGNORECASE)
# Advisory-unlock functions are scanned in the RAW text, not the
# masked code: a quoted identifier ("pg_advisory_unlock_all"()) or
# a dynamic-SQL string would otherwise hide the call, and either
# function can release the runner's lock (the key is a published
# constant).  The cost is fail-closed: even a comment or string
# mentioning the name is rejected.
_ADVISORY_UNLOCK_RE = re.compile(
    r"\bpg_advisory_unlock(?:_all)?\b", re.IGNORECASE)
_NON_NEWLINE_RE = re.compile(r"[^\n]")
# Transaction keyword at statement position (start of file/line or
# after a ';', with comments already masked to spaces, so a
# block-comment prefix cannot hide it), followed only by the
# WORK / TRANSACTION / AND [NO] CHAIN / transaction-mode tail and
# a ';' -- which may be split onto the next line, e.g. "END\n;".
# The tail is spelled out instead of [^;]* so a CASE ... END in a
# CHECK constraint (real files have END alone on a line, followed
# by WHEN) is not mistaken for transaction control.  The exact
# BEGIN;/COMMIT; envelope lines are blanked before this scan, so
# anything it finds is a variant.
# [ \t]*, not \s*, after the anchor: a keyword after a newline is
# at a line start and matches via ^, and \s* would backtrack
# quadratically over masked dollar bodies (spaces and newlines).
_TXN_STATEMENT_RE = re.compile(
    r"(?:^|;)[ \t]*(BEGIN|COMMIT|END|ABORT)\b\s*"
    r"(?:(?:WORK|TRANSACTION)\b\s*)?"
    r"(?:AND\s+(?:NO\s+)?CHAIN\b\s*)?,?\s*"
    r"(?:(?:ISOLATION\s+LEVEL\s+\w+(?:\s+\w+)?"
    r"|READ\s+(?:ONLY|WRITE)|(?:NOT\s+)?DEFERRABLE)\s*,?\s*)*;",
    re.IGNORECASE | re.MULTILINE)
# Keyword alone on a line: the ';' (or WORK/TRANSACTION) was split
# onto a following line.  END is deliberately absent here: END
# alone on a line is a CASE end in the real migrations, and the
# split form "END\n;" is already caught by _TXN_STATEMENT_RE.
_TXN_STANDALONE_RE = re.compile(
    r"^[ \t]*(BEGIN|COMMIT|ABORT)[ \t]*$",
    re.IGNORECASE | re.MULTILINE)
# START TRANSACTION is caught at any position in top-level code
# (comments/strings/dollar bodies are masked out before scanning).
_START_TXN_RE = re.compile(r"\bSTART\s+TRANSACTION\b", re.IGNORECASE)
# Inside a dollar-quoted body BEGIN/END are plpgsql block structure,
# but COMMIT/ABORT there would still end the real transaction (DO
# blocks can), at whatever position they appear.
_INNER_TXN_RE = re.compile(
    r"\b(COMMIT|ABORT)\s*(?:(?:WORK|TRANSACTION)\s*)?"
    r"(?:AND\s+(?:NO\s+)?CHAIN\s*)?;",
    re.IGNORECASE)
_INNER_STANDALONE_RE = re.compile(
    r"^[ \t]*(COMMIT|ABORT)[ \t]*$", re.IGNORECASE | re.MULTILINE)
_SPECIAL_RE = re.compile(r"/\*|--|['\"$]")

_CTX_CODE = 0
_CTX_DOLLAR_BODY = 1
_CTX_MASKED = 2
_CTX_DOLLAR_DELIM = 3
# First index whose context byte differs, per context value.  A
# backreference run pattern ((.)\1*) over the contexts bytearray
# allocated ~100x the file size in regex backtrack state on a
# near-cap body; a negated-class search scans in C with no state.
_CONTEXT_END_RES = {
    ctx: re.compile(rb"[^\x%02x]" % ctx)
    for ctx in (_CTX_CODE, _CTX_DOLLAR_BODY, _CTX_MASKED,
                _CTX_DOLLAR_DELIM)
}


def _skip_block_comment(text: str, start: int) -> Optional[int]:
    """End index of the (nesting) block comment at ``start``."""
    depth = 0
    pos = start
    while pos < len(text):
        if text.startswith("/*", pos):
            depth += 1
            pos += 2
        elif text.startswith("*/", pos):
            depth -= 1
            pos += 2
            if depth == 0:
                return pos
        else:
            pos += 1
    return None


def _is_identifier_char(char: str) -> bool:
    """True if ``char`` can continue a PostgreSQL identifier.

    Letters (Unicode), digits, underscore and '$', plus combining
    marks and connector punctuation, which PostgreSQL also allows
    after the first character.
    """
    return (char in "_$" or char.isalnum()
            or unicodedata.category(char) in ("Mn", "Mc", "Pc"))


def _skip_quoted(text: str, start: int) -> Optional[int]:
    """End index of the '...' or "..." quoted span at ``start``."""
    quote = text[start]
    # E'...' strings treat backslash as an escape; plain strings
    # (standard_conforming_strings) and quoted identifiers do not.
    backslash = (quote == "'" and start > 0
                 and text[start - 1] in "Ee"
                 and (start < 2
                      or not _is_identifier_char(text[start - 2])))
    pos = start + 1
    while pos < len(text):
        char = text[pos]
        if backslash and char == "\\":
            pos += 2
            continue
        if char == quote:
            if pos + 1 < len(text) and text[pos + 1] == quote:
                pos += 2
                continue
            return pos + 1
        pos += 1
    return None


def _lex_contexts(name: str, text: str) -> bytearray:
    """Classify every character: code, dollar body/delimiter, masked.

    One left-to-right pass, so a ``$$`` inside a comment or string
    never opens a dollar quote and a quote inside a comment never
    opens a string.  Block comments nest, as in PostgreSQL.  An
    unterminated dollar quote, block comment or quoted span fails
    closed.  This is still an envelope lexer, not a SQL parser; the
    static checker remains authoritative for file content.
    """
    contexts = bytearray(len(text))
    pos = 0
    while pos < len(text):
        special = _SPECIAL_RE.search(text, pos)
        if special is None:
            break
        pos = special.start()
        if text.startswith("/*", pos) or text.startswith("--", pos) \
                or text[pos] in "'\"":
            if text.startswith("/*", pos):
                end = _skip_block_comment(text, pos)
                what = "block comment"
            elif text.startswith("--", pos):
                newline = text.find("\n", pos)
                end = len(text) if newline < 0 else newline
                what = None
            else:
                end = _skip_quoted(text, pos)
                what = "quoted string/identifier"
            if end is None:
                raise InvalidMigrationFileError(
                    "%s:%d: unterminated %s"
                    % (name, _line_number(text, pos), what))
            contexts[pos:end] = bytes([_CTX_MASKED]) * (end - pos)
            pos = end
        else:  # '$'
            if pos > 0 and _is_identifier_char(text[pos - 1]):
                # "a$$" / "a$fn$" is one identifier to PostgreSQL
                # ('$' continues an identifier), not a dollar quote
                # opening.  Opening one here would pair it with a
                # later real delimiter and mask the statements in
                # between -- including an END; -- as body text.
                pos += 1
                continue
            match = _DOLLAR_TAG_RE.match(text, pos)
            if match is None:
                pos += 1
                continue
            tag = match.group(0)
            close = text.find(tag, match.end())
            if close < 0:
                raise UnterminatedDollarQuoteError(
                    "%s:%d: dollar-quoted string %s is never closed"
                    % (name, _line_number(text, pos), tag))
            contexts[pos:match.end()] = \
                bytes([_CTX_DOLLAR_DELIM]) * (match.end() - pos)
            contexts[match.end():close] = \
                bytes([_CTX_DOLLAR_BODY]) * (close - match.end())
            contexts[close:close + len(tag)] = \
                bytes([_CTX_DOLLAR_DELIM]) * len(tag)
            pos = close + len(tag)
    return contexts


def _masked(text: str, contexts: bytearray, keep: int) -> str:
    """``text`` with every character not in context ``keep`` blanked.

    Length and newlines are preserved, so positions and line numbers
    in the masked text are positions in the original.  Built from
    context runs (few, even in a large file) instead of a
    per-character generator, to keep the memory amplification of a
    near-cap file small.
    """
    parts = []
    pos = 0
    while pos < len(text):
        ctx = contexts[pos]
        change = _CONTEXT_END_RES[ctx].search(contexts, pos)
        end = len(text) if change is None else change.start()
        if ctx == keep:
            parts.append(text[pos:end])
        else:
            parts.append(_NON_NEWLINE_RE.sub(" ", text[pos:end]))
        pos = end
    return "".join(parts)


def _mask_dollar_body(body: str) -> str:
    """Blank comments/strings/nested dollar quotes inside a body.

    What remains is plpgsql code, scanned for COMMIT/ABORT.  An
    unterminated construct masks to the end of the body: such a body
    is invalid SQL and cannot execute the hidden text.
    """
    # Segment parts, never list(body): a list of one-character
    # strings was the largest single memory amplifier for a big
    # dollar body (8 bytes of pointers per character plus the join).
    parts = []
    copied = 0
    pos = 0
    while pos < len(body):
        special = _SPECIAL_RE.search(body, pos)
        if special is None:
            break
        pos = special.start()
        if body.startswith("/*", pos):
            end = _skip_block_comment(body, pos)
        elif body.startswith("--", pos):
            newline = body.find("\n", pos)
            end = len(body) if newline < 0 else newline
        elif body[pos] in "'\"":
            end = _skip_quoted(body, pos)
        else:  # '$'
            if pos > 0 and _is_identifier_char(body[pos - 1]):
                # Identifier containing '$' (a$$, a$fn$), not a
                # nested dollar quote; see _lex_contexts.  Opening
                # one here would mask a COMMIT; in between.
                pos += 1
                continue
            match = _DOLLAR_TAG_RE.match(body, pos)
            if match is None:
                pos += 1
                continue
            close = body.find(match.group(0), match.end())
            end = len(body) if close < 0 else close + len(match.group(0))
        if end is None:
            end = len(body)
        parts.append(body[copied:pos])
        parts.append(_NON_NEWLINE_RE.sub(" ", body[pos:end]))
        copied = end
        pos = end
    if not parts:
        return body
    parts.append(body[copied:])
    return "".join(parts)


def _raise_txn(name: str, text: str, pos: int, keyword: str,
               inner: bool = False) -> None:
    line = _line_number(text, pos)
    if keyword == "END":
        raise EndStatementForbiddenError(
            "%s:%d: END is not allowed; the file must end with "
            "exactly one COMMIT;" % (name, line))
    if keyword == "ABORT":
        raise RollbackForbiddenError(
            "%s:%d: ABORT is not allowed in a migration file"
            % (name, line))
    if inner:
        raise ForbiddenTransactionControlError(
            "%s:%d: %s inside a dollar-quoted body is not allowed"
            % (name, line, keyword))
    raise ForbiddenTransactionControlError(
        "%s:%d: transaction control must be exactly one BEGIN; line "
        "and one COMMIT; line" % (name, line))


def _raise_forbidden(name: str, text: str, pos: int, kind: str,
                     label: str) -> None:
    """Raise for a two-phase-commit or session-state offence.

    ``label`` is a fixed keyword phrase chosen by the caller, never
    file content echoed back.
    """
    line = _line_number(text, pos)
    if kind == "two_phase":
        raise TwoPhaseCommitForbiddenError(
            "%s:%d: %s (two-phase commit) is not allowed in a "
            "migration file" % (name, line, label))
    raise ForbiddenSessionStatementError(
        "%s:%d: %s is not allowed in a migration file; it would "
        "drop the pinned role, the advisory lock or read stdin/run "
        "a program" % (name, line, label))


def _session_label(match_text: str) -> str:
    upper = " ".join(match_text.upper().split())
    for label in ("SET SESSION AUTHORIZATION", "SET LOCAL ROLE",
                  "SET SESSION ROLE", "SET ROLE", "RESET ALL",
                  "RESET ROLE", "RESET SESSION AUTHORIZATION",
                  "DISCARD ALL", "COPY"):
        if upper.startswith(label):
            return label
    return "session-state statement"


def _collect_offences(text, txn_regexes, *, start_txn=False):
    """All (pos, kind, keyword) offences in masked ``text``.

    Used for top-level code and for a masked dollar-quoted body;
    only the transaction-control regexes (and START TRANSACTION,
    top-level only) differ between the two.
    """
    offences = [(match.start(1), "txn", match.group(1).upper())
                for regex in txn_regexes
                for match in regex.finditer(text)]
    if start_txn:
        offences.extend((match.start(), "txn", "START TRANSACTION")
                        for match in _START_TXN_RE.finditer(text))
    offences.extend(
        (match.start(), "two_phase",
         " ".join(match.group(0).upper().split()))
        for match in _TWO_PHASE_RE.finditer(text))
    offences.extend(
        (match.start(), "session", _session_label(match.group(0)))
        for match in _SESSION_STATEMENT_RE.finditer(text))
    return offences


def _raise_earliest_offence(name, text, offences,
                            inner=False) -> None:
    if not offences:
        return
    pos, kind, keyword = min(offences)
    if kind == "txn":
        _raise_txn(name, text, pos, keyword, inner=inner)
    _raise_forbidden(name, text, pos, kind, keyword)


def validate_file_bytes(name: str, data: bytes) -> str:
    """Validate one migration file's bytes; return its SHA-256 hex.

    Envelope: non-empty, at most MAX_MIGRATION_BYTES, strict UTF-8,
    no BOM, no CR, no NUL and no other C0 control except tab (form
    feed / vertical tab are whitespace to PostgreSQL and must not
    smuggle a keyword past the statement anchors), ends with
    ``\\n``, exactly one line ``BEGIN;`` and one line ``COMMIT;``
    in top-level code (a ``BEGIN;``/``COMMIT;`` line inside a
    dollar-quoted body or a block comment is not counted; an
    identifier containing ``$`` such as ``a$$``/``a$fn$`` is not a
    dollar quote), ``COMMIT;`` is the last non-empty line, no
    ROLLBACK word anywhere, no other transaction control at top
    level in any spelling (``END``/``ABORT``/``BEGIN WORK``/
    ``START TRANSACTION``/``COMMIT AND CHAIN``, mid-line after a
    ``;``, behind a block-comment prefix, or with the ``;`` split
    onto the next line), no two-phase commit (``PREPARE
    TRANSACTION``/``COMMIT PREPARED``/``ROLLBACK PREPARED``), no
    session-state statement that drops the pinned role or the
    advisory lock (``SET ROLE``, ``RESET ALL``, ``DISCARD ALL``,
    ``COPY``, ``pg_advisory_unlock*``), no unterminated dollar
    quote, no psql meta-command line and no backslash in top-level
    code.  Inside a dollar-quoted plpgsql body ``BEGIN``/``END;``
    are block structure and allowed, but ``COMMIT``/``ABORT``,
    two-phase commit and the session-state statements there stay
    forbidden.
    """
    match = _MIGRATION_NAME_RE.fullmatch(name) if isinstance(name, str) else None
    if match is None:
        raise InvalidMigrationNameError("invalid migration name")
    if int(match.group(1)) == 0:
        raise ZeroVersionError(
            "%s: version 0000 is bootstrap, never a migration" % name)
    if not isinstance(data, (bytes, bytearray)):
        raise InvalidMigrationFileError("%s: data must be bytes" % name)
    data = bytes(data)
    if len(data) == 0:
        raise EmptyMigrationFileError("%s: file is empty" % name)
    if len(data) > MAX_MIGRATION_BYTES:
        raise MigrationTooLargeError(
            "%s: %d bytes exceeds cap %d"
            % (name, len(data), MAX_MIGRATION_BYTES))
    if data.startswith(b"\xef\xbb\xbf"):
        raise BomError("%s: UTF-8 BOM is not allowed" % name)
    if b"\r" in data:
        raise CarriageReturnError(
            "%s: CR found; files are LF only" % name)
    if b"\x00" in data:
        raise NulByteError("%s: NUL byte found" % name)
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise InvalidUtf8Error("%s: not strict UTF-8 (%s)" % (name, exc))
    if not data.endswith(b"\n"):
        raise MissingFinalNewlineError(
            "%s: file must end with a newline" % name)
    digest = checksum_bytes(data)
    del data

    control = _CONTROL_RE.search(text)
    if control is not None:
        raise ControlCharacterError(
            "%s:%d: C0 control character U+%04X is not allowed; "
            "only tab and newline may appear"
            % (name, _line_number(text, control.start()),
               ord(control.group(0))))
    # Meta-command lines and the ROLLBACK word are banned anywhere
    # (comment/string included), earliest offence first.  Searched
    # in the whole text instead of splitting it into per-line
    # strings, which was part of the memory amplification.
    meta = _META_RE.search(text)
    rollback = _ROLLBACK_WORD_RE.search(text)
    if meta is not None and (rollback is None
                             or meta.start() <= rollback.start()):
        raise PsqlMetaCommandError(
            "%s:%d: psql meta-command is not allowed"
            % (name, _line_number(text, meta.start())))
    if rollback is not None:
        raise RollbackForbiddenError(
            "%s:%d: ROLLBACK is not allowed in a migration file"
            % (name, _line_number(text, rollback.start())))
    unlock = _ADVISORY_UNLOCK_RE.search(text)
    if unlock is not None:
        _raise_forbidden(name, text, unlock.start(), "session",
                         "pg_advisory_unlock/pg_advisory_unlock_all")

    contexts = _lex_contexts(name, text)
    # A backslash in top-level code is a psql meta-command wherever
    # it sits ("SELECT 1; \! id" included), not only at line start.
    # Backslashes inside strings, quoted identifiers, comments and
    # dollar-quoted bodies are not code context and stay allowed
    # (the real migrations carry '\x...' and 'pg\_temp' literals).
    backslash = text.find("\\")
    while backslash >= 0:
        if contexts[backslash] == _CTX_CODE:
            raise PsqlMetaCommandError(
                "%s:%d: backslash in top-level code is not allowed "
                "(psql meta-command)"
                % (name, _line_number(text, backslash)))
        backslash = text.find("\\", backslash + 1)

    code = _masked(text, contexts, _CTX_CODE)
    # Only exact lines in top-level code count: a BEGIN;/COMMIT;
    # line inside a dollar-quoted body or a block comment is masked
    # to spaces above and never matches.  Line numbers are 0-based,
    # counted incrementally so a file full of BEGIN; lines stays
    # linear instead of recounting from the start per match.
    def envelope_lines(keyword):
        lines = []
        line = 0
        counted = 0
        for match in re.finditer(r"^%s;$" % keyword, code,
                                 re.MULTILINE):
            line += text.count("\n", counted, match.start())
            counted = match.start()
            lines.append(line)
        return lines

    begin_lines = envelope_lines("BEGIN")
    commit_lines = envelope_lines("COMMIT")
    # Blank the envelope lines (same length, positions preserved)
    # and scan what is left for any other transaction control,
    # two-phase commit and session-state statements.
    scan = re.sub(r"^(?:BEGIN;|COMMIT;)$",
                  lambda match: " " * len(match.group(0)),
                  code, flags=re.MULTILINE)
    del code
    _raise_earliest_offence(
        name, text,
        _collect_offences(scan,
                          (_TXN_STATEMENT_RE, _TXN_STANDALONE_RE),
                          start_txn=True))
    body = _masked(text, contexts, _CTX_DOLLAR_BODY)
    del contexts, scan
    inner = _mask_dollar_body(body)
    del body
    _raise_earliest_offence(
        name, text,
        _collect_offences(inner,
                          (_INNER_TXN_RE, _INNER_STANDALONE_RE)),
        inner=True)

    if len(begin_lines) != 1:
        raise BeginCountError(
            "%s: expected exactly one BEGIN; line, found %d"
            % (name, len(begin_lines)))
    if len(commit_lines) != 1:
        raise CommitCountError(
            "%s: expected exactly one COMMIT; line, found %d"
            % (name, len(commit_lines)))
    # 0-based index of the last non-empty line: trailing newlines
    # make empty lines, a trailing spaces-only line does not.
    last_non_empty = text.rstrip("\n").count("\n")
    if commit_lines[0] != last_non_empty:
        raise CommitNotLastError(
            "%s: COMMIT; must be the last non-empty line" % name)
    if begin_lines[0] > commit_lines[0]:
        raise CommitNotLastError(
            "%s: BEGIN; must come before COMMIT;" % name)
    return digest


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------


def _read_capped_regular_file(path, cap, *, open_label, read_label,
                              not_regular_error) -> bytes:
    """Read at most ``cap + 1`` bytes of a regular file.

    Shared by migration discovery and the applied-state JSON
    loader; the callers keep their own error types and messages
    (``not_regular_error(mode)`` builds the exception for a
    non-regular file) and their own cap check on the result.
    O_NONBLOCK so opening a FIFO swapped in after listing cannot
    hang the runner; the fstat below then rejects non-regular
    files.  It has no effect on regular files.  Labels must never
    carry a user-supplied path (see _os_error).
    """
    flags = os.O_RDONLY
    for flag in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC"):
        flags |= getattr(os, flag, 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise MigrationIOError("%s: %s" % (open_label, _os_error(exc)))
    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode):
            raise not_regular_error(mode)
        chunks = []
        remaining = cap + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise MigrationIOError("%s: %s" % (read_label, _os_error(exc)))
    finally:
        os.close(fd)


def _read_regular_file(path: Path, name: str) -> bytes:
    return _read_capped_regular_file(
        path, MAX_MIGRATION_BYTES,
        open_label="cannot open %s" % name,
        read_label="cannot read %s" % name,
        not_regular_error=lambda mode: UnexpectedEntryError(
            "%s is not a regular file" % name))


def discover_migrations(migrations_dir) -> Tuple[MigrationFile, ...]:
    """Discover and validate the migrations in one directory.

    Non-recursive.  Every entry must be a regular file named
    ``NNNN_name.sql``; symlinks, subdirectories, non-SQL files and
    misnamed SQL files all fail.  Versions must start at 0001 and be
    contiguous with no duplicate and no 0000.  The result is ordered
    numerically by version.  File contents are validated and hashed;
    they are not retained.

    Residual: a symlinked *parent* component of ``migrations_dir``
    is not rejected (only the directory itself and its entries
    are).  The path is operator-supplied, this tool only plans, and
    every file found through it is still envelope-validated and
    checksummed; rejecting parent symlinks would also break
    legitimate paths (e.g. /tmp on macOS).  The G1 executor must
    resolve and pin the directory before applying.  See the design
    note.  The directory path itself is never echoed into errors.
    """
    directory = Path(migrations_dir)
    if directory.is_symlink():
        raise SymlinkMigrationError(
            "migrations directory is a symlink")
    if not directory.is_dir():
        raise MigrationIOError(
            "migrations directory does not exist or is not a "
            "directory")
    try:
        with os.scandir(str(directory)) as scan:
            entries = sorted(scan, key=lambda entry: entry.name)
    except OSError as exc:
        raise MigrationIOError(
            "cannot list migrations directory: %s" % _os_error(exc))

    found = []
    for entry in entries:
        name = entry.name
        try:
            is_symlink = entry.is_symlink()
            is_file = entry.is_file(follow_symlinks=False)
        except OSError as exc:
            raise MigrationIOError(
                "cannot stat %s in migrations directory: %s"
                % (_short_repr(name), _os_error(exc)))
        if is_symlink:
            raise SymlinkMigrationError(
                "%s: symlinks are not allowed in migrations/"
                % _short_repr(name))
        if not is_file:
            raise UnexpectedEntryError(
                "%s: only regular migration files may live in "
                "migrations/ (no subdirectories, FIFOs or devices)"
                % _short_repr(name))
        match = _MIGRATION_NAME_RE.fullmatch(name)
        if match is None:
            if name.endswith(".sql"):
                raise InvalidMigrationNameError(
                    "%s: name must match NNNN_name.sql with lowercase "
                    "letters, digits and single underscores"
                    % _short_repr(name))
            raise UnexpectedEntryError(
                "%s: only NNNN_name.sql files may live in migrations/"
                % _short_repr(name))
        version = int(match.group(1))
        if version == 0:
            raise ZeroVersionError(
                "%s: version 0000 is bootstrap, never a migration" % name)
        data = _read_regular_file(directory / name, name)
        sha256 = validate_file_bytes(name, data)
        found.append(MigrationFile(version=version, name=name,
                                   sha256=sha256, size_bytes=len(data)))

    if not found:
        raise MissingFirstVersionError(
            "no migrations found; the sequence must start at 0001")
    found.sort(key=lambda migration: (migration.version, migration.name))
    versions = [migration.version for migration in found]
    duplicate = _first_duplicate(versions)
    if duplicate is not None:
        raise DuplicateVersionError(
            "duplicate migration version %04d" % duplicate)
    if versions[0] != 1:
        raise MissingFirstVersionError(
            "migrations must start at 0001, found %04d first"
            % versions[0])
    expected = list(range(1, len(found) + 1))
    if versions != expected:
        missing = next(v for v in expected if v not in versions)
        raise VersionGapError(
            "migration version %04d is missing; the sequence must be "
            "contiguous" % missing)
    return tuple(found)


# ---------------------------------------------------------------------------
# Planning
# ---------------------------------------------------------------------------


def assert_no_baseline(state_table_exists: Optional[bool],
                       app_schema_exists: Optional[bool],
                       applied_count: int,
                       migration_schema_exists:
                           Optional[bool] = None) -> None:
    """Fail closed on the baseline shapes, given catalog facts.

    A database that already has schema ``app`` but no state table was
    built some other way; recording its migrations as applied without
    running them (a baseline/backfill) is forbidden, so this is a
    hard failure for an operator to resolve by starting from an
    empty database, never by editing state rows.  ``None`` means the
    fact is unknown (offline JSON without catalog facts) and skips
    that check; the executor must always pass real booleans read
    under the advisory lock.  Anything that is not ``None`` or a
    real ``bool`` (``0``/``1``, ``"false"``/``"true"``, ...) fails
    closed instead of silently skipping the baseline check through
    an ``is False``/``is True`` identity miss.  The executor also
    passes ``migration_schema_exists`` (its own catalog fact, read
    under the lock, with ``STATE_INVENTORY_ASSERT_SQL`` run before
    any row is read): schema ``migration`` present with the state
    table absent, or the table reported present without its schema,
    is ``inconsistent_state`` and must never be completed by
    creating the missing half.  State table and schema ``app``
    both present with ``applied_count`` 0 is likewise
    ``inconsistent_state``: ``app`` can only exist after 0001
    committed together with its state row, so an empty ledger
    beside it is planted or truncated state, never a resume, and
    repairing or backfilling its rows is forbidden.
    ``applied_count`` must be the real row count read after
    ``STATE_INVENTORY_ASSERT_SQL`` has passed; a placeholder 0
    passed before reading the rows of an existing state table is
    forbidden (it would condemn a healthy ledger), so a pre-read
    gate may only call this when the state table is absent.
    State may be created only when
    ``migration_schema_exists``, ``state_table_exists`` and
    ``app_schema_exists`` are all False and the applied set is
    empty; that creation gate is the executor's, this function only
    rejects the shapes that must never reach a plan.
    """
    _check_catalog_facts(state_table_exists, app_schema_exists,
                         migration_schema_exists)
    if (isinstance(applied_count, bool)
            or not isinstance(applied_count, int)
            or applied_count < 0):
        raise InvalidAppliedStateError(
            "applied_count must be a non-negative integer")
    if (migration_schema_exists is True
            and state_table_exists is False):
        raise InconsistentStateError(
            "schema migration exists but "
            "migration.applied_migrations does not; completing or "
            "repairing state is forbidden")
    if (migration_schema_exists is False
            and state_table_exists is True):
        raise InconsistentStateError(
            "state table was reported but schema migration does "
            "not exist")
    if state_table_exists is False and app_schema_exists is True:
        raise BaselineForbiddenError(
            "schema app exists but migration.applied_migrations does "
            "not; baselining/backfilling applied rows is forbidden")
    if state_table_exists is False and applied_count > 0:
        raise InconsistentStateError(
            "applied rows were reported but the state table does not "
            "exist")
    if (state_table_exists is True and app_schema_exists is False
            and applied_count > 0):
        raise InconsistentStateError(
            "applied rows exist but schema app does not")
    if (state_table_exists is True and app_schema_exists is True
            and applied_count == 0):
        raise InconsistentStateError(
            "schema app and the state table exist but no applied "
            "rows do; repairing or backfilling applied rows is "
            "forbidden")


def _validate_file_sequence(files: Sequence[MigrationFile]) -> None:
    versions = [migration.version for migration in files]
    if not versions:
        raise InvalidMigrationSetError("no migration files supplied")
    if _first_duplicate(versions) is not None:
        raise InvalidMigrationSetError("duplicate migration version in "
                                       "file sequence")
    if versions != list(range(1, len(files) + 1)):
        raise InvalidMigrationSetError(
            "migration files must be the contiguous sequence 0001.. "
            "in numeric order, got %s"
            % ", ".join("%04d" % v for v in versions))


def plan_migrations(files: Sequence[MigrationFile],
                    applied: Sequence[AppliedMigration],
                    *,
                    state_table_exists: Optional[bool] = None,
                    app_schema_exists: Optional[bool] = None,
                    migration_schema_exists:
                        Optional[bool] = None) -> Plan:
    """Plan pending migrations, or raise a distinct drift error.

    ``applied`` must be exactly the prefix 1..k of ``files`` in
    order, matching name and SHA-256 for every version.  There is no
    force, skip, baseline, repair or down: checksum drift, a missing
    applied file, an unknown/renamed applied name, a non-prefix or a
    duplicate applied row all fail with no plan.  An executor must
    have run ``STATE_INVENTORY_ASSERT_SQL`` under the advisory lock
    before reading the rows behind ``applied`` and must pass all
    three catalog facts as real booleans; offline callers may omit
    them, which only weakens this offline check, never the
    executor contract.
    """
    files = tuple(files)
    applied = tuple(applied)
    _validate_file_sequence(files)
    assert_no_baseline(state_table_exists, app_schema_exists,
                       len(applied),
                       migration_schema_exists=migration_schema_exists)

    applied_versions = [row.version for row in applied]
    duplicate = _first_duplicate(applied_versions)
    if duplicate is not None:
        raise DuplicateAppliedMigrationError(
            "applied state contains version %04d more than once"
            % duplicate)
    if applied_versions != list(range(1, len(applied) + 1)):
        raise NonPrefixAppliedError(
            "applied state must be the exact prefix 0001..%04d in "
            "order, got %s"
            % (len(applied),
               ", ".join("%04d" % v for v in applied_versions) or "(none)"))
    if len(applied) > len(files):
        raise MissingAppliedFileError(
            "applied version %04d has no migration file; an applied "
            "file was removed" % applied[len(files)].version)
    for row, migration in zip(applied, files):
        if row.name != migration.name:
            raise AppliedNameMismatchError(
                "version %04d was applied as %s but the file is now "
                "%s; renaming an applied migration is drift"
                % (row.version, row.name, migration.name))
        if row.sha256 != migration.sha256:
            raise ChecksumDriftError(
                "version %04d (%s) checksum drift: applied %s, file "
                "now %s" % (row.version, row.name, row.sha256,
                            migration.sha256))
    return Plan(files=files, applied=applied,
                applied_files=files[:len(applied)],
                pending=files[len(applied):])


# ---------------------------------------------------------------------------
# Abstract apply steps (executor contract; nothing executes here)
# ---------------------------------------------------------------------------


def build_apply_steps(migration: MigrationFile) -> Tuple[ApplyStep, ...]:
    """The four abstract steps for applying one pending migration.

    Atomicity contract for the future executor, on the one pinned
    session from SESSION_SETUP_STATEMENTS (SET ROLE and pins
    re-applied and verified before the file, advisory lock held
    throughout):

    1. ``begin`` -- the runner opens its own transaction.
    2. ``insert_state`` -- the state row is inserted with parameters
       $1..$3 inside that transaction.  It is invisible until commit
       and disappears on rollback.
    3. ``send_migration_verbatim`` -- the exact file bytes (UTF-8,
       re-read, re-validated and checksum-compared against the plan
       under the lock immediately before sending) are sent as ONE
       simple-query message: never split, never parameterised, never
       newline-normalised.  The file's own ``BEGIN;`` is then a no-op
       that PostgreSQL answers with a warning ("there is already a
       transaction in progress"); its ``COMMIT;`` commits the runner
       transaction, state row and migration DDL together, or neither.
    4. ``verify_state`` -- after the commit, read the state row back
       and require an exact match before moving to the next file.

    Any error before or during the file: the executor rolls the
    runner transaction back (if still open), stops the whole run and
    does not continue to later files or retry automatically.  If the
    connection is lost while the file's COMMIT is in flight, the
    outcome is unknown: the executor must not assume either way.  It
    reconnects, re-runs session setup (the try-lock fails while the
    old session may still be committing, which means stop and wait
    for an operator), re-runs ``STATE_INVENTORY_ASSERT_SQL`` under
    the lock, only then re-reads the state table and re-plans.
    Because state row and DDL commit atomically, a matching row
    means applied and no row means not applied.
    """
    return (
        ApplyStep(
            kind="begin",
            sql="BEGIN;",
            parameters=(),
            source_name=migration.name,
            source_sha256=migration.sha256,
            note="runner transaction; SET ROLE and session pins "
                 "re-applied and verified, advisory lock held, "
                 "before this step",
        ),
        ApplyStep(
            kind="insert_state",
            sql=INSERT_STATE_STATEMENT,
            parameters=(migration.version, migration.name,
                        migration.sha256),
            source_name=migration.name,
            source_sha256=migration.sha256,
            note="parameterised $1..$3 inside the runner transaction; "
                 "applied_at defaults to clock_timestamp() at insert",
        ),
        ApplyStep(
            kind="send_migration_verbatim",
            sql=None,
            parameters=(),
            source_name=migration.name,
            source_sha256=migration.sha256,
            note="send the exact re-validated file bytes as one "
                 "simple-query message; file BEGIN; is a no-op "
                 "warning, file COMMIT; commits state row and DDL "
                 "together; any error means ROLLBACK and stop the run",
        ),
        ApplyStep(
            kind="verify_state",
            sql=VERIFY_STATE_STATEMENT,
            parameters=(migration.version,),
            source_name=migration.name,
            source_sha256=migration.sha256,
            note="after commit, require exactly one state row matching "
                 "version, name and sha256 before the next file",
        ),
    )


# ---------------------------------------------------------------------------
# Grandfather preflight evaluation (pure; nothing executes here)
# ---------------------------------------------------------------------------


def evaluate_grandfather_preflight_counts(enroll_count: object,
                                          backup_promote_count: object
                                          ) -> None:
    """Fail closed on the two grandfather preflight counts.

    The future G1 executor runs
    ``GRANDFATHER_PREFLIGHT_COUNT_SQL`` under the contract on
    that constant (applied prefix includes 0032, pinned
    session under the advisory lock after
    ``STATE_INVENTORY_ASSERT_SQL`` and planning -- and, if
    0032 was applied in the same run, after all of its
    ``build_apply_steps`` including ``verify_state``, never
    immediately after the initial plan that merely scheduled
    it, re-reading the applied state and re-planning first if
    needed to establish the prefix now includes 0032 -- before
    the first real enroll / backup-restore promote traffic and
    before any claim the residual is closed; re-run at G1
    opening, before any device traffic is admitted,
    because the advisory lock does not exclude application
    writers), requires exactly one result row --
    a missing or extra row is the executor's stop, before this
    function is called -- and passes the two counts here
    unconverted.  Each count must be exactly ``int``
    (``type(x) is int``: ``bool``, ``float``, ``str``, ``None``
    and int subclasses are all rejected, never coerced) and
    non-negative; anything else raises
    ``GrandfatherPreflightInvalidCountError`` without echoing
    the value.  Both counts are validated before either is
    judged, so a malformed count can never hide behind a
    non-empty one.  Any count above zero raises
    ``GrandfatherPreflightNonemptyError`` carrying both counts
    and no identifier: stop, never backfill/repair/baseline;
    a non-empty population is Smith's decision plus a separate
    provenance slice.  Only ``(0, 0)`` returns, and even that
    closes nothing by itself: the residual stays open until
    the count has run on real PostgreSQL 17 against the real
    population with Dot cross-review, and zero only proves no
    grandfather-unsupported head remains, not that every head
    loads.
    """
    for field, value in (("enroll_count", enroll_count),
                         ("backup_promote_count",
                          backup_promote_count)):
        if type(value) is not int or value < 0:
            raise GrandfatherPreflightInvalidCountError(
                "%s must be a non-negative integer" % field)
    if enroll_count > 0 or backup_promote_count > 0:
        raise GrandfatherPreflightNonemptyError(
            "grandfather_preflight_nonempty: enroll_count=%d "
            "backup_promote_count=%d; grandfather-unsupported "
            "heads exist, stopping without backfill, repair or "
            "baseline" % (enroll_count, backup_promote_count))


# ---------------------------------------------------------------------------
# Applied-state JSON (operator export) and plan rendering
# ---------------------------------------------------------------------------


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            # The key itself is file content: never echo it.
            raise InvalidAppliedStateError(
                "duplicate key in applied-state JSON")
        result[key] = value
    return result


def _reject_surrogates(document) -> None:
    """Reject lone surrogates anywhere in the parsed JSON.

    ``json.loads`` happily produces them from ``\\ud800`` escapes;
    they are not valid text, would crash UTF-8 encoding of any
    output, and must surface as InvalidAppliedStateError, not as a
    stray UnicodeEncodeError.
    """
    stack = [document]
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
                raise InvalidAppliedStateError(
                    "applied-state JSON contains a lone surrogate")
        elif isinstance(value, dict):
            stack.extend(value.keys())
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)


def parse_applied_json(text: str) -> AppliedState:
    """Parse an operator-exported applied-state JSON document.

    Accepted shapes: a bare list of rows, or an object
    ``{"applied_migrations": [...], "state_table_exists": bool,
    "app_schema_exists": bool}`` with the two catalog facts optional.
    Each row is ``{"version": int, "name": str, "sha256": str}`` with
    optional ``applied_at`` string.  Unknown keys, duplicate keys and
    wrong types are rejected; nothing is coerced.  An explicit
    ``"applied_at": null`` is rejected too (the state-table column
    is NOT NULL, so null is not a value an export can carry; omit
    the key when it is unknown), exactly as an explicit null catalog
    fact is.  The document is capped at MAX_APPLIED_JSON_BYTES
    (1 MiB) of UTF-8; larger input is rejected before parsing.
    """
    if not isinstance(text, str):
        raise InvalidAppliedStateError("applied-state JSON must be text")
    try:
        encoded_len = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise InvalidAppliedStateError(
            "applied-state JSON contains a lone surrogate")
    if encoded_len > MAX_APPLIED_JSON_BYTES:
        raise InvalidAppliedStateError("applied-state JSON is too large")
    try:
        document = json.loads(text,
                              object_pairs_hook=_reject_duplicate_keys)
    except InvalidAppliedStateError:
        raise
    except (ValueError, RecursionError) as exc:
        raise InvalidAppliedStateError(
            "applied-state JSON does not parse: %s" % exc)
    _reject_surrogates(document)

    state_table_exists = None
    app_schema_exists = None
    if isinstance(document, list):
        rows = document
    elif isinstance(document, dict):
        unknown = set(document) - {"applied_migrations",
                                   "state_table_exists",
                                   "app_schema_exists"}
        if unknown:
            raise InvalidAppliedStateError(
                "unknown keys in applied-state JSON "
                "(%d unknown)" % len(unknown))
        if "applied_migrations" not in document:
            raise InvalidAppliedStateError(
                "applied-state JSON object must carry applied_migrations")
        rows = document["applied_migrations"]
        for key in ("state_table_exists", "app_schema_exists"):
            if key in document and not isinstance(document[key], bool):
                raise InvalidAppliedStateError(
                    "%s must be true or false when present" % key)
        state_table_exists = document.get("state_table_exists")
        app_schema_exists = document.get("app_schema_exists")
    else:
        raise InvalidAppliedStateError(
            "applied-state JSON must be a list or an object")
    if not isinstance(rows, list):
        raise InvalidAppliedStateError("applied_migrations must be a list")

    migrations = []
    for row in rows:
        if not isinstance(row, dict):
            raise InvalidAppliedStateError(
                "each applied row must be an object")
        unknown = set(row) - {"version", "name", "sha256", "applied_at"}
        if unknown:
            raise InvalidAppliedStateError(
                "unknown keys in applied row (%d unknown)"
                % len(unknown))
        missing = {"version", "name", "sha256"} - set(row)
        if missing:
            raise InvalidAppliedStateError(
                "applied row is missing keys: %s"
                % ", ".join(sorted(missing)))
        if "applied_at" in row and row["applied_at"] is None:
            raise InvalidAppliedStateError(
                "applied_at must be a non-empty string when present")
        migrations.append(AppliedMigration(
            version=row["version"], name=row["name"],
            sha256=row["sha256"], applied_at=row.get("applied_at")))
    return AppliedState(migrations=tuple(migrations),
                        state_table_exists=state_table_exists,
                        app_schema_exists=app_schema_exists)


def _applied_json_not_regular(mode):
    # A directory is an operator pointing --applied-json at the
    # wrong place, like a missing file: an IO error (exit 4), not
    # a malformed export.  A FIFO/device stays invalid (exit 5),
    # like a symlink.
    if stat.S_ISDIR(mode):
        return MigrationIOError(
            "applied-state JSON path is a directory")
    return InvalidAppliedStateError(
        "applied-state JSON is not a regular file")


def load_applied_json(path) -> AppliedState:
    """Read and parse an applied-state JSON file.

    Regular files only, at most MAX_APPLIED_JSON_BYTES (1 MiB):
    no symlink, a directory is an IO error, and a FIFO/device is
    rejected via O_NONBLOCK + fstat instead of hanging on open.
    The path is never echoed into errors.
    """
    file_path = Path(path)
    if file_path.is_symlink():
        raise InvalidAppliedStateError(
            "applied-state JSON path is a symlink")
    raw = _read_capped_regular_file(
        file_path, MAX_APPLIED_JSON_BYTES,
        open_label="cannot read applied-state JSON",
        read_label="cannot read applied-state JSON",
        not_regular_error=_applied_json_not_regular)
    if len(raw) > MAX_APPLIED_JSON_BYTES:
        raise InvalidAppliedStateError("applied-state JSON is too large")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise InvalidAppliedStateError(
            "applied-state JSON is not strict UTF-8: %s" % exc)
    return parse_applied_json(text)


def _migration_json(migration: MigrationFile) -> dict:
    return {
        "name": migration.name,
        "sha256": migration.sha256,
        "size_bytes": migration.size_bytes,
        "version": migration.version,
    }


def render_plan_json(plan: Plan, *, command: str = "plan",
                     applied_source: str = "applied_json",
                     catalog_facts_known: bool = True) -> str:
    """Render a plan as deterministic JSON.  No SQL content, no paths.

    The output states plainly that a plan is not a guarantee and that
    no database was contacted; an executor must re-discover,
    re-validate and re-plan under the advisory lock before applying.
    """
    warnings = [
        "plan only: no database was contacted and nothing was applied",
        "a plan is not a guarantee; apply must re-discover, "
        "re-validate and re-plan under the advisory lock",
        "executor-only apply: state schema/table must be created "
        "by the G1 executor before 0001; manual runs fail 0019 "
        "on purpose; see "
        "docs/design-notes/postgres-migration-runner.md",
    ]
    if applied_source == "none_assumed_empty":
        warnings.append(
            "no applied-state JSON supplied; applied state assumed "
            "empty, which is unverified")
    if not catalog_facts_known:
        warnings.append(
            "catalog facts (state table / app schema presence) were "
            "not supplied; the baseline check did not run")
    document = {
        "advisory_lock_key": ADVISORY_LOCK_KEY,
        "applied": [_migration_json(m) for m in plan.applied_files],
        "applied_count": len(plan.applied_files),
        "applied_source": applied_source,
        "command": command,
        "guarantee": "none",
        "pending": [_migration_json(m) for m in plan.pending],
        "pending_count": len(plan.pending),
        "schema_version": 1,
        "total_migrations": len(plan.files),
        "warnings": warnings,
    }
    return json.dumps(document, indent=2, sort_keys=True,
                      ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# CLI: plan (default) and verify only.  No apply, no credentials.
# ---------------------------------------------------------------------------


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # Never echo the offending argument: a refused --password or
        # --dsn value must not land in stderr or a log.
        if "unrecognized" in message:
            detail = ("unrecognized argument; credentials, DSNs and "
                      "unknown options are refused")
        elif "invalid choice" in message:
            detail = "invalid command; only plan and verify exist"
        elif "expected one argument" in message:
            detail = "an option is missing its value"
        else:
            detail = "invalid arguments"
        raise UsageError(detail)


class _OnceAction(argparse.Action):
    """Store one value; a repeated option is a usage error.

    Argparse would otherwise silently take the last value, which
    can point the runner at a different directory/file than the
    operator first named.  The repeated value is not echoed.
    """

    def __call__(self, parser, namespace, values, option_string=None):
        if values == "":
            # "--applied-json=" / "--migrations-dir=" must not fall
            # through as "option absent" (plan assuming no applied
            # state) or as Path("") == the current directory.
            raise UsageError("option value must not be empty")
        seen = getattr(namespace, "_seen_options", None)
        if seen is None:
            seen = set()
            namespace._seen_options = seen
        if self.dest in seen:
            raise UsageError("option given more than once")
        seen.add(self.dest)
        setattr(namespace, self.dest, values)


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="migration_runner.py",
        description="Plan or verify DuetVault migrations.  This tool "
                    "never connects to a database, never applies "
                    "anything and accepts no credential or DSN.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "command", nargs="?", choices=("plan", "verify"), default="plan",
        help="plan (default) or verify against --applied-json; "
             "there is no apply command")
    parser.add_argument(
        "--migrations-dir", action=_OnceAction,
        default=str(Path(__file__).resolve().parent / "migrations"),
        help="directory holding NNNN_name.sql files "
             "(default: migrations/ next to this file)")
    parser.add_argument(
        "--applied-json", action=_OnceAction,
        default=None, metavar="PATH",
        help="operator-exported applied-state JSON file")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        if args.command == "verify" and not args.applied_json:
            raise UsageError("verify requires --applied-json PATH")
        files = discover_migrations(args.migrations_dir)
        if args.applied_json:
            state = load_applied_json(args.applied_json)
            plan = plan_migrations(
                files, state.migrations,
                state_table_exists=state.state_table_exists,
                app_schema_exists=state.app_schema_exists)
            sys.stdout.write(render_plan_json(
                plan, command=args.command,
                applied_source="applied_json",
                catalog_facts_known=(
                    state.state_table_exists is not None
                    and state.app_schema_exists is not None)))
        else:
            plan = plan_migrations(files, ())
            sys.stdout.write(render_plan_json(
                plan, command=args.command,
                applied_source="none_assumed_empty",
                catalog_facts_known=False))
        return EXIT_OK
    except SystemExit as exc:  # --help
        return int(exc.code or 0)
    except UsageError as exc:
        sys.stderr.write("usage error: %s\n" % exc)
        sys.stderr.write(
            "usage: migration_runner.py [plan|verify] "
            "[--migrations-dir DIR] [--applied-json PATH]\n")
        return EXIT_USAGE
    except DriftError as exc:
        sys.stderr.write("drift [%s]: %s\n" % (exc.code, exc))
        return EXIT_DRIFT
    except MigrationIOError as exc:
        sys.stderr.write("io error [%s]: %s\n" % (exc.code, exc))
        return EXIT_IO
    except MigrationRunnerError as exc:
        sys.stderr.write("invalid [%s]: %s\n" % (exc.code, exc))
        return EXIT_INVALID


if __name__ == "__main__":
    sys.exit(main())
