# PostgreSQL schema: append-after-grants ACL audit (slice 0028)

Status: DRAFT. Migration `0028_append_acl_audit.sql` is written but
NOT APPLIED anywhere and NOT PARSER-VERIFIED: no real PostgreSQL 17
apply ran in this slice (no Docker or PostgreSQL 17 was available on
the authoring VM). This note is not gate evidence, raises no
acceptance criterion and locks no cryptography. Fake data only.

## Problem

Slices 0020-0024 (account lock, recovery key attempts, OTP defence,
vault transfers, relay admission) are append-after-grants slices that
created new tables and functions without pinning the
`pg_default_acl` rows and revoked PUBLIC alone. A
default-privileges plant present before they applied could therefore
have auto-granted excess worker or app privileges onto their objects
at CREATE time. The exact default-privilege pin slice 0026 added
blocks a plant still present when 0026 runs and protects the 0026
objects; it neither cleans nor proves the ACL of the 0020-0024
objects. That residual gap needs a retroactive audit before real
data.

Tech Lead verdict for this slice: NARROW GO, with auto-revoke
BLOCKED. The migration audits and fails closed; it repairs nothing.
Revoking on an unknown grantee's behalf without investigation could
mask an intrusion or break a deliberate operational grant, so repair
is the manual ops runbook below, outside any migration.

## Shape

The ninth append-after-grants slice and an audit-only slice:
`BEGIN;` one `DO` block, `COMMIT;`. No GRANT, REVOKE, ALTER, CREATE
or dynamic SQL anywhere in the file; slices 0000-0027 are untouched.

The DO block asserts, fail-closed with one generic error:

- AA-B1 the exact executor session and roles of slice 0019 (session
  and current user, database, encoding, replication role, empty
  `search_path`, exact role attributes, the sole migrator-in-owner
  membership, empty `search_path` pinned for all four roles, no
  parameter ACL entry for them or PUBLIC) and the exact 28 applied
  rows including this file's own row.
- AA-B2 cheap identity pins: the 12 tables by `relkind = 'r'`, owner
  and `relrowsecurity` false; the 17 functions by zero arguments,
  owner, trigger return type and `prosecdef` false, with no
  same-name overload; the 12 row types joined to their table by
  `typrelid` and the 12 array types joined to their row type by
  `typelem`; and no sequence and no domain anywhere in schema `app`.
  A function body replaced in place (same name, arguments, owner
  and ACL) is not caught here or anywhere in this slice; see
  Limits.
- AA-B3 the exact table ACL matrix, exploded entry by entry with
  grantor and `is_grantable` (127 entries): the owner holding the
  eight table privileges (SELECT, INSERT, UPDATE, DELETE, TRUNCATE,
  REFERENCES, TRIGGER, MAINTAIN) on every table; the app role
  holding SELECT, INSERT, UPDATE on the six head tables
  (`account_locks`, `account_recovery_key_attempts`,
  `account_otp_defences`, `account_vault_transfers`,
  `account_relay_admission_ledgers`,
  `account_relay_admission_meters`), SELECT, INSERT on the five
  append-only tables (`account_lock_operations`,
  `account_recovery_key_attempt_refs`, `account_otp_defence_refs`,
  `account_vault_transfer_operations`, `account_relay_admissions`),
  and SELECT, INSERT, DELETE on `account_unlock_initiate_history`
  alone; no entry at all for the worker role, PUBLIC, the migrator
  or any other grantee. An empty or null ACL renders one `-` row
  through the left join, so no object escapes the exact array.
- AA-B4 the exact function ACL (owner EXECUTE alone on each of the
  17 guard/validator functions) and type ACL (owner USAGE alone on
  each of the 24 row and array types), same `-` rendering.
- AA-B5 no column ACL anywhere on the 12 tables (`attacl IS NULL`
  on every live column) and every TOAST table behind them owned by
  the owner with `relacl` NULL in schema `pg_toast`.
- AA-B6 the exact schema `app` ACL and the exact
  default-privilege rows slice 0019 left for the four roles (the
  owner revoke-PUBLIC set only, 28 exploded entries, no row at all
  for the migrator, app or worker role), the same array slices
  0026/0027 pin.
- AA-B7 inventory ban and exact catalog counts for schema `app`:
  no view, materialized view, partitioned table or foreign table
  (`relkind` `v`/`m`/`p`/`f`), no security-definer function
  anywhere in schema `app`, and exactly 59 ordinary tables
  (`pg_class` `relkind = 'r'` in `app`), 87 functions (every
  `pg_proc` row in `app`, procedures and aggregates included),
  162 indexes (`pg_class` `relkind = 'i'` in `app`; TOAST indexes
  live in `pg_toast` and are not counted) and 118 user triggers
  (`pg_trigger` on `app` tables with `tgisinternal` false;
  internal foreign-key triggers are not counted) — the same count
  definitions the PG17 fixture catalog assert uses, so an extra
  table, function, index or trigger planted beside the audited
  objects rejects even with no excess ACL entry.
- AA-B8 no indirect access path over the 12 tables and deep
  identity pins: no rewrite rule on any schema `app` relation
  (a view `_RETURN` rule aside, and views are banned by AA-B7),
  no row-security policy on an audited table, no inheritance
  link with an audited table as child or parent, no publication
  membership for an audited table by explicit
  `pg_publication_rel` row or all-tables publication; the exact
  live column names in declaration (`attnum`) order, 181 columns
  across the 12 tables, and exact user trigger names per table,
  24 in all, as slices 0020-0024 created them; and a TOAST table
  present (`reltoastrelid <> 0`) behind each of the eight audited
  tables carrying text or bytea columns. Swapping the names of
  two same-ACL-profile audited tables, or dropping one and
  recreating it empty under the same name and grants, fails here
  even though the name and ACL pins pass.

## Limits and residual

- End state only: this slice proves the ACL end state at the moment
  it runs. It does not prove no plant ever existed, that no excess
  privilege was ever exercised, or that data was never read through
  one. A plant granted, used and revoked before 0028 runs is
  invisible here; only audit logs and the investigation below speak
  to that.
- Array-type `typacl` unconfirmed: the owner-USAGE-alone pin on the
  12 array types follows the row-type convention and has not been
  confirmed on a real PostgreSQL 17 instance. The disposable PG17
  fixture (`tools/db/test_pg17.py`, `check_0028_catalog` plus the 24
  `PLANTS_0028` cases) is what will prove or refute it. Until that
  fixture runs green, this slice must not be described as closing
  the 0020-0024 residual gap.
- Function-body replacement residual: a guard or validator body
  replaced in place by `CREATE OR REPLACE` (same name, zero
  arguments, owner, ACL, `prosecdef` still false) passes every
  axis here. Definition drift of that shape rests on the reviewed
  chain, the executor state assert and operations, outside this
  audit's scope; this slice must not be described as proving the
  guard bodies are the reviewed ones.
- The numeric-only meter table
  (`account_relay_admission_meters`) is not TOAST-presence-pinned:
  whether its numeric column alone earns a TOAST table is not
  asserted; the eight text/bytea tables are pinned, and the
  column and trigger pins cover the meter table's identity.
- Drift outside these axes (other object definitions, other
  schemas, database-level ACL, role memberships beyond the four
  roles) rests on the reviewed chain, the executor state assert
  and operations.

## Ops runbook: repair outside the migration

If 0028 rejects, do not edit the migration to match the drift and
do not auto-revoke. Work this runbook as the owner (through the
migrator session with `SET ROLE duetvault_owner`, or the documented
break-glass path), in one transaction per step, recording every
statement and its output in the incident record.

1. Investigate before revoking anything. Dump the exploded ACL of
   the 12 tables, 17 functions and 24 types, every column ACL, the
   schema `app` ACL and every `pg_default_acl` row for the four
   roles; diff against the exact arrays in the migration. For every
   excess or missing entry, establish who granted it, when, and
   whether it was exercised (audit logs, `pg_stat` history,
   application logs). An unexplained grantee is treated as a
   possible intrusion until cleared: preserve evidence first,
   revoke second. A deliberate operational grant is documented and
   either removed or taken back through review as a new slice,
   never silently adopted by weakening 0028.
2. Fix default privileges first, so nothing re-plants at CREATE
   time: remove every `pg_default_acl` row for the migrator, app and
   worker roles and every excess owner row, by exact
   `ALTER DEFAULT PRIVILEGES` statements naming the investigated
   grantee and privilege. No CASCADE, no dynamic SQL, no wildcard
   repair script. Identify each stray row by its
   `defaclrole`, `defaclnamespace` and `defaclobjtype` first, then
   spell the repair for that exact row: a schema-scoped row
   (`defaclnamespace` naming a schema) takes
   `ALTER DEFAULT PRIVILEGES FOR ROLE <role> IN SCHEMA <schema>
   REVOKE <privileges> ON <object type> FROM <grantee>;`, while a
   global row (`defaclnamespace = 0`, rendered `-` in the audit
   array) omits `IN SCHEMA` entirely:
   `ALTER DEFAULT PRIVILEGES FOR ROLE <role> REVOKE <privileges>
   ON <object type> FROM <grantee>;`. The object-type keyword
   follows `defaclobjtype`: `r` is `TABLES`, `S` is `SEQUENCES`,
   `f` is `FUNCTIONS`, `T` is `TYPES`, `n` is `SCHEMAS` and `L`
   is `LARGE OBJECTS`; `SCHEMAS` and `LARGE OBJECTS` exist only as
   global rows, so their repair never carries `IN SCHEMA`, for
   example `ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner
   REVOKE CREATE ON SCHEMAS FROM duetvault_worker;` and
   `ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner REVOKE
   SELECT ON LARGE OBJECTS FROM duetvault_worker;`. One statement
   per investigated row, privilege set and grantee. If an exact
   revoke leaves a `pg_default_acl` row behind carrying an empty
   ACL (`{}`), it still renders a `-` entry and still fails the
   audit: stop and treat it like the TOAST case in step 9
   (break-glass/superuser incident, no direct catalog edits),
   never by weakening 0028.
3. Revoke the object ACL back to the owner alone, exactly these 12
   tables, 17 functions and 12 row types, from PUBLIC, worker,
   migrator and app (app is revoked too and re-granted in step 4,
   so a grantable or excess app entry cannot survive). The 12 array
   types are deliberately absent from this list: PostgreSQL forbids
   setting privileges on array types, so `GRANT`/`REVOKE ... ON
   TYPE app._<table>` errors out and an array type's `typacl` is
   never set through GRANT/REVOKE; access to an array type follows
   the privileges of its element (here row) type, which is what the
   row-type revokes below repair. The audit still pins the array
   `typacl` (AA-B4); if that pin itself has drifted, there is no
   GRANT/REVOKE repair for it — stop and treat it like the TOAST
   case in step 9 (outside this runbook, break-glass/superuser
   incident, no direct catalog edits), never by weakening 0028:

```sql
REVOKE ALL ON TABLE app.account_locks FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TABLE app.account_recovery_key_attempts FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TABLE app.account_otp_defences FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TABLE app.account_vault_transfers FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TABLE app.account_relay_admission_ledgers FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TABLE app.account_relay_admission_meters FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TABLE app.account_lock_operations FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TABLE app.account_recovery_key_attempt_refs FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TABLE app.account_otp_defence_refs FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TABLE app.account_vault_transfer_operations FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TABLE app.account_relay_admissions FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TABLE app.account_unlock_initiate_history FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_locks() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_lock_operations() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_unlock_initiate_history() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.validate_account_lock() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_recovery_key_attempts() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_recovery_key_attempt_refs() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.validate_account_recovery_key_attempts() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_otp_defences() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_otp_defence_refs() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.validate_account_otp_defences() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_vault_transfers() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_vault_transfer_operations() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.validate_account_vault_transfers() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_relay_admission_ledgers() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_relay_admissions() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.guard_account_relay_admission_meters() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON FUNCTION app.validate_account_relay_admissions() FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_lock_operations FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_locks FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_otp_defence_refs FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_otp_defences FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_recovery_key_attempt_refs FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_recovery_key_attempts FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_relay_admission_ledgers FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_relay_admission_meters FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_relay_admissions FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_unlock_initiate_history FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_vault_transfer_operations FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_vault_transfers FROM PUBLIC, duetvault_worker, duetvault_migrator, duetvault_app;
```

   An unknown grantee found in step 1 (for example
   `pg_read_all_data` or an ad-hoc role) is revoked by name, one
   exact statement per object, only after the investigation clears
   it; it is never added to the lists above by pattern or loop.
4. Re-grant the app matrix exactly, nothing to the worker role,
   PUBLIC or the migrator, no GRANT OPTION:

```sql
GRANT SELECT, INSERT, UPDATE ON TABLE app.account_locks TO duetvault_app;
GRANT SELECT, INSERT, UPDATE ON TABLE app.account_recovery_key_attempts TO duetvault_app;
GRANT SELECT, INSERT, UPDATE ON TABLE app.account_otp_defences TO duetvault_app;
GRANT SELECT, INSERT, UPDATE ON TABLE app.account_vault_transfers TO duetvault_app;
GRANT SELECT, INSERT, UPDATE ON TABLE app.account_relay_admission_ledgers TO duetvault_app;
GRANT SELECT, INSERT, UPDATE ON TABLE app.account_relay_admission_meters TO duetvault_app;
GRANT SELECT, INSERT ON TABLE app.account_lock_operations TO duetvault_app;
GRANT SELECT, INSERT ON TABLE app.account_recovery_key_attempt_refs TO duetvault_app;
GRANT SELECT, INSERT ON TABLE app.account_otp_defence_refs TO duetvault_app;
GRANT SELECT, INSERT ON TABLE app.account_vault_transfer_operations TO duetvault_app;
GRANT SELECT, INSERT ON TABLE app.account_relay_admissions TO duetvault_app;
GRANT SELECT, INSERT, DELETE ON TABLE app.account_unlock_initiate_history TO duetvault_app;
```

   Functions and row types get no re-grant: the owner EXECUTE /
   USAGE entry alone is the target state. Array types get no
   re-grant either — none is possible (see step 3); their access
   follows the row type.
5. Column ACL, column by column: for every column of the 12 tables
   carrying a non-null `attacl`, revoke each exploded privilege
   from each named grantee with an exact column list, for example
   `REVOKE SELECT (account_id) ON TABLE app.account_locks FROM
   duetvault_worker;` — one statement per column, privilege and
   grantee found in step 1, never a table-wide shortcut that could
   mask which columns were exposed. Verify afterwards that every
   repaired column's `attacl` is back to NULL: a column REVOKE can
   leave an empty ACL (`{}`) behind instead of NULL, and `{}`
   still fails the audit's exact `attacl IS NULL` pin. If that
   happens, do not edit the catalogs directly and do not weaken
   0028: stop and treat it like the TOAST case in step 9
   (break-glass/superuser incident whose plan must restore and
   verify `attacl` NULL exactly, by a reviewed rebuild/restore of
   the affected table if that is what it takes).
6. Owner entries: if an owner entry was revoked (the audit rejects
   that too), re-grant it exactly after establishing who revoked
   it — and check all three object kinds, since the function and
   row-type owner entries are the easy ones to miss: table entries
   as in `GRANT MAINTAIN ON TABLE app.account_locks TO
   duetvault_owner;`, function entries as in `GRANT EXECUTE ON
   FUNCTION app.guard_account_locks() TO duetvault_owner;` (one
   exact statement per each of the 17 functions whose owner
   EXECUTE entry is missing), and row-type entries as in `GRANT
   USAGE ON TYPE app.account_locks TO duetvault_owner;` (one per
   each of the 12 row types whose owner USAGE entry is missing).
   The 12 array types take no re-grant, exactly as in step 3: no
   GRANT on an array type is possible, and a drifted array
   `typacl` is the step 9 break-glass case.
7. Schema `app` ACL drift: the exact target is owner CREATE and
   USAGE, app USAGE, worker USAGE, every entry granted by the
   owner and not grantable, and no entry for PUBLIC, the migrator
   or any other grantee. Repair it the same revoke-then-re-grant
   way, so a grantable or excess entry cannot survive:

```sql
REVOKE ALL ON SCHEMA app FROM PUBLIC, duetvault_migrator, duetvault_app, duetvault_worker;
GRANT USAGE ON SCHEMA app TO duetvault_app;
GRANT USAGE ON SCHEMA app TO duetvault_worker;
GRANT CREATE, USAGE ON SCHEMA app TO duetvault_owner;
```

   An unknown grantee on the schema is revoked by exact name
   (`REVOKE ALL ON SCHEMA app FROM <grantee>;`) only after the
   step 1 investigation clears it, never by pattern. If the
   schema owner itself has drifted from `duetvault_owner`, that is
   outside this step: stop and escalate as in step 9, since
   re-owning a schema is not an owner-session ACL repair.
8. Planted same-name overload: if one of the 17 function names
   carries an extra overload (any non-zero argument list), the
   zero-argument canonical function is not touched. Dump the
   overload exactly (identity arguments, owner, `prosecdef`, ACL,
   body) and its dependents (triggers, views, rules) in step 1,
   establish who created it and whether it was ever called, and
   preserve that evidence. Only then drop it by exact named
   statement with its full argument types, for example
   `DROP FUNCTION app.guard_account_locks(integer);` — one
   statement per planted overload, no CASCADE, no wildcard. If a
   dependent object blocks the drop, stop and investigate that
   dependent as its own incident; never force it with CASCADE. A
   deliberate overload is documented and taken back through review
   as a new slice, never silently adopted by weakening 0028. The
   planted extra `pg_proc` row need not be a plain function: the
   exact 87-row count also catches a planted procedure or
   aggregate, and those drop by their own exact statements, for
   example `DROP PROCEDURE app.planted_proc(integer);` and
   `DROP AGGREGATE app.planted_agg(integer);`, each with the full
   identity argument list exactly as
   `pg_get_function_identity_arguments` renders it (ordered-set
   aggregates included), one statement per planted row, no
   CASCADE, after the same dump-and-investigate pass.
9. TOAST drift is outside this runbook. If a TOAST table behind
   one of the 12 tables has the wrong owner, a non-null `relacl`,
   the wrong `relkind`, or sits outside `pg_toast`, do not attempt
   repair in the owner/migrator session and do not edit the
   catalogs directly: stop, preserve the step 1 evidence, and
   escalate to the documented break-glass/superuser path as its
   own incident. Note that a bare superuser REVOKE can leave an
   empty `relacl` (`{}`), which still fails the audit's exact
   `relacl IS NULL` pin, so the break-glass plan must restore and
   verify the exact end state (owner, `pg_toast`, `relkind = 't'`,
   `relacl` NULL) — by a reviewed rebuild/restore of the affected
   table if that is what it takes — before 0028 is re-applied.
10. Planted objects: a sequence or domain in schema `app`, a view
    or materialized view over an audited table, a
    security-definer or other extra function, an extra table,
    index or trigger, a rewrite rule, a row-security policy, an
    inheritance child, a publication membership, or a renamed
    target table is investigated as its own incident; remove it
    only by exact named statement after evidence is preserved
    and dependents are dumped — `DROP VIEW app.<name>;`,
    `DROP MATERIALIZED VIEW app.<name>;`, `DROP FUNCTION
    app.<name>(<identity arguments>);` (step 8 for procedures
    and aggregates), `DROP TABLE app.<name>;`, `DROP INDEX
    app.<name>;`, `DROP TRIGGER <name> ON app.<table>;`,
    `DROP RULE <name> ON app.<table>;`, `DROP POLICY <name> ON
    app.<table>;`, `ALTER TABLE app.<child> NO INHERIT
    app.<parent>;` or dropping the child table itself, and for a
    publication `ALTER PUBLICATION <name> DROP TABLE
    app.<table>;` or `DROP PUBLICATION <name>;`. No CASCADE; a
    dependent that blocks the drop is its own incident. A
    publication the owner session cannot alter (publications are
    owned outside the four roles) is the step 9 break-glass
    case, not a reason to weaken 0028. Two audited tables swapped
    by name, or an audited table dropped and recreated empty, are
    not ACL repairs at all: stop, preserve evidence, establish
    whether writes landed under the wrong name or were lost, and
    restore the reviewed state (rename back only if the
    investigation proves no write crossed, otherwise restore from
    backup under review) before re-applying 0028.
11. Re-apply slice 0028 through the executor. It must pass clean;
    if it still rejects, return to step 1 with the new diff. Only
    a green 0028 plus the investigation record closes the
    incident, and even then only for the end state (see Limits).

## Verification in this slice

- `backend/db/check_static.py`: `validate_0028` (statement kinds
  exact `begin/do/commit`, hash freeze, object/ACL/pin/attacl and
  inventory/indirect/deep-identity markers, exact 181-column and
  24-trigger pins, grant and revoke matrices empty) and
  `mutation_fixtures_0028`, 38 fixtures (dropped
  table/function/type, widened privilege, worker entry, grantable
  entry, dropped attacl and default-privilege pins, ledger shrunk
  to 27, narrowed view ban, inverted security-definer ban, each
  catalog count loosened, dropped rewrite/policy/publication
  bans, inheritance parent axis dropped, renamed column/trigger
  pin entries, column order loosened, inverted TOAST-presence
  pin, inserted GRANT / REVOKE / ALTER all rejected; comment and
  reformat noise accepted).
- `tools/db/test_pg17.py`: `LAST_MIGRATION` 27 to 28, fixture shape
  assert exact, main flow `run [27] final=False`, 24 `PLANTS_0028`
  cases each in a transaction with the state row 28 inserted,
  requiring rejection and rollback to the 27-row ledger, then
  `run [28]` and `run ()`; catalog totals stay 59 tables, 87
  functions, 162 indexes, 118 triggers; `check_0028_catalog` asserts
  typacl, attacl, no sequence/domain, TOAST, `pg_default_acl`, no
  view/matview/partitioned/foreign table, no security-definer
  function, no rewrite rule, policy, inheritance link or
  publication membership over the 12 tables, and their exact 181
  live columns and 24 user triggers. The 10 inventory plants are
  a view and a security-definer function granted to the worker
  role, an extra table, index and trigger, a rewrite rule, a
  row-security policy, an inheritance child, two
  same-ACL-profile tables swapped by name, and a target table
  dropped and recreated empty under the same name and grants; a
  publication plant is not plantable from the owner session
  (`CREATE PUBLICATION` needs database CREATE privilege), so that
  axis rests on the catalog assert.
  The fixture itself has not run in this slice (no Docker/PG17 on
  the authoring VM); that run is the residual proof, array-type
  typacl included.
- `backend/db/test_migration_runner.py`: contiguous chain assert
  extended to 0028.
