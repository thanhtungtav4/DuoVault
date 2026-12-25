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
  17 guard/validator functions) and the exact effective type ACL on
  each of the 24 row and array types: the built-in default alone,
  USAGE for the owner and for PUBLIC (rendered `-`). PostgreSQL
  applies no default privileges to a table's row and array types and
  leaves `typacl` null, so the pin reads
  `coalesce(typacl, acldefault('T', typowner))`; an empty `{}` still
  renders a bare `-` row and fails.
- AA-B5 no column ACL anywhere on the 12 tables (`attacl IS NULL`
  on every live column) and every TOAST table behind them owned by
  the owner with `relacl` NULL in schema `pg_toast`.
- AA-B6 the exact schema `app` ACL and the exact
  default-privilege rows slice 0019 left for the four roles (the
  owner revoke-PUBLIC set only: two global rows, functions and types,
  one owner entry each, no row at all for the migrator, app or
  worker role), the same array slices
  0026/0027 pin.
- AA-B7 inventory ban and exact name inventories: no view,
  materialized view, partitioned table or partitioned index,
  foreign table or standalone composite type (`relkind`
  `v`/`m`/`p`/`f`/`I`/`c`) in schema `app`, `migration` or
  `public`, no security-definer function in any of the three,
  and no stray composite type (`typtype = 'c'`) in any of the
  three beyond the row type of an ordinary table there (joined
  by `typrelid`, same name, same schema); schema `app` then
  carries the exact name inventories of the reviewed chain —
  59 ordinary tables (`pg_class` `relkind = 'r'` in `app`), 87
  functions (every `pg_proc` row in `app`, procedures and
  aggregates included, so a same-name overload renders a
  duplicate entry), 162 indexes (`pg_class` `relkind = 'i'` in
  `app`; TOAST indexes live in `pg_toast` and are not counted)
  and 118 user triggers by table and name (`pg_trigger` on
  `app` tables with `tgisinternal` false; internal foreign-key
  triggers are pinned by AA-B8) — extracted from migrations
  0001-0027 (59 `CREATE TABLE app` names, 87 unique function
  names, 85 explicit index names plus 77 primary-key/unique
  constraint index names, 118 trigger pairs) under the same
  definitions the PG17 fixture catalog totals use. Names, not
  bare counts: an extra table, function, index or trigger
  planted beside the audited objects rejects even with no
  excess ACL entry, and a compensating drop-plus-add that
  would keep a count unchanged still moves the name array.
- AA-B8 the pinned indirect access paths over the 12 tables
  and deep identity pins: no rewrite rule on any schema `app`
  relation (a view `_RETURN` rule aside, and views are banned
  by AA-B7) and none at all on a `migration` or `public`
  relation, no row-security policy on an audited table, no
  inheritance link with an audited table as child or parent,
  and no publication membership reaching an audited table by
  explicit `pg_publication_rel` row, by
  `pg_publication_namespace` row covering schema `app`,
  `migration` or `public` (`FOR TABLES IN SCHEMA` creates no
  `pg_publication_rel` row, so the namespace axis is the only
  place that plant shows), or by all-tables publication; the
  exact live column names in declaration (`attnum`) order, 181
  columns across the 12 tables, with no dropped column
  (`attisdropped` count zero, so an add-then-drop plant cannot
  hide behind the live-column pin); the exact user trigger
  profile per table, 24 in all — name, function schema and
  name, `tgtype`, `tgenabled`, `tgqual IS NULL`, `tgattr`
  empty, `tgnargs`, `tgdeferrable`, `tginitdeferred`,
  `tgconstraint` present and `tgparentid` zero, as slices
  0020-0024 created them (guards BEFORE INSERT OR UPDATE OR
  DELETE FOR EACH ROW, `tgtype` 31; validators AFTER constraint
  triggers DEFERRABLE INITIALLY DEFERRED, `tgtype` 21/5/13; no
  WHEN clause, no UPDATE OF column list, all enabled `O`), so
  disabling, retargeting or narrowing a guard, or recreating
  it under the same name with a different shape, rejects where
  a name-only pin would pass; the exact foreign-key inventory
  (20 keys by referencing table, constraint name, referenced
  table, `convalidated`, `condeferrable`, with both sides
  pinned to ordinary tables in schema `app` — referencing
  `relkind = 'r'`, referenced `relnamespace` = `app` and
  `relkind = 'r'` — so a key retargeted at a same-name table
  outside `app`, `migration.accounts` standing in for
  `app.accounts`, drops out of the array and rejects instead
  of passing on the referenced name alone), no foreign key
  from outside the 12 pointing at an audited table, outside
  judged by schema as well as name
  (`c.relnamespace <> app OR c.relname NOT IN` the 12, so a
  referencing table in another schema carrying an audited
  name still counts as external), and exactly 56 internal
  triggers on the 12 (two per key on the referencing side,
  two per key on the referenced side for the eight keys
  whose referenced table is audited), each enabled and
  linked by `tgconstraint` to a pinned key: the linked
  constraint's referencing table is an audited ordinary
  table in schema `app`, its referenced table an ordinary
  table in schema `app`, and the trigger sits on one of the
  two sides of that key, which together with the exact
  array leaves only the 20 pinned tuples a trigger can link
  to; and a TOAST table present
  (`reltoastrelid <> 0`) behind each of the eight audited
  tables carrying text or bytea columns. Swapping the names of
  two same-ACL-profile audited tables, or dropping one and
  recreating it empty under the same name and grants, fails
  here even though the name and ACL pins pass. No absolute
  no-indirect-access claim is made beyond these pinned axes.
- AA-B9 the schema inventory: no non-system schema outside
  `app`, `migration` and `public` (system schemas
  `pg_catalog`, `information_schema`, `pg_toast` and the
  `pg_temp_*`/`pg_toast_temp_*` families aside, the temp
  families exempted by exact `left()` prefix only,
  fail-closed, never a `LIKE` pattern whose underscore
  escaping could widen the exemption), the owner
  owning `app` and `migration` and no third schema, the
  migrator, app and worker roles owning no schema at all, and
  schema `public` exactly as slice 0019 left it (owned by
  `pg_database_owner`, ACL that entry alone with USAGE and
  CREATE both present, neither grantable, nothing for PUBLIC,
  the four roles or any unknown grantee).

## Limits and residual

- End state only: this slice proves the ACL end state at the moment
  it runs. It does not prove no plant ever existed, that no excess
  privilege was ever exercised, or that data was never read through
  one. A plant granted, used and revoked before 0028 runs is
  invisible here; only audit logs and the investigation below speak
  to that.
- PUBLIC keeps USAGE on the row and array types. The first draft
  pinned the owner entry alone; the real PG17 run of 25/12/2026
  refuted that for the row and the array half alike. Slice 0019
  accepted the implicit USAGE: app and worker hold no CREATE
  anywhere, and reading a table needs the table ACL.
- Function-body replacement and full-profile recreation
  residuals: a guard or validator body replaced in place by
  `CREATE OR REPLACE` (same name, zero arguments, owner, ACL,
  `prosecdef` still false) passes every axis here, and so does
  an audited table dropped and recreated with its full pinned
  profile restored (same columns in order, no dropped column,
  triggers with the same function, `tgtype` and enabled state,
  foreign keys, ACL and TOAST table). This audit pins the
  end-state profile, not object identity, history or definition
  text. Definition drift outside the pinned axes (column types
  and defaults, check constraints, index definitions, function
  bodies, event triggers, extensions, foreign servers and
  subscriptions among them) rests on the reviewed chain, the
  executor state assert and operations, outside this audit's
  scope; this slice must not be described as proving the guard
  bodies are the reviewed ones or as closing every indirect
  access path.
- The numeric-only meter table
  (`account_relay_admission_meters`) is not TOAST-presence-pinned:
  whether its numeric column alone earns a TOAST table is not
  asserted; the eight text/bytea tables are pinned, and the
  column and trigger pins cover the meter table's identity.
- Drift outside these axes (other object definitions,
  database-level ACL, role memberships beyond the four roles)
  rests on the reviewed chain, the executor state assert and
  operations.

## Ops runbook: repair outside the migration

If 0028 rejects, do not edit the migration to match the drift and
do not auto-revoke. Work this runbook as the owner (through the
migrator session with `SET ROLE duetvault_owner`, or the documented
break-glass path), in one transaction per step, recording every
statement and its output in the incident record.

1. Investigate before revoking anything. Dump the exploded ACL of
   the 12 tables, 17 functions and 24 types, every column ACL, the
   schema `app` ACL and every `pg_default_acl` row for the four
   roles, and the full inventory the audit pins: every
   non-system schema with its owner and ACL (schema `public`
   included), the schema `app` name inventories (59 tables, 87
   functions, 162 indexes, 118 user triggers by table and name),
   every view, materialized view, partitioned or foreign
   relation, standalone or stray composite type and
   security-definer function in `app`, `migration` or `public`,
   every rewrite rule, policy and inheritance link touching the
   12 tables, every publication with its `pg_publication_rel`
   and `pg_publication_namespace` rows and `puballtables` flag,
   the deep trigger profile (`tgfoid` function, `tgtype`,
   `tgenabled`, `tgqual`, `tgattr`, `tgnargs`, deferrable and
   constraint shape), dropped columns (`attisdropped`), and the
   foreign-key and internal-trigger inventory with the schema
   of both sides of every key: for each `pg_constraint`
   `contype = 'f'` row touching an audited table on either
   side, the referencing schema and table and its `relkind`,
   the constraint name, the referenced schema and table and
   its `relkind`, `convalidated` and `condeferrable` (a
   name-only dump cannot show a key retargeted at
   `migration.accounts` or an external key from a same-name
   table in another schema), plus every internal trigger on
   the 12 with its table, name, `tgenabled` and the
   `tgconstraint` key it links to; diff against the exact
   arrays in the migration. For every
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
   never by weakening 0028. The mirror drift also rejects: a
   legitimate owner entry of the exact 0019 set revoked (a
   missing exploded row in the audit array) is re-granted
   exactly, one statement per missing entry, after establishing
   who revoked it. The set has two rows, both global, so neither
   repair carries `IN SCHEMA`:
   `ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner GRANT EXECUTE
   ON FUNCTIONS TO duetvault_owner;` and
   `ALTER DEFAULT PRIVILEGES FOR ROLE duetvault_owner GRANT USAGE
   ON TYPES TO duetvault_owner;`. If a whole row is missing, PUBLIC
   got its built-in default back: restore it with the slice 0019
   statement, `… REVOKE ALL ON FUNCTIONS FROM PUBLIC;` or
   `… REVOKE ALL ON TYPES FROM PUBLIC;`.
3. Revoke the object ACL back to the owner alone, exactly these 12
   tables, 17 functions and 12 row types, from PUBLIC, worker,
   migrator and app (app is revoked too and re-granted in step 4,
   so a grantable or excess app entry cannot survive). The row types
   keep their PUBLIC USAGE entry, which is the built-in default the
   audit pins, so their revokes do not name PUBLIC. The 12 array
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
REVOKE ALL ON TYPE app.account_lock_operations FROM duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_locks FROM duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_otp_defence_refs FROM duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_otp_defences FROM duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_recovery_key_attempt_refs FROM duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_recovery_key_attempts FROM duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_relay_admission_ledgers FROM duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_relay_admission_meters FROM duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_relay_admissions FROM duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_unlock_initiate_history FROM duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_vault_transfer_operations FROM duetvault_worker, duetvault_migrator, duetvault_app;
REVOKE ALL ON TYPE app.account_vault_transfers FROM duetvault_worker, duetvault_migrator, duetvault_app;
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

   Functions get no re-grant: the owner EXECUTE entry alone is the
   target state. A row type needs one only if its PUBLIC entry is
   missing: `GRANT USAGE ON TYPE app.<table> TO PUBLIC;` (an explicit
   ACL equal to the default passes the audit). Array types get no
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
   `typacl` is the step 9 break-glass case. Two owner-entry
   shapes need their own handling, because the exact arrays pin
   `is_grantable` false and grantor the owner on every entry: an
   owner entry carrying GRANT OPTION (granted by the owner) is
   stripped exactly, for example `REVOKE GRANT OPTION FOR
   SELECT ON TABLE app.account_locks FROM duetvault_owner;`
   (one statement per grantable entry, function and row-type
   entries included), or revoked wholesale and re-granted as
   above; and an entry whose grantor is not the owner — owner
   entry included — cannot be revoked from the owner session at
   all (PostgreSQL lets only the grantor, or a superuser,
   revoke a grant, and an owner-session REVOKE of another
   grantor's entry revokes nothing): identify the grantor in
   step 1, establish how it obtained grant authority, and
   revoke it as that grantor under investigation or escalate
   to the step 9 break-glass path, then re-grant the exact
   owner entry from the owner session so the grantor axis
   renders `duetvault_owner` again. Never leave a
   strange-grantor entry in place because the privilege set
   looks right.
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
   step 1 investigation clears it, never by pattern. The
   grantor axis applies here exactly as in step 6: the audit
   pins every schema `app` entry granted by the owner and not
   grantable, and an entry whose grantor is not the owner —
   an owner, app or worker entry included — cannot be
   revoked from the owner session at all (only the grantor,
   or a superuser, revokes a grant, and an owner-session
   REVOKE of another grantor's entry revokes nothing, so the
   revoke-then-re-grant above would leave it standing):
   identify the grantor in the step 1 dump, establish how it
   obtained grant authority on the schema, revoke it as that
   grantor under investigation or escalate to the step 9
   break-glass path, then re-grant the exact entry from the
   owner session so the grantor axis renders
   `duetvault_owner` again. Never leave a strange-grantor
   schema entry in place because the privilege set looks
   right. If the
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
10. Planted objects: a sequence or domain in `app`, `migration`
    or `public`, a view or materialized view over an audited
    table in any of the three schemas, a security-definer or
    other extra function in any of the three, an extra, dropped
    or renamed table, function, index or trigger against the
    name inventories, a partitioned index or standalone or
    stray composite type, a fresh non-system schema, a rewrite
    rule, a row-security policy, an inheritance child, a
    publication membership, a disabled or retargeted guard
    trigger, a disabled internal RI trigger, a foreign key
    retargeted at a same-name fake table outside `app`, an
    external foreign key from a same-name table in another
    schema, a dropped column, or a renamed target table is
    investigated as its own incident; remove it only by exact
    named statement after evidence is preserved and dependents
    are dumped — `DROP VIEW <schema>.<name>;`,
    `DROP MATERIALIZED VIEW <schema>.<name>;`, `DROP FUNCTION
    <schema>.<name>(<identity arguments>);` (step 8 for
    procedures and aggregates), `DROP TABLE app.<name>;`,
    `DROP INDEX app.<name>;`, `DROP TYPE app.<name>;` for a
    standalone composite, `DROP TRIGGER <name> ON app.<table>;`,
    `DROP RULE <name> ON app.<table>;`, `DROP POLICY <name> ON
    app.<table>;`, `ALTER TABLE app.<child> NO INHERIT
    app.<parent>;` or dropping the child table itself, and for
    a publication `ALTER PUBLICATION <name> DROP TABLE
    app.<table>;`, `ALTER PUBLICATION <name> DROP TABLES IN
    SCHEMA app;` (the schema-membership repair; `migration` and
    `public` likewise by exact schema name) or
    `DROP PUBLICATION <name>;`. A fresh schema is dropped only
    once its contents are dumped and removed object by object:
    `DROP SCHEMA <name>;` with no CASCADE, so a non-empty schema
    blocks and its contents stay visible. Schema `public` ACL
    or owner drift is not an owner-session repair (it belongs
    to `pg_database_owner`): step 9 break-glass. A row-security
    policy plant usually arrives with row security switched on:
    after `DROP POLICY`, restore the pinned state exactly with
    `ALTER TABLE app.<table> NO FORCE ROW LEVEL SECURITY;` and
    `ALTER TABLE app.<table> DISABLE ROW LEVEL SECURITY;` (both,
    in that order, per affected table; the audit pins
    `relrowsecurity` and `relforcerowsecurity` false). A
    disabled or replica/always guard trigger is restored with
    `ALTER TABLE app.<table> ENABLE TRIGGER <name>;`, which
    renders `tgenabled` `O` again; a retargeted, WHEN-narrowed
    or column-list trigger is dropped and recreated exactly as
    slices 0020-0024 created it, under review, after
    establishing what writes passed while it was altered. A
    disabled internal foreign-key (RI) trigger is not an
    owner-session repair: enabling or disabling an internal
    trigger requires superuser, so it is the step 9
    break-glass case — enable the exact
    `RI_ConstraintTrigger_<oid>` named in the step 1 dump on
    its exact table there, then verify all 56 internal
    triggers render `tgenabled` `O` and link by
    `tgconstraint` to a pinned key, and establish what writes
    passed while referential integrity was not enforced
    (rows that no longer satisfy their key are a data
    incident, not something re-enabling the trigger repairs).
    A foreign key retargeted at a same-name fake table
    outside `app` (for example `fk_account_locks_account`
    referencing `migration.accounts` instead of
    `app.accounts`) is repaired in this order, after the
    step 1 dump records both schemas of both sides and the
    fake table's contents and dependents are preserved as
    evidence: drop the retargeted constraint by exact name,
    re-add it exactly as slices 0020-0024 created it
    referencing the `app` table (same columns, same
    `ON DELETE`/`ON UPDATE` actions, validated — never
    `NOT VALID`, which the audit's `convalidated` pin
    rejects; if existing rows fail validation against the
    real referenced table, stop: that is a data incident to
    investigate, not a reason to force the constraint), and
    only then drop the fake table by exact named statement
    (`DROP TABLE migration.accounts;`, no CASCADE; a
    dependent that blocks the drop is its own incident). An
    external foreign key into an audited table from a
    same-name referencing table in another schema (for
    example `migration.account_locks` referencing
    `app.account_locks`) is removed the same way: dump the
    fake table and its constraint, drop the constraint by
    exact name or the fake table itself by exact named
    statement (`DROP TABLE migration.account_locks;`, no
    CASCADE), and verify the internal-trigger count is back
    to exactly 56, since the external key's referenced-side
    RI triggers sat on the audited table. A
    dropped column (`attisdropped`) has no in-place repair —
    the catalog row cannot be cleared — so it is the step 9
    break-glass case (reviewed rebuild/restore of the affected
    table), never a catalog edit. No CASCADE; a dependent that
    blocks the drop is its own incident. A publication the
    owner session cannot alter (owned outside the four roles)
    is likewise the step 9 break-glass case, not a reason to
    weaken 0028; note the database CREATE entry slice 0019
    pins for the owner does not make a `FOR TABLES IN SCHEMA`
    (or `FOR ALL TABLES`) publication owner-creatable:
    PostgreSQL requires a superuser for those forms and the
    migrator and owner roles are NOSUPERUSER, so such a
    publication is created by a superuser and, unless its
    ownership was transferred, sits outside the four roles —
    removing it is the break-glass/admin path, never a grant
    to the owner. Two audited tables swapped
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
  schema-inventory/inventory/indirect/deep-identity markers,
  exact 181-column, 24-trigger-profile, 20-foreign-key and
  59/87/162/118 name-inventory pins, grant and revoke matrices
  empty) and `mutation_fixtures_0028`, 62 fixtures (dropped
  table/function/type, widened privilege, worker entry, grantable
  entry, dropped attacl and default-privilege pins, ledger shrunk
  to 27, narrowed view ban, inverted security-definer ban, each
  name-inventory entry renamed, loosened schema inventory,
  dropped public-owner and composite-type pins, dropped
  publication-namespace and migration/public rewrite bans,
  dropped trigger tgtype/tgenabled/tgqual/function pins,
  inverted dropped-column ban, renamed foreign-key entry,
  loosened internal-trigger count, each foreign-key axis
  dropped in turn (referencing relkind, referenced
  namespace, referenced relkind, external-key schema axis,
  internal-linkage referencing schema/relkind/audited list,
  referenced schema/relkind and either-side pin), loosened
  temp and toast-temp `left()` prefixes, dropped
  rewrite/policy/publication bans, inheritance parent axis
  dropped, renamed column/trigger pin entries, column order
  loosened, inverted TOAST-presence pin, inserted GRANT /
  REVOKE / ALTER all rejected; comment and reformat noise
  accepted).
- `tools/db/test_pg17.py`: `LAST_MIGRATION` 27 to 28, fixture shape
  assert exact, main flow `run [27] final=False`, 33 `PLANTS_0028`
  cases — 32 in a transaction with the state row 28 inserted,
  plus the publication plant committed by the disposable
  container admin (below) — each requiring rejection and
  leaving the 27-row ledger after rollback or the finally
  drop, then
  `run [28]` and `run ()`; catalog totals stay 59 tables, 87
  functions, 162 indexes, 118 triggers; `check_0028_catalog` asserts
  typacl, attacl, no sequence/domain, TOAST, `pg_default_acl`, no
  view/matview/partitioned table or index/foreign table or
  standalone composite type and no security-definer function in
  `app`, `migration` or `public`, no non-system schema outside
  the three, schema `public` owned by `pg_database_owner`, no
  rewrite rule, policy, inheritance link or publication
  membership (explicit, by schema or all-tables) over the 12
  tables, no dropped column, their exact 181 live columns and
  24 user triggers all enabled with no WHEN clause, and the 20
  foreign keys (referenced namespace and relkind pinned in
  the catalog count, both sides ordinary tables in `app`)
  with 56 internal triggers. The 19 inventory
  plants are a view and a security-definer function granted to
  the worker role, an extra table, index and trigger, a rewrite
  rule, a row-security policy, an inheritance child, two
  same-ACL-profile tables swapped by name, a target table
  dropped and recreated empty under the same name and grants, a
  `FOR TABLES IN SCHEMA app` publication, a view and a
  security-definer function in schema `migration`, a disabled
  guard trigger, an add-then-drop column, a fresh non-system
  schema, a standalone composite type, a foreign key
  retargeted at a fake `migration.accounts` and an external
  foreign key from a fake `migration.account_locks`. The
  fresh-schema plant is plantable from the owner session:
  slice 0019 pins the owner CREATE entry on the database, which
  is exactly the privilege `CREATE SCHEMA` requires. The
  publication plant is not: `FOR TABLES IN SCHEMA` requires a
  superuser and the migrator and owner roles are NOSUPERUSER,
  so the fixture pins that one entry in `ADMIN_PLANTS`
  (exact key and SQL, fail-closed against the `PLANTS_0028`
  entry), plants it committed through a one-shot psql as the
  disposable container admin `postgres`, verifies from the
  migrator session exactly one `planted_pub` publication,
  owned by `postgres`, not all-tables, with exactly one
  `pg_publication_namespace` row for it in total, that row
  for schema `app`, runs the migration in the migrator/owner
  session as for every other plant, then in `finally` rolls
  the migrator transaction back first, drops the publication
  as admin (`DROP PUBLICATION planted_pub`, no `IF EXISTS`)
  and verifies zero `planted_pub` rows and zero namespace
  rows for schema `app` before checking rejection and the
  27-row ledger. It does not roll
  back with the other 32 plants.
  Run on real PostgreSQL 17 on 25/12/2026; see
  `docs/verification/pg17-disposable-apply.md`.
- `backend/db/test_migration_runner.py`: contiguous chain assert
  extended to 0028.
