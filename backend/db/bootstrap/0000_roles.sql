-- DuetVault role bootstrap 0000. NOT a migration.
-- DRAFT / NHAP: NOT APPLIED, NOT PARSER-VERIFIED.
-- Chua ap dung vao bat ky co so du lieu nao, chua duoc kiem chung
-- bang trinh phan tich cu phap cua PostgreSQL 17, va khong phai
-- bang chung cho bat ky cong kiem soat nao (khong tick gate).
-- Run once, by a cluster/database administrator, connected to the
-- exact target database while it is still empty, BEFORE migration
-- 0001. Roles are cluster-global: if any role below already exists
-- (for example created for another database on this cluster) this
-- file fails on purpose and the whole transaction rolls back; an
-- administrator must reconcile that drift by hand, never by
-- editing this file to skip existing roles.
-- No password or other credential is set here. The migrator
-- credential is owner-equivalent (SET ROLE duetvault_owner), so
-- pg_hba.conf/TLS host restrictions must already be in place
-- before this file creates the LOGIN roles and before any
-- credential is issued from the secret manager; each login role
-- gets a distinct password, the migrator credential lives only
-- in the offline migration job (never in an application or
-- worker environment or a connection pooler), and between
-- migration windows the administrator rotates it and sets the
-- migrator NOLOGIN. See the design note for the full runbook:
-- one session, ON_ERROR_STOP, never split a file and skip
-- errors.
-- After this file only the future G1 migration executor may
-- apply the chain: it connects as duetvault_migrator, SET ROLE
-- duetvault_owner, pins search_path to '', takes the advisory
-- lock, asserts the exact state inventory
-- (STATE_INVENTORY_ASSERT_SQL in migration_runner.py, the same
-- inventory 0019 asserts) before reading or trusting any state
-- row on every run where the state table exists, creates the
-- migration state schema/table before 0001 only when schema
-- migration, the state table and schema app are all absent and
-- the applied set is empty, and inserts each state row in the
-- same transaction as its migration file. A planted state table
-- (unknown owner, trigger, extra object or ACL) is
-- inconsistent_state before plan, never repaired or
-- baselined. Running 0001..0019 by hand (for example in psql) is no longer a valid
-- path: without the executor-created state table and its rows,
-- 0019 fails its preflight on purpose. That failure is the
-- design, not a defect to work around by creating state after
-- 0019 or backfilling rows (a baseline, which is forbidden).
-- Application traffic connects only as duetvault_app, background
-- delivery only as duetvault_worker; neither is a member of any
-- role.

BEGIN;

CREATE ROLE duetvault_owner
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS NOINHERIT NOLOGIN;
CREATE ROLE duetvault_migrator
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS NOINHERIT LOGIN;
CREATE ROLE duetvault_app
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS NOINHERIT LOGIN;
CREATE ROLE duetvault_worker
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    NOBYPASSRLS NOINHERIT LOGIN;

-- The migrator may SET ROLE to the owner (SET TRUE) but inherits
-- none of the owner's privileges implicitly (INHERIT FALSE) and
-- cannot pass the membership on (ADMIN FALSE). That is a
-- convenience boundary, not a security boundary against whoever
-- holds the migrator credential: they can SET ROLE at will.
GRANT duetvault_owner TO duetvault_migrator
    WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;

-- Fail closed before granting anything if this is the wrong
-- database or the supposedly empty target already carries drift
-- outside the future schemas app and migration: no unknown
-- grantee on the current database itself (datacl entries may name
-- only PUBLIC and datdba; an unknown CONNECT, CREATE or TEMP
-- grant is not revoked on the unknown role's behalf -- an
-- administrator must reconcile it by hand and rerun), schema
-- public owned by pg_database_owner with no unknown grantee in
-- its ACL (only pg_database_owner and PUBLIC entries may exist;
-- an unknown USAGE or CREATE grant there is likewise never
-- revoked for them), not a template/postgres database, UTF8
-- encoding, no pre-existing
-- schema app or schema migration (an administrator must never
-- pre-create either one; both are created later under
-- SET ROLE duetvault_owner, migration by the executor before
-- 0001 and app by 0001 itself), no event trigger
-- or subscription, and no grant to PUBLIC or to any of the four
-- roles on any schema (schema public excepted from that generic
-- scan only because its owner and ACL are asserted exactly above
-- and PUBLIC/the four roles are revoked from it below; objects
-- inside public are still scanned), relation, column, function
-- (a null proacl is the implicit PUBLIC EXECUTE, SECURITY
-- DEFINER or not) or type (a null typacl is the implicit PUBLIC
-- USAGE) outside pg_catalog/information_schema/pg_toast, no
-- data wrapper/server grant or ownership, no user mapping for
-- PUBLIC or the four roles, no large object owned by or granted
-- to them, no publication/tablespace/language ownership or
-- grant touching them (stock PUBLIC USAGE on languages is the
-- one catalog baseline left alone), no grant to the four roles
-- on another database, no parameter ACL grant to PUBLIC or the
-- four roles, and no all-roles GUC row that could smuggle
-- search_path or session_replication_role into every session.
-- A provider extension may exist outside app only insofar as
-- none of its objects is granted that way; existence alone is
-- not rejected, a PUBLIC/role grant on it is. Temporary schemas
-- of other sessions are excluded; TEMP is revoked below.
-- Database privileges then name the database this session is
-- connected to, never a hardcoded name, so the file cannot
-- silently grant on the wrong database. Only PUBLIC's database
-- privileges and the four roles' schema-public privileges are
-- revoked below; unknown grantees already failed the preflight
-- above, so nothing here silently strips a third party. PUBLIC
-- loses CONNECT/TEMP/CREATE; only the three login roles keep
-- CONNECT, with no TEMP and no CREATE for any of them. The owner alone
-- gets CREATE on the database, without CONNECT, TEMP or grant
-- option: the owner is NOLOGIN and cannot connect directly,
-- but CREATE SCHEMA app (0001) and CREATE SCHEMA migration
-- (executor state, before 0001) run under SET ROLE
-- duetvault_owner with INHERIT FALSE, so the CREATE privilege
-- must belong to the owner itself, not to the migrator session
-- role. CREATE on the database is not enough to create an
-- extension (that needs superuser or database-owner rights,
-- which the owner never has: it is never datdba), and 0019
-- asserts this exact database ACL again and never revokes the
-- owner's CREATE. The three EXECUTE format calls are the only
-- dynamic SQL in this file.
DO $$
DECLARE
    owner_oid oid;
    migrator_oid oid;
    app_oid oid;
    worker_oid oid;
BEGIN
    SELECT oid INTO owner_oid FROM pg_roles
        WHERE rolname = 'duetvault_owner';
    SELECT oid INTO migrator_oid FROM pg_roles
        WHERE rolname = 'duetvault_migrator';
    SELECT oid INTO app_oid FROM pg_roles
        WHERE rolname = 'duetvault_app';
    SELECT oid INTO worker_oid FROM pg_roles
        WHERE rolname = 'duetvault_worker';
    IF current_database() IN ('template0', 'template1',
            'postgres')
        OR EXISTS (
            SELECT 1 FROM pg_database
            WHERE datname = current_database()
                AND datistemplate)
        OR current_setting('server_encoding') <> 'UTF8'
        OR EXISTS (
            SELECT 1 FROM pg_database AS d
            CROSS JOIN LATERAL aclexplode(
                coalesce(d.datacl, '{}'::aclitem[])) AS a
            WHERE d.datname = current_database()
                AND a.grantee NOT IN (0, d.datdba))
        OR NOT EXISTS (
            SELECT 1 FROM pg_namespace
            WHERE nspname = 'public'
                AND nspowner = (SELECT oid FROM pg_roles
                    WHERE rolname = 'pg_database_owner'))
        OR EXISTS (
            SELECT 1 FROM pg_namespace AS n
            CROSS JOIN LATERAL aclexplode(
                coalesce(n.nspacl, '{}'::aclitem[])) AS a
            WHERE n.nspname = 'public'
                AND a.grantee NOT IN (0, (SELECT oid
                    FROM pg_roles
                    WHERE rolname = 'pg_database_owner')))
        OR EXISTS (
            SELECT 1 FROM pg_namespace WHERE nspname = 'app')
        OR EXISTS (
            SELECT 1 FROM pg_namespace
            WHERE nspname = 'migration')
        OR EXISTS (SELECT 1 FROM pg_event_trigger)
        OR EXISTS (
            SELECT 1 FROM pg_subscription
            WHERE subdbid = (SELECT oid FROM pg_database
                WHERE datname = current_database()))
        OR EXISTS (
            SELECT 1 FROM pg_namespace AS n
            CROSS JOIN LATERAL aclexplode(
                coalesce(n.nspacl, '{}'::aclitem[])) AS a
            WHERE n.nspname NOT IN ('pg_catalog',
                    'information_schema', 'pg_toast', 'public')
                AND n.nspname NOT LIKE 'pg\_temp\_%'
                AND n.nspname NOT LIKE 'pg\_toast\_temp\_%'
                AND a.grantee IN (0, owner_oid, migrator_oid,
                    app_oid, worker_oid))
        OR EXISTS (
            SELECT 1 FROM pg_class AS c
            JOIN pg_namespace AS n ON n.oid = c.relnamespace
            CROSS JOIN LATERAL aclexplode(
                coalesce(c.relacl, '{}'::aclitem[])) AS a
            WHERE n.nspname NOT IN ('pg_catalog',
                    'information_schema', 'pg_toast')
                AND n.nspname NOT LIKE 'pg\_temp\_%'
                AND n.nspname NOT LIKE 'pg\_toast\_temp\_%'
                AND a.grantee IN (0, owner_oid, migrator_oid,
                    app_oid, worker_oid))
        OR EXISTS (
            SELECT 1 FROM pg_attribute AS at
            JOIN pg_class AS c ON c.oid = at.attrelid
            JOIN pg_namespace AS n ON n.oid = c.relnamespace
            CROSS JOIN LATERAL aclexplode(
                coalesce(at.attacl, '{}'::aclitem[])) AS a
            WHERE n.nspname NOT IN ('pg_catalog',
                    'information_schema', 'pg_toast')
                AND n.nspname NOT LIKE 'pg\_temp\_%'
                AND n.nspname NOT LIKE 'pg\_toast\_temp\_%'
                AND a.grantee IN (0, owner_oid, migrator_oid,
                    app_oid, worker_oid))
        OR EXISTS (
            SELECT 1 FROM pg_proc AS p
            JOIN pg_namespace AS n ON n.oid = p.pronamespace
            WHERE n.nspname NOT IN ('pg_catalog',
                    'information_schema', 'pg_toast')
                AND n.nspname NOT LIKE 'pg\_temp\_%'
                AND n.nspname NOT LIKE 'pg\_toast\_temp\_%'
                AND (p.proacl IS NULL
                    OR EXISTS (
                        SELECT 1 FROM aclexplode(p.proacl) AS a
                        WHERE a.grantee IN (0, owner_oid,
                            migrator_oid, app_oid,
                            worker_oid))))
        OR EXISTS (
            SELECT 1 FROM pg_type AS t
            JOIN pg_namespace AS n ON n.oid = t.typnamespace
            WHERE n.nspname NOT IN ('pg_catalog',
                    'information_schema', 'pg_toast')
                AND n.nspname NOT LIKE 'pg\_temp\_%'
                AND n.nspname NOT LIKE 'pg\_toast\_temp\_%'
                AND (t.typacl IS NULL
                    OR EXISTS (
                        SELECT 1 FROM aclexplode(t.typacl) AS a
                        WHERE a.grantee IN (0, owner_oid,
                            migrator_oid, app_oid,
                            worker_oid))))
        OR EXISTS (
            SELECT 1 FROM pg_foreign_data_wrapper AS w
            WHERE w.fdwowner IN (owner_oid, migrator_oid,
                    app_oid, worker_oid)
                OR EXISTS (
                    SELECT 1 FROM aclexplode(
                        coalesce(w.fdwacl,
                            '{}'::aclitem[])) AS a
                    WHERE a.grantee IN (0, owner_oid,
                        migrator_oid, app_oid, worker_oid)))
        OR EXISTS (
            SELECT 1 FROM pg_foreign_server AS s
            WHERE s.srvowner IN (owner_oid, migrator_oid,
                    app_oid, worker_oid)
                OR EXISTS (
                    SELECT 1 FROM aclexplode(
                        coalesce(s.srvacl,
                            '{}'::aclitem[])) AS a
                    WHERE a.grantee IN (0, owner_oid,
                        migrator_oid, app_oid, worker_oid)))
        OR EXISTS (
            SELECT 1 FROM pg_user_mappings
            WHERE umuser IN (0, owner_oid, migrator_oid,
                app_oid, worker_oid))
        OR EXISTS (
            SELECT 1 FROM pg_largeobject_metadata AS lo
            WHERE lo.lomowner IN (owner_oid, migrator_oid,
                    app_oid, worker_oid)
                OR EXISTS (
                    SELECT 1 FROM aclexplode(
                        coalesce(lo.lomacl,
                            '{}'::aclitem[])) AS a
                    WHERE a.grantee IN (0, owner_oid,
                        migrator_oid, app_oid, worker_oid)))
        OR EXISTS (
            SELECT 1 FROM pg_publication
            WHERE pubowner IN (owner_oid, migrator_oid,
                app_oid, worker_oid))
        OR EXISTS (
            SELECT 1 FROM pg_tablespace AS ts
            WHERE ts.spcowner IN (owner_oid, migrator_oid,
                    app_oid, worker_oid)
                OR EXISTS (
                    SELECT 1 FROM aclexplode(
                        coalesce(ts.spcacl,
                            '{}'::aclitem[])) AS a
                    WHERE a.grantee IN (0, owner_oid,
                        migrator_oid, app_oid, worker_oid)))
        OR EXISTS (
            SELECT 1 FROM pg_language AS l
            WHERE l.lanowner IN (owner_oid, migrator_oid,
                    app_oid, worker_oid)
                OR EXISTS (
                    SELECT 1 FROM aclexplode(
                        coalesce(l.lanacl,
                            '{}'::aclitem[])) AS a
                    WHERE a.grantee IN (owner_oid, migrator_oid,
                        app_oid, worker_oid)))
        OR EXISTS (
            SELECT 1 FROM pg_database AS d
            WHERE d.datname <> current_database()
                AND (d.datdba IN (owner_oid, migrator_oid,
                        app_oid, worker_oid)
                    OR EXISTS (
                        SELECT 1 FROM aclexplode(
                            coalesce(d.datacl,
                                '{}'::aclitem[])) AS a
                        WHERE a.grantee IN (owner_oid,
                            migrator_oid, app_oid,
                            worker_oid))))
        OR EXISTS (
            SELECT 1 FROM pg_parameter_acl AS pa
            CROSS JOIN LATERAL aclexplode(
                coalesce(pa.paracl, '{}'::aclitem[])) AS a
            WHERE a.grantee IN (0, owner_oid, migrator_oid,
                app_oid, worker_oid))
        OR EXISTS (
            SELECT 1 FROM pg_db_role_setting
            WHERE setrole = 0
                AND setdatabase IN (0, (SELECT oid
                    FROM pg_database
                    WHERE datname = current_database()))) THEN
        RAISE EXCEPTION 'duetvault bootstrap preflight failed';
    END IF;
    EXECUTE format(
        'REVOKE ALL ON DATABASE %I FROM PUBLIC',
        current_database());
    EXECUTE format(
        'GRANT CONNECT ON DATABASE %I TO duetvault_app, '
        'duetvault_worker, duetvault_migrator',
        current_database());
    EXECUTE format(
        'GRANT CREATE ON DATABASE %I TO duetvault_owner',
        current_database());
END
$$;

-- Nobody in this design uses schema public: no USAGE, no CREATE,
-- for PUBLIC or for any of the four roles, owner included.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM duetvault_owner,
    duetvault_migrator, duetvault_app, duetvault_worker;

-- Empty search_path by default for all four roles, owner
-- included, so a SET ROLE session cannot inherit a path that
-- shadows app objects: every object reference must be
-- schema-qualified.
ALTER ROLE duetvault_owner SET search_path = '';
ALTER ROLE duetvault_migrator SET search_path = '';
ALTER ROLE duetvault_app SET search_path = '';
ALTER ROLE duetvault_worker SET search_path = '';

COMMIT;
