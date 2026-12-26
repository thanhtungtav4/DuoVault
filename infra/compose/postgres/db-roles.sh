#!/usr/bin/env bash
# Tạo bốn role CSDL (bootstrap 0000) và đặt mật khẩu cho login của app.
# Chạy TRONG container postgres, bằng tài khoản admin POSTGRES_USER:
# - volume mới: entrypoint của image tự gọi đúng một lần lúc khởi tạo;
# - volume cũ hoặc xoay mật khẩu app: gọi tay (infra/README.md, mục
#   "Role CSDL và phân mạng"), kèm --wait để chờ server sẵn sàng.
#
# Không xóa gì, không áp migration nào. Bootstrap chỉ chạy khi chưa có role
# nào; đủ bốn role chỉ xoay mật khẩu sau khi kiểm bootstrap/ACL đúng DB;
# có một phần là drift và
# dừng để admin đối soát tay. duetvault_migrator và duetvault_worker cố ý
# không có mật khẩu nên không đăng nhập được qua mạng (scram).
#
# Thân nằm trong subshell: entrypoint `source` file này nếu mất bit thực
# thi, và tùy chọn shell/exit ở đây không được ảnh hưởng entrypoint.
main() (
  set +x
  set -euo pipefail

  local bootstrap="${DUETVAULT_BOOTSTRAP_SQL:-/duetvault/0000_roles.sql}"
  local app_password="${DUETVAULT_APP_PASSWORD:-}"
  local -a sql=(psql -X -q -w -v ON_ERROR_STOP=1
    -U "$POSTGRES_USER" -d "$POSTGRES_DB")

  fail() {
    echo "db-roles: $1" >&2
    exit 1
  }

  # Mật khẩu nằm trong DATABASE_URL nên chỉ nhận ký tự không cần
  # percent-encode. Không in giá trị.
  [[ "$app_password" =~ ^[A-Za-z0-9_-]{32,}$ ]] ||
    fail "DUETVAULT_APP_PASSWORD thiếu hoặc không phải ≥32 ký tự [A-Za-z0-9_-]"
  [[ "$app_password" != "${POSTGRES_PASSWORD:-}" ]] ||
    fail "DUETVAULT_APP_PASSWORD phải khác POSTGRES_PASSWORD"

  if [[ "${1:-}" == "--wait" ]]; then
    # Server tạm lúc khởi tạo volume không nghe TCP, nên lệnh gọi tay
    # không chen vào giữa lần khởi tạo đó.
    local attempt ready=0
    for ((attempt = 0; attempt < 60; attempt++)); do
      if pg_isready -q -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"; then
        ready=1
        break
      fi
      sleep 1
    done
    [[ $ready -eq 1 ]] || fail "PostgreSQL chưa sẵn sàng sau 60 giây"
  fi

  local roles
  roles="$("${sql[@]}" -At -c "SELECT count(*) FROM pg_roles WHERE rolname IN
    ('duetvault_owner', 'duetvault_migrator', 'duetvault_app', 'duetvault_worker')")"
  case "$roles" in
    0)
      echo "db-roles: chưa có role, chạy bootstrap 0000"
      "${sql[@]}" -f "$bootstrap"
      ;;
    4) echo "db-roles: đủ bốn role, kiểm target database trước khi xoay mật khẩu" ;;
    *) fail "có một phần role duetvault_* ($roles/4); admin phải đối soát tay" ;;
  esac

  # \getenv: mật khẩu không nằm trong argv. Tắt log câu lệnh của session
  # này để ALTER ROLE không ghi mật khẩu vào log server, kể cả khi lỗi.
  "${sql[@]}" <<'SQL'
\getenv app_password DUETVAULT_APP_PASSWORD
SET log_statement = 'none';
SET log_min_duration_statement = -1;
SET log_min_error_statement = 'panic';
BEGIN;
SET LOCAL search_path = '';
DO $$
DECLARE
    owner_oid oid := 'duetvault_owner'::regrole;
    migrator_oid oid := 'duetvault_migrator'::regrole;
    app_oid oid := 'duetvault_app'::regrole;
    worker_oid oid := 'duetvault_worker'::regrole;
    public_owner_oid oid := 'pg_database_owner'::regrole;
    design_roles oid[] := ARRAY[owner_oid, migrator_oid, app_oid, worker_oid];
    db_oid oid;
    db_owner oid;
    schema_row record;
    state_oid oid;
    grants_applied boolean := false;
    expected_entries integer;
BEGIN
    -- Role existence is cluster-global, not a bootstrap marker for this DB.
    -- Only read catalog/state before ALTER ROLE; never repair/regrant drift.
    SELECT oid, datdba INTO STRICT db_oid, db_owner
        FROM pg_catalog.pg_database WHERE datname = current_database();
    IF current_database() IN ('template0', 'template1', 'postgres')
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_database
            WHERE oid = db_oid AND datistemplate)
        OR current_setting('server_encoding') <> 'UTF8'
        OR current_setting('session_replication_role') <> 'origin'
        OR db_owner = ANY(design_roles)
        OR (SELECT count(*) FROM pg_catalog.pg_roles
            WHERE oid = ANY(design_roles)) <> 4
        OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_roles WHERE oid = ANY(design_roles)
                AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication
                    OR rolbypassrls OR rolinherit OR rolconnlimit <> -1
                    OR rolvaliduntil IS NOT NULL
                    OR rolcanlogin = (oid = owner_oid)))
        OR (SELECT count(*) FROM pg_catalog.pg_auth_members
            WHERE roleid = ANY(design_roles) OR member = ANY(design_roles)) <> 1
        OR NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_auth_members
            WHERE roleid = owner_oid AND member = migrator_oid
                AND NOT admin_option AND NOT inherit_option AND set_option
                AND NOT (grantor = ANY(design_roles)))
        OR (SELECT count(*) FROM pg_catalog.pg_db_role_setting
            WHERE setrole = ANY(design_roles) AND setdatabase = 0
                AND setconfig = ARRAY['search_path=' || pg_catalog.quote_ident('')]) <> 4
        OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_db_role_setting
            WHERE (setrole = ANY(design_roles) AND setdatabase <> 0)
                OR (setrole = 0 AND setdatabase IN (0, db_oid)))
        OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_parameter_acl AS p
            CROSS JOIN LATERAL pg_catalog.aclexplode(p.paracl) AS a
            WHERE a.grantee = 0 OR a.grantee = ANY(design_roles))
    THEN
        RAISE EXCEPTION 'duetvault bootstrap role/settings mismatch';
    END IF;

    -- Same database ACL contract as 0019: exactly four design-role entries
    -- (owner CREATE, the three login roles CONNECT), no PUBLIC/unknown,
    -- no grant option. Do not touch another DB with these existing roles.
    IF EXISTS (
            SELECT 1 FROM pg_catalog.pg_database AS d
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))) AS a
            WHERE d.oid = db_oid AND (
                (a.grantee <> db_owner AND NOT (a.grantee = ANY(design_roles)))
                OR (a.grantee = ANY(design_roles)
                    AND (a.grantor <> db_owner OR a.is_grantable
                        OR a.privilege_type <> CASE WHEN a.grantee = owner_oid
                            THEN 'CREATE' ELSE 'CONNECT' END))))
        OR (SELECT count(*) <> 4 OR count(DISTINCT a.grantee) <> 4
            FROM pg_catalog.pg_database AS d
            CROSS JOIN LATERAL pg_catalog.aclexplode(d.datacl) AS a
            WHERE d.oid = db_oid AND a.grantee = ANY(design_roles))
        OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_database AS d
            WHERE d.oid <> db_oid AND (d.datdba = ANY(design_roles)
                OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(d.datacl) AS a
                    WHERE a.grantee = ANY(design_roles))))
    THEN
        RAISE EXCEPTION 'duetvault bootstrap database ACL mismatch';
    END IF;

    -- The stock public schema is closed after bootstrap. Other schemas
    -- outside the migration/application pair cannot grant to design roles
    -- or PUBLIC; only the owner may own those two controlled schemas.
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace
            WHERE nspname = 'public' AND nspowner = public_owner_oid)
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_namespace
            WHERE nspname = 'public' AND nspacl IS NULL)
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_namespace AS n
            CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) AS a
            WHERE n.nspname = 'public' AND (a.grantee <> public_owner_oid
                OR a.grantor <> public_owner_oid OR a.is_grantable
                OR a.privilege_type NOT IN ('USAGE', 'CREATE')))
        OR (SELECT count(*) <> 2 OR count(DISTINCT a.privilege_type) <> 2
            FROM pg_catalog.pg_namespace AS n
            CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) AS a
            WHERE n.nspname = 'public')
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_namespace AS n
            WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
                AND n.nspname NOT IN ('app', 'migration', 'public')
                AND (n.nspowner = ANY(design_roles) OR EXISTS (
                    SELECT 1 FROM pg_catalog.aclexplode(
                        COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) AS a
                    WHERE a.grantee = 0 OR a.grantee = ANY(design_roles))))
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_namespace
            WHERE nspname IN ('app', 'migration') AND nspowner <> owner_oid)
    THEN
        RAISE EXCEPTION 'duetvault bootstrap schema ACL mismatch';
    END IF;

    -- A fresh bootstrapped DB has neither schema. Once the executor
    -- starts, the migration table is created atomically with its schema.
    -- Before 0019 app has owner-only ACL, afterwards app+worker USAGE.
    -- Verify shape/owner before reading the ledger; do not repair/assume it.
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'migration') THEN
        SELECT c.oid INTO state_oid
            FROM pg_catalog.pg_class AS c
            JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
            WHERE n.nspname = 'migration' AND c.relname = 'applied_migrations'
                AND c.relkind = 'r' AND c.relowner = owner_oid;
        IF state_oid IS NULL THEN
            RAISE EXCEPTION 'duetvault bootstrap schema state mismatch';
        END IF;
        SELECT EXISTS (SELECT 1 FROM migration.applied_migrations
            WHERE version = 19 AND name = '0019_grants.sql') INTO grants_applied;
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'app')
            IS DISTINCT FROM EXISTS (SELECT 1 FROM migration.applied_migrations
                WHERE version = 1 AND name = '0001_foundation.sql') THEN
            RAISE EXCEPTION 'duetvault bootstrap schema state mismatch';
        END IF;
    ELSIF EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'app') THEN
        RAISE EXCEPTION 'duetvault bootstrap schema state mismatch';
    END IF;
    IF grants_applied AND NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'app') THEN
        RAISE EXCEPTION 'duetvault bootstrap schema state mismatch';
    END IF;

    FOR schema_row IN SELECT nspname, nspowner, nspacl
        FROM pg_catalog.pg_namespace WHERE nspname IN ('app', 'migration')
    LOOP
        expected_entries := CASE WHEN schema_row.nspname = 'app' AND grants_applied
            THEN 4 ELSE 2 END;
        IF EXISTS (
            SELECT 1 FROM pg_catalog.aclexplode(COALESCE(schema_row.nspacl,
                pg_catalog.acldefault('n', schema_row.nspowner))) AS a
            WHERE a.grantor <> owner_oid OR a.is_grantable
                OR NOT ((a.grantee = owner_oid AND a.privilege_type IN ('USAGE','CREATE'))
                    OR (expected_entries = 4 AND a.grantee IN (app_oid,worker_oid)
                        AND a.privilege_type = 'USAGE')))
            OR (SELECT count(*) <> expected_entries
                    OR count(DISTINCT (a.grantee, a.privilege_type)) <> expected_entries
                FROM pg_catalog.aclexplode(COALESCE(schema_row.nspacl,
                    pg_catalog.acldefault('n', schema_row.nspowner))) AS a)
        THEN
            RAISE EXCEPTION 'duetvault bootstrap schema ACL mismatch';
        END IF;
    END LOOP;
END
$$;
ALTER ROLE duetvault_app PASSWORD :'app_password';
COMMIT;
SQL
  echo "db-roles: xong"
)

main "$@"
