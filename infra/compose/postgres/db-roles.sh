#!/usr/bin/env bash
# Tạo bốn role CSDL (bootstrap 0000) và đặt mật khẩu cho login của app.
# Chạy TRONG container postgres, bằng tài khoản admin POSTGRES_USER:
# - volume mới: entrypoint của image tự gọi đúng một lần lúc khởi tạo;
# - volume cũ hoặc xoay mật khẩu app: gọi tay (infra/README.md, mục
#   "Role CSDL và phân mạng"), kèm --wait để chờ server sẵn sàng.
#
# Không xóa gì, không áp migration nào. Bootstrap chỉ chạy khi chưa có role
# nào; đủ bốn role thì chỉ đặt lại mật khẩu app; có một phần là drift và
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
    4) echo "db-roles: đủ bốn role, chỉ đặt lại mật khẩu duetvault_app" ;;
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
DO $$
BEGIN
    IF NOT EXISTS (
            SELECT 1 FROM pg_roles
            WHERE rolname = 'duetvault_app' AND rolcanlogin
                AND NOT (rolsuper OR rolcreatedb OR rolcreaterole
                    OR rolreplication OR rolbypassrls OR rolinherit))
        OR EXISTS (
            SELECT 1 FROM pg_auth_members
            WHERE member = 'duetvault_app'::regrole) THEN
        RAISE EXCEPTION 'duetvault_app is not a least-privilege login';
    END IF;
END
$$;
ALTER ROLE duetvault_app PASSWORD :'app_password';
COMMIT;
SQL
  echo "db-roles: xong"
)

main "$@"
