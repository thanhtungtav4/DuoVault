#!/usr/bin/env bash
# Xem hoặc áp migration cho database của một stack Compose đang chạy.
#
#   infra/scripts/db-migrate.sh duetvault-dev         # chỉ xem (plan)
#   infra/scripts/db-migrate.sh duetvault-dev apply   # áp mọi file đang chờ
#   infra/scripts/db-migrate.sh duovault [apply]      # stack của bản compose gốc
#
# Lệnh một lần, chạy trên máy chứa stack; không service nào tự gọi.
# Chỉ tìm đúng container postgres đang healthy của project rồi giao cho
# backend/db/migration_executor.py. Không đọc .env, không cần mật khẩu.
set -euo pipefail

fail() {
  echo "db-migrate: $1" >&2
  exit "${2:-1}"
}

project="${1:-}"
command="${2:-plan}"
[[ $# -le 2 && "$project" =~ ^(duovault|duetvault-dev)$ && "$command" =~ ^(plan|apply)$ ]] ||
  fail "cách dùng: $0 duovault|duetvault-dev [plan|apply]" 2

# Như dev.sh: bỏ qua biến môi trường chọn daemon, chỉ nhận daemon local và
# ghim đúng endpoint vừa kiểm. Không in endpoint.
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_TLS
endpoint="$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null)" ||
  fail "không đọc được docker context đang chọn"
[[ "$endpoint" == unix:///* ]] || fail "docker context đang chọn không phải unix socket local"
# Khi checker gọi, không được chuyển sang daemon khác giữa hai bước.
[[ -z "${DUETVAULT_STACK_EXPECTED_ENDPOINT:-}" || "$endpoint" == "$DUETVAULT_STACK_EXPECTED_ENDPOINT" ]] ||
  fail "docker context đã đổi trong lượt checker"
export DOCKER_HOST="$endpoint"

# healthy loại server tạm của lần khởi tạo volume: nó cũng nghe trên socket.
container="$(docker ps -q --filter "label=com.docker.compose.project=$project" \
  --filter label=com.docker.compose.service=postgres --filter health=healthy)" ||
  fail "docker ps lỗi"
[[ "$container" =~ ^[0-9a-f]+$ ]] ||
  fail "cần đúng một container postgres healthy của project $project; xem 'docker ps'"

exec python3 "$(dirname "${BASH_SOURCE[0]}")/../../backend/db/migration_executor.py" \
  "$command" --container "$container" --database duovault
