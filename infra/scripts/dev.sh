#!/usr/bin/env bash
# Stack DEV cục bộ DuetVault (D9): toàn backend + Mailpit, chỉ dữ liệu giả,
# chỉ publish cổng trên 127.0.0.1 (xem infra/compose/docker-compose.dev.yml).
#
#   infra/scripts/dev.sh up          # sinh secret cục bộ nếu chưa có, build + chờ healthy
#   infra/scripts/dev.sh smoke       # health qua Caddy, ps healthy, psql SELECT 1, thư giả Mailpit
#   infra/scripts/dev.sh down        # dừng, giữ volume
#   infra/scripts/dev.sh clean --yes # down -v (xóa volume của project duetvault-dev)
#
# Secret: infra/compose/.env.dev (gitignore, chmod 600), sinh ngẫu nhiên tại
# máy này, không bao giờ in ra log. Không dùng giá trị mẫu trong .env.example.
# Mọi lệnh (kể cả down/clean) đều sinh .env.dev mới nếu thiếu; mật khẩu mới
# sẽ không khớp volume pgdata đã init bằng mật khẩu cũ (xem infra/README.md).
# .env.dev chỉ được tin sau validate canonical (validate_env_file): đúng các
# dòng script này sinh, không hơn. Parser của Compose rộng hơn nhiều (dòng
# trùng lấy dòng sau, export, khoảng trắng đầu, quote, ${} expansion, CRLF),
# nên bất kỳ lệch dạng nào cũng bị từ chối trước khi gọi compose — nếu không,
# giá trị script kiểm tra (dòng đầu) khác giá trị Compose thật dùng. Byte NUL
# cũng bị từ chối ở mức byte trước vòng đọc dòng: biến bash không chứa được
# NUL nên `read`/command substitution nuốt mất nó (vd mật khẩu 64 hex + NUL
# trông vẫn đúng dạng), trong khi Compose có thể hiểu khác.
# Engine đã đo: chỉ render tĩnh bằng binary docker-compose standalone
# (DUETVAULT_COMPOSE), chưa có daemon nào chạy stack thật (xem evidence).
# podman-compose chưa đo, không tuyên bố hỗ trợ; script chỉ thử nó khi
# không có provider nào khác.
set -euo pipefail
# xtrace (bash -x) in mọi lệnh kèm giá trị biến: tắt ngay từ đầu và không
# bật lại, để mật khẩu sinh/đọc trong script không lọt ra log.
case "$-" in *x*) set +x ;; esac

PROJECT="duetvault-dev"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(cd "$SCRIPT_DIR/../compose" && pwd)"
ENV_FILE="$COMPOSE_DIR/.env.dev"
ENV_EXAMPLE="$COMPOSE_DIR/.env.example"

reject_env() {
  echo "dev.sh: .env.dev không đúng dạng canonical script sinh ($1); từ chối chạy, không gọi compose" >&2
  exit 1
}

# Entropy tối thiểu cho mật khẩu 64 hex (dùng cả khi validate file có sẵn
# lẫn khi sinh mới, để mật khẩu sinh ra không tự bị validate từ chối):
# - ≥10 ký tự hex phân biệt (64 hex ngẫu nhiên thật có ~15);
# - không phải chuỗi lặp chu kỳ ngắn ≤16 (chặn 0123456789 lặp,
#   0123456789abcdef×4 dù đủ ký tự phân biệt);
# - ≥40/61 4-gram phân biệt (chặn kiểu 0×54+123456789a: chỉ ~11 4-gram;
#   ngẫu nhiên thật gần như luôn ~61 vì không gian 4-gram là 65536, nên
#   ngưỡng 40 không gây false-positive đáng kể).
# Không in giá trị.
password_entropy_ok() {
  set +x
  local value="$1" c distinct=0 period i repeats gram seen=" " gram_distinct=0
  for c in 0 1 2 3 4 5 6 7 8 9 a b c d e f; do
    [[ "$value" == *"$c"* ]] && distinct=$((distinct + 1))
  done
  [[ $distinct -ge 10 ]] || return 1
  for ((period = 1; period <= 16; period++)); do
    repeats=1
    for ((i = period; i < 64; i++)); do
      if [[ "${value:i:1}" != "${value:$((i % period)):1}" ]]; then
        repeats=0
        break
      fi
    done
    [[ $repeats -eq 0 ]] || return 1
  done
  for ((i = 0; i + 4 <= 64; i++)); do
    gram="${value:i:4}"
    case "$seen" in
      *" $gram "*) ;;
      *)
        seen="$seen$gram "
        gram_distinct=$((gram_distinct + 1))
        ;;
    esac
  done
  [[ $gram_distinct -ge 40 ]]
}

# Validate canonical .env.dev: chỉ chấp nhận đúng các dòng script này sinh:
#   POSTGRES_PASSWORD=<64 ký tự hex thường>   (đúng 1 dòng, entropy đủ)
#   SITE_ADDRESS=:80                          (tùy chọn, tối đa 1 dòng)
#   RUST_LOG=info                             (tùy chọn, tối đa 1 dòng)
# Mọi dòng khác đều bị từ chối: byte NUL bất kỳ đâu trong file, khóa lạ,
# dòng trùng, tiền tố export, khoảng trắng đầu/cuối, quote, ${} expansion,
# CRLF, dòng trống/comment, thiếu newline cuối file, mật khẩu yếu/lặp chu kỳ
# ngắn/ít 4-gram phân biệt (vd aaaa…, 0123456789 lặp), giá trị mẫu
# .env.example (kể cả khi nhúng trong giá trị dài hơn). Không in giá trị.
validate_env_file() {
  set +x
  if [[ -L "$ENV_FILE" ]]; then
    reject_env "là symlink"
  fi
  [[ -f "$ENV_FILE" ]] || reject_env "không phải file thường"

  # Từ chối mọi byte NUL TRƯỚC vòng đọc dòng: biến bash không chứa được NUL
  # nên `read` và command substitution (kiểm tra newline cuối file) đều nuốt
  # mất nó, file chứa NUL trông vẫn canonical với script trong khi Compose
  # có thể parse khác. So sánh ở mức byte: file bỏ NUL phải giống hệt file
  # gốc; lỗi đọc/so sánh cũng từ chối (fail closed).
  if ! tr -d '\0' <"$ENV_FILE" | cmp -s - "$ENV_FILE"; then
    reject_env "chứa byte NUL"
  fi

  local sample=""
  if [[ -f "$ENV_EXAMPLE" ]]; then
    sample="$(sed -n 's/^POSTGRES_PASSWORD=//p' "$ENV_EXAMPLE" | head -n 1)"
  fi

  local line value
  local password_count=0 site_count=0 rust_count=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      POSTGRES_PASSWORD=*)
        password_count=$((password_count + 1))
        [[ $password_count -eq 1 ]] || reject_env "POSTGRES_PASSWORD trùng dòng"
        value="${line#POSTGRES_PASSWORD=}"
        [[ "$value" =~ ^[0-9a-f]{64}$ ]] ||
          reject_env "POSTGRES_PASSWORD không phải đúng 64 ký tự hex thường"
        if [[ -n "$sample" && "$value" == *"$sample"* ]]; then
          reject_env "POSTGRES_PASSWORD chứa giá trị mẫu .env.example"
        fi
        password_entropy_ok "$value" ||
          reject_env "POSTGRES_PASSWORD entropy yếu"
        ;;
      'SITE_ADDRESS=:80')
        site_count=$((site_count + 1))
        [[ $site_count -eq 1 ]] || reject_env "SITE_ADDRESS trùng dòng"
        ;;
      'RUST_LOG=info')
        rust_count=$((rust_count + 1))
        [[ $rust_count -eq 1 ]] || reject_env "RUST_LOG trùng dòng"
        ;;
      *)
        reject_env "dòng lạ hoặc lệch dạng"
        ;;
    esac
  done <"$ENV_FILE"

  [[ $password_count -eq 1 ]] || reject_env "thiếu POSTGRES_PASSWORD"
  # Script luôn kết thúc file bằng newline; thiếu là dấu hiệu file bị sửa tay.
  [[ -z "$(tail -c 1 "$ENV_FILE")" ]] || reject_env "thiếu newline cuối file"
}

ensure_env_file() {
  set +x
  if [[ -L "$ENV_FILE" ]]; then
    reject_env "là symlink"
  fi
  if [[ -e "$ENV_FILE" ]]; then
    [[ -f "$ENV_FILE" ]] || reject_env "không phải file thường"
    chmod 600 "$ENV_FILE"
  else
    local password="" attempt
    for attempt in 1 2 3 4 5; do
      if command -v openssl >/dev/null 2>&1; then
        password="$(openssl rand -hex 32)"
      else
        password="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
      fi
      if [[ ! "$password" =~ ^[0-9a-f]{64}$ ]]; then
        password=""
        continue
      fi
      password_entropy_ok "$password" && break
      password=""
    done
    if [[ -z "$password" ]]; then
      echo "dev.sh: không sinh được mật khẩu ngẫu nhiên đủ mạnh" >&2
      exit 1
    fi
    # set -C (noclobber/O_EXCL): nếu file hoặc symlink xuất hiện giữa chừng
    # (race) thì ghi thất bại thay vì truncate/ghi xuyên qua symlink.
    if ! (
      umask 077
      set -C
      printf 'POSTGRES_PASSWORD=%s\nSITE_ADDRESS=:80\nRUST_LOG=info\n' "$password" >"$ENV_FILE"
    ) 2>/dev/null; then
      echo "dev.sh: không tạo được $ENV_FILE (đã tồn tại hoặc race); từ chối ghi đè" >&2
      exit 1
    fi
    chmod 600 "$ENV_FILE"
    echo "dev.sh: đã sinh $ENV_FILE (chmod 600, giá trị không in ra log)"
  fi

  validate_env_file
}

# Biến môi trường bị loại khỏi mọi lần gọi compose (kể cả dò provider):
# - POSTGRES_PASSWORD/SITE_ADDRESS/RUST_LOG: Compose ưu tiên biến shell hơn
#   --env-file khi nội suy; unset để .env.dev (đã validate canonical) là
#   nguồn duy nhất, không qua mặt được kiểm tra từ chối giá trị mẫu.
# - DOCKER_HOST/DOCKER_CONTEXT/DOCKER_CONFIG: ghim daemon/context mặc định
#   của máy này, không nhận daemon từ xa qua biến môi trường.
# - DOCKER_TLS_VERIFY/DOCKER_CERT_PATH/DOCKER_TLS: không để môi trường bật
#   TLS/đổi chứng chỉ client (kể cả khi DOCKER_HOST đã unset, các biến này
#   vẫn có thể đổi cách client chọn daemon mặc định).
# - COMPOSE_PROJECT_NAME/COMPOSE_FILE/COMPOSE_ENV_FILES/
#   COMPOSE_DISABLE_ENV_FILE/COMPOSE_PROFILES/COMPOSE_PATH_SEPARATOR:
#   không để môi trường đổi project, file compose, env-file, profile hay
#   cách tách danh sách file ngoài các cờ tường minh dưới.
COMPOSE_ENV_UNSET=(
  env
  -u POSTGRES_PASSWORD -u SITE_ADDRESS -u RUST_LOG
  -u DOCKER_HOST -u DOCKER_CONTEXT -u DOCKER_CONFIG
  -u DOCKER_TLS_VERIFY -u DOCKER_CERT_PATH -u DOCKER_TLS
  -u COMPOSE_PROJECT_NAME -u COMPOSE_FILE -u COMPOSE_ENV_FILES
  -u COMPOSE_DISABLE_ENV_FILE -u COMPOSE_PROFILES -u COMPOSE_PATH_SEPARATOR
)

# Chọn lệnh compose một lần; mảng để hỗ trợ lệnh nhiều từ như "docker compose".
# Nhánh "podman compose" là fallback chưa đo (xem đầu file).
COMPOSE=()
detect_compose() {
  if [[ -n "${DUETVAULT_COMPOSE:-}" ]]; then
    # shellcheck disable=SC2206
    COMPOSE=($DUETVAULT_COMPOSE)
  elif "${COMPOSE_ENV_UNSET[@]}" docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
  elif "${COMPOSE_ENV_UNSET[@]}" podman compose version >/dev/null 2>&1; then
    COMPOSE=(podman compose)
  elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE=(docker-compose)
  else
    echo "dev.sh: không tìm thấy provider docker-compose trên máy này" >&2
    exit 1
  fi
}

compose() {
  # --env-file áp cho interpolation của cả hai file (kể cả DATABASE_URL và
  # POSTGRES_PASSWORD trong docker-compose.yml gốc); -p ghim project.
  # COMPOSE_ENV_UNSET bắt buộc: xem chú thích ở định nghĩa của nó.
  "${COMPOSE_ENV_UNSET[@]}" "${COMPOSE[@]}" \
    --project-name "$PROJECT" \
    --project-directory "$COMPOSE_DIR" \
    --env-file "$ENV_FILE" \
    -f "$COMPOSE_DIR/docker-compose.yml" \
    -f "$COMPOSE_DIR/docker-compose.dev.yml" \
    "$@"
}

# Mọi lệnh đều cần .env.dev đã validate + provider compose đã chọn.
prepare() {
  ensure_env_file
  detect_compose
}

cmd_up() {
  prepare
  compose up --build --wait
  echo "dev.sh: stack $PROJECT đã lên; chạy 'infra/scripts/dev.sh smoke' để kiểm chứng"
}

check_health_url() {
  local url="$1" expect_service="$2" body
  body="$(curl -fsS --max-time 10 "$url")"
  echo "smoke: GET $url -> $body"
  grep -q '"status":"ok"' <<<"$body"
  grep -q "\"service\":\"$expect_service\"" <<<"$body"
}

cmd_smoke() {
  prepare

  check_health_url "http://127.0.0.1:18080/v1/health" "app"
  check_health_url "http://127.0.0.1:18080/proxy/v1/health" "proxy"
  check_health_url "http://127.0.0.1:18080/relay/v1/health" "relay"
  # token-broker không có cổng host: kiểm chứng qua trạng thái healthy trong ps.

  echo "smoke: trạng thái service (mọi service phải running + healthy):"
  compose ps
  compose ps --format json | python3 -c '
import json, sys
raw = sys.stdin.read().strip()
rows = []
if raw:
    try:
        parsed = json.loads(raw)
        rows = parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError:
        rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
expected = {"postgres", "app", "token-broker", "proxy", "relay", "caddy", "mailpit"}
seen = {}
for row in rows:
    seen[row.get("Service", "")] = (str(row.get("State", "")).lower(),
                                     str(row.get("Health", "")).lower())
missing = expected - seen.keys()
bad = {s: v for s, v in seen.items() if s in expected and v != ("running", "healthy")}
if missing or bad:
    print(f"smoke: FAIL ps missing={sorted(missing)} not-healthy={bad}", file=sys.stderr)
    sys.exit(1)
print("smoke: ps OK - " + ", ".join(f"{s}=running/healthy" for s in sorted(expected)))
'

  # Kiểm tra kết nối DB trong container. App chưa nối DB và chưa có migration;
  # đây KHÔNG phải bằng chứng migration đã chạy.
  local select_one
  select_one="$(compose exec -T postgres psql -U duovault -d duovault -tAc 'SELECT 1')"
  if [[ "$select_one" != "1" ]]; then
    echo "smoke: FAIL psql SELECT 1 trả về '$select_one'" >&2
    exit 1
  fi
  echo "smoke: psql SELECT 1 -> 1 (kiểm tra kết nối DB; app chưa nối DB, chưa có migration)"

  # Thư giả qua SMTP localhost của Mailpit, đọc lại qua API localhost.
  # App chưa gửi mail: đây chỉ chứng minh hộp thư giả nhận/đọc được.
  python3 - <<'PY'
import json
import smtplib
import time
import urllib.request
import uuid
from email.message import EmailMessage

token = uuid.uuid4().hex
subject = f"duetvault-dev-smoke-{token}"
msg = EmailMessage()
msg["From"] = "smoke@duetvault.local"
msg["To"] = "dev@duetvault.local"
msg["Subject"] = subject
msg.set_content("Thu gia smoke DuetVault dev. Khong chua du lieu that.")
with smtplib.SMTP("127.0.0.1", 11025, timeout=10) as smtp:
    smtp.send_message(msg)
print(f"smoke: đã gửi thư giả SMTP 127.0.0.1:11025 subject={subject}")

deadline = time.time() + 15
while time.time() < deadline:
    with urllib.request.urlopen("http://127.0.0.1:18025/api/v1/messages?limit=50", timeout=10) as resp:
        payload = json.load(resp)
    subjects = [m.get("Subject", "") for m in payload.get("messages", [])]
    if subject in subjects:
        print("smoke: đọc lại thư giả qua API Mailpit 127.0.0.1:18025 OK")
        break
    time.sleep(1)
else:
    raise SystemExit("smoke: FAIL không thấy thư giả trong Mailpit sau 15s")
PY

  echo "smoke: PASS (health app/proxy/relay, ps healthy gồm token-broker, DB SELECT 1, Mailpit SMTP/API)"
}

cmd_down() {
  prepare
  compose down
}

cmd_clean() {
  if [[ "${1:-}" != "--yes" ]]; then
    echo "dev.sh: clean xóa volume của project $PROJECT; chạy lại với cờ tường minh: clean --yes" >&2
    exit 1
  fi
  prepare
  # Xác nhận project render ra đúng duetvault-dev trước khi down -v.
  # Chỉ đọc trường name trong bộ nhớ; không in cấu hình (chứa secret đã nội suy).
  local rendered_name
  rendered_name="$(compose config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin).get("name",""))')"
  if [[ "$rendered_name" != "$PROJECT" ]]; then
    echo "dev.sh: project render ra là '$rendered_name', không phải $PROJECT; từ chối clean" >&2
    exit 1
  fi
  compose down -v
  echo "dev.sh: đã clean volume của project $PROJECT"
}

case "${1:-}" in
  up) cmd_up ;;
  smoke) cmd_smoke ;;
  down) cmd_down ;;
  clean) cmd_clean "${2:-}" ;;
  *)
    echo "Cách dùng: $0 up|smoke|down|clean --yes" >&2
    exit 2
    ;;
esac
