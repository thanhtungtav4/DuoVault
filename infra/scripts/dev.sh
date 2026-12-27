#!/usr/bin/env bash
# Stack DEV cục bộ DuetVault (D9): toàn backend + Mailpit, chỉ dữ liệu giả,
# chỉ publish cổng trên 127.0.0.1 (xem infra/compose/docker-compose.dev.yml).
#
#   infra/scripts/dev.sh up          # sinh secret cục bộ nếu chưa có, build + chờ healthy
#   infra/scripts/dev.sh smoke       # health qua Caddy, ps healthy, psql SELECT 1, thư giả Mailpit
#   infra/scripts/dev.sh db-roles    # volume cũ thiếu role CSDL: tạo role, đặt mật khẩu app
#   infra/scripts/dev.sh seed tester@example.test # seed fake only, after migration
#   infra/scripts/dev.sh down        # dừng, giữ volume
#   infra/scripts/dev.sh clean --yes # down -v (xóa volume của project duetvault-dev)
#
# Secret: infra/compose/.env.dev (gitignore, chmod 600), sinh ngẫu nhiên tại
# máy này, không bao giờ in ra log. Không dùng giá trị mẫu trong .env.example.
# Mọi lệnh (kể cả down/clean) đều sinh .env.dev mới nếu thiếu; mật khẩu mới
# sẽ không khớp volume pgdata đã init bằng mật khẩu cũ (xem infra/README.md).
# Nâng cấp file canonical cũ: thêm đủ năm khóa dev nếu chưa có.
# Ngoại lệ khi thiếu role: .env.dev canonical từ trước khi tách
# role CSDL (chỉ thiếu DUETVAULT_APP_PASSWORD) được nối thêm đúng dòng đó,
# giữ nguyên mật khẩu admin đã init volume.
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
# Endpoint local là bắt buộc: trước mọi lệnh chạm daemon (kể cả trước khi
# sinh .env.dev), script đọc endpoint của docker context đang chọn và chỉ
# chấp nhận unix:///<path tuyệt đối> hoặc npipe:////./pipe/<name>; ssh/tcp
# (kể cả tcp://127.0.0.1)/https/fd đều bị từ chối — chuyển sang context
# local bằng `docker context use <context-local>` rồi chạy lại. Endpoint đã
# verify được ghim bằng -H vào mọi lệnh compose. Residual: unix socket có
# thể là socket forward (ssh -L/socat) hoặc symlink trỏ tới socket nơi
# khác — script chỉ thấy path, không phân biệt được daemon ở đầu kia thật
# sự local hay được forward từ xa; dev chỉ dữ liệu giả nên chấp nhận, và
# context local thật là trách nhiệm của người chạy. Build cũng bị ghim
# local: BUILDX_CONFIG bị unset ở mọi lệnh, riêng lệnh compose đặt tường
# minh BUILDX_BUILDER=default + COMPOSE_BAKE=false để builder từ xa đã
# chọn trong ~/.docker/buildx không nhận build context (xem COMPOSE_ENV_UNSET
# và compose()). Podman/podman-compose
# chưa được hỗ trợ và script không tự dò chúng. DUETVAULT_COMPOSE chỉ nhận
# đúng `docker compose`, `<path>/docker compose` hoặc một token duy nhất có
# basename docker-compose* (standalone; dạng này vẫn cần docker CLI trên
# PATH để verify endpoint); dạng khác bị từ chối mà không gọi gì.
set -euo pipefail
# xtrace (bash -x) in mọi lệnh kèm giá trị biến: tắt ngay từ đầu và không
# bật lại, để mật khẩu sinh/đọc trong script không lọt ra log.
case "$-" in *x*) set +x ;; esac

# Các lệnh đổi stack chia khóa với g0_stack_check.py. Khóa kernel tự nhả khi
# tiến trình chết, kể cả SIGKILL; caller đang giữ khóa truyền FD kế thừa.
if [[ "${1:-}" == up || "${1:-}" == down || "${1:-}" == clean || "${1:-}" == db-roles || "${1:-}" == seed ]]; then
  if [[ "${DUETVAULT_STACK_LOCK_INTERNAL:-}" == "1" ]]; then
    # Không tin riêng cờ nội bộ: FD phải thực sự giữ khóa của stack.
    python3 "$(dirname "${BASH_SOURCE[0]}")/g0_stack_lock.py" --verify-inherited
  else
    exec python3 "$(dirname "${BASH_SOURCE[0]}")/g0_stack_lock.py" --run \
      "$BASH" "${BASH_SOURCE[0]}" "$@"
  fi
fi

PROJECT="duetvault-dev"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(cd "$SCRIPT_DIR/../compose" && pwd)"
ENV_FILE="$COMPOSE_DIR/.env.dev"
ENV_EXAMPLE="$COMPOSE_DIR/.env.example"
DIGEST_KEYS=(DEV_DIGEST_KEY_EMAIL_LOOKUP DEV_DIGEST_KEY_OTP_CODE
  DEV_DIGEST_KEY_SESSION_TOKEN DEV_DIGEST_KEY_LOGIN_REQUEST DEV_DIGEST_KEY_RATE_LIMIT)


reject_env() {
  echo "dev.sh: .env.dev không đúng dạng canonical script sinh ($1); từ chối chạy, không gọi compose" >&2
  exit 1
}

# Giá trị lấy từ daemon/compose (tên context, tên project render ra, kết
# quả psql) chỉ được in ra log khi đúng dạng an toàn; ký tự điều khiển/
# escape trong đó có thể giả mạo log hoặc điều khiển terminal (log
# injection). Không đúng dạng thì in "(không rõ)" thay vì giá trị thật.
sanitize_for_log() {
  if [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]; then
    printf '%s' "$1"
  else
    printf '(không rõ)'
  fi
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
#   POSTGRES_PASSWORD=<64 ký tự hex thường>       (đúng 1 dòng, entropy đủ)
#   DUETVAULT_APP_PASSWORD=<64 ký tự hex thường>  (như trên, khác giá trị admin)
#   SITE_ADDRESS=:80                          (tùy chọn, tối đa 1 dòng)
#   RUST_LOG=info                             (tùy chọn, tối đa 1 dòng)
#   DEV_DIGEST_KEY_* = 1:<64 hex thường>        (đủ năm hoặc chưa nâng cấp)
#   LOGIN_ENABLED=true|false                   (tùy chọn, tối đa 1 dòng)
# Mọi dòng khác đều bị từ chối: byte NUL bất kỳ đâu trong file, khóa lạ,
# dòng trùng, tiền tố export, khoảng trắng đầu/cuối, quote, ${} expansion,
# CRLF, dòng trống/comment, thiếu newline cuối file, mật khẩu yếu/lặp chu kỳ
# ngắn/ít 4-gram phân biệt (vd aaaa…, 0123456789 lặp), giá trị mẫu
# .env.example (kể cả khi nhúng trong giá trị dài hơn). Không in giá trị.
# Đối số "legacy": cho phép (và đòi) thiếu DUETVAULT_APP_PASSWORD, chỉ dùng
# ngay trước khi ensure_env_file nối dòng đó.
validate_env_file() {
  set +x
  local expected_app_count=1
  [[ "${1:-}" != "legacy" ]] || expected_app_count=0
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

  local line value admin_value="" app_value=""
  local password_count=0 app_count=0 site_count=0 rust_count=0 login_count=0
  local digest_count=0 digest_names=" " digest_material=" " name material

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
        admin_value="$value"
        ;;
      DUETVAULT_APP_PASSWORD=*)
        app_count=$((app_count + 1))
        [[ $app_count -eq 1 ]] || reject_env "DUETVAULT_APP_PASSWORD trùng dòng"
        value="${line#DUETVAULT_APP_PASSWORD=}"
        [[ "$value" =~ ^[0-9a-f]{64}$ ]] ||
          reject_env "DUETVAULT_APP_PASSWORD không phải đúng 64 ký tự hex thường"
        password_entropy_ok "$value" ||
          reject_env "DUETVAULT_APP_PASSWORD entropy yếu"
        app_value="$value"
        ;;
      DEV_DIGEST_KEY_EMAIL_LOOKUP=*|DEV_DIGEST_KEY_OTP_CODE=*|DEV_DIGEST_KEY_SESSION_TOKEN=*|DEV_DIGEST_KEY_LOGIN_REQUEST=*|DEV_DIGEST_KEY_RATE_LIMIT=*)
        name="${line%%=*}"
        value="${line#*=}"
        [[ "$value" =~ ^1:[0-9a-f]{64}$ ]] || reject_env "khóa digest không đúng dạng dev version 1"
        material="${value#1:}"
        [[ "$digest_names" != *" $name "* ]] || reject_env "khóa digest trùng dòng"
        [[ "$digest_material" != *" $material "* ]] || reject_env "khóa digest trùng vật liệu"
        password_entropy_ok "$material" || reject_env "khóa digest entropy yếu"
        digest_names="$digest_names$name "
        digest_material="$digest_material$material "
        digest_count=$((digest_count + 1))
        ;;
      'LOGIN_ENABLED=true'|'LOGIN_ENABLED=false')
        login_count=$((login_count + 1))
        [[ $login_count -eq 1 ]] || reject_env "LOGIN_ENABLED trùng dòng"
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
  [[ $app_count -eq $expected_app_count ]] || reject_env "thiếu DUETVAULT_APP_PASSWORD"
  [[ "$admin_value" != "$app_value" ]] ||
    reject_env "DUETVAULT_APP_PASSWORD trùng POSTGRES_PASSWORD"
  [[ "$digest_material" != *" $admin_value "* && ( -z "$app_value" || "$digest_material" != *" $app_value "* ) ]] ||
    reject_env "khóa digest trùng mật khẩu CSDL"
  # Chỉ nâng cấp file cũ hoàn toàn chưa có khóa. Tập thiếu một phần
  # là cấu hình lỗi, không tự sinh thay khóa đã mất.
  if [[ "${2:-}" == "complete" ]]; then
    [[ $digest_count -eq ${#DIGEST_KEYS[@]} ]] || reject_env "thiếu khóa digest"
  else
    [[ $digest_count -eq 0 || $digest_count -eq ${#DIGEST_KEYS[@]} ]] || reject_env "thiếu một phần khóa digest"
  fi
  # Script luôn kết thúc file bằng newline; thiếu là dấu hiệu file bị sửa tay.
  [[ -z "$(tail -c 1 "$ENV_FILE")" ]] || reject_env "thiếu newline cuối file"
}

# In mật khẩu mới ra stdout; chỉ gọi trong command substitution.
generate_password() {
  set +x
  local password="" attempt
  for attempt in 1 2 3 4 5; do
    if command -v openssl >/dev/null 2>&1; then
      password="$(openssl rand -hex 32)"
    else
      password="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    fi
    if [[ "$password" =~ ^[0-9a-f]{64}$ ]] && password_entropy_ok "$password"; then
      printf '%s' "$password"
      return 0
    fi
  done
  echo "dev.sh: không sinh được mật khẩu ngẫu nhiên đủ mạnh" >&2
  return 1
}

ensure_env_file() {
  set +x
  if [[ -L "$ENV_FILE" ]]; then
    reject_env "là symlink"
  fi
  if [[ -e "$ENV_FILE" ]]; then
    [[ -f "$ENV_FILE" ]] || reject_env "không phải file thường"
    chmod 600 "$ENV_FILE"
    if ! grep -q '^DUETVAULT_APP_PASSWORD=' "$ENV_FILE"; then
      validate_env_file legacy
      local added_password
      added_password="$(generate_password)"
      printf 'DUETVAULT_APP_PASSWORD=%s\n' "$added_password" >>"$ENV_FILE"
      echo "dev.sh: đã thêm DUETVAULT_APP_PASSWORD vào $ENV_FILE (giá trị không in ra log)"
    fi
  else
    local admin_password app_password
    admin_password="$(generate_password)"
    app_password="$(generate_password)"
    # set -C (noclobber/O_EXCL): nếu file hoặc symlink xuất hiện giữa chừng
    # (race) thì ghi thất bại thay vì truncate/ghi xuyên qua symlink.
    if ! (
      umask 077
      set -C
      printf 'POSTGRES_PASSWORD=%s\nDUETVAULT_APP_PASSWORD=%s\nSITE_ADDRESS=:80\nRUST_LOG=info\n' \
        "$admin_password" "$app_password" >"$ENV_FILE"
    ) 2>/dev/null; then
      echo "dev.sh: không tạo được $ENV_FILE (đã tồn tại hoặc race); từ chối ghi đè" >&2
      exit 1
    fi
    chmod 600 "$ENV_FILE"
    echo "dev.sh: đã sinh $ENV_FILE (chmod 600, giá trị không in ra log)"
  fi

  validate_env_file
  if ! grep -q '^DEV_DIGEST_KEY_' "$ENV_FILE"; then
    local key new_keys="" material
    # Sinh cả bộ trước khi ghi, không log vật liệu. Nếu ghi đứt quãng,
    # lượt sau từ chối bộ khóa thiếu thay vì thay thế lặng lẽ.
    for key in "${DIGEST_KEYS[@]}"; do
      material="$(generate_password)"
      new_keys+="$key=1:$material"$'\n'
    done
    printf '%s' "$new_keys" >>"$ENV_FILE"
    echo "dev.sh: đã thêm khóa digest dev (giá trị không in ra log)"
  fi
  validate_env_file normal complete
}

# Biến môi trường bị loại khỏi mọi lần gọi compose (kể cả dò provider):
# - POSTGRES_PASSWORD/DUETVAULT_APP_PASSWORD/SITE_ADDRESS/RUST_LOG: Compose ưu tiên biến shell hơn
#   --env-file khi nội suy; unset để .env.dev (đã validate canonical) là
#   nguồn duy nhất, không qua mặt được kiểm tra từ chối giá trị mẫu.
# - DOCKER_HOST/DOCKER_CONTEXT/DOCKER_CONFIG: không nhận daemon/context từ
#   biến môi trường; endpoint lấy từ context đang chọn trong cấu hình máy,
#   verify là local rồi ghim bằng -H (verify_local_endpoint).
# - DOCKER_TLS_VERIFY/DOCKER_CERT_PATH/DOCKER_TLS: không để môi trường bật
#   TLS/đổi chứng chỉ client (kể cả khi DOCKER_HOST đã unset, các biến này
#   vẫn có thể đổi cách client chọn daemon mặc định).
# - COMPOSE_PROJECT_NAME/COMPOSE_FILE/COMPOSE_ENV_FILES/
#   COMPOSE_DISABLE_ENV_FILE/COMPOSE_PROFILES/COMPOSE_PATH_SEPARATOR:
#   không để môi trường đổi project, file compose, env-file, profile hay
#   cách tách danh sách file ngoài các cờ tường minh dưới.
# - BUILDX_BUILDER/BUILDX_CONFIG/BUILDKIT_HOST/COMPOSE_BAKE: không để môi
#   trường chuyển build sang builder/BuildKit từ xa. Unset ở đây áp cho cả
#   probe/inspect; riêng lệnh compose còn ghim tường minh
#   BUILDX_BUILDER=default + COMPOSE_BAKE=false (xem compose()) vì unset
#   thôi chưa đủ: bake mặc định bật ở compose mới và builder đã chọn lưu
#   trong ~/.docker/buildx (có thể là remote) vẫn nhận build context dù
#   -H đã ghim daemon local.
# - CONTAINER_HOST/CONTAINER_CONNECTION/PODMAN_COMPOSE_PROVIDER: biến chọn
#   daemon/provider của Podman; unset để không đường nào lặng lẽ trỏ sang
#   daemon khác (podman chưa được hỗ trợ, xem đầu file).
COMPOSE_ENV_UNSET=(
  env
  -u POSTGRES_PASSWORD -u DUETVAULT_APP_PASSWORD -u SITE_ADDRESS -u RUST_LOG
  -u LOGIN_ENABLED -u DEV_DIGEST_KEY_EMAIL_LOOKUP -u DEV_DIGEST_KEY_OTP_CODE
  -u DEV_DIGEST_KEY_SESSION_TOKEN -u DEV_DIGEST_KEY_LOGIN_REQUEST -u DEV_DIGEST_KEY_RATE_LIMIT
  -u DOCKER_HOST -u DOCKER_CONTEXT -u DOCKER_CONFIG
  -u DOCKER_TLS_VERIFY -u DOCKER_CERT_PATH -u DOCKER_TLS
  -u COMPOSE_PROJECT_NAME -u COMPOSE_FILE -u COMPOSE_ENV_FILES
  -u COMPOSE_DISABLE_ENV_FILE -u COMPOSE_PROFILES -u COMPOSE_PATH_SEPARATOR
  -u BUILDX_BUILDER -u BUILDX_CONFIG -u BUILDKIT_HOST -u COMPOSE_BAKE
  -u CONTAINER_HOST -u CONTAINER_CONNECTION -u PODMAN_COMPOSE_PROVIDER
)

# Phân loại provider compose. Chỉ hai dạng được hỗ trợ:
# - plugin: `docker compose` (tự dò bằng probe `docker compose version`,
#   lệnh chỉ hỏi client, không chạm daemon) hoặc DUETVAULT_COMPOSE đúng
#   `docker compose` / `<path>/docker compose`;
# - standalone: `docker-compose` trên PATH, hoặc DUETVAULT_COMPOSE là một
#   token duy nhất có basename docker-compose*.
# Mọi dạng khác (docker --context <remote> compose, wrapper, podman
# compose, podman-compose, standalone kèm đối số lạ...) bị từ chối ngay,
# không gọi bất cứ lệnh nào: nhận dạng tự do sẽ mở đường trỏ compose sang
# daemon/context khác ngoài endpoint local đã verify ở dưới. Podman chưa
# được hỗ trợ nên cũng không còn nhánh tự dò podman.
COMPOSE=()
COMPOSE_KIND=""
COMPOSE_BIN=""
detect_compose() {
  if [[ -n "${DUETVAULT_COMPOSE:-}" ]]; then
    local -a tokens=()
    read -r -a tokens <<<"$DUETVAULT_COMPOSE"
    local base=""
    if [[ ${#tokens[@]} -eq 2 && "${tokens[1]}" == "compose" ]]; then
      base="${tokens[0]##*/}"
      if [[ "$base" == "docker" ]]; then
        COMPOSE_KIND="plugin"
        COMPOSE_BIN="${tokens[0]}"
        return 0
      fi
    elif [[ ${#tokens[@]} -eq 1 ]]; then
      base="${tokens[0]##*/}"
      if [[ "$base" == docker-compose* ]]; then
        COMPOSE_KIND="standalone"
        COMPOSE_BIN="${tokens[0]}"
        return 0
      fi
    fi
    echo "dev.sh: DUETVAULT_COMPOSE không đúng dạng được phép (chỉ 'docker compose', '<path>/docker compose' hoặc một token basename docker-compose*); từ chối chạy, không gọi lệnh nào. Podman/podman-compose chưa được hỗ trợ." >&2
    exit 1
  elif "${COMPOSE_ENV_UNSET[@]}" docker compose version >/dev/null 2>&1; then
    COMPOSE_KIND="plugin"
    COMPOSE_BIN="docker"
  elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE_KIND="standalone"
    COMPOSE_BIN="docker-compose"
  else
    echo "dev.sh: không tìm thấy provider docker compose/docker-compose trên máy này (podman/podman-compose chưa được hỗ trợ)" >&2
    exit 1
  fi
}

# Verify endpoint của docker context đang chọn là local, rồi ghim endpoint
# đó bằng -H vào COMPOSE để mọi lệnh compose cùng chạm đúng daemon đã
# verify (context có thể bị đổi giữa chừng, -H thắng context). Chỉ chấp
# nhận unix:///<path tuyệt đối> (path được chứa khoảng trắng) hoặc
# npipe:////./pipe/<name>; ssh/tcp (kể cả tcp://127.0.0.1)/https/fd/rỗng/
# rác/inspect lỗi đều từ chối trước khi sinh .env.dev hay gọi compose.
# Thông báo chỉ nêu tên context + scheme, không in endpoint đầy đủ.
verify_local_endpoint() {
  local docker_cli=""
  if [[ "$COMPOSE_KIND" == "plugin" ]]; then
    docker_cli="$COMPOSE_BIN"
  elif command -v docker >/dev/null 2>&1; then
    # Standalone không tự đọc được context: cần docker CLI để verify.
    docker_cli="docker"
  else
    echo "dev.sh: provider docker-compose standalone cần docker CLI trên PATH để verify endpoint local của docker context; từ chối chạy" >&2
    exit 1
  fi

  local output=""
  if ! output="$("${COMPOSE_ENV_UNSET[@]}" "$docker_cli" context inspect --format '{{.Name}} {{.Endpoints.docker.Host}}' 2>/dev/null)"; then
    echo "dev.sh: không đọc được endpoint của docker context đang chọn (docker context inspect lỗi); từ chối chạy. Chuyển sang context local: docker context use <context-local>" >&2
    exit 1
  fi

  # Tên context không chứa khoảng trắng; phần còn lại là endpoint (path
  # unix có thể chứa khoảng trắng nên không tách thêm).
  local context_name="" endpoint=""
  if [[ "$output" == *" "* ]]; then
    context_name="${output%% *}"
    endpoint="${output#* }"
  else
    context_name="$output"
  fi
  # Chỉ in tên context khi nó đúng dạng an toàn; tên lạ/ký tự điều khiển
  # không được lọt ra log/terminal.
  local shown_name
  shown_name="$(sanitize_for_log "$context_name")"
  local scheme="(không có scheme)"
  if [[ "$endpoint" =~ ^([a-z][a-z0-9+.-]*):// ]]; then
    scheme="${BASH_REMATCH[1]}"
  fi

  # Regex để trong biến: dạng unix chứa khoảng trắng, viết thẳng trong
  # [[ =~ ]] sẽ bị shell tách từ.
  local unix_re='^unix:///[^[:cntrl:] ]([^[:cntrl:]]*[^[:cntrl:] ])?$'
  local npipe_re='^npipe:////\./pipe/[A-Za-z0-9][A-Za-z0-9._-]*$'
  local local_ok=0
  if [[ "$endpoint" =~ $unix_re ]]; then
    local_ok=1
  elif [[ "$endpoint" =~ $npipe_re ]]; then
    local_ok=1
  fi
  if [[ $local_ok -ne 1 ]]; then
    echo "dev.sh: endpoint của docker context '$shown_name' (scheme: $scheme) không phải local unix/npipe; từ chối chạy, không gọi compose. Chuyển sang context local: docker context use <context-local> rồi chạy lại" >&2
    exit 1
  fi

  # Checker đã kiểm kê một daemon cụ thể. Nếu context đổi từ đó, từ
  # chối thay vì thao tác trên daemon mới; biến nội bộ chỉ có thể từ chối,
  # không thể chọn endpoint khác với context đã kiểm ở trên.
  if [[ -n "${DUETVAULT_STACK_EXPECTED_ENDPOINT:-}" &&
        "$endpoint" != "$DUETVAULT_STACK_EXPECTED_ENDPOINT" ]]; then
    echo "dev.sh: docker context đã đổi trong lượt checker; từ chối chạy, không gọi compose" >&2
    exit 1
  fi

  if [[ "$COMPOSE_KIND" == "plugin" ]]; then
    COMPOSE=("$COMPOSE_BIN" -H "$endpoint" compose)
  else
    COMPOSE=("$COMPOSE_BIN" -H "$endpoint")
  fi
}

compose() {
  # --env-file áp cho interpolation của cả hai file (kể cả DATABASE_URL và
  # hai mật khẩu CSDL trong docker-compose.yml gốc); -p ghim project.
  # COMPOSE_ENV_UNSET bắt buộc: xem chú thích ở định nghĩa của nó.
  # Ghim build local tường minh, chỉ cho lệnh compose (probe/inspect
  # không build nên chỉ cần unset): COMPOSE_BAKE=false tắt đường bake —
  # đường duy nhất compose dùng buildx builder đã chọn (có thể là remote
  # trong ~/.docker/buildx) — buộc build qua BuildKit của daemon tại -H
  # đã verify local; BUILDX_BUILDER=default (builder tích hợp của daemon,
  # gắn với endpoint -H) là lớp dự phòng nếu compose tương lai bỏ qua
  # COMPOSE_BAKE. Đặt sau các -u của COMPOSE_ENV_UNSET nên giá trị độc từ
  # môi trường ngoài bị ghi đè, không thắng được. (`compose up --build`
  # không có cờ --builder nên env là cơ chế ghim duy nhất phủ cả up.)
  "${COMPOSE_ENV_UNSET[@]}" BUILDX_BUILDER=default COMPOSE_BAKE=false \
    "${COMPOSE[@]}" \
    --project-name "$PROJECT" \
    --project-directory "$COMPOSE_DIR" \
    --env-file "$ENV_FILE" \
    -f "$COMPOSE_DIR/docker-compose.yml" \
    -f "$COMPOSE_DIR/docker-compose.dev.yml" \
    "$@"
}

# Thứ tự bắt buộc: phân loại provider → verify/ghim endpoint local →
# sinh/validate .env.dev. Endpoint từ xa bị từ chối trước khi sinh secret
# và trước mọi lệnh compose chạm daemon.
prepare() {
  detect_compose
  verify_local_endpoint
  ensure_env_file
}

cmd_up() {
  prepare
  if ! compose up --build --wait; then
    echo "dev.sh: stack chưa lên. Nếu postgres unhealthy vì volume có từ trước khi tách role CSDL: chạy 'infra/scripts/dev.sh db-roles' (giữ nguyên dữ liệu) rồi up lại" >&2
    exit 1
  fi
  echo "dev.sh: stack $PROJECT đã lên; chạy 'infra/scripts/dev.sh smoke' để kiểm chứng"
}

# Volume có sẵn không chạy lại script khởi tạo của image: gọi cùng script đó
# bằng tay. up -d trước để container nhận mount và biến môi trường mới.
cmd_db_roles() {
  prepare
  compose up -d postgres
  compose exec -T postgres bash /docker-entrypoint-initdb.d/10-db-roles.sh --wait
}

# No production service/route; seed image is isolated to the dev DB network.
cmd_seed() {
  local email="${1:-}"
  local fake_email_re='^[A-Za-z0-9._+-]+@example[.]test$'
  if [[ ! "$email" =~ $fake_email_re || "${#email}" -gt 254 ]]; then
    echo "dev.sh: seed requires fake @example.test email" >&2
    exit 2
  fi
  prepare
  if ! grep -qx 'LOGIN_ENABLED=true' "$ENV_FILE"; then
    echo "dev.sh: seed requires LOGIN_ENABLED=true in canonical dev env" >&2
    exit 1
  fi
  compose -f "$COMPOSE_DIR/docker-compose.seed.yml" run --rm --build --no-deps \
    --env "DEV_SEED_EMAIL=$email" dev-seed
}

check_health_url() {
  local url="$1" expect_service="$2" body
  body="$(curl -fsS --max-time 10 "$url")"
  # Không bao giờ in raw $body: body từ mạng có thể chứa ký tự điều
  # khiển/escape hoặc newline giả mạo log (log injection), kể cả khi
  # phần status/service khớp. Validate trước, rồi chỉ in dạng canonical
  # tự dựng từ $expect_service (hằng nội bộ); body không khớp cũng chỉ
  # báo FAIL chung, không kèm nội dung body.
  if ! grep -q '"status":"ok"' <<<"$body" ||
    ! grep -q "\"service\":\"$expect_service\"" <<<"$body"; then
    echo "smoke: FAIL GET $url không trả status ok cho service $expect_service" >&2
    exit 1
  fi
  echo "smoke: GET $url -> {\"status\":\"ok\",\"service\":\"$expect_service\"}"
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

  # Kiểm tra login duetvault_app qua mạng, cùng đường và mật khẩu với
  # DATABASE_URL của app. Biến mật khẩu chỉ bung trong container. Smoke không áp migration;
  # đây KHÔNG phải bằng chứng migration đã chạy.
  local select_one
  select_one="$(compose exec -T postgres /duetvault/db-healthcheck.sh)"
  if [[ "$select_one" != "1" ]]; then
    echo "smoke: FAIL psql SELECT 1 trả về '$(sanitize_for_log "$select_one")'" >&2
    exit 1
  fi
  echo "smoke: psql SELECT 1 -> 1 (login duetvault_app; không kiểm tra migration)"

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
    echo "dev.sh: project render ra là '$(sanitize_for_log "$rendered_name")', không phải $PROJECT; từ chối clean" >&2
    exit 1
  fi
  compose down -v
  echo "dev.sh: đã clean volume của project $PROJECT"
}

case "${1:-}" in
  up) cmd_up ;;
  smoke) cmd_smoke ;;
  db-roles) cmd_db_roles ;;
  seed) [[ $# -eq 2 ]] || exit 2; cmd_seed "$2" ;;
  down) cmd_down ;;
  clean) cmd_clean "${2:-}" ;;
  *)
    echo "Cách dùng: $0 up|smoke|db-roles|seed tester@example.test|down|clean --yes" >&2
    exit 2
    ;;
esac
