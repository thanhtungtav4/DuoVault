# Bằng chứng Docker dev cục bộ (D9) — 20/12/2026

> Báo cáo bằng chứng cho phần "Docker Compose dev cục bộ" thuộc tiêu chí D9
> ([cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 2,
> [gates.md](gates.md) G0). Tài liệu này **không** tick ô G0, không ký G0,
> không kết luận S11/ADR-0003/ADR-0004. Ô G0 vẫn mở vì migration và CI xanh
> chưa đạt, và stack container chưa chạy thật được trên máy đo (blocker ở
> mục 3). Chỉ dữ liệu giả; không dịch vụ thật, không TLS/DNS/tên miền thật.
>
> Bổ sung 24/12/2026 (mức báo cáo): parent báo Dot chạy Docker Compose trên
> Mac PASS — xem mục 10 ở cuối. Lịch sử mục 3/6 giữ nguyên; báo cáo này
> chưa kèm chi tiết trong repo, chưa đóng D9/ô G0.
>
> Bổ sung 25/12/2026: đã có lượt chạy thật trên Mac và GitHub Actions kèm
> mốc code, lệnh và kết quả, xem mục 11. Ô G0 đã tick cùng ngày theo quyết
> định của Smith; G0 chưa ký.

- Nền: `main` tại `eea5deb`, cây làm việc sạch trước khi bắt đầu; phần này
  không commit/push (Lead nghiệm thu sau).
- Máy đo: VM Ubuntu 24.04 x86_64, systemd PID 1, cgroup v2, không có
  Docker/Podman cài sẵn, `apt` không dùng được (archive qua proxy trả 403).

## 1. Đã xây dựng

| Hạng mục | Nội dung |
|---|---|
| `infra/compose/docker-compose.dev.yml` | Override dev: project `duetvault-dev`, `restart: "no"`, Caddy chỉ `127.0.0.1:18080:80` bằng `!override` (bỏ 80/443 gốc), `SITE_ADDRESS=:80`, `ports: !reset []` cho postgres/app/token-broker/proxy/relay, healthcheck cho 4 backend + Caddy + Mailpit. |
| Mailpit | `axllent/mailpit:v1.35.1` (ghim chính xác, kiểm chứng tồn tại trên Docker Hub 20/12/2026). UI/API `127.0.0.1:18025:8025`, SMTP `127.0.0.1:11025:1025` (quyết định ở mục 5). Không khai `networks` nên mailpit ở mạng `default` riêng của project, tách khỏi mạng `internal` của 6 service còn lại: không gọi được token-broker/postgres và ngược lại (render ở 4.3). Khi app gửi mail thật sẽ tạo mạng riêng chỉ app+mailpit. Không đặt `MP_UI_AUTH`: chấp nhận dev localhost-only (mục 5.1). Healthcheck compose gọi `/mailpit readyz`, nhưng đường dẫn `/mailpit` trong image **chưa chạy trong container** (blocker mục 3); bằng chứng hiện có chỉ là binary trích từ image chạy trên host (4.2), cần xác nhận khi stack chạy thật. App chưa gửi mail; không tuyên bố OTP-mail chạy. |
| Ghim image bản gốc | `postgres:17` → `postgres:17.12`, `caddy:2` → `caddy:2.11.9` (cả hai kiểm chứng tồn tại trên Docker Hub). Ngoài hai dòng này không sửa `docker-compose.yml` gốc. |
| Secret dev | `dev.sh` sinh `infra/compose/.env.dev` ngẫu nhiên đúng 64 hex, `chmod 600`, không in ra log (kể cả `bash -x`: script tắt xtrace ngay từ đầu), sinh bằng `set -C` (O_EXCL) nên không truncate/ghi xuyên symlink khi race. Trước mọi lệnh compose, validate canonical: chỉ đúng các dòng script sinh — `POSTGRES_PASSWORD=` + đúng 64 hex thường, đúng 1 dòng, entropy đủ (≥10 ký tự hex phân biệt, không lặp chu kỳ ngắn ≤16, ≥40/61 4-gram phân biệt; chặn `aaaa…`, `0123456789` lặp, `0123456789abcdef`×4, `0`×54+`123456789a`); `SITE_ADDRESS=:80`/`RUST_LOG=info` tùy chọn, tối đa 1 dòng mỗi khóa. Byte NUL bất kỳ đâu trong file bị từ chối ở mức byte (`tr -d '\0'` so `cmp -s` với file gốc) **trước** vòng đọc dòng, vì biến bash không chứa được NUL nên `read`/command substitution nuốt mất nó và file chứa NUL trông vẫn canonical với script. Dòng trùng (kể cả dòng 2 là giá trị mẫu), `export`, khoảng trắng đầu/cuối, quote, `${}` expansion, CRLF, khóa lạ, dòng trống/comment, thiếu newline cuối, giá trị mẫu `.env.example` (kể cả nhúng trong giá trị dài hơn) và symlink đều bị từ chối trước khi gọi compose — đóng parser differential giữa script (trước đây chỉ đọc dòng đầu) và Compose. Chỉ sau validate đó `.env.dev` mới là nguồn duy nhất. `.gitignore`: thêm `.env.*` + `!.env.example` (đã kiểm tra `.env.dev` bị ignore, `.env.example` vẫn track được). Mọi lệnh compose truyền `--env-file .env.dev` + `-p duetvault-dev` và unset khỏi môi trường shell `POSTGRES_PASSWORD`/`SITE_ADDRESS`/`RUST_LOG` (biến shell thắng `--env-file` khi nội suy; finding Reviewer, bằng chứng 4.1/4.3), `DOCKER_HOST`/`DOCKER_CONTEXT`/`DOCKER_CONFIG` (ghim daemon/context mặc định của máy, không nhận daemon từ xa qua biến môi trường), `DOCKER_TLS_VERIFY`/`DOCKER_CERT_PATH`/`DOCKER_TLS` (không để môi trường bật TLS/đổi chứng chỉ client) và `COMPOSE_PROJECT_NAME`/`COMPOSE_FILE`/`COMPOSE_ENV_FILES`/`COMPOSE_DISABLE_ENV_FILE`/`COMPOSE_PROFILES`/`COMPOSE_PATH_SEPARATOR`. Mọi lệnh kể cả `down`/`clean` sinh `.env.dev` mới nếu thiếu; mật khẩu mới không khớp volume `pgdata` đã init bằng mật khẩu cũ (khôi phục file cũ hoặc `clean --yes` rồi `up` lại). |
| Healthcheck backend | `duovault-runtime` thêm `--healthcheck`: `GET http://127.0.0.1:<cổng BIND_ADDR>/v1/health` (không đặt `BIND_ADDR` → 8080; đặt sai định dạng → thoát 1 ngay, không fallback 8080), thoát 0 khi HTTP 200, 1 khi còn lại, đọc vòng tới hết dòng trạng thái (`\r\n`) hoặc giới hạn 1024 byte để không false-negative khi TCP chia segment, tổng timeout kết nối+ghi+đọc 2s (dưới timeout healthcheck compose 3s), không in phản hồi. Cả 4 binary (app/token-broker/proxy/relay) nhận arg này trước khi chạy server. Compose dev dùng `CMD ["/usr/local/bin/service", "--healthcheck"]`, interval 5s/timeout 3s/retries 12/start_period 10s. token-broker không mở cổng host kể cả localhost — giới hạn: không publish ≠ không tới được, container cùng mạng `internal` gọi được nó và từ host có thể tới qua IP bridge của container tùy cấu hình Docker; chấp nhận ở dev dữ liệu giả (mục 5.1). |
| `infra/scripts/dev.sh` | `up` (sinh secret nếu chưa có → `up --build --wait`), `smoke` (health app/proxy/relay qua Caddy; `ps` mọi service running+healthy gồm token-broker; `psql SELECT 1` trong container — chỉ kiểm tra kết nối DB, app chưa nối DB, không phải migration; gửi 1 thư giả SMTP vào Mailpit và đọc lại qua API), `down`, `clean --yes` (`down -v` chỉ khi cờ tường minh và project render ra đúng `duetvault-dev`). Không in secret. Provider docker-compose mới đo render tĩnh bằng binary standalone, chưa daemon nào chạy stack; podman-compose chưa đo, không tuyên bố hỗ trợ. |
| `infra/README.md` | Hướng dẫn dev cục bộ + phân biệt với compose gốc cho VPS/staging. |

## 2. Version và digest image

Kiểm chứng qua Docker Hub API và kéo thật bằng Podman (mục 3). Digest
"index" là digest multi-arch trên Hub; digest "amd64" là manifest linux/amd64
Podman đã kéo về máy đo.

| Image | Digest index (Hub) | Digest amd64 đã kéo |
|---|---|---|
| `postgres:17.12` | `sha256:1b1eb5b6a5814539681da4115da7c68dba070af277f94e0a771b05d3b2ff4b3a` | `sha256:6114b760ee2297b648beb51c25a7beb32c5096e4a7c20d9f74191a58f6206934` |
| `caddy:2.11.9` | `sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7` | `sha256:fc9cbc100585871d18d4e451cca7021785c90a7006087427ae5ceb3e4efe6424` |
| `axllent/mailpit:v1.35.1` | `sha256:1f1a10999bb1ff72519f4d2693b1e08d878dd90f3beeb6abb5ecf1889f960721` | `sha256:c77114b22db59fa1ce39612a85f000fd078fc518d8f75283310b7b08a54ade77` |

Công cụ tải ngoài repo (vào `/tmp/duetvault-tools`, không commit):

- Podman static `v6.2.1` (mgoltzsche/podman-static), tarball
  `sha256:e95435d3ad37be41ec00a6b10ea5063563c9f8b485da47fbb1cbc21eb102464f`.
  Chữ ký `.asc` **chưa kiểm chứng được**: khóa ký
  `6E8EF2F5B1F26FF78431E3D1364FA5A62B410BA4` không có sẵn và keyserver bị
  chặn (`gpg: keyserver receive failed: Operation not permitted`).
- Docker Compose standalone `v5.8.1`, `sha256:cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359`
  khớp file `.sha256` của bản phát hành. Chỉ dùng để render/validate cấu
  hình tĩnh (không cần daemon); không chạy `dockerd`, chưa daemon nào
  chạy stack thật — mọi tuyên bố về provider dừng ở mức render standalone.

## 3. Thử engine trên máy đo: blocker đo được

Stack container **chưa chạy thật được** trên VM này. Các lượt thử chính
(lệnh rút gọn, lỗi nguyên văn phần quyết định):

| Lượt thử | Kết quả |
|---|---|
| `podman info` (cấu hình trỏ về `/tmp`, storage overlay, cgroupfs) | OK: `overlay linux 6.2.1 rootless=false`. |
| `podman pull` busybox/postgres/caddy/mailpit qua proxy | OK sau 1 lần timeout TLS thoáng qua (`TLS handshake timeout`, thử lại thành công). Digest ở mục 2. |
| `podman run busybox` rootful, fuse-overlayfs mặc định của bundle | FAIL exit 127: `fuse: device /dev/fuse not found. Kernel module not loaded?` và `netavark: setns: IO error: Operation not permitted (os error 1)`. |
| `podman run --network=none busybox` overlay native rootful | FAIL exit 126: `crun: join keyctl ...: Operation not permitted: OCI permission denied`. Runtime `runc`: `join container mntns: setns: operation not permitted`. `--privileged` vẫn lỗi keyctl như trên. |
| Chạy trong user namespace (`unshare -Urm`) + wrapper crun `--no-new-keyring` + bind `/proc`, `/dev/pts`, `/sys` | Container đơn `--network=none` chạy được (`hello-bindall`, exit 0). Đây là hack đo lường, **không** đưa vào cấu hình giao. Mount `proc`/`devpts` mới bị sandbox chặn (`Operation not permitted`/`Invalid argument`) nên phải bind của host. |
| Container có mạng/publish cổng trong điều kiện hack trên | FAIL exit 126: `netavark: setns: IO error: Operation not permitted (os error 1)`. Compose stack cần mạng bridge + DNS nội bộ + publish localhost nên không chạy được tại đây. |
| Build image backend bằng Buildah | Chưa thử tới vì container mạng đã chặn; `Dockerfile` gốc dùng `--mount=type=cache` (BuildKit) có thể không tương thích Buildah — cần đo trên máy có Docker/BuildKit. Không sửa Dockerfile gốc chỉ vì Podman. |
| Postgres binary từ image chạy trên host | `postgres (PostgreSQL) 17.12` chạy được qua loader của image, nhưng `initdb` bị chặn ánh xạ UID (Postgres từ chối uid 0; userns không map được đồng thời root-cho-mount và uid 1000 vì không có subuid). Chưa smoke DB. |

Kết luận: blocker là quyền namespace/`setns`/`keyctl`/mount của sandbox VM,
không phải cấu hình compose. Cần một máy có Docker Engine/Desktop (hoặc
Podman rootless đầy đủ: `/dev/fuse`, subuid/subgid, netavark/nftables) để
chạy `clean --yes → up → smoke → restart kiểm tra volume → down` và ghi
bằng chứng thật.

## 4. Kiểm chứng đã đạt (không phải bằng chứng D9 đầy đủ)

### 4.1 Render compose tĩnh (Docker Compose v5.8.1, env giả ở `/tmp`)

`config --format json` với `-p duetvault-dev --env-file <env giả>` và hai
file compose: exit 0, `name: duetvault-dev`, mọi service `restart: "no"`,
cổng publish duy nhất là `127.0.0.1:18080→80` (caddy),
`127.0.0.1:18025→8025` và `127.0.0.1:11025→1025` (mailpit); app,
token-broker, proxy, relay, postgres không publish cổng nào; **không có
cổng publish trên `0.0.0.0`**; `SITE_ADDRESS=:80`; healthcheck backend đúng
`["CMD", "/usr/local/bin/service", "--healthcheck"]`. Interpolation
`POSTGRES_PASSWORD`/`DATABASE_URL` lấy từ env-file dev **khi gọi qua
`compose()` đã unset biến shell**; không unset thì biến shell thắng
`--env-file` (đo được ở đoạn dưới). Kiểm tra bằng so sánh boolean trong bộ
nhớ, không in giá trị.

Render lại sau khi sửa finding shell-precedence (Compose standalone
v5.8.1 ở `/tmp/duetvault-tools`, env giả ở `/tmp` và đã xóa sau khi đo;
shell export `POSTGRES_PASSWORD` bằng giá trị mẫu `.env.example`,
`SITE_ADDRESS` là một host lạ, `RUST_LOG=trace`; env giả có mật khẩu khác
mẫu, `SITE_ADDRESS=:80`, `RUST_LOG=debug`):

- Với `env -u POSTGRES_PASSWORD -u SITE_ADDRESS -u RUST_LOG` đúng như
  `compose()` trong `dev.sh`: mật khẩu postgres render ra bằng giá trị
  env giả (True), bằng giá trị mẫu shell (False); `DATABASE_URL` chứa giá
  trị env giả, không chứa giá trị mẫu; `RUST_LOG=debug` (env-file, không
  phải `trace` của shell); `SITE_ADDRESS=:80`. Cổng publish vẫn chỉ
  `127.0.0.1:18080/18025/11025`, không `0.0.0.0`, project
  `duetvault-dev`, mọi `restart: "no"`.
- Negative control bỏ `env -u` (hành vi trước sửa): mật khẩu render ra
  bằng giá trị mẫu shell (True) và `RUST_LOG=trace` — chứng minh bypass
  cũ có thật và `env -u` là thứ đóng nó.

### 4.2 Smoke tương đương không container (nhãn rõ: không phải D9)

- 4 binary backend chạy trên `127.0.0.1:18101–18104`: `GET /v1/health` trả
  `{"status":"ok","service":"<app|token-broker|proxy|relay>","version":"0.1.0"}`;
  `--healthcheck` thoát 0 khi server sống, 1 khi đã tắt (cả 4 binary).
  Đo lại sau sửa finding bằng binary app build mới, server ở cổng 8080:
  `BIND_ADDR=0.0.0.0:8080 --healthcheck` thoát 0, `BIND_ADDR` sai định
  dạng thoát 1 ngay dù server 8080 đang sống (không fallback), server tắt
  thoát 1.
- Caddy `v2.11.9` (binary trích từ image đã kéo): `caddy validate` trên
  `infra/compose/Caddyfile` với `SITE_ADDRESS=:80` → `Valid configuration`.
  Chạy Caddy thật trên host với Caddyfile tạm trỏ upstream `127.0.0.1`
  (cùng cấu trúc route): `GET 127.0.0.1:18080/v1/health` → app,
  `/proxy/v1/health` → proxy, `/relay/v1/health` → relay, đều
  `status:"ok"`; admin `/config/` OK (tương đương healthcheck Caddy).
  Image Caddy có `wget` (kiểm tra trong layer) nên healthcheck compose khả thi.
- Mailpit `v1.35.1` (binary trích từ image đã kéo) chạy trên host đúng cổng
  compose: binary trên host chạy `readyz` exit 0 — đây **chưa** phải bằng
  chứng đường dẫn `/mailpit` trong image chạy được trong container; gửi thư giả
  SMTP `127.0.0.1:11025` và đọc lại qua API `127.0.0.1:18025/api/v1/messages`
  thành công bằng đúng đoạn python trong `dev.sh smoke`.
- `dev.sh`: `bash -n` OK; `clean` không `--yes` bị từ chối (exit 1); `up`/`down` sinh
  `.env.dev` `chmod 600`, mật khẩu đúng 64 hex, khác giá trị mẫu, không hiện
  trong `git status`; `.env.dev` chứa giá trị mẫu bị từ chối (exit 1).
  File `.env.dev` sinh trong lúc đo đã xóa sau khi kiểm chứng.
- Rust: `cargo fmt --all -- --check` OK; `cargo clippy --workspace
  --all-targets --locked -- -D warnings` OK; `cargo test --workspace
  --locked` xanh **1918 passed, 0 failed** (gồm 6 test healthcheck trong
  `duovault-runtime`: nhận arg, HTTP 200, HTTP 500, cổng đóng, dòng trạng
  thái chia segment, `BIND_ADDR` sai bị từ chối không fallback). Đo lại sau sửa finding mục 4.3: fmt/clippy vẫn OK, test vẫn 1918 passed.

Chưa smoke được: stack compose thật (mục 3), `ps` healthy trong container,
`psql SELECT 1` trong container, volume sống qua restart, build image
backend trong container.

### 4.3 Sửa finding Security Bug Hunter (BLOCK) — test âm + render lại

Copy tree `infra/scripts` + `infra/compose` sang `/tmp` kèm fake compose
(ghi lại việc được gọi + biến môi trường nhận được), chạy `dev.sh down`,
xóa sau khi đo; không in secret (chỉ boolean/exit code). **32/32 đạt:**

- Validate canonical `.env.dev` (mọi trường hợp xấu: exit 1, fake compose
  **không** được gọi): dòng 2 trùng `POSTGRES_PASSWORD` bằng giá trị mẫu,
  `export POSTGRES_PASSWORD=<mẫu>` (sau dòng hợp lệ và đứng một mình),
  `${X}`×9, `a`×32, `a`×64 và `ab`×16 (entropy yếu), mẫu+40`a`, mẫu nguyên
  vẹn, khoảng trắng đầu, quote, CRLF, khoảng trắng cuối,
  `SITE_ADDRESS` lạ, `RUST_LOG=trace`, trùng `SITE_ADDRESS`, dòng trống,
  comment, khóa lạ, thiếu newline cuối, hex hoa, 63/65 hex, file rỗng,
  thiếu mật khẩu. File hợp lệ (3 dòng canonical, và chỉ dòng mật khẩu)
  qua được và gọi compose.
- Symlink `.env.dev` (trỏ tới file hợp lệ, và dangling): bị từ chối,
  compose không được gọi, file đích không bị sửa/tạo. Sinh file mới dùng
  `set -C` (O_EXCL) + `umask 077`.
- `bash -x dev.sh down` cả khi sinh mới lẫn file đã có: exit 0, mật khẩu
  sinh ra (64 hex, 16 ký tự phân biệt ở lượt đo) không xuất hiện trong
  stdout/stderr; file `chmod 600`.
- Ghim daemon/môi trường: export sentinel cho cả 11 biến
  (`POSTGRES_PASSWORD`, `SITE_ADDRESS`, `RUST_LOG`, `DOCKER_HOST`,
  `DOCKER_CONTEXT`, `DOCKER_CONFIG`, `COMPOSE_PROJECT_NAME`,
  `COMPOSE_FILE`, `COMPOSE_ENV_FILES`, `COMPOSE_DISABLE_ENV_FILE`,
  `COMPOSE_PROFILES`) — fake compose nhận **không biến nào** trong số đó,
  vẫn nhận `--project-name duetvault-dev` tường minh.

Render lại bằng Docker Compose standalone v5.8.1 ở `/tmp/duetvault-tools`
(env giả ở `/tmp`, xóa sau khi đo; shell export mật khẩu mẫu,
`SITE_ADDRESS` lạ, `RUST_LOG=trace`, `DOCKER_HOST` từ xa,
`COMPOSE_PROJECT_NAME`/`COMPOSE_PROFILES` lạ; gọi qua đúng danh sách
`env -u` của `compose()`):

- `name: duetvault-dev`, mọi `restart: "no"`, cổng publish duy nhất
  `127.0.0.1:18080→80` (caddy), `127.0.0.1:18025→8025` +
  `127.0.0.1:11025→1025` (mailpit); không cổng nào trên `0.0.0.0`.
- Mạng: mailpit chỉ `default`; postgres/app/token-broker/proxy/relay/caddy
  chỉ `internal` — mailpit không cùng mạng với token-broker/postgres.
- Shell-precedence vẫn đóng: mật khẩu postgres render ra bằng env-file
  (True), bằng giá trị mẫu shell (False); `DATABASE_URL` khớp mật khẩu
  env-file; `RUST_LOG=info`, `SITE_ADDRESS=:80`. Negative control bỏ
  `env -u`: mật khẩu render ra bằng giá trị mẫu shell và `RUST_LOG=trace`
  — bypass cũ có thật, unset là thứ đóng nó.

Recheck Security (cùng ngày, sau lượt 32/32 ở trên): tuyên bố canonical ở
trên **chưa** gồm byte NUL và entropy dạng lặp chu kỳ — biến bash nuốt NUL
khi `read`/command substitution nên `POSTGRES_PASSWORD=<64 hex>`+NUL,
`RUST_LOG=info`+NUL và file canonical+NUL cuối không newline trước đây qua
được validate, còn `0123456789` lặp / `0123456789abcdef`×4 /
`0`×54+`123456789a` đủ ≥10 ký tự phân biệt nên qua được kiểm tra entropy
cũ. Đã sửa: từ chối mọi byte NUL ở mức byte trước vòng đọc dòng, thêm kiểm
tra chu kỳ lặp ≤16 + ≥40/61 4-gram phân biệt (dùng chung cho validate và
sinh mật khẩu mới), unset thêm `DOCKER_TLS_VERIFY`/`DOCKER_CERT_PATH`/
`DOCKER_TLS`/`COMPOSE_PATH_SEPARATOR` (tổng 15 biến). Đo lại bằng copy tree
`infra/scripts` + `infra/compose` sang `/tmp` kèm fake compose, dữ liệu giả,
xóa sau khi đo, không in secret: **45/45 kiểm tra đạt** (32 ca âm `.env.dev`
gồm 3 ca NUL bắt buộc trên + 1 biến thể NUL thay newline cuối và 3 ca
entropy trên — mọi ca exit 1, fake compose không được gọi, lý do từ chối
đúng NUL/entropy; 2 symlink; 2 file hợp lệ qua được; sentinel cả 15 biến
unset không lọt sang fake compose; sinh mới dưới `bash -x` không lộ mật
khẩu, `chmod 600`). Entropy false-positive: hàm kiểm tra trích nguyên văn
từ `dev.sh` chạy trên 2000 mật khẩu ngẫu nhiên thật (`secrets.token_hex`)
qua **2000/2000**, số 4-gram phân biệt thấp nhất 59/61 (ngưỡng 40) nên
không cần nới ngưỡng. Render lại standalone v5.8.1 với env giả hợp lệ và
shell export giá trị mẫu/`RUST_LOG=trace`/biến TLS/project lạ, unset đúng
danh sách 15 biến trích từ `dev.sh`: exit 0, `name: duetvault-dev`,
**`pw_len=64`**, mật khẩu render bằng env-file (True), bằng giá trị mẫu
shell (False), `DATABASE_URL` chứa mật khẩu env-file, `RUST_LOG=info`,
`SITE_ADDRESS=:80`, cổng publish duy nhất `127.0.0.1:18080/18025/11025`,
không `0.0.0.0`, mọi `restart: "no"`; negative control bỏ unset vẫn cho
mật khẩu mẫu shell + `RUST_LOG=trace`. `bash -n` OK; cargo fmt/clippy OK,
`cargo test --workspace --locked` **1918 passed, 0 failed**.

## 5. Quyết định trong phần này

1. **SMTP Mailpit bind `127.0.0.1:11025`** thay cho "chỉ mạng internal":
   image Mailpit không có shell để exec gửi thư từ trong, container app
   distroless cũng không có shell/python, nên smoke cần đường gửi từ host.
   Bind chỉ localhost, không interface nào khác; ghi rõ trong compose dev.
2. **Ghim version chính xác** postgres/caddy/mailpit theo tag đã kiểm chứng
   tồn tại (mục 2), không dùng tag trôi/`latest`.
3. **Healthcheck tự gọi qua binary** thay vì thêm curl/wget vào image
   distroless; cổng lấy từ `BIND_ADDR` (trong container là 8080 như thiết
   kế), host luôn `127.0.0.1`.
4. Không thêm Redis, không migration giả, không nghiệp vụ mới ngoài health,
   không hardcode RP ID/cookie domain, không sửa `gates.md`/ADR/tệp quyết
   định CTO.

### 5.1 Chấp nhận dev-only (chỉ dữ liệu giả, localhost) + điều kiện nâng cấp

| Hạng mục | Chấp nhận ở dev | Điều kiện trước staging/prod/CI |
|---|---|---|
| Image ghim tag chính xác, chưa ghim digest | Tag đã kiểm chứng tồn tại (mục 2); digest đã ghi để đối chiếu | Ghim `image@sha256:…` (digest index) trong compose/CI trước staging; CI kiểm tra digest không trôi |
| Chưa hardening `cap_drop: [ALL]` / `read_only` / `no-new-privileges` | Container dev dữ liệu giả, không publish ngoài localhost (trừ Caddy/Mailpit localhost) | Bật hardening cho mọi service trước staging, kèm smoke thật chứng minh không vỡ (postgres/caddy cần ghi volume/tmp) |
| App nhận `DATABASE_URL` dù chưa nối DB | Mật khẩu chỉ là secret dev sinh tại máy; app chưa đọc biến này | Khi app nối DB: secret qua cơ chế secret của môi trường đích, không env-file plaintext; rà lại service nào thật sự cần `DATABASE_URL` |
| Mailpit không `MP_UI_AUTH` | UI/API + SMTP chỉ bind `127.0.0.1`, hộp thư giả, tách mạng `default` riêng; thêm auth kéo theo quản lý thêm một secret dev | Nếu Mailpit còn tồn tại ngoài dev cục bộ: bắt buộc auth hoặc không publish UI; staging dùng dịch vụ mail thật/sandbox có kiểm soát |
| token-broker không publish nhưng tới được qua mạng `internal`/IP bridge | Mọi container trong stack đều là code của dự án, dữ liệu giả | Trước staging: phân đoạn mạng theo cặp gọi thật (app/proxy → token-broker), không để mọi service chung một mạng phẳng |
| Egress: mạng `default`/`internal` đều là bridge thường | `internal` chỉ là **tên** mạng: compose gốc khai `networks: internal:` không có `internal: true`, mailpit ở `default`, render tĩnh không có `driver`/`internal` cho cả hai mạng — cả hai đều bridge thường có NAT egress, nên mailpit và mọi service đều có thể gọi ra Internet/LAN (nếu host cho phép), dù cổng publish chỉ `127.0.0.1` và mailpit tách khỏi token-broker/postgres về gọi lẫn nhau. Dev dữ liệu giả nên chấp nhận; **không** tuyên bố cách ly egress | Khi có máy Docker đo thật: cân nhắc `internal: true` cho mạng `internal` (và đánh giá mạng riêng của mailpit/app+mailpit sau này), đo lại `up`/`smoke`/healthcheck/DNS nội bộ và xác nhận service nào thật sự cần egress; trước staging phải chốt chính sách egress tường minh thay vì dựa vào tên mạng |

## 6. Đối chiếu tiêu chí D9

| Tiêu chí D9 | Trạng thái |
|---|---|
| Compose cục bộ toàn backend (PostgreSQL, app, token-broker, proxy, relay, reverse proxy) + dữ liệu giả | Cấu hình xong, render tĩnh đạt (4.1); **chưa chạy thật** trên máy đo (mục 3). |
| Dựng sạch từ đầu (`clean → up --build --wait`) | **Chưa đạt** — cần máy có Docker/Podman đầy đủ. |
| Health check xanh | Healthcheck đã cài và smoke tương đương đạt (4.2); **chưa đạt** trong container. |
| Migration chạy | **Chưa đạt** — app chưa nối DB, chưa có migration; không tạo migration giả. |
| API tối thiểu gọi được | `/v1/health` qua Caddy đạt ở smoke tương đương; **chưa đạt** trong stack container. |
| CI xanh | **Chưa đạt** — phần này không commit/push nên chưa có CI chạy trên thay đổi này. |

Ô monorepo/CI/Docker ở G0 trong [gates.md](gates.md) **vẫn mở**; không tick
khi chưa có bằng chứng chạy thật + migration + CI xanh.

## 7. Nguồn Laravel Rust đóng băng: còn thiếu

Theo [spikes/s11-laravel-rust.md](../spikes/s11-laravel-rust.md): chưa có
nguồn Laravel Rust ở local (không crate `laravel`/`reverb` trong registry
cache, không vendor, phiên bản chính xác chưa ghim/ghi nhận). Còn thiếu để
thử framework thật: crate/phiên bản/checksum Laravel Rust (hoặc repo +
tag/SHA), `Cargo.lock` + features + dependency đi kèm, snapshot
changelog/advisory/issue kèm ngày chụp, digest image PostgreSQL/Reverb,
cách giả lập mail, phạm vi WebAuthn/P-256, toolchain/OS chạy thử, cùng
timebox + danh sách kiểm thử âm B-S4 được duyệt. Quyết định: **chờ nguồn
đóng băng**, không đổi trạng thái ADR-0003/ADR-0004 (cả hai vẫn **Đề xuất**,
chốt/xác nhận ở G1 sau S11). Phần Docker dev này không kết luận gì về
Laravel Rust; app hiện vẫn là khung Axum qua `duovault-runtime`.

## 8. Domain và passkey RP ID

- Dev/staging: `duetvault.nttung.dev` (D11; `api.`/`app.` dưới đó khi có
  staging thật). Dev cục bộ trong phần này không dùng tên miền nào.
- Production dự kiến: `duetvault.com` do Smith mua sau (chi tiền thuộc
  Smith; tình trạng trống của tên miền **chưa kiểm chứng** trong phần này).
- Passkey RP ID phải chốt đúng host production trước khi có credential
  thật để tránh di trú credential; không hardcode RP ID/cookie domain trong
  code/compose dev. Cookie/RP ID/sender tách theo môi trường theo D11.

## 9. Việc còn lại để đóng D9

1. Đã có báo cáo mức parent (mục 10): Dot chạy Docker Compose trên Mac
   PASS 24/12/2026. Còn thiếu để nâng thành bằng chứng trong repo: mốc
   code, provider, lệnh đã chạy và output của lượt chạy đó, kèm
   cross-review. Chưa có các chi tiết này thì chưa đóng D9/ô G0.
2. Khi app nối DB: migration thật chạy trong stack dev + bằng chứng.
   Báo cáo ở mục 10 không thay bằng chứng này.
3. Đưa thay đổi qua PR để CI xanh; chỉ khi đó mới xét tick ô G0. Báo cáo
   ở mục 10 không thay bằng chứng này.

## 10. Bổ sung 24/12/2026 — báo cáo PASS mức parent

Parent báo: Dot chạy Docker Compose trên Mac PASS ngày 24/12/2026.

Mức bằng chứng hiện tại chỉ dừng ở báo cáo đó. Repo chưa có chi tiết của
lượt chạy: chưa ghi mốc code, provider, lệnh đã chạy hay output. Vì vậy
đây chưa phải bằng chứng cross-review, chưa đóng D9 và chưa tick ô G0;
G0 vẫn chưa ký. Không suy diễn từ báo cáo này về health, migration, CI,
API, Mailpit, volume, provider cụ thể hay mốc code cụ thể.

Trạng thái liên quan giữ nguyên: PG17 chờ rerun `0025–0032`, AC
25/24/20/0, crypto chưa khóa. Việc còn lại ở mục 9 vẫn áp dụng, với mục
9.1 nay ở mức báo cáo như trên.

## 11. Lượt chạy thật 25/12/2026

Lệnh: `python3 infra/scripts/g0_stack_check.py` (PR #26). Nhánh này ghép
PR #23 (`7cf5f04`) và #24 (`aa9cf64`) lên `main` `7001806`; cả ba PR chưa
vào `main` lúc đo.

| | Mac của Smith | GitHub Actions |
|---|---|---|
| Mốc code | `666de6d`, cây sạch | `5abe07c` (merge commit của PR #26 tại `666de6d`), cây sạch |
| Máy | macOS arm64, Docker Desktop | runner `ubuntu-24.04-arm`, máy trống |
| Docker / Compose | 29.10.1 / 5.8.1 | 28.0.4 / 2.38.2 |
| Thời gian | 117 giây, có dùng lại build cache sẵn trên máy | 147 giây |
| Kết quả | đạt cả bảy bước | đạt cả bảy bước, run 51747518714 |

Bảy bước, theo đúng thứ tự:

1. Dựng từ volume trống; postgres, app, token-broker, proxy, relay, caddy,
   mailpit đều healthy; `dev.sh smoke` đạt.
2. Chỉ caddy và mailpit mở cổng, chỉ trên `127.0.0.1`.
3. `GET /v1/ready` trả 503 khi chưa có schema.
4. Áp 32 migration, đọc lại sổ: 32 đã áp, 0 còn chờ.
5. `GET /v1/ready` trả 200; app đăng nhập bằng `duetvault_app`.
6. `down` rồi `up` trên cùng volume: vẫn 32 đã áp, smoke đạt, ready 200.
7. `clean` xóa hết container và volume của project.

**Lỗi lượt chạy lộ ra:** trên máy trống, bốn image build song song dùng
chung cache Cargo và hỏng với `File exists` (run 51746973467). Đã sửa bằng
`sharing=locked` trong `infra/docker/backend.Dockerfile`.

**Giới hạn:**

- "API tối thiểu" mới là `/v1/health` và `/v1/ready`. Backend chưa có API
  nghiệp vụ; người ký G0 quyết định mức này đã đủ chưa.
- Migration được áp bằng script kiểm tra qua socket trong container, không
  phải executor production.
- Chỉ dữ liệu giả, không TLS, không tên miền, không staging VPS (G1).

**Tick ô G0 (25/12/2026):** #23, #24, #26 đã vào `main`. Tại `9dc17f5`, CI
đạt cả bốn job (run 51751593088) và `g0-stack` đạt (run 51751593092). Smith
chấp nhận `/v1/health` + `/v1/ready` là API tối thiểu của G0 và cho tick khi
chưa có cross-review; ngoại lệ ghi trong [gates.md](gates.md). Đề xuất:
Dot review sau khi gộp, trước khi ký G0.
