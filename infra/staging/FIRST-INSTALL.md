# Work13 — chuẩn bị cài staging lần đầu (operator-only, dữ liệu giả)

Bổ sung cho [runbook AMD64](AMD64-RUNBOOK.md). Chỉ chuẩn bị code + fixture offline; chưa chạy các lệnh trên VPS, chưa sinh bí mật sử dụng thật, chưa đo tải native. Smith duyệt trước khi thực thi. Không bật login/relay/mail hoặc thêm dữ liệu thật. Không thay firewall/SSH/DNS, không dùng bootstrap OCI, không chạy workflow hoặc publish registry từ helper này.

## 1. Sinh config riêng, xác minh rồi cài

Operator đã có checkout đúng SHA, trusted artifact record và digest chính thức AMD64 của PostgreSQL/Caddy theo runbook. Tạo thư mục riêng ngoài checkout mode 0700, owner đúng operator. Đặt biến cho các giá trị được duyệt (không lưu giá trị thật vào repo). DNS phải là hai sibling `staging-api` / `staging-app` cùng miền cha, không URL, địa chỉ IP, port hoặc domain production tùy ý.

```sh
python3 infra/staging/first_install.py generate \
  --config "$PRIVATE_CONFIG" --artifact-record "$TRUSTED_ARTIFACT_RECORD" \
  --pg-image "$VERIFIED_PG_IMAGE" --caddy-image "$VERIFIED_CADDY_IMAGE" \
  --api-host "$APPROVED_STAGING_API_HOST" --app-host "$APPROVED_STAGING_APP_HOST"
```

Helper xác minh source/architecture và bốn backend `name@digest` từ record, tạo hai mật khẩu DB riêng biệt bằng CSPRNG OS, file 0600 atomic no-replace; không in secret hay ghi vào repo, không ghi đè file/symlink, không cần daemon. Không tạo thêm khóa mật mã/email/PoP chưa dùng (staging feature gates đang tắt); không ngụy tạo bằng chứng trusted device. Giữ config private, không cat/đưa vào shell history/log/PR. Caddy dùng catalog host từ config mới; không đổi catalog ARM64 cũ khi config không chứa hai host.

Sau khi preflight, xác minh artifact, chuẩn bị hai image chính thức đúng digest và `validate` / `up` / `plan` như runbook AMD64. Nếu validation/ready fail, dừng; không mở route thêm hay đổi TLS. Chưa cập nhật schema/gate bằng Work13.

## 2. Smoke sau up

```sh
python3 infra/staging/first_install.py smoke --config "$PRIVATE_CONFIG" \
  --artifact-record "$TRUSTED_ARTIFACT_RECORD"
```

Helper kiểm đúng sáu container thuộc project, backend healthy, Caddy running và TLS hai hostname thật theo config (Caddy hiện không có Docker healthcheck riêng; HTTPS là bằng chứng edge thực). Kiểm app/proxy/relay health identity, DB readiness, chỉ Caddy publish 80/443, không listener TCP/UDP ngoài phạm vi công khai TCP 22/80/443 (loopback local không coi là cổng công khai). Đăng nhập giả là **negative test**: POST fixture email `.invalid` phải nhận 404 vì login bị tắt, không gửi OTP thật; dev/session/broker routes phải deny. Không bỏ xác minh TLS, không redirect, không gọi ngoài hostname config đã duyệt. Test offline dùng toàn response giả; chưa có smoke thật Work13.

## 3. Đo sơ bộ ~1 phút (không stress test)

```sh
umask 077
python3 infra/staging/first_install.py measure --config "$PRIVATE_CONFIG" \
  --artifact-record "$TRUSTED_ARTIFACT_RECORD" > "$PRIVATE_MEASUREMENT_REPORT"
```

12 mẫu mỗi 5s: một HTTPS GET health nhẹ/mẫu, không gửi OTP, không dùng content thật. Đo host MemAvailable, swap total/free, Docker disk free; mỗi container đọc cgroup v2 `memory.current`, `memory.peak` (peak từ lúc cgroup tạo, không reset), anonymous resident bytes và sampled sum process VmRSS (RSS chia sẻ có thể đếm lặp, `rss_partial` khi process mất/đổi cgroup). Cgroup memory/oom là nguồn chính cho sizing, không tuyên bố RSS chính xác khi partial. Metadata numeric, không in config/hostnames/secret. Đối chiếu OOM/kill counters với baseline, container identity, restart count, health và cap mỗi mẫu; fail nếu drift/OOM, không biến failure thành số đo đạt. Nếu thiếu quyền đọc cgroup/proc hoặc phiên bản kernel không cung cấp metric, dừng và báo. 1344 MiB là giới hạn cấu hình, không phải RSS đã đo. Sau này operator ghi nhận kết quả thật và đánh giá headroom trước backup/restore ngoài tải. Offline test dùng mock đồng hồ/HTTP/Docker/proc, chưa đo native.

## 4. Dừng/gỡ container project, rollback có kiểm chứng

**Lệnh có thay đổi trạng thái; chỉ operator thực hiện sau Smith duyệt, không chạy trong test.** Trước downtime xác nhận encrypted backup (runbook AMD64); giữ config, trusted receipts, image và volume. Không xoá volume hoặc dữ liệu, không prune, không đụng SSH/UFW/host service.

```sh
python3 infra/staging/first_install.py remove --config "$PRIVATE_CONFIG" \
  --artifact-record "$TRUSTED_ARTIFACT_RECORD" --confirm-project duetvault-staging
```

Từ chối project khác hoặc lạ, kiểm labels/container inventory trước `docker compose --project-name duetvault-staging ... down`, không `--volumes`/`--rmi`; compose chỉ quản lý network/container staging. Kiểm lại port/health sau khi dừng. Khôi phục theo [runbook AMD64](AMD64-RUNBOOK.md): checkout/config/receipt cũ exact SHA, nếu schema tương thích mới quay lại image cũ; nếu không thì restore riêng từ backup đã xác minh, Smith duyệt cutover, không downgrade schema hay tự ghép volume. Xóa hẳn dữ liệu/backup/image là quyết định riêng, không nằm trong helper này.
