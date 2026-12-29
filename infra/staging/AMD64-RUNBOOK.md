# Runbook staging tạm AMD64 (đề xuất, operator-only)

Dữ liệu giả; theo [ADR đề xuất](../../docs/adr/0018-staging-tam-amd64.md). Không thay SSH/UFW/DNS, không chạy bootstrap OCI, không dùng real user/production keys. **Dot chưa SSH, chạy workflow, load image thật hoặc deploy.** Claude đã chạy lại script bản sửa trên host AMD64: preflight rc 0, `load_bundle` nhận đủ bốn OCI tar tổng hợp nhỏ, Docker 29.1.3/containerd resolve exact name@manifest và `docker create --pull never` với digest rc 0; đã dọn fixture, 0 image/0 container. Chưa chạy image backend thật hay đo tải. Mọi lệnh dưới đây dành cho operator trên đúng máy/checkout sau khi Smith duyệt, không chạy tự động. Dừng nếu thiếu bằng chứng. ARM64 mặc định giữ [runbook cũ](README.md).

## 1. Nhận bốn artifact đúng release

Operator xin duyệt một workflow `staging-amd64-artifacts.yml` thủ công trên exact source commit. Từ GitHub đã xác thực, tải **một** artifact `staging-amd64-<SHA>` của đúng run/SHA. Giải nén ngoài checkout: thư mục gốc có bốn thư mục con `duovault-app`, `duovault-token-broker`, `duovault-proxy`, `duovault-relay`; mỗi thư mục chứa `<package>.oci.tar`, `.metadata.json`, `.digest.txt`, `.receipt.json`, và `archive.sha256`. Không ghép từ run khác. Kiểm source/receipt qua GitHub đã xác thực; checksum nằm cạnh archive không tự chứng minh nguồn.

Operator tạo thư mục riêng 0700, file tải mode 0600 và dùng biến `DOWNLOADED_ARTIFACT` trỏ chính xác thư mục đã giải nén. Ghi candidate record riêng, không ghi đè inventory đã tin cậy:

```sh
umask 077
python3 infra/staging/artifact_delivery.py assemble \
  --directory "$DOWNLOADED_ARTIFACT" --source "$APPROVED_SOURCE_SHA" \
  > "$CANDIDATE_ARTIFACT_RECORD"
```

Lệnh kiểm exact inventory, source/package/architecture của cả bốn receipt, verify archive SHA/manifest/config/layers, metadata Buildx, digest.txt và archive.sha256, từ chối khác biệt hoặc thiếu/thừa file. Trần mỗi OCI tar ngoài (không nén) 1 GiB, tối đa 256 header vật lý gồm PAX, mỗi JSON index/manifest/config ≤1 MiB, mỗi PAX header ≤64 KiB, metadata Buildx ≤64 KiB. Đây là biên bảo thủ rộng hơn runtime image dự kiến (không chứa cache Rust), chưa phải số đo image thật; vượt trần thì dừng/đánh giá lại, không bỏ kiểm tra. Load hash SHA theo trusted record trước khi parse tar. Kết quả là `{ "source_commit": "<40 hex>", "architecture": "amd64", "artifacts": { ... } }` chứa đủ bốn receipt, không phải tự xác thực nguồn. Sau đối chiếu authenticated workflow, operator giữ record tin cậy riêng (mode 0600, inventory đã xác thực hoặc ký/đối chiếu độc lập), không lấy record chưa kiểm từ thư mục chuyển tar.

Tại máy staging đã được duyệt, giữ checkout **đúng source commit**; trước chuyển ảnh, chạy preflight chỉ đọc với quyền đủ để đọc Docker/UFW/sshd status:

```sh
python3 infra/staging/staging.py --architecture amd64 preflight
```

Preflight đọc `ufw status verbose`, chỉ chấp nhận profile hiện đã duyệt: incoming/routed deny, outgoing allow và đúng sáu luật inbound TCP 22/80/443 IPv4 + IPv6, không luật lạ, không suy đoán app profile/range/UDP. Không sửa gì khi preflight fail; host đang phục vụ phải làm quy trình downtime bên dưới. Xác nhận host key SSH qua kênh độc lập trước khi dùng SSH/SCP. Operator tạo thư mục nhận riêng 0700 trên đĩa staging đã duyệt, ngoài checkout, không thay khóa hiện có. Đặt biến placeholder `APPROVED_SSH_DEST`, `APPROVED_PRIVATE_INBOX` từ phán quyết Smith, không lưu vào repo; không chấp nhận host key mới tự động:

```sh
# Trên máy operator, chỉ sau khi xác thực dest và known_hosts đã ghim.
scp -o StrictHostKeyChecking=yes -o BatchMode=yes \
  "$DOWNLOADED_ARTIFACT/duovault-app/duovault-app.oci.tar" \
  "$DOWNLOADED_ARTIFACT/duovault-token-broker/duovault-token-broker.oci.tar" \
  "$DOWNLOADED_ARTIFACT/duovault-proxy/duovault-proxy.oci.tar" \
  "$DOWNLOADED_ARTIFACT/duovault-relay/duovault-relay.oci.tar" \
  "$APPROVED_SSH_DEST:$APPROVED_PRIVATE_INBOX/"
```

SCP ở trên chép bốn tar vào inbox phẳng (không `-r`, không chép thư mục con), đúng layout `load --directory`. Set mode 0600 và owner đúng operator cho bốn tar tại đích; chuyển trusted inventory riêng đã đối chiếu, cũng mode 0600; không đưa private key/mật khẩu vào argv hoặc repo. Trên máy đích, từ checkout exact SHA:

```sh
python3 infra/staging/artifact_delivery.py load \
  --directory "$PRIVATE_INBOX" --trusted-record "$TRUSTED_ARTIFACT_RECORD"
```

Lệnh chỉ load image local sau khi đủ bốn archive được kiểm SHA/manifest/config/layers và bound source/architecture. Nó đọc cùng file descriptor, kiểm lại sau load, kiểm exact `duetvault.invalid/<package>@<manifest digest>` trong RepoDigests, OS/architecture và đúng một trong hai contract: containerd có `Id == Descriptor.digest == OCI manifest digest`; classic không có Descriptor và `Id == OCI config digest`. Manifest đã ràng buộc config digest; không fallback sang classic khi Descriptor hiện diện. Không pull, tag overwrite do script, chạy container hoặc SSH. Nếu lỗi, dừng; một vài image có thể đã được load nhưng không có service được start, không tự xóa ảnh cũ. **Claude đã chạy lại script bản sửa trên Docker 29.1.3/containerd: load_bundle đủ bốn OCI tar tổng hợp, exact RepoDigests và create digest đạt; đã dọn fixture. Workflow image backend thật và đo tải vẫn chưa chạy.** Nếu không hỗ trợ, dừng và báo; không đổi sang tar/tag không kiểm chứng hay bỏ digest. `APP_IMAGE`, `BROKER_IMAGE`, `PROXY_IMAGE`, `RELAY_IMAGE` từ output exact name@manifest digest dưới namespace local `.invalid`, không nhầm config ID với manifest digest. Buildx gắn tên tường minh khi tạo OCI; tag chỉ dùng cho import, không đủ làm receipt. Nếu load chỉ ra tag/config ID mà thiếu exact RepoDigest thì từ chối, không tự retag để coi là đạt. Official PG17/Caddy do operator phê duyệt digest AMD64; `staging.py --architecture amd64 --artifact-record ... --config ... pull` chỉ pull riêng hai image chính thức, kiểm architecture sau pull, không backend registry pull.

## 2. First deploy / đo đúng native

Xem [helper cài lần đầu Work13](FIRST-INSTALL.md) để tạo config private, smoke, đo sơ bộ và dừng project có xác nhận.

File config riêng 0600 ngoài repo như README, hai mật khẩu ngẫu nhiên khác nhau, PG/Caddy pinned digest chính thức, bốn backend name@manifest digest exact theo trusted record. Không ghi Compose JSON ra log. `validate`/`up`/`plan`/`smoke` đều dùng cùng `--architecture amd64 --artifact-record ... --config ...`. Ví dụ:

```sh
python3 infra/staging/staging.py --architecture amd64 --artifact-record "$TRUSTED_ARTIFACT_RECORD" --config "$PRIVATE_CONFIG" validate
python3 infra/staging/staging.py --architecture amd64 --artifact-record "$TRUSTED_ARTIFACT_RECORD" --config "$PRIVATE_CONFIG" up
python3 infra/staging/staging.py --architecture amd64 --artifact-record "$TRUSTED_ARTIFACT_RECORD" --config "$PRIVATE_CONFIG" plan
python3 infra/staging/staging.py --architecture amd64 --artifact-record "$TRUSTED_ARTIFACT_RECORD" --config "$PRIVATE_CONFIG" smoke
```

`up` không build/pull, kiểm host/preflight + image identities, PG migration trước app. Chỉ Caddy publish 80/443; kiểm daemon publication/internal networks, TLS bình thường, readiness, OTP/session/broker denied, LOGIN/RELAY false. Không dùng `-k` hoặc mở port thêm nếu lỗi. Quan sát fake load ở các mức nhỏ, ghi peak RSS từng container, OOMKilled/restarts, host MemAvailable/swap/disk cùng các timestamps; không coi 1344 MiB cap là số đo. Nếu OOM, giữ fail-closed và báo Smith; không tắt security check. Nếu cần tắt relay toàn service là quyết định riêng (không báo relay khỏe giả). Đo backup/restore ngoài tải và không chạy restore cùng stack đầy. Chưa có số đo thực tế của 12B.

## 3. Backup, rollback, restore

Trước mỗi thay đổi, chạy `--update preflight` (chỉ đọc, xác nhận port 80/443 thuộc chính Caddy staging, từ chối listener lạ; kiểm RAM khả dụng đầy đủ sau downtime). Cùng config + record của bản đang chạy, mã hóa vật lý PG17:

```sh
python3 infra/staging/physical_backup.py save --architecture amd64 \
  --artifact-record "$TRUSTED_ARTIFACT_RECORD" --config "$PRIVATE_CONFIG" \
  --out "$PRIVATE_BACKUP_DIR" --keyring "$PUBLIC_KEYRING" --recipient "$VERIFIED_RECIPIENT_FINGERPRINT"
```

Giữ độc lập trusted backup record JSON máy in ra (chỉ metadata), ciphertext SHA, exact PG image, architecture, source commit, basename. Khóa riêng không ở staging. Kiểm backup trước downtime; không tự xóa cũ. Có hai đường: (a) dừng stack cũ bằng `down` với checkout/config/record cũ; **không --volumes**, verify ports free, preflight, `up --confirm-backup`; (b) khi stack cũ đang chạy, trên checkout mới `--update --confirm-backup up` kiểm ngay port đúng Caddy và volume ownership, dừng public services rồi PG, chạy lại preflight lần đầu (port trống + đủ MemAvailable) trước start. Cả hai chỉ sau xác nhận backup và planned downtime; nếu preflight hậu dừng fail thì giữ stack dừng, không bỏ kiểm tra. `plan` pending bằng 0, smoke/measure. Nếu lỗi dừng edge; chỉ quay lại image cũ khi schema đã xác minh tương thích với bản cũ, nếu không chuẩn bị restore từ backup trước thay đổi. Không downgrade migration hoặc tự ghép volume.

Restore chỉ trên đích native AMD64 được phép, ngoài stack đang chạy; copy ciphertext vào thư mục riêng 0700, file 0600. Cùng đúng PG digest của trusted inventory, recovery key riêng, SHA đã xác thực, explicit source architecture:

```sh
python3 infra/staging/physical_backup.py restore-drill --architecture amd64 --backup-architecture amd64 \
  --trusted-backup-record "$TRUSTED_BACKUP_RECORD" --archive "$PRIVATE_CIPHERTEXT" \
  --keyring "$RECOVERY_KEYRING" --image "$VERIFIED_PG_IMAGE" --sha256 "$TRUSTED_CIPHERTEXT_SHA"
```

Digest, record, kiến trúc, PG major, tar member và GPG integrity phải khớp; volume/container mới random, không mạng/port. `pg_verifybackup` trước start; kiểm exact migration ledger, fingerprint, ACL/role và fake sentinel như local drill. Không coi restore thành công nếu thiếu dữ liệu/key/assertion, không promote/cutover tự động. Chỉ Smith duyệt cutover sau drill; dọn đúng fixture-owned resources, giữ ciphertext và trusted record. Không thực hiện các thao tác thật hoặc claim G0–G6 trong Work12.
