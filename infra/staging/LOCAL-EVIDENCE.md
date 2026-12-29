# Bằng chứng staging local (28/12/2026, ICT)

**Nền kiểm thử:** `main@20e354009e71157b713a6824061176a19a0dd51e` trên Mac, branch `dot/staging-prep` (kiểm lại sau fast-forward từ e43a612). Backend không bị sửa. Chỉ dữ liệu giả, Docker ARM64 local. Đây là bằng chứng chuẩn bị, không phải staging/VPS thực, không nâng AC/gate, không phải CI của staging.

## Image prebuilt / OCI

Bốn image backend thực đã build `linux/arm64` từ Dockerfile hiện hữu, không build trên VPS. Sáu image chạy trong drill (local IDs, **không** phải registry digest):

| Service | Local image ID (prefix) |
|---|---|
| app | `ba3ea9078d37` |
| token-broker | `8486fbce9905` |
| proxy | `b3fc75621e7d` |
| relay | `82470a83f1f5` |
| PostgreSQL 17.12 | `00bac32e99d4` |
| Caddy 2.11.9 | `ba5419d52b77` |

Bốn image export thực bằng `docker buildx build --platform linux/arm64 --provenance=false --sbom=false --output type=oci` như workflow đề xuất; `verify_oci.py` đối chiếu SHA-256 manifest/config/layers, Linux/ARM64 và metadata Buildx, 4/4 đạt (xuất lại từ 20e3540, manifest giống kết quả e43a612):

| OCI manifest digest (local artifact) | Service |
|---|---|
| `sha256:1fca6dd4704a378134ec3fe8824b5ada1b56cb0e49628ada453c5efbbdc03a13` | app |
| `sha256:39b316aeff833180001eed9ed50efbe3586106050f4377931f53185877556209` | token-broker |
| `sha256:8f4c4840c71bb0039a4dd33d8ef650e24f299e5130208c2973af493aef24da4e` | proxy |
| `sha256:c4a1c2048089472917b61f4943d633eff78862965d14449ea126f44c8733ad29` | relay |

Artifact có sẵn local; workflow GitHub Actions chưa dispatch, registry chưa tạo/push. Registry digest phải được xác minh lại sau publish được duyệt.

## Kiểm thử local cuối

- Unit staging 18/18; docs suite 58/58; Python compile/bash syntax pass; gitleaks staging files/workflow không phát hiện secret.
- `local_drill.py` exit 0: 6 container ARM64 đúng image ID và memory cap, đúng internal network/host bindings; tổng cap 2752 MiB/1.85 CPU. PostgreSQL thật 17, migration 0001–0043 áp thành công, plan `applied=43 pending=0`.
- Caddy internal CA chứng thực hai tên staging chính xác qua loopback (curl `--cacert`, không bỏ kiểm TLS). 4 health route app/proxy/relay và readiness PG đạt; broker không public, OTP/session trả 404, không có mail sender. Đây không phải chứng chỉ ACME hay kiểm DNS Internet.
- `pg_dump` logical thử nghiệm ban đầu phục hồi đúng ledger và fake row nhưng CHECK constraint được PostgreSQL parse lại, đổi cách thể hiện trong catalog; không chấp nhận. Giữ nguyên schema/fingerprint, chuyển sang backup PG17 vật lý (`pg_basebackup` tar stdout, WAL fetch, SHA-256 manifest), GPG public-only keyring, ciphertext được fsync/atomic publish, không ghi plaintext archive.
- Restore thử wrong key, truncated ciphertext và trusted digest sai bị từ chối; unit thêm tar traversal/link/special/duplicate, wrong PG major, thiếu manifest, nguồn keyring có private key. Restore vật lý thành công trên volume/container mới không mạng, `pg_verifybackup` trước boot; ledger, fake sentinel, exact schema/ACL dump, role state và catalog fingerprint đều khớp với source và pin Rust `a360a0669239adb64da06f62bff15225fbbd993b51f747a2e0bdf105735a1fa9`. Không nới assertion. Dọn đúng fixture-owned resources.

## Sửa firewall OCI (review #110)

- Oracle cảnh báo UFW có thể làm mất kết nối storage và không reboot được. Bootstrap không cài/bật/tắt UFW, không ghi rules từ Docker; bảo toàn rules.v4/v6, thêm đúng INPUT SSH/80/443, thử cú pháp trước khi áp và lưu bền sau xác nhận SSH thứ hai. Timer 180 giây rollback cả thay đổi SSH/rules; backup root-only, exact rerun không chèn trùng.
- 29/29 unit staging (11 test firewall mới + 18 trước): fixture rules OCI/IPv6, link-local storage, broad SSH vendor bị shadow, Docker chain giữ sống nhưng không persist, kiểm marker/định dạng/cidr, same/late SSH refusal, timeout, lỗi IPv6 giữa chừng, lỗi persist giữa hai file và timer cũ không rollback lần mới. Các thao tác host/systemd trong unit dùng mock. Docs 58/58, bash syntax/Python compile đạt.
- Kernel test thật trong Linux Docker disposable namespace (iptables 1.8.11 nf_tables, không host network/mount ngoài fixture RO/cổng): `iptables-restore` và `ip6tables-restore --test`, nạp fixture, chèn rồi xóa chính xác tagged rules, cả IPv4/IPv6 đạt; sau rollback vẫn còn đường storage 169.254.2.0/24 và chain Docker giả. Exit 0. Không thay firewall của Mac/VM host hay tạo dịch vụ; thử trên namespace không thay thế test Ubuntu OCI thật.
- VPS, systemd timer thật, SSH thứ hai, boot/reboot và NSG chưa chạy; bắt buộc kiểm trên VPS trống trước khi thêm dữ liệu. Không SSH/DNS/GHCR/image push.

## Chưa chứng minh / cần quyết định

- Registry private GHCR xin Smith duyệt trước khi publish; chưa tạo credential/account, chưa chạy CI artifact workflow hay pull registry. Sau khi tích hợp vào main mới, build/kiểm lại release SHA cuối và pin registry digest thật (không dùng local IDs làm deploy references).
- VPS, NSG, DNS, ACME/cert public, SSH/firewall OCI/automatic patch runner chưa chạy trên VPS; bootstrap dry-run/syntax và firewall fixture tests chỉ là bằng chứng local. Cần Smith chuẩn bị và cho phép trước khi thao tác bên ngoài.
- Đo tải thật trên 2 CPU/4 GB và dung lượng đĩa cho relay/PG; chưa chốt trần đĩa hoặc đỉnh RSS thật. External Object Storage/WAL-G/pgBackRest cross-region/PITR, RPO/RTO, signed/offsite backup inventory, provider email và vận hành thực tế vẫn chờ quyết định/đo. DB TLS client chưa hỗ trợ, kết nối cleartext chỉ trong private Docker DB network.
- Không nâng AC/gate, không tuyên bố phát hành, real PoP/real data/audit độc lập chưa chứng minh.
