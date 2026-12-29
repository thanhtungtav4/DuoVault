# ADR-0018: Máy staging tạm AMD64 ngoài OCI, nhận artifact không qua registry

- **Trạng thái:** Đề xuất (chờ Smith duyệt)
- **Ngày:** 2026-12-29
- **Liên quan:** [ADR-0005](0005-oci-singapore-arm.md), [ADR-0009](0009-moi-truong-domain-cach-ly.md), [runbook staging tạm](../../infra/staging/AMD64-RUNBOOK.md)

## Bối cảnh

Có nhu cầu dựng staging tạm trên Ubuntu 24.04 x86_64, 2 CPU và khoảng 2 GiB RAM trong khi hướng OCI ARM64 vẫn là mặc định đã chốt. Chỉ dữ liệu giả, không dùng tài khoản, khóa, ảnh hay dữ liệu production. Không cấp thêm quyền chứng minh thiết bị, không mở mail/login/relay hay điều chỉnh tiêu chí sẵn sàng để vừa RAM.

## Đề xuất

1. Kiến trúc `arm64|amd64` tường minh, default ARM64; host/daemon/image/OCI manifest/config và nguồn/đích backup phải cùng kiến trúc. AMD64 dùng preflight chỉ đọc, không áp dụng bootstrap OCI, không thay SSH/UFW. Caddy là dịch vụ duy nhất publish TCP 80/443; UFW không thay cho kiểm tra Docker publications.
2. Native CI runner AMD64 thủ công, pin checkout SHA, tạo OCI tar, kiểm manifest/config/layers, SHA-256 archive và receipt source. Không registry publish. Operator xác nhận receipt qua nguồn GitHub đã xác thực rồi chuyển archive bằng SSH host key đã ghim; đích kiểm lại toàn bộ trước load. Ghim local `name@manifest digest` được resolve chính xác và có trong RepoDigests, đồng thời containerd phải có `Id == Descriptor.digest == manifest_digest`, classic không có Descriptor và `Id == config_digest`; không đánh đồng hai digest, không fallback khi Descriptor lệch. Manifest đã ràng buộc config digest. Official PG/Caddy chỉ pull riêng theo registry digest đã duyệt. Không pull/build backend trên máy staging.
3. Trần container 1400 MiB; candidate 1344 MiB, PG 576 MiB, app 256 MiB, broker/proxy/relay/Caddy 128 MiB mỗi dịch vụ. Không coi đây là kết quả benchmark. Chạy thử native fake-data và đo peak RSS/OOM, readiness, host headroom, backup/restore trước khi chấp nhận. Giữ profile ARM64 và quy tắc bảo mật nguyên vẹn.
4. Backup vật lý PG17 mã hóa, trusted inventory ghi architecture, source commit, PG image digest, tên archive và ciphertext SHA-256. Restore vào volume/container mới, không mạng; xác minh schema/fingerprint, ACL, migration ledger và fake sentinel, không tự cutover. Không rollback schema bằng cách chạy image cũ nếu migration không tương thích.

## So sánh và hệ quả

- Chờ OCI ARM64: ít biến thể vận hành, phù hợp mặc định; trì hoãn rehearsal staging hiện tại.
- Dùng registry: dễ quản lý lifecycle image nhưng cần quyền, chi phí và duyệt publish riêng; chưa chọn cho máy tạm.
- AMD64 + artifact SSH: nhanh chóng chuẩn bị với hạ tầng được Smith quản lý, không cần registry backend, nhưng phải kiểm đúng receipt, khả năng Docker load OCI/Compose exact name@manifest digest và tải thực tế. Nếu không chứng minh được thì dừng; không dùng emulation, đổi tag hay bỏ kiểm tra digest như đường vòng.

Đây là ngoại lệ staging tạm, không thay kiến trúc production hay quyết định OCI. Thời điểm ngừng máy tạm, ngân sách, backup offsite/pháp lý, RPO/RTO, tài khoản nhà cung cấp và gate độc lập vẫn do Smith duyệt. Claude đã chạy lại script bản sửa trên host AMD64 Docker 29.1.3/containerd: preflight rc 0, load_bundle đủ bốn OCI tar tổng hợp nhỏ, exact RepoDigests và create --pull never digest rc 0; fixture đã dọn, 0 image/0 container. Dot chưa SSH, chạy CI, load image backend thật hoặc deploy AMD64; chưa đo tải thực tế.
