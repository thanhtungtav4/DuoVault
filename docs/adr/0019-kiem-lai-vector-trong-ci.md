# ADR-0019: Kiểm lại vector mật mã trong CI bằng gói Python ghim mã băm

- **Trạng thái:** Đề xuất, chờ review chéo.
- **Ngày:** 2026-12-29
- **Liên quan:** ADR-0006, ADR-0011, security-rules §1, [đặc tả ứng viên](../design-notes/vault-crypto-v1-candidate.md).

## Bối cảnh

Vector do một bản cài đặt Python độc lập sinh ra. Trước đây `--check` chỉ chạy trên máy
tác giả, nên sửa JSON hoặc bộ sinh mà quên bên kia thì CI không thấy.

## Quyết định đề xuất

- Job Rust chạy `--check` cho mọi `core/test-vectors/generate_*.py`.
- Bộ sinh cần gói `cryptography` (Argon2id, Ed25519, AEAD). CI cài vào môi trường ảo tạm,
  chỉ nhận bản dựng sẵn và đúng mã băm trong `core/test-vectors/requirements.txt`.
- Gói này chỉ ở CI và máy phát triển; không vào app, backend hay bản phát hành.

## Phương án khác

- Tự viết Argon2id bằng Python để khỏi cần gói: chậm và thêm mã phải thẩm định.
- Giữ kiểm bằng tay: rẻ hơn, nhưng dễ quên.

## Hệ quả

Runner đổi sang bản Python mới hơn 3.14 thì phải thêm mã băm của `cffi`; CI sẽ báo đỏ,
không tự bỏ qua. Mỗi lần chạy thêm khoảng vài chục giây (chưa đo trên CI).
